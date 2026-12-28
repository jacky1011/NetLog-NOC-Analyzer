<?php
declare(strict_types=1);

/**
 * CLI Daemon: Direct UDP Syslog Server / Collector (รับ Log ตรงจากอุปกรณ์แทน Kiwi Syslog)
 *
 * คุณสมบัติ:
 * - เปิดรับแพ็กเก็ต Syslog บนพอร์ต UDP 514 (ปรับพอร์ตได้ผ่าน --port=514 หรือ config/app.php)
 * - ขยาย UDP Receive Buffer (SO_RCVBUF 16MB) เพื่อรองรับทราฟฟิกระดับหลายพันแพ็กเก็ตต่อวินาที
 * - เขียน Raw Log รายวันลง {log_directory}/SyslogCatchAll-yyyy-mm-dd.txt และบีบอัดวันเก่าเป็น Archive/*.txt.gz อัตโนมัติ
 * - Batch Insert ลง MySQL (syslog_entries) แบบ Real-time (ทุก 500 แถว หรือทุก 2 วินาที) พร้อม Auto-Reconnect
 * - อัปเดตไฟล์สถิติ (netlog_collector_stats.json) ให้หน้าเว็บ public/server.php แสดงสถานะสดได้
 *
 * วิธีรันทดสอบ:
 *   php cli/syslog_server.php --port=514
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Repositories\SyslogRepository;
use App\Services\LogParser;

// โหลดการตั้งค่าจาก app_settings ในฐานข้อมูลก่อน
$pdo = null;
$syslogRepo = null;
try {
    $pdo        = Database::getConnection();
    $syslogRepo = new SyslogRepository($pdo);
} catch (Throwable $e) {
    collectorLog('WARN: Initial DB connection failed (will retry): ' . $e->getMessage());
}

$options = getopt('', ['bind::', 'port::', 'no-db', 'no-file']);
$bindIp       = isset($options['bind']) && is_string($options['bind']) ? $options['bind'] : (string) app_config('collector.bind_ip', '0.0.0.0');
$udpPort      = isset($options['port']) && is_numeric($options['port']) ? (int) $options['port'] : (int) app_config('collector.udp_port', 514);
$rcvBufBytes  = max(1048576, (int) app_config('collector.rcvbuf_bytes', 16777216));
$writeRawFile = !array_key_exists('no-file', $options) && (bool) app_config('collector.write_raw_files', true);
$insertToDb   = !array_key_exists('no-db', $options) && (bool) app_config('collector.insert_to_db', true);
$flushBatch   = max(50, (int) app_config('collector.flush_batch', 500));
$flushSeconds = max(1, (int) app_config('collector.flush_seconds', 2));
$statsFile    = (string) app_config('collector.stats_file', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_collector_stats.json');
$logDir       = rtrim((string) app_config('syslog.log_directory'), "\\/");
$excludePats  = (array) app_config('syslog.exclude_patterns', []);

if ($writeRawFile && !is_dir($logDir)) {
    @mkdir($logDir, 0775, true);
}

// รองรับ Graceful Shutdown บน Linux (systemd stop/restart)
$running = true;
if (function_exists('pcntl_async_signals') && function_exists('pcntl_signal')) {
    pcntl_async_signals(true);
    $stopHandler = static function () use (&$running): void {
        $running = false;
    };
    pcntl_signal(SIGTERM, $stopHandler);
    pcntl_signal(SIGINT, $stopHandler);
}

// เปิด UDP Socket (ใช้ ext-sockets เพื่อปรับ SO_RCVBUF หากมี มิฉะนั้นใช้ stream_socket_server)
$useExtSockets = extension_loaded('sockets');
$sock = null;

if ($useExtSockets) {
    $sock = @socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
    if ($sock === false) {
        collectorLog('FATAL: socket_create failed: ' . socket_strerror(socket_last_error()));
        exit(1);
    }
    @socket_set_option($sock, SOL_SOCKET, SO_REUSEADDR, 1);
    @socket_set_option($sock, SOL_SOCKET, SO_RCVBUF, $rcvBufBytes);
    @socket_set_option($sock, SOL_SOCKET, SO_RCVTIMEO, ['sec' => 1, 'usec' => 0]);

    if (!@socket_bind($sock, $bindIp, $udpPort)) {
        collectorLog("FATAL: Cannot bind UDP {$bindIp}:{$udpPort} — " . socket_strerror(socket_last_error($sock)));
        exit(1);
    }
} else {
    $sock = @stream_socket_server("udp://{$bindIp}:{$udpPort}", $errno, $errstr, STREAM_SERVER_BIND);
    if ($sock === false) {
        collectorLog("FATAL: Cannot bind UDP {$bindIp}:{$udpPort} — {$errstr} ({$errno})");
        exit(1);
    }
    stream_set_timeout($sock, 1);
}

$parser        = new LogParser();
$batch         = [];
$lastFlushTs   = time();
$lastStatsTs   = 0;
$startedAt     = date('Y-m-d H:i:s');
$currentDate   = date('Y-m-d');
$rawFileHandle = null;
$rawFilePath   = '';

$stats = [
    'pid'             => getmypid() ?: 0,
    'bind'            => "{$bindIp}:{$udpPort}",
    'started_at'      => $startedAt,
    'updated_at'      => $startedAt,
    'last_packet_at'  => null,
    'packets_rx'      => 0,
    'rows_inserted'   => 0,
    'rows_excluded'   => 0,
    'db_errors'       => 0,
    'write_raw_files' => $writeRawFile,
    'log_directory'   => $logDir,
];

collectorLog("STARTED: Listening on UDP {$bindIp}:{$udpPort} | RawDir={$logDir} | DB=" . ($insertToDb ? 'ON' : 'OFF'));
writeStatsFile($statsFile, $stats);

while ($running) {
    $rawPacket = '';
    $remoteIp  = '';
    $received  = false;

    if ($useExtSockets) {
        $fromPort = 0;
        $bytes = @socket_recvfrom($sock, $rawPacket, 65535, 0, $remoteIp, $fromPort);
        if ($bytes !== false && $bytes > 0) {
            $received = true;
        }
    } else {
        $peer = '';
        $chunk = @stream_socket_recvfrom($sock, 65535, 0, $peer);
        if (is_string($chunk) && $chunk !== '') {
            $rawPacket = $chunk;
            $remoteIp  = explode(':', $peer)[0] ?: 'unknown';
            $received  = true;
        }
    }

    $nowTs = time();

    if ($received) {
        $stats['packets_rx']++;
        $nowDate = date('Y-m-d', $nowTs);
        $nowTime = date('Y-m-d H:i:s', $nowTs);
        $stats['last_packet_at'] = $nowTime;

        [$facilitySeverity, $cleanMessage] = parseUdpSyslogPacket($rawPacket);

        // 1) เขียนลง Raw Daily File (รูปแบบเดียวกับ Kiwi Syslog Tab-delimited) + บีบอัดวันเก่าเมื่อข้ามเที่ยงคืน
        if ($writeRawFile) {
            if ($rawFileHandle === null || $nowDate !== $currentDate) {
                $previousFile = $rawFilePath;
                if (is_resource($rawFileHandle)) {
                    fclose($rawFileHandle);
                    $rawFileHandle = null;
                }
                if ($previousFile !== '' && $nowDate !== $currentDate && is_file($previousFile)) {
                    archiveRawFileToGz($previousFile, $logDir);
                }
                $currentDate   = $nowDate;
                $rawFilePath   = $logDir . DIRECTORY_SEPARATOR . "SyslogCatchAll-{$currentDate}.txt";
                $rawFileHandle = @fopen($rawFilePath, 'ab');
            }

            if (is_resource($rawFileHandle)) {
                $kiwiLine = "{$nowTime}\t{$facilitySeverity}\t{$remoteIp}\t{$cleanMessage}\n";
                fwrite($rawFileHandle, $kiwiLine);
            }
        }

        // 2) เตรียมลง MySQL แบบ Batch (ตรวจ exclude_patterns ก่อน)
        if ($insertToDb) {
            $excluded = false;
            foreach ($excludePats as $pat) {
                if (is_string($pat) && $pat !== '' && @preg_match($pat, $cleanMessage) === 1) {
                    $excluded = true;
                    break;
                }
            }

            if ($excluded) {
                $stats['rows_excluded']++;
            } else {
                $record = $parser->parseLine("{$nowTime}\t{$facilitySeverity}\t{$remoteIp}\t{$cleanMessage}");
                if ($record !== null) {
                    $batch[] = $record;
                }
            }
        }
    }

    // Flush Batch ลง MySQL เมื่อครบจำนวน หรือครบเวลา flush_seconds
    if ($insertToDb && $batch !== [] && (count($batch) >= $flushBatch || ($nowTs - $lastFlushTs) >= $flushSeconds)) {
        [$inserted, $ok] = flushBatchToDb($batch, $pdo, $syslogRepo);
        if ($ok) {
            $stats['rows_inserted'] += $inserted;
            $batch = [];
        } else {
            $stats['db_errors']++;
            // กัน RAM บวมหาก MySQL ล่มนาน (เก็บใน Raw File ไว้แล้ว)
            if (count($batch) > ($flushBatch * 10)) {
                $batch = array_slice($batch, -$flushBatch);
            }
        }
        $lastFlushTs = $nowTs;
    }

    // อัปเดตไฟล์สถานะทุก 5 วินาที
    if (($nowTs - $lastStatsTs) >= 5) {
        $stats['updated_at'] = date('Y-m-d H:i:s', $nowTs);
        writeStatsFile($statsFile, $stats);
        $lastStatsTs = $nowTs;
    }
}

// Graceful Shutdown: Flush ข้อมูลที่ค้างอยู่ใน Buffer
if ($insertToDb && $batch !== []) {
    [$inserted, $ok] = flushBatchToDb($batch, $pdo, $syslogRepo);
    if ($ok) {
        $stats['rows_inserted'] += $inserted;
    }
}

if (is_resource($rawFileHandle)) {
    fclose($rawFileHandle);
}

if ($useExtSockets && $sock !== null) {
    socket_close($sock);
} elseif (is_resource($sock)) {
    fclose($sock);
}

$stats['updated_at'] = date('Y-m-d H:i:s');
$stats['stopped_at'] = date('Y-m-d H:i:s');
writeStatsFile($statsFile, $stats);
collectorLog("STOPPED: Received={$stats['packets_rx']} | Inserted={$stats['rows_inserted']} | Excluded={$stats['rows_excluded']}");

/**
 * แยก <PRI> และข้อความสะอาดออกจาก Raw UDP Syslog Packet (รองรับ RFC3164 / RFC5424 / FortiGate)
 *
 * @return array{0:string,1:string}
 */
function parseUdpSyslogPacket(string $rawPacket): array
{
    $clean = trim(str_replace(["\r", "\n", "\0"], ' ', $rawPacket));
    $facilitySeverity = 'Local7.Info';

    if (preg_match('/^<(\d{1,3})>(.*)$/', $clean, $m) === 1) {
        $pri = (int) $m[1];
        $clean = ltrim($m[2]);

        $facCode = intdiv($pri, 8);
        $sevCode = $pri % 8;

        $facilities = [
            0 => 'Kern', 1 => 'User', 2 => 'Mail', 3 => 'Daemon', 4 => 'Auth',
            5 => 'Syslog', 6 => 'LPR', 7 => 'News', 8 => 'UUCP', 9 => 'Cron',
            10 => 'AuthPriv', 11 => 'FTP', 16 => 'Local0', 17 => 'Local1',
            18 => 'Local2', 19 => 'Local3', 20 => 'Local4', 21 => 'Local5',
            22 => 'Local6', 23 => 'Local7',
        ];
        $severities = [
            0 => 'Emergency', 1 => 'Alert', 2 => 'Critical', 3 => 'Error',
            4 => 'Warning', 5 => 'Notice', 6 => 'Info', 7 => 'Debug',
        ];

        $fac = $facilities[$facCode] ?? 'Local7';
        $sev = $severities[$sevCode] ?? 'Info';
        $facilitySeverity = "{$fac}.{$sev}";
    }

    return [$facilitySeverity, $clean];
}

/**
 * บีบอัดไฟล์ Raw Log ของเมื่อวานลงโฟลเดอร์ Archive เป็น .txt.gz แบบ Stream (ไม่กิน RAM)
 */
function archiveRawFileToGz(string $sourcePath, string $logDir): void
{
    if (!function_exists('gzopen')) {
        return;
    }

    $archiveDir = $logDir . DIRECTORY_SEPARATOR . 'Archive';
    if (!is_dir($archiveDir)) {
        @mkdir($archiveDir, 0775, true);
    }

    $destPath = $archiveDir . DIRECTORY_SEPARATOR . basename($sourcePath) . '.gz';
    $in  = @fopen($sourcePath, 'rb');
    $out = @gzopen($destPath, 'wb6');
    if ($in === false || $out === false) {
        if (is_resource($in)) {
            fclose($in);
        }
        if (is_resource($out)) {
            gzclose($out);
        }
        return;
    }

    while (!feof($in)) {
        $chunk = fread($in, 524288);
        if ($chunk !== false && $chunk !== '') {
            gzwrite($out, $chunk);
        }
    }

    fclose($in);
    gzclose($out);
    @unlink($sourcePath);
    collectorLog('ARCHIVED: ' . basename($destPath));
}

/**
 * Flush Batch ลงฐานข้อมูล พร้อม Auto-Reconnect หาก MySQL ตัดการเชื่อมต่อ
 *
 * @param list<array<string, mixed>> $batch
 * @return array{0:int,1:bool}
 */
function flushBatchToDb(array $batch, ?PDO &$pdo, ?SyslogRepository &$syslogRepo): array
{
    for ($attempt = 1; $attempt <= 2; $attempt++) {
        try {
            if (!$pdo instanceof PDO || !$syslogRepo instanceof SyslogRepository) {
                $pdo        = createFreshPdo();
                $syslogRepo = new SyslogRepository($pdo);
            }

            $pdo->beginTransaction();
            $inserted = $syslogRepo->insertBatch($batch);
            $pdo->commit();
            return [$inserted, true];
        } catch (Throwable $e) {
            if ($pdo instanceof PDO && $pdo->inTransaction()) {
                try {
                    $pdo->rollBack();
                } catch (Throwable) {
                }
            }
            $pdo = null;
            $syslogRepo = null;
            if ($attempt === 2) {
                collectorLog('DB ERROR: ' . $e->getMessage());
            }
        }
    }

    return [0, false];
}

function createFreshPdo(): PDO
{
    $cfg = Database::getConfig();
    $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', $cfg['host'], $cfg['port'], $cfg['dbname'], $cfg['charset']);
    return new PDO($dsn, $cfg['username'], $cfg['password'], [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::ATTR_STRINGIFY_FETCHES  => false,
        PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
    ]);
}

/**
 * @param array<string, mixed> $stats
 */
function writeStatsFile(string $path, array $stats): void
{
    @file_put_contents($path, json_encode($stats, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
}

function collectorLog(string $msg): void
{
    echo '[' . date('Y-m-d H:i:s') . '] ' . $msg . PHP_EOL;
}
