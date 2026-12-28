<?php
declare(strict_types=1);

namespace App\Core;

use PDO;
use Throwable;

/**
 * Server Diagnostics, Syslog Collector Status & Safe Whitelisted UFW Firewall Controller
 * ทำงานได้ทั้งบน Ubuntu Server (จัดการ UFW + systemd ผ่าน /usr/local/bin/netlog-fw) และแสดงข้อมูลสถานะบน Windows
 */
final class ServerManager
{
    public const HELPER_PATH = '/usr/local/bin/netlog-fw';

    public static function isLinux(): bool
    {
        return PHP_OS_FAMILY === 'Linux';
    }

    public static function isFirewallHelperAvailable(): bool
    {
        return self::isLinux() && is_file(self::HELPER_PATH) && is_executable(self::HELPER_PATH);
    }

    /**
     * ดึงข้อมูลสถานะเครื่อง Server (IP, Disk, RAM, MySQL Size, Collector Stats)
     *
     * @return array<string, mixed>
     */
    public static function getSystemMetrics(PDO $pdo): array
    {
        $logDir = (string) app_config('syslog.log_directory', APP_ROOT);
        $diskPath = is_dir($logDir) ? $logDir : APP_ROOT;

        $diskTotal = @disk_total_space($diskPath);
        $diskFree  = @disk_free_space($diskPath);
        $diskUsed  = ($diskTotal !== false && $diskFree !== false) ? ($diskTotal - $diskFree) : 0;
        $diskPct   = ($diskTotal !== false && $diskTotal > 0) ? round(($diskUsed / $diskTotal) * 100, 1) : 0.0;

        // ตรวจจับ IP ของ Server
        $serverIp = (string) ($_SERVER['SERVER_ADDR'] ?? '');
        if ($serverIp === '' || $serverIp === '::1' || $serverIp === '127.0.0.1') {
            $hostIp = @gethostbyname((string) gethostname());
            if ($hostIp !== '' && filter_var($hostIp, FILTER_VALIDATE_IP) !== false) {
                $serverIp = $hostIp;
            }
        }
        if ($serverIp === '') {
            $serverIp = (string) ($_SERVER['HTTP_HOST'] ?? '127.0.0.1');
            $serverIp = explode(':', $serverIp)[0];
        }

        // อ่าน RAM บน Linux (/proc/meminfo)
        $ramTotalMb = null;
        $ramUsedMb  = null;
        $ramPct     = null;
        if (self::isLinux() && is_readable('/proc/meminfo')) {
            $memInfo = (string) @file_get_contents('/proc/meminfo');
            if (preg_match('/MemTotal:\s+(\d+)\s+kB/', $memInfo, $mt) === 1
                && preg_match('/MemAvailable:\s+(\d+)\s+kB/', $memInfo, $ma) === 1) {
                $totalKb    = (int) $mt[1];
                $availKb    = (int) $ma[1];
                $usedKb     = max(0, $totalKb - $availKb);
                $ramTotalMb = (int) round($totalKb / 1024);
                $ramUsedMb  = (int) round($usedKb / 1024);
                $ramPct     = $totalKb > 0 ? round(($usedKb / $totalKb) * 100, 1) : 0.0;
            }
        }

        // ขนาดฐานข้อมูลและจำนวนแถวใน syslog_entries
        $dbSizeMb   = 0.0;
        $syslogRows = 0;
        try {
            $sizeRow = $pdo->query(
                'SELECT ROUND(SUM(data_length + index_length) / 1048576, 2) AS size_mb
                 FROM information_schema.tables
                 WHERE table_schema = DATABASE()'
            )->fetch();
            $dbSizeMb = (float) ($sizeRow['size_mb'] ?? 0.0);

            $syslogRows = (int) $pdo->query('SELECT COUNT(*) FROM syslog_entries')->fetchColumn();
        } catch (Throwable) {
        }

        // อ่านสถานะสดของ Syslog Collector (netlog_collector_stats.json)
        $statsPath      = (string) app_config('collector.stats_file', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_collector_stats.json');
        $collectorStats = null;
        $collectorAlive = false;
        if (is_file($statsPath) && is_readable($statsPath)) {
            $decoded = json_decode((string) @file_get_contents($statsPath), true);
            if (is_array($decoded)) {
                $collectorStats = $decoded;
                $updatedTs      = strtotime((string) ($decoded['updated_at'] ?? ''));
                $hasStopped     = !empty($decoded['stopped_at']);
                if (!$hasStopped && $updatedTs !== false && (time() - $updatedTs) <= 20) {
                    $collectorAlive = true;
                }
            }
        }

        return [
            'os'              => php_uname('s') . ' ' . php_uname('r'),
            'is_linux'        => self::isLinux(),
            'php_version'     => PHP_VERSION . ' (' . (PHP_INT_SIZE * 8) . '-bit)',
            'server_ip'       => $serverIp,
            'disk_path'       => $diskPath,
            'disk_total'      => $diskTotal !== false ? (int) $diskTotal : 0,
            'disk_free'       => $diskFree !== false ? (int) $diskFree : 0,
            'disk_used'       => (int) $diskUsed,
            'disk_pct'        => $diskPct,
            'ram_total_mb'    => $ramTotalMb,
            'ram_used_mb'     => $ramUsedMb,
            'ram_pct'         => $ramPct,
            'db_size_mb'      => $dbSizeMb,
            'syslog_rows'     => $syslogRows,
            'collector_alive' => $collectorAlive,
            'collector_stats' => $collectorStats,
            'udp_port'        => (int) app_config('collector.udp_port', 514),
        ];
    }

    /**
     * ดึงสถานะและกฎทั้งหมดของ Ubuntu UFW Firewall
     *
     * @return array{supported:bool,active:bool,rules:list<array{num:int,to:string,action:string,from:string,is_ssh:bool}>,raw:string,error:?string}
     */
    public static function getFirewallStatus(): array
    {
        if (!self::isLinux()) {
            return [
                'supported' => false,
                'active'    => false,
                'rules'     => [],
                'raw'       => '',
                'error'     => 'เครื่องนี้รันบน ' . PHP_OS_FAMILY . ' — การควบคุม UFW Firewall ใช้งานได้เมื่อติดตั้งบน Ubuntu Server ด้วย deploy/ubuntu/install.sh',
            ];
        }

        if (!self::isFirewallHelperAvailable()) {
            return [
                'supported' => false,
                'active'    => false,
                'rules'     => [],
                'raw'       => '',
                'error'     => 'ยังไม่พบตัวช่วย ' . self::HELPER_PATH . ' กรุณารัน sudo bash deploy/ubuntu/install.sh บน Ubuntu Server',
            ];
        }

        [$code, $output] = self::runHelper(['status']);
        if ($code !== 0) {
            return [
                'supported' => true,
                'active'    => false,
                'rules'     => [],
                'raw'       => $output,
                'error'     => 'ไม่สามารถอ่านสถานะ UFW ได้: ' . $output,
            ];
        }

        $active = preg_match('/Status:\s+active/i', $output) === 1;
        $rules  = [];

        foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
            // รูปแบบของ `ufw status numbered`: [ 1] 514/udp   ALLOW IN   Anywhere
            if (preg_match('/^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW IN|DENY IN|REJECT IN|LIMIT IN|ALLOW|DENY|REJECT|LIMIT)\s{2,}(.+)$/i', trim($line), $m) === 1) {
                $to     = trim($m[2]);
                $action = trim($m[3]);
                $from   = trim($m[4]);
                $isSsh  = preg_match('/\b(22|ssh|openssh)\b/i', $to) === 1;
                $rules[] = [
                    'num'    => (int) $m[1],
                    'to'     => $to,
                    'action' => $action,
                    'from'   => $from,
                    'is_ssh' => $isSsh,
                ];
            }
        }

        return [
            'supported' => true,
            'active'    => $active,
            'rules'     => $rules,
            'raw'       => $output,
            'error'     => null,
        ];
    }

    /**
     * ดึงสถานะ systemd service ของ netlog-collector บน Ubuntu
     */
    public static function getCollectorServiceStatus(): string
    {
        if (!self::isFirewallHelperAvailable()) {
            return 'unavailable';
        }
        [$code, $out] = self::runHelper(['collector-status']);
        return $code === 0 ? trim($out) : 'inactive';
    }

    /**
     * เปิดใช้งาน UFW Firewall (รับประกันการเปิด SSH 22 และ HTTP 80 ก่อนเปิดเสมอ)
     *
     * @return array{ok:bool,message:string}
     */
    public static function enableFirewall(): array
    {
        if (!self::isFirewallHelperAvailable()) {
            return ['ok' => false, 'message' => 'ไม่พบ ' . self::HELPER_PATH . ' (รองรับเฉพาะ Ubuntu Server)'];
        }
        [$code, $out] = self::runHelper(['enable']);
        return [
            'ok'      => $code === 0,
            'message' => $code === 0 ? 'เปิดใช้งาน UFW Firewall เรียบร้อยแล้ว (เปิดพอร์ต SSH 22 และ Web 80 อัตโนมัติ)' : $out,
        ];
    }

    /**
     * เปิดพอร์ตบน UFW (รองรับการจำกัดเฉพาะ Source IP หรือ CIDR Subnet เช่น 10.99.99.254 หรือ 10.99.99.0/24)
     *
     * @return array{ok:bool,message:string}
     */
    public static function allowPort(int $port, string $proto, string $source = ''): array
    {
        if (!self::isFirewallHelperAvailable()) {
            return ['ok' => false, 'message' => 'ไม่พบ ' . self::HELPER_PATH . ' (รองรับเฉพาะ Ubuntu Server)'];
        }
        if ($port < 1 || $port > 65535) {
            return ['ok' => false, 'message' => 'หมายเลขพอร์ตต้องอยู่ระหว่าง 1 ถึง 65535'];
        }
        $proto = strtolower(trim($proto));
        if (!in_array($proto, ['udp', 'tcp'], true)) {
            return ['ok' => false, 'message' => 'โปรโตคอลต้องเป็น udp หรือ tcp เท่านั้น'];
        }

        $source = trim($source);
        $args   = ['allow-port', (string) $port, $proto];
        if ($source !== '') {
            if (!self::isValidIpOrCidr($source)) {
                return ['ok' => false, 'message' => 'รูปแบบ Source IP / Subnet CIDR ไม่ถูกต้อง (เช่น 10.99.99.254 หรือ 10.99.99.0/24)'];
            }
            $args[] = $source;
        }

        [$code, $out] = self::runHelper($args);
        return [
            'ok'      => $code === 0,
            'message' => $code === 0
                ? "เปิดพอร์ต {$port}/{$proto}" . ($source !== '' ? " เฉพาะจาก {$source}" : ' (Any)') . ' เรียบร้อยแล้ว'
                : $out,
        ];
    }

    /**
     * ลบกฎ UFW ตามหมายเลขลำดับ (Helper จะป้องกันไม่ให้ลบกฎพอร์ต SSH 22)
     *
     * @return array{ok:bool,message:string}
     */
    public static function deleteRule(int $ruleNumber): array
    {
        if (!self::isFirewallHelperAvailable()) {
            return ['ok' => false, 'message' => 'ไม่พบ ' . self::HELPER_PATH];
        }
        if ($ruleNumber < 1 || $ruleNumber > 500) {
            return ['ok' => false, 'message' => 'หมายเลขกฎไม่ถูกต้อง'];
        }

        [$code, $out] = self::runHelper(['delete-rule', (string) $ruleNumber]);
        return [
            'ok'      => $code === 0,
            'message' => $code === 0 ? "ลบกฎ Firewall #{$ruleNumber} เรียบร้อยแล้ว" : $out,
        ];
    }

    /**
     * สั่ง Start / Stop / Restart ตัวรับ Syslog (netlog-collector.service)
     *
     * @return array{ok:bool,message:string}
     */
    public static function controlCollectorService(string $action): array
    {
        if (!self::isFirewallHelperAvailable()) {
            return ['ok' => false, 'message' => 'ไม่พบ ' . self::HELPER_PATH . ' (รองรับเฉพาะ Ubuntu Server)'];
        }
        if (!in_array($action, ['start', 'stop', 'restart'], true)) {
            return ['ok' => false, 'message' => 'คำสั่งไม่ถูกต้อง'];
        }

        [$code, $out] = self::runHelper(['collector-' . $action]);
        return [
            'ok'      => $code === 0,
            'message' => $code === 0 ? "สั่ง {$action} บริการ netlog-collector เรียบร้อยแล้ว" : $out,
        ];
    }

    private static function isValidIpOrCidr(string $value): bool
    {
        if (filter_var($value, FILTER_VALIDATE_IP) !== false) {
            return true;
        }
        if (str_contains($value, '/')) {
            [$ip, $prefix] = explode('/', $value, 2);
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
                && ctype_digit($prefix) && (int) $prefix >= 8 && (int) $prefix <= 32) {
                return true;
            }
        }
        return false;
    }

    /**
     * เรียกใช้ /usr/local/bin/netlog-fw ผ่าน sudo -n แบบ Escape Argument ทุกตัว
     *
     * @param list<string> $args
     * @return array{0:int,1:string}
     */
    private static function runHelper(array $args): array
    {
        $cmdParts = ['sudo', '-n', escapeshellarg(self::HELPER_PATH)];
        foreach ($args as $arg) {
            $cmdParts[] = escapeshellarg($arg);
        }
        $cmd = implode(' ', $cmdParts) . ' 2>&1';

        $lines = [];
        $code  = 1;
        @exec($cmd, $lines, $code);

        return [$code, trim(implode("\n", $lines))];
    }
}
