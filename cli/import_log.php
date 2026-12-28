<?php
declare(strict_types=1);

/**
 * CLI Script: SolarWinds Kiwi Syslog Streaming Importer
 * รันผ่าน Windows Task Scheduler (เช่น ทุก 1-5 นาที)
 *
 * คุณสมบัติหลัก:
 * - อ่านไฟล์ .csv / .txt ทีละบรรทัดด้วย fopen/fseek/fgets (Stream) ไม่กิน RAM
 * - จำตำแหน่ง byte_offset ล่าสุดในตาราง import_state เพื่อไม่ให้นำเข้าข้อมูลซ้ำ
 * - รองรับไฟล์ที่แยกตามวันของ Kiwi Syslog (เช่น SyslogCatchAll-yyyy-mm-dd.csv)
 * - ใช้ Batch Insert ภายใน PDO Transaction เพื่อความเร็วและความถูกต้องของข้อมูล
 *
 * ตัวอย่างการใช้งาน:
 *   php cli/import_log.php
 *   php cli/import_log.php --dir="C:\Program Files (x86)\Syslogd\Logs"
 *   php cli/import_log.php --file="C:\xampppp\htdocs\log\samples\SyslogCatchAll-2026-12-28.csv"
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Repositories\SyslogRepository;
use App\Services\LogParser;

$startedAt = microtime(true);

// อ่านพารามิเตอร์จาก CLI
$options     = getopt('', ['dir::', 'file::', 'reset', 'from-start', 'tail-mb::', 'max-lines::']);
$targetFile  = isset($options['file']) && is_string($options['file']) ? $options['file'] : null;
$resetOffset = array_key_exists('reset', $options);
$fromStart   = array_key_exists('from-start', $options);

// ป้องกันการรันซ้อนกันจาก Windows Task Scheduler ด้วย File Lock
$lockPath = (string) app_config('syslog.lock_file', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_import.lock');
$lockHandle = fopen($lockPath, 'c+');
if ($lockHandle === false || !flock($lockHandle, LOCK_EX | LOCK_NB)) {
    cliLog('SKIP: Another import_log.php process is already running.');
    exit(0);
}

try {
    // เชื่อมต่อฐานข้อมูลก่อนเพื่อให้ระบบโหลดการตั้งค่าจากหน้า Admin (app_settings) เข้า app_config()
    $pdo        = Database::getConnection();
    $syslogRepo = new SyslogRepository($pdo);
    $parser     = new LogParser();

    $targetDir       = isset($options['dir']) && is_string($options['dir'])
        ? $options['dir']
        : (string) app_config('syslog.log_directory');
    $tailMb          = isset($options['tail-mb']) ? max(0, (int) $options['tail-mb']) : max(0, (int) app_config('syslog.new_file_tail_mb', 0));
    $maxLinesRun     = isset($options['max-lines']) ? max(0, (int) $options['max-lines']) : max(0, (int) app_config('syslog.max_lines_per_run', 0));
    $excludePatterns = (array) app_config('syslog.exclude_patterns', []);

    $allowedExts   = array_map('strtolower', (array) app_config('syslog.allowed_extensions', ['csv', 'txt', 'log']));
    $batchSize     = max(50, (int) app_config('syslog.batch_size', 500));
    $maxLineLength = max(4096, (int) app_config('syslog.max_line_length', 65536));

    // รวบรวมรายการไฟล์ที่จะประมวลผล
    $files = [];
    if ($targetFile !== null) {
        if (!is_file($targetFile) || !is_readable($targetFile)) {
            cliLog("ERROR: File not found or unreadable: {$targetFile}");
            exit(1);
        }
        $files[] = realpath($targetFile) ?: $targetFile;
    } else {
        if (!is_dir($targetDir) || !is_readable($targetDir)) {
            cliLog("ERROR: Log directory not found or unreadable: {$targetDir}");
            exit(1);
        }

        $iterator = new DirectoryIterator($targetDir);
        foreach ($iterator as $fileInfo) {
            if (!$fileInfo->isFile() || !$fileInfo->isReadable()) {
                continue;
            }
            $ext = strtolower($fileInfo->getExtension());
            if (!in_array($ext, $allowedExts, true)) {
                continue;
            }
            $files[] = $fileInfo->getPathname();
        }
        // เรียงชื่อไฟล์จากเก่าไปใหม่ (เหมาะกับรูปแบบ yyyy-mm-dd)
        sort($files, SORT_NATURAL | SORT_FLAG_CASE);
    }

    if ($files === []) {
        cliLog("INFO: No log files found in {$targetDir}");
        exit(0);
    }

    $totalInserted = 0;
    $totalSkipped  = 0;

    foreach ($files as $filePath) {
        $fileName = basename($filePath);
        clearstatcache(true, $filePath);

        $fileSize  = (int) filesize($filePath);
        $fileMtime = (int) filemtime($filePath);

        $state = $syslogRepo->getImportState($fileName);
        $isNewFile      = ($state === null);
        $byteOffset     = $resetOffset ? 0 : (int) ($state['byte_offset'] ?? 0);
        $lastLineNumber = $resetOffset ? 0 : (int) ($state['last_line_number'] ?? 0);

        // หากเป็นไฟล์ใหม่ที่ยังไม่เคยนำเข้าและมีขนาดใหญ่ (> 50 MB) ให้ข้ามไปเริ่มอ่านจากช่วงท้ายไฟล์ตาม new_file_tail_mb
        if ($isNewFile && !$fromStart && $tailMb > 0 && $fileSize > (50 * 1048576)) {
            $tailBytes = $tailMb * 1048576;
            if ($fileSize > $tailBytes) {
                $byteOffset = $fileSize - $tailBytes;
                cliLog(sprintf(
                    "INFO: Large new file '%s' (%.2f GB) -> jumping to last %d MB (offset %d). Use --from-start to read from byte 0.",
                    $fileName,
                    $fileSize / 1073741824,
                    $tailMb,
                    $byteOffset
                ));
            }
        }

        // หากไฟล์ถูกเขียนทับหรือตัดขนาด (Rotation/Truncate) ให้เริ่มอ่านใหม่ตั้งแต่ต้น
        if ($byteOffset > $fileSize) {
            cliLog("WARN: File '{$fileName}' shrank ({$fileSize} < {$byteOffset}). Resetting offset to 0.");
            $byteOffset     = 0;
            $lastLineNumber = 0;
        }

        // หากอ่านครบถึงท้ายไฟล์แล้ว ข้ามทันทีเพื่อประหยัด I/O
        if ($byteOffset > 0 && $byteOffset === $fileSize) {
            continue;
        }

        // เปิดไฟล์แบบ Binary ('rb') เพื่อให้ตำแหน่ง ftell/fseek แม่นยำบน Windows (CRLF)
        $fp = fopen($filePath, 'rb');
        if ($fp === false) {
            cliLog("WARN: Cannot open file: {$filePath}");
            continue;
        }

        if ($byteOffset > 0) {
            if (fseek($fp, $byteOffset, SEEK_SET) !== 0) {
                fclose($fp);
                cliLog("WARN: Failed to seek to offset {$byteOffset} in {$fileName}");
                continue;
            }
            // หากข้ามมากลางไฟล์จากโหมด Tail ให้ทิ้งเศษบรรทัดแรกที่ไม่เต็มบรรทัด
            if ($isNewFile && !$fromStart && $tailMb > 0) {
                fgets($fp, $maxLineLength);
                $aligned = ftell($fp);
                if ($aligned !== false) {
                    $byteOffset = $aligned;
                }
            }
        }

        $batch          = [];
        $fileInserted   = 0;
        $fileSkipped    = 0;
        $linesReadInRun = 0;
        $lastSafeOffset = $byteOffset;
        $fileRecentlyModified = (time() - $fileMtime) <= 2;

        while (($line = fgets($fp, $maxLineLength)) !== false) {
            $currentPos = ftell($fp);
            if ($currentPos === false) {
                break;
            }

            // กรณี Kiwi Syslog กำลังเขียนบรรทัดสุดท้ายยังไม่จบ (ไม่มี \n) ให้หยุดไว้ก่อนแล้วรอบหน้าค่อยอ่านต่อ
            if (!str_ends_with($line, "\n") && feof($fp) && $fileRecentlyModified) {
                break;
            }

            $lastLineNumber++;
            $linesReadInRun++;
            $lastSafeOffset = $currentPos;

            // กรองข้ามบรรทัดที่ตรงกับ exclude_patterns ใน config/app.php (เช่น FortiGate benign traffic)
            $excluded = false;
            foreach ($excludePatterns as $pattern) {
                if (is_string($pattern) && $pattern !== '' && @preg_match($pattern, $line) === 1) {
                    $excluded = true;
                    break;
                }
            }
            if ($excluded) {
                $fileSkipped++;
                if ($maxLinesRun > 0 && $linesReadInRun >= $maxLinesRun) {
                    break;
                }
                continue;
            }

            $record = $parser->parseLine($line);
            if ($record === null) {
                $fileSkipped++;
                if ($maxLinesRun > 0 && $linesReadInRun >= $maxLinesRun) {
                    break;
                }
                continue;
            }

            $batch[] = $record;

            if (count($batch) >= $batchSize) {
                $pdo->beginTransaction();
                try {
                    $fileInserted += $syslogRepo->insertBatch($batch);
                    $syslogRepo->upsertImportState(
                        $fileName,
                        $filePath,
                        $lastSafeOffset,
                        $lastLineNumber,
                        $fileSize,
                        $fileMtime
                    );
                    $pdo->commit();
                } catch (Throwable $txErr) {
                    if ($pdo->inTransaction()) {
                        $pdo->rollBack();
                    }
                    fclose($fp);
                    throw $txErr;
                }
                $batch = [];
            }

            if ($maxLinesRun > 0 && $linesReadInRun >= $maxLinesRun) {
                cliLog("INFO: Reached max_lines_per_run ({$maxLinesRun}) for '{$fileName}'. Will resume next run.");
                break;
            }
        }

        fclose($fp);

        // บันทึก Batch ที่เหลือและอัปเดต byte_offset ล่าสุด
        if ($batch !== [] || $lastSafeOffset !== $byteOffset) {
            $pdo->beginTransaction();
            try {
                if ($batch !== []) {
                    $fileInserted += $syslogRepo->insertBatch($batch);
                }
                $syslogRepo->upsertImportState(
                    $fileName,
                    $filePath,
                    $lastSafeOffset,
                    $lastLineNumber,
                    $fileSize,
                    $fileMtime
                );
                $pdo->commit();
            } catch (Throwable $txErr) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $txErr;
            }
        }

        $totalInserted += $fileInserted;
        $totalSkipped  += $fileSkipped;

        cliLog(sprintf(
            "FILE: %s | +%d rows imported | %d skipped | offset: %d / %d bytes",
            $fileName,
            $fileInserted,
            $fileSkipped,
            $lastSafeOffset,
            $fileSize
        ));
    }

    $elapsed = microtime(true) - $startedAt;
    $peakMb  = memory_get_peak_usage(true) / 1048576;

    cliLog(sprintf(
        "DONE: Imported %d rows (%d skipped) in %.2fs | Peak RAM: %.2f MB",
        $totalInserted,
        $totalSkipped,
        $elapsed,
        $peakMb
    ));
} catch (Throwable $e) {
    cliLog('FATAL: ' . $e->getMessage());
    exit(1);
} finally {
    flock($lockHandle, LOCK_UN);
    fclose($lockHandle);
}

function cliLog(string $message): void
{
    echo '[' . date('Y-m-d H:i:s') . '] ' . $message . PHP_EOL;
}
