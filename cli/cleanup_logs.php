<?php
declare(strict_types=1);

/**
 * CLI Script: Automatic Log Retention & Cleanup (ค่าเริ่มต้นเก็บ 90 วัน)
 * ลบข้อมูลในฐานข้อมูลที่เก่ากว่ากำหนดแบบ Chunked Batch Delete เพื่อไม่ให้ Lock MySQL
 * แนะนำให้ตั้ง Windows Task Scheduler รันวันละ 1 ครั้ง เช่น เวลา 02:00 น.
 *
 * ตัวอย่างการใช้งาน:
 *   php cli/cleanup_logs.php                  (ลบจริงตามค่า retention.keep_days ใน config/app.php = 90 วัน)
 *   php cli/cleanup_logs.php --dry-run        (ตรวจสอบจำนวนแถวที่จะถูกลบ โดยยังไม่ลบจริง)
 *   php cli/cleanup_logs.php --days=90        (ระบุจำนวนวันเอง)
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

$startedAt = microtime(true);

$options = getopt('', ['days::', 'dry-run', 'include-archive']);
$dryRun  = array_key_exists('dry-run', $options);

// ป้องกันรันซ้อนกัน
$lockPath   = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_cleanup.lock';
$lockHandle = fopen($lockPath, 'c+');
if ($lockHandle === false || !flock($lockHandle, LOCK_EX | LOCK_NB)) {
    cleanupLog('SKIP: Another cleanup_logs.php process is already running.');
    exit(0);
}

try {
    $pdo = Database::getConnection();

    $keepDays  = isset($options['days']) && is_numeric($options['days'])
        ? max(1, (int) $options['days'])
        : max(1, (int) app_config('retention.keep_days', 90));
    $alertDays = max($keepDays, (int) app_config('retention.alert_history_days', 180));
    $batchSize = max(1000, min(50000, (int) app_config('retention.delete_batch_size', 10000)));
    $cleanGz   = array_key_exists('include-archive', $options) || (bool) app_config('retention.cleanup_archive_gz', false);

    $syslogCutoff = date('Y-m-d H:i:s', time() - ($keepDays * 86400));
    $alertCutoff  = date('Y-m-d H:i:s', time() - ($alertDays * 86400));

    cleanupLog(sprintf(
        'START: Retention policy = %d days (Syslog cutoff: %s | Alert history cutoff: %s)%s',
        $keepDays,
        $syslogCutoff,
        $alertCutoff,
        $dryRun ? ' [DRY-RUN]' : ''
    ));

    // 1) นับจำนวนแถวใน syslog_entries ที่เก่ากว่ากำหนด
    $countStmt = $pdo->prepare('SELECT COUNT(*) FROM syslog_entries WHERE log_timestamp < :cutoff');
    $countStmt->execute([':cutoff' => $syslogCutoff]);
    $eligibleSyslogs = (int) $countStmt->fetchColumn();

    $deletedSyslogs = 0;
    if ($dryRun) {
        cleanupLog("DRY-RUN: Found {$eligibleSyslogs} rows in syslog_entries older than {$keepDays} days.");
    } elseif ($eligibleSyslogs > 0) {
        // ลบแบบ Chunked Batch Delete เพื่อลด InnoDB Lock และไม่กระทบ import_log.php ที่รันทุก 1 นาที
        $deleteStmt = $pdo->prepare(
            'DELETE FROM syslog_entries WHERE log_timestamp < :cutoff ORDER BY log_timestamp ASC LIMIT :limit'
        );

        while (true) {
            $deleteStmt->bindValue(':cutoff', $syslogCutoff);
            $deleteStmt->bindValue(':limit', $batchSize, PDO::PARAM_INT);
            $deleteStmt->execute();
            $affected = $deleteStmt->rowCount();
            $deletedSyslogs += $affected;

            if ($affected < $batchSize) {
                break;
            }
            // พัก 50ms ระหว่างรอบเพื่อให้ query อื่นทำงานแทรกได้ลื่นไหล
            usleep(50000);
        }
        cleanupLog("DELETED: {$deletedSyslogs} old rows from syslog_entries.");
    } else {
        cleanupLog('INFO: No expired rows in syslog_entries.');
    }

    // 2) ล้าง alert_history ที่เก่าเกินกำหนด
    $alertCountStmt = $pdo->prepare('SELECT COUNT(*) FROM alert_history WHERE triggered_at < :cutoff');
    $alertCountStmt->execute([':cutoff' => $alertCutoff]);
    $eligibleAlerts = (int) $alertCountStmt->fetchColumn();

    $deletedAlerts = 0;
    if ($dryRun) {
        cleanupLog("DRY-RUN: Found {$eligibleAlerts} rows in alert_history older than {$alertDays} days.");
    } elseif ($eligibleAlerts > 0) {
        $delAlertStmt = $pdo->prepare('DELETE FROM alert_history WHERE triggered_at < :cutoff');
        $delAlertStmt->execute([':cutoff' => $alertCutoff]);
        $deletedAlerts = $delAlertStmt->rowCount();
        cleanupLog("DELETED: {$deletedAlerts} old rows from alert_history.");
    }

    // 3) ล้างรายการ import_state ของไฟล์เก่าที่ไม่อยู่บนดิสก์แล้วและอัปเดตเกิน keepDays
    $stateStmt = $pdo->prepare('SELECT id, file_name, file_path FROM import_state WHERE updated_at < :cutoff');
    $stateStmt->execute([':cutoff' => $syslogCutoff]);
    $staleStates = $stateStmt->fetchAll();
    $removedStates = 0;
    if ($staleStates !== []) {
        $delStateStmt = $pdo->prepare('DELETE FROM import_state WHERE id = :id');
        foreach ($staleStates as $st) {
            if (!is_file((string) $st['file_path'])) {
                if (!$dryRun) {
                    $delStateStmt->execute([':id' => (int) $st['id']]);
                }
                $removedStates++;
            }
        }
        if ($removedStates > 0) {
            cleanupLog(($dryRun ? 'DRY-RUN: Would remove ' : 'DELETED: ') . "{$removedStates} stale import_state entries.");
        }
    }

    // 4) (Optional) ลบไฟล์ .txt.gz ในโฟลเดอร์ Archive ที่เก่ากว่า keepDays หากเปิด cleanup_archive_gz = true
    $deletedArchiveFiles = 0;
    if ($cleanGz) {
        $logDir     = rtrim((string) app_config('syslog.log_directory'), "\\/");
        $archiveDir = $logDir . DIRECTORY_SEPARATOR . 'Archive';
        $cutoffTs   = time() - ($keepDays * 86400);

        if (is_dir($archiveDir) && is_readable($archiveDir)) {
            foreach (new DirectoryIterator($archiveDir) as $fileInfo) {
                if (!$fileInfo->isFile()) {
                    continue;
                }
                if (strtolower($fileInfo->getExtension()) !== 'gz') {
                    continue;
                }
                if ($fileInfo->getMTime() < $cutoffTs) {
                    $path = $fileInfo->getPathname();
                    if ($dryRun) {
                        cleanupLog('DRY-RUN: Would delete archive file: ' . $fileInfo->getFilename());
                        $deletedArchiveFiles++;
                    } elseif (@unlink($path)) {
                        cleanupLog('DELETED ARCHIVE: ' . $fileInfo->getFilename());
                        $deletedArchiveFiles++;
                    } else {
                        cleanupLog('WARN: Failed to delete archive file: ' . $path);
                    }
                }
            }
        }
    }

    $elapsed = microtime(true) - $startedAt;
    cleanupLog(sprintf(
        'DONE: syslogs=%d | alerts=%d | states=%d | archive_gz=%d | elapsed=%.2fs%s',
        $dryRun ? $eligibleSyslogs : $deletedSyslogs,
        $dryRun ? $eligibleAlerts : $deletedAlerts,
        $removedStates,
        $deletedArchiveFiles,
        $elapsed,
        $dryRun ? ' (DRY-RUN)' : ''
    ));
} catch (Throwable $e) {
    cleanupLog('FATAL: ' . $e->getMessage());
    exit(1);
} finally {
    flock($lockHandle, LOCK_UN);
    fclose($lockHandle);
}

function cleanupLog(string $message): void
{
    echo '[' . date('Y-m-d H:i:s') . '] ' . $message . PHP_EOL;
}
