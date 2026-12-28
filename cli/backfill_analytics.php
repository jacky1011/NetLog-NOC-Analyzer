<?php
declare(strict_types=1);

/**
 * CLI Utility: เพิ่มคอลัมน์ Analytics (หากยังไม่มี) และสกัดข้อมูลย้อนหลัง (Backfill)
 * สำหรับแถวที่มีอยู่เดิมในตาราง syslog_entries (dst_ip, dst_port, dst_domain, app_service, username, dst_country, bytes_total)
 *
 * วิธีใช้งาน:
 *   php cli/backfill_analytics.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Services\LogParser;

try {
    $pdo    = Database::getConnection();
    $parser = new LogParser();

    // 1) ตรวจสอบและเพิ่มคอลัมน์/Index แบบปลอดภัย (รองรับทั้ง MySQL 8 และ MariaDB 10+)
    $existingCols = [];
    foreach ($pdo->query('SHOW COLUMNS FROM syslog_entries') as $col) {
        $existingCols[strtolower((string) $col['Field'])] = true;
    }

    $columnsToAdd = [
        'device_name' => 'ADD COLUMN `device_name` VARCHAR(100) NULL DEFAULT NULL AFTER `hostname`',
        'dst_ip'      => 'ADD COLUMN `dst_ip` VARCHAR(45) NULL DEFAULT NULL AFTER `src_ip`',
        'dst_port'    => 'ADD COLUMN `dst_port` INT UNSIGNED NULL DEFAULT NULL AFTER `dst_ip`',
        'dst_domain'  => 'ADD COLUMN `dst_domain` VARCHAR(255) NULL DEFAULT NULL AFTER `dst_port`',
        'app_service' => 'ADD COLUMN `app_service` VARCHAR(100) NULL DEFAULT NULL AFTER `dst_domain`',
        'username'    => 'ADD COLUMN `username` VARCHAR(120) NULL DEFAULT NULL AFTER `app_service`',
        'dst_country' => 'ADD COLUMN `dst_country` VARCHAR(60) NULL DEFAULT NULL AFTER `username`',
        'bytes_total' => 'ADD COLUMN `bytes_total` BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER `dst_country`',
    ];

    $alterParts = [];
    foreach ($columnsToAdd as $colName => $sqlPart) {
        if (!isset($existingCols[$colName])) {
            $alterParts[] = $sqlPart;
        }
    }

    if ($alterParts !== []) {
        $pdo->exec('ALTER TABLE `syslog_entries` ' . implode(', ', $alterParts));
        echo "[MIGRATE] Added columns: " . implode(', ', array_keys(array_diff_key($columnsToAdd, $existingCols))) . "\n";
    } else {
        echo "[MIGRATE] All analytics columns already exist.\n";
    }

    $existingIdx = [];
    foreach ($pdo->query('SHOW INDEX FROM syslog_entries') as $idx) {
        $existingIdx[strtolower((string) $idx['Key_name'])] = true;
    }

    $indexesToAdd = [
        'idx_device_name' => 'CREATE INDEX `idx_device_name` ON `syslog_entries` (`device_name`)',
        'idx_dst_ip'      => 'CREATE INDEX `idx_dst_ip` ON `syslog_entries` (`dst_ip`)',
        'idx_dst_port'    => 'CREATE INDEX `idx_dst_port` ON `syslog_entries` (`dst_port`)',
        'idx_dst_domain'  => 'CREATE INDEX `idx_dst_domain` ON `syslog_entries` (`dst_domain`)',
        'idx_app_service' => 'CREATE INDEX `idx_app_service` ON `syslog_entries` (`app_service`)',
        'idx_username'    => 'CREATE INDEX `idx_username` ON `syslog_entries` (`username`)',
        'idx_dst_country' => 'CREATE INDEX `idx_dst_country` ON `syslog_entries` (`dst_country`)',
    ];

    foreach ($indexesToAdd as $idxName => $idxSql) {
        if (!isset($existingIdx[$idxName])) {
            $pdo->exec($idxSql);
            echo "[MIGRATE] Created index: {$idxName}\n";
        }
    }

    // 2) Backfill แถวเดิมที่ยังไม่มีค่า device_name / dst_ip / app_service / username
    $selectStmt = $pdo->prepare(
        'SELECT id, hostname, message FROM syslog_entries
         WHERE id > :last_id
           AND (device_name IS NULL OR (dst_ip IS NULL AND app_service IS NULL AND dst_domain IS NULL))
         ORDER BY id ASC
         LIMIT 500'
    );
    $updateStmt = $pdo->prepare(
        'UPDATE syslog_entries
         SET device_name = :device_name,
             dst_ip = :dst_ip,
             dst_port = :dst_port,
             dst_domain = :dst_domain,
             app_service = :app_service,
             username = :username,
             dst_country = :dst_country,
             bytes_total = :bytes_total
         WHERE id = :id'
    );

    $lastId  = 0;
    $updated = 0;

    while (true) {
        $selectStmt->bindValue(':last_id', $lastId, PDO::PARAM_INT);
        $selectStmt->execute();
        $rows = $selectStmt->fetchAll();

        if ($rows === []) {
            break;
        }

        $pdo->beginTransaction();
        try {
            foreach ($rows as $row) {
                $lastId     = (int) $row['id'];
                $msg        = (string) $row['message'];
                $host       = (string) $row['hostname'];
                $deviceName = $parser->extractDeviceName($msg, $host);
                $meta       = $parser->extractTrafficMetadata($msg);

                $updateStmt->execute([
                    ':device_name' => $deviceName,
                    ':dst_ip'      => $meta['dst_ip'],
                    ':dst_port'    => $meta['dst_port'],
                    ':dst_domain'  => $meta['dst_domain'],
                    ':app_service' => $meta['app_service'],
                    ':username'    => $meta['username'],
                    ':dst_country' => $meta['dst_country'],
                    ':bytes_total' => $meta['bytes_total'],
                    ':id'          => $lastId,
                ]);
                $updated++;
            }
            $pdo->commit();
        } catch (Throwable $txErr) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $txErr;
        }
    }

    echo "[DONE] Backfilled analytics metadata for {$updated} rows.\n";
} catch (Throwable $e) {
    fwrite(STDERR, '[FATAL] ' . $e->getMessage() . "\n");
    exit(1);
}
