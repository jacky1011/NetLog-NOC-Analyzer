<?php
declare(strict_types=1);

namespace App\Repositories;

use PDO;

/**
 * Syslog & Import State Repository
 * รองรับการ Insert แบบ Batch, การเก็บ Byte Offset, สถิติ Dashboard, ค้นหาแบบ Pagination และ Stream Export CSV
 */
final class SyslogRepository
{
    /** ระดับความรุนแรงที่ถือเป็น Error / High Severity */
    public const ERROR_PRIORITIES = ['Emergency', 'Alert', 'Critical', 'Error'];

    public function __construct(private readonly PDO $pdo) {}

    /**
     * บันทึกข้อมูล Log แบบ Batch Multi-Row INSERT เพื่อประสิทธิภาพสูงสุด
     *
     * @param list<array<string, mixed>> $rows
     */
    public function insertBatch(array $rows): int
    {
        if ($rows === []) {
            return 0;
        }

        $placeholders = [];
        $params = [];

        foreach ($rows as $row) {
            $placeholders[] = '(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)';
            $params[] = $row['log_timestamp'];
            $params[] = $row['priority'];
            $params[] = $row['hostname'];
            $params[] = $row['device_name'] ?? $row['hostname'];
            $params[] = $row['src_ip'] ?? null;
            $params[] = $row['dst_ip'] ?? null;
            $params[] = $row['dst_port'] ?? null;
            $params[] = $row['dst_domain'] ?? null;
            $params[] = $row['app_service'] ?? null;
            $params[] = $row['username'] ?? null;
            $params[] = $row['dst_country'] ?? null;
            $params[] = (int) ($row['bytes_total'] ?? 0);
            $params[] = $row['event_type'] ?? 'GENERAL';
            $params[] = $row['message'];
        }

        $sql = 'INSERT INTO syslog_entries
                    (log_timestamp, priority, hostname, device_name, src_ip, dst_ip, dst_port, dst_domain, app_service, username, dst_country, bytes_total, event_type, message)
                VALUES ' . implode(', ', $placeholders);

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);

        return $stmt->rowCount();
    }

    /**
     * ดึงสถานะ byte offset ล่าสุดของไฟล์ Log จากตาราง import_state
     *
     * @return array<string, mixed>|null
     */
    public function getImportState(string $fileName): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, file_name, file_path, byte_offset, last_line_number, file_size, file_mtime, updated_at
             FROM import_state
             WHERE file_name = :file_name
             LIMIT 1'
        );
        $stmt->execute([':file_name' => $fileName]);
        $row = $stmt->fetch();

        return $row !== false ? $row : null;
    }

    /**
     * บันทึกหรืออัปเดตตำแหน่ง byte offset ล่าสุดของไฟล์ Log
     */
    public function upsertImportState(
        string $fileName,
        string $filePath,
        int $byteOffset,
        int $lastLineNumber,
        int $fileSize,
        int $fileMtime
    ): void {
        $stmt = $this->pdo->prepare(
            'INSERT INTO import_state (file_name, file_path, byte_offset, last_line_number, file_size, file_mtime)
             VALUES (:file_name, :file_path, :byte_offset, :last_line_number, :file_size, :file_mtime)
             ON DUPLICATE KEY UPDATE
                file_path        = VALUES(file_path),
                byte_offset      = VALUES(byte_offset),
                last_line_number = VALUES(last_line_number),
                file_size        = VALUES(file_size),
                file_mtime       = VALUES(file_mtime)'
        );
        $stmt->execute([
            ':file_name'        => $fileName,
            ':file_path'        => $filePath,
            ':byte_offset'      => $byteOffset,
            ':last_line_number' => $lastLineNumber,
            ':file_size'        => $fileSize,
            ':file_mtime'       => $fileMtime,
        ]);
    }

    /**
     * สรุปตัวเลข KPI สำหรับหน้า Dashboard ในช่วงเวลา, IP, Event Type และอุปกรณ์ที่เลือก
     *
     * @return array{total_logs:int,error_logs:int,auth_fails:int,config_changes:int,interface_downs:int,active_hosts:int}
     */
    public function getDashboardSummary(int $hours = 24, string $ipQuery = '', string $eventType = '', string $device = ''): array
    {
        $conditions = [];
        $params = [];
        $this->appendDashboardFilters($conditions, $params, $hours, $ipQuery, $eventType, $device);
        $where = $conditions !== [] ? 'WHERE ' . implode(' AND ', $conditions) : '';

        $sql = "SELECT
                    COUNT(*) AS total_logs,
                    SUM(CASE WHEN priority IN ('Emergency','Alert','Critical','Error') THEN 1 ELSE 0 END) AS error_logs,
                    SUM(CASE WHEN event_type = 'AUTH_FAIL' THEN 1 ELSE 0 END) AS auth_fails,
                    SUM(CASE WHEN event_type = 'CONFIG_CHANGE' THEN 1 ELSE 0 END) AS config_changes,
                    SUM(CASE WHEN event_type = 'INTERFACE_DOWN' THEN 1 ELSE 0 END) AS interface_downs,
                    COUNT(DISTINCT COALESCE(NULLIF(device_name, ''), hostname)) AS active_hosts
                FROM syslog_entries
                {$where}";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        $row = $stmt->fetch() ?: [];

        return [
            'total_logs'      => (int) ($row['total_logs'] ?? 0),
            'error_logs'      => (int) ($row['error_logs'] ?? 0),
            'auth_fails'      => (int) ($row['auth_fails'] ?? 0),
            'config_changes'  => (int) ($row['config_changes'] ?? 0),
            'interface_downs' => (int) ($row['interface_downs'] ?? 0),
            'active_hosts'    => (int) ($row['active_hosts'] ?? 0),
        ];
    }

    /**
     * สรุปจำนวน Log แยกตามระดับความรุนแรง (Priority / Severity)
     *
     * @return list<array{priority:string,total:int}>
     */
    public function getSeverityBreakdown(int $hours = 24, string $ipQuery = '', string $eventType = '', string $device = ''): array
    {
        $conditions = [];
        $params = [];
        $this->appendDashboardFilters($conditions, $params, $hours, $ipQuery, $eventType, $device);
        $where = $conditions !== [] ? 'WHERE ' . implode(' AND ', $conditions) : '';

        $sql = "SELECT priority, COUNT(*) AS total
                FROM syslog_entries
                {$where}
                GROUP BY priority
                ORDER BY FIELD(priority, 'Emergency','Alert','Critical','Error','Warning','Notice','Info','Debug'), total DESC";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);

        $rows = [];
        foreach ($stmt->fetchAll() as $r) {
            $rows[] = [
                'priority' => (string) $r['priority'],
                'total'    => (int) $r['total'],
            ];
        }
        return $rows;
    }

    /**
     * สรุปจำนวน Log แยกตามหมวดหมู่เหตุการณ์ (Event Type)
     *
     * @return list<array{event_type:string,total:int}>
     */
    public function getEventTypeBreakdown(int $hours = 24, string $ipQuery = '', string $device = ''): array
    {
        $conditions = [];
        $params = [];
        $this->appendDashboardFilters($conditions, $params, $hours, $ipQuery, '', $device);
        $where = $conditions !== [] ? 'WHERE ' . implode(' AND ', $conditions) : '';

        $sql = "SELECT COALESCE(event_type, 'GENERAL') AS event_type, COUNT(*) AS total
                FROM syslog_entries
                {$where}
                GROUP BY COALESCE(event_type, 'GENERAL')
                ORDER BY total DESC";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);

        $rows = [];
        foreach ($stmt->fetchAll() as $r) {
            $rows[] = [
                'event_type' => (string) $r['event_type'],
                'total'      => (int) $r['total'],
            ];
        }
        return $rows;
    }

    /**
     * ข้อมูลกราฟแนวโน้มปริมาณ Log (Timeline) แยก Total และ Error
     *
     * @return list<array{bucket:string,total:int,errors:int}>
     */
    public function getTimelineSeries(int $hours = 24, string $ipQuery = '', string $eventType = '', string $device = ''): array
    {
        $conditions = [];
        $params = [];
        $this->appendDashboardFilters($conditions, $params, $hours, $ipQuery, $eventType, $device);
        $where = $conditions !== [] ? 'WHERE ' . implode(' AND ', $conditions) : '';

        // ถ้าดูช่วงเวลามากกว่า 48 ชั่วโมง ให้จัดกลุ่มเป็นรายวัน เพื่อให้อ่านกราฟได้ง่าย
        $format = ($hours === 0 || $hours > 48) ? '%Y-%m-%d' : '%Y-%m-%d %H:00';

        $sql = "SELECT
                    DATE_FORMAT(log_timestamp, '{$format}') AS bucket,
                    COUNT(*) AS total,
                    SUM(CASE WHEN priority IN ('Emergency','Alert','Critical','Error') THEN 1 ELSE 0 END) AS errors
                FROM syslog_entries
                {$where}
                GROUP BY bucket
                ORDER BY bucket ASC";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);

        $rows = [];
        foreach ($stmt->fetchAll() as $r) {
            $rows[] = [
                'bucket' => (string) $r['bucket'],
                'total'  => (int) $r['total'],
                'errors' => (int) $r['errors'],
            ];
        }
        return $rows;
    }

    /**
     * Top 10 อุปกรณ์ (Hostname) ที่เกิด Error / Critical สูงสุด
     *
     * @return list<array{hostname:string,error_count:int,last_seen:string}>
     */
    public function getTopErrorHosts(int $hours = 24, int $limit = 10, string $ipQuery = '', string $eventType = '', string $device = ''): array
    {
        $conditions = ["priority IN ('Emergency','Alert','Critical','Error')"];
        $params = [];
        $this->appendDashboardFilters($conditions, $params, $hours, $ipQuery, $eventType, $device);

        $where = 'WHERE ' . implode(' AND ', $conditions);

        $sql = "SELECT
                    hostname,
                    COUNT(*) AS error_count,
                    MAX(log_timestamp) AS last_seen
                FROM syslog_entries
                {$where}
                GROUP BY hostname
                ORDER BY error_count DESC
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * Top 10 Source IP ที่เกิด Error / Auth Fail / Firewall Drop สูงสุด (หรือเฉพาะ Event Type ที่เลือก)
     *
     * @return list<array{src_ip:string,incident_count:int,last_seen:string}>
     */
    public function getTopErrorSourceIps(int $hours = 24, int $limit = 10, string $ipQuery = '', string $eventType = '', string $device = ''): array
    {
        $conditions = ["src_ip IS NOT NULL AND src_ip <> ''"];
        if (trim($eventType) === '') {
            $conditions[] = "(priority IN ('Emergency','Alert','Critical','Error') OR event_type IN ('AUTH_FAIL','FIREWALL_DROP'))";
        }

        $params = [];
        $this->appendDashboardFilters($conditions, $params, $hours, $ipQuery, $eventType, $device);

        $where = 'WHERE ' . implode(' AND ', $conditions);

        $sql = "SELECT
                    src_ip,
                    COUNT(*) AS incident_count,
                    MAX(log_timestamp) AS last_seen
                FROM syslog_entries
                {$where}
                GROUP BY src_ip
                ORDER BY incident_count DESC
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * รายการเหตุการณ์สำคัญล่าสุดสำหรับแสดงบน Dashboard
     * หากระบุ $ipQuery, $eventType หรือ $device จะดึง Log ล่าสุดทั้งหมดที่ตรงเงื่อนไขนั้น (ทุกระดับความรุนแรง)
     *
     * @return list<array<string, mixed>>
     */
    public function getRecentCriticalEvents(int $limit = 10, string $ipQuery = '', int $hours = 0, string $eventType = '', string $device = ''): array
    {
        $conditions = [];
        $params = [];

        if (trim($ipQuery) !== '' || trim($eventType) !== '' || trim($device) !== '') {
            $this->appendDashboardFilters($conditions, $params, $hours, $ipQuery, $eventType, $device);
        } else {
            $conditions[] = "(priority IN ('Emergency','Alert','Critical','Error') OR event_type IN ('AUTH_FAIL','CONFIG_CHANGE','INTERFACE_DOWN'))";
        }

        $where = 'WHERE ' . implode(' AND ', $conditions);

        $sql = "SELECT id, log_timestamp, priority, hostname, device_name, src_ip, event_type, message
                FROM syslog_entries
                {$where}
                ORDER BY log_timestamp DESC, id DESC
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * สร้างเงื่อนไขเวลา, IP, Event Type และ Device สำหรับ Dashboard
     *
     * @param list<string> $conditions
     * @param array<string, string> $params
     */
    private function appendDashboardFilters(
        array &$conditions,
        array &$params,
        int $hours,
        string $ipQuery,
        string $eventType = '',
        string $device = ''
    ): void {
        if ($hours > 0) {
            $conditions[] = 'log_timestamp >= :since';
            $params[':since'] = date('Y-m-d H:i:s', time() - ($hours * 3600));
        }

        $ip = trim($ipQuery);
        if ($ip !== '') {
            if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                $conditions[]      = '(src_ip = :ip_src OR hostname = :ip_host)';
                $params[':ip_src']  = $ip;
                $params[':ip_host'] = $ip;
            } else {
                $conditions[]      = '(src_ip LIKE :ip_src OR hostname LIKE :ip_host)';
                $params[':ip_src']  = $ip . '%';
                $params[':ip_host'] = $ip . '%';
            }
        }

        $et = trim($eventType);
        if ($et !== '') {
            $conditions[]          = 'event_type = :event_type';
            $params[':event_type'] = $et;
        }

        $dev = trim($device);
        if ($dev !== '') {
            $conditions[]        = '(hostname = :dev_host OR device_name = :dev_name)';
            $params[':dev_host'] = $dev;
            $params[':dev_name'] = $dev;
        }
    }

    /**
     * ค้นหาและกรอง Log แบบละเอียด พร้อม Pagination
     *
     * @param array<string, string> $filters
     * @return array{rows:list<array<string,mixed>>,total:int,page:int,per_page:int,total_pages:int}
     */
    public function searchLogs(array $filters, int $page = 1, int $perPage = 50): array
    {
        $page    = max(1, $page);
        $perPage = max(10, min(200, $perPage));
        $offset  = ($page - 1) * $perPage;

        [$whereSql, $params] = $this->buildFilterClause($filters);

        $countStmt = $this->pdo->prepare("SELECT COUNT(*) FROM syslog_entries {$whereSql}");
        $countStmt->execute($params);
        $total = (int) $countStmt->fetchColumn();

        $totalPages = max(1, (int) ceil($total / $perPage));
        if ($page > $totalPages) {
            $page = $totalPages;
            $offset = ($page - 1) * $perPage;
        }

        $sql = "SELECT id, log_timestamp, priority, hostname, src_ip, event_type, message
                FROM syslog_entries
                {$whereSql}
                ORDER BY log_timestamp DESC, id DESC
                LIMIT :limit OFFSET :offset";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $key => $val) {
            $stmt->bindValue($key, $val);
        }
        $stmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
        $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
        $stmt->execute();

        return [
            'rows'        => $stmt->fetchAll(),
            'total'       => $total,
            'page'        => $page,
            'per_page'    => $perPage,
            'total_pages' => $totalPages,
        ];
    }

    /**
     * ส่งออก Log ที่ผ่านตัวกรองแบบ Chunked Streaming (ใช้ RAM คงที่แม้ข้อมูลหลายหมื่นแถว)
     *
     * @param array<string, string> $filters
     * @param callable(array<string, mixed>): void $onRow
     */
    public function streamFilteredLogs(array $filters, int $maxRows, callable $onRow): void
    {
        [$whereSql, $params] = $this->buildFilterClause($filters);

        $chunkSize = 1000;
        $exported  = 0;
        $lastId    = null;

        while ($exported < $maxRows) {
            $remaining = min($chunkSize, $maxRows - $exported);

            $chunkWhere = $whereSql;
            $chunkParams = $params;
            if ($lastId !== null) {
                $chunkWhere = ($chunkWhere === '' ? 'WHERE ' : $chunkWhere . ' AND ') . 'id < :last_id';
                $chunkParams[':last_id'] = $lastId;
            }

            $sql = "SELECT id, log_timestamp, priority, hostname, src_ip, event_type, message
                    FROM syslog_entries
                    {$chunkWhere}
                    ORDER BY id DESC
                    LIMIT :limit";

            $stmt = $this->pdo->prepare($sql);
            foreach ($chunkParams as $k => $v) {
                if ($k === ':last_id') {
                    $stmt->bindValue($k, (int) $v, PDO::PARAM_INT);
                } else {
                    $stmt->bindValue($k, $v);
                }
            }
            $stmt->bindValue(':limit', $remaining, PDO::PARAM_INT);
            $stmt->execute();

            $rows = $stmt->fetchAll();
            if ($rows === []) {
                break;
            }

            foreach ($rows as $row) {
                $onRow($row);
                $lastId = (int) $row['id'];
                $exported++;
            }

            if (count($rows) < $remaining) {
                break;
            }
        }
    }

    /**
     * ดึงรายชื่อ Hostname ที่มีในฐานข้อมูลสำหรับตัวช่วยกรอง
     *
     * @return list<string>
     */
    public function getDistinctHostnames(int $limit = 150): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT DISTINCT hostname FROM syslog_entries ORDER BY hostname ASC LIMIT :limit'
        );
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return array_map(static fn(array $r): string => (string) $r['hostname'], $stmt->fetchAll());
    }

    /**
     * ดึงสถานะการ Import ล่าสุดทั้งหมดสำหรับแสดงบน Dashboard
     *
     * @return list<array<string, mixed>>
     */
    public function getRecentImportStates(int $limit = 5): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT file_name, byte_offset, last_line_number, file_size, updated_at
             FROM import_state
             ORDER BY updated_at DESC
             LIMIT :limit'
        );
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * คำนวณสถานะพื้นที่ Disk, ขนาดฐานข้อมูล, สถานะ Partition และพยากรณ์พื้นที่สำหรับ Retention + Buffer
     *
     * @return array<string, mixed>
     */
    public function getStorageStatus(): array
    {
        $retentionDays = max(1, (int) app_config('retention.keep_days', 14));
        $bufferPct     = max(0, min(100, (int) app_config('storage.buffer_pct', 25)));
        $warnPct       = max(1, min(99, (int) app_config('storage.warn_pct', 75)));
        $critPct       = max(1, min(99, (int) app_config('storage.crit_pct', 85)));

        $configuredMount = trim((string) app_config('storage.mount_path', ''));
        $logDir          = (string) app_config('syslog.log_directory', APP_ROOT);
        $diskPath        = ($configuredMount !== '' && @is_dir($configuredMount))
            ? $configuredMount
            : (PHP_OS_FAMILY === 'Linux' && @is_dir('/var/lib/mysql') ? '/var/lib/mysql' : (@is_dir($logDir) ? $logDir : APP_ROOT));

        $diskTotal = @disk_total_space($diskPath);
        $diskFree  = @disk_free_space($diskPath);
        $totalBytes = ($diskTotal !== false && $diskTotal > 0) ? (int) $diskTotal : 0;
        $freeBytes  = ($diskFree !== false && $diskFree >= 0) ? (int) $diskFree : 0;
        $usedBytes  = max(0, $totalBytes - $freeBytes);
        $usedPct    = $totalBytes > 0 ? round(($usedBytes / $totalBytes) * 100, 1) : 0.0;

        // Database & syslog_entries size
        $dbTotalBytes = 0;
        $dbDataBytes  = 0;
        $dbIndexBytes = 0;
        $syslogBytes  = 0;
        $syslogRows   = 0;
        $partitions   = [];

        try {
            $dbRow = $this->pdo->query(
                'SELECT
                    COALESCE(SUM(DATA_LENGTH), 0) AS data_b,
                    COALESCE(SUM(INDEX_LENGTH), 0) AS index_b
                 FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = DATABASE()'
            )->fetch();
            $dbDataBytes  = (int) ($dbRow['data_b'] ?? 0);
            $dbIndexBytes = (int) ($dbRow['index_b'] ?? 0);
            $dbTotalBytes = $dbDataBytes + $dbIndexBytes;

            $partStmt = $this->pdo->query(
                "SELECT
                    PARTITION_NAME,
                    PARTITION_DESCRIPTION,
                    COALESCE(TABLE_ROWS, 0) AS approx_rows,
                    COALESCE(DATA_LENGTH, 0) AS data_b,
                    COALESCE(INDEX_LENGTH, 0) AS index_b
                 FROM information_schema.PARTITIONS
                 WHERE TABLE_SCHEMA = DATABASE()
                   AND TABLE_NAME = 'syslog_entries'
                 ORDER BY PARTITION_ORDINAL_POSITION ASC"
            );
            $partitions = $partStmt->fetchAll() ?: [];
        } catch (\Throwable) {
        }

        $isPartitioned   = false;
        $datedDailySizes = [];
        $oldestDate      = null;
        $newestDate      = null;
        $rowsInPmax      = 0;

        foreach ($partitions as $p) {
            $pName = (string) ($p['PARTITION_NAME'] ?? '');
            $pSize = (int) $p['data_b'] + (int) $p['index_b'];
            $pRows = (int) $p['approx_rows'];
            $syslogBytes += $pSize;
            $syslogRows  += $pRows;

            if ($pName !== '') {
                $isPartitioned = true;
            }
            if ($pName === 'pmax') {
                $rowsInPmax = $pRows;
                continue;
            }
            if (preg_match('/^p(\d{4})(\d{2})(\d{2})$/', $pName, $m) === 1) {
                $dStr = "{$m[1]}-{$m[2]}-{$m[3]}";
                if ($oldestDate === null || $dStr < $oldestDate) {
                    $oldestDate = $dStr;
                }
                if ($newestDate === null || $dStr > $newestDate) {
                    $newestDate = $dStr;
                }
                if ($pSize > 0 && $pRows > 0) {
                    $datedDailySizes[] = $pSize;
                }
            }
        }

        // Fallback if table is not yet partitioned or empty partition stats
        $activeDays = count($datedDailySizes);
        if ($activeDays === 0 && $syslogBytes > 0) {
            try {
                $spanRow = $this->pdo->query(
                    'SELECT GREATEST(1, DATEDIFF(MAX(log_timestamp), MIN(log_timestamp)) + 1) AS active_days
                     FROM syslog_entries'
                )->fetch();
                $activeDays = max(1, (int) ($spanRow['active_days'] ?? 1));
            } catch (\Throwable) {
                $activeDays = 1;
            }
            $avgDailyBytes = (int) round($syslogBytes / $activeDays);
        } elseif ($activeDays > 0) {
            $avgDailyBytes = (int) round(array_sum($datedDailySizes) / $activeDays);
        } else {
            $avgDailyBytes = 0;
        }

        $avgDailyRows      = $activeDays > 0 ? (int) round($syslogRows / $activeDays) : 0;
        $rawRequiredBytes  = $avgDailyBytes * $retentionDays;
        $bufferBytes       = (int) round($rawRequiredBytes * ($bufferPct / 100));
        $requiredBytes     = $rawRequiredBytes + $bufferBytes;
        $headroomBytes     = ($totalBytes > 0 && $requiredBytes > 0) ? ($freeBytes + $syslogBytes - $requiredBytes) : $freeBytes;
        $projectedFreeB    = max(0, $freeBytes - max(0, $requiredBytes - $syslogBytes));
        $daysUntilFull     = ($avgDailyBytes > 0 && $freeBytes > 0) ? round($freeBytes / $avgDailyBytes, 1) : null;

        $status = 'ok';
        $alerts = [];
        if ($usedPct >= $critPct || ($requiredBytes > 0 && $headroomBytes < 0)) {
            $status = 'critical';
            if ($usedPct >= $critPct) {
                $alerts[] = "พื้นที่ Disk ใช้งานแล้ว {$usedPct}% (เกินเกณฑ์ Critical {$critPct}%)";
            }
            if ($requiredBytes > 0 && $headroomBytes < 0) {
                $alerts[] = "พื้นที่ไม่เพียงพอสำหรับเก็บ Log {$retentionDays} วัน + Buffer {$bufferPct}%";
            }
        } elseif ($usedPct >= $warnPct || ($daysUntilFull !== null && $daysUntilFull < $retentionDays)) {
            $status = 'warning';
            if ($usedPct >= $warnPct) {
                $alerts[] = "พื้นที่ Disk ใช้งานแล้ว {$usedPct}% (เกินเกณฑ์ Warning {$warnPct}%)";
            }
            if ($daysUntilFull !== null && $daysUntilFull < $retentionDays) {
                $alerts[] = "พื้นที่ว่างเหลือเพียงประมาณ {$daysUntilFull} วันตามอัตราการโตปัจจุบัน";
            }
        }

        $toGb = static fn(int $b): float => round($b / 1073741824, 2);

        return [
            'ok'                => true,
            'status'            => $status,
            'alerts'            => $alerts,
            'mount_path'        => $diskPath,
            'disk' => [
                'total_bytes' => $totalBytes,
                'used_bytes'  => $usedBytes,
                'free_bytes'  => $freeBytes,
                'total_gb'    => $toGb($totalBytes),
                'used_gb'     => $toGb($usedBytes),
                'free_gb'     => $toGb($freeBytes),
                'used_pct'    => $usedPct,
                'warn_pct'    => $warnPct,
                'crit_pct'    => $critPct,
            ],
            'database' => [
                'total_bytes'     => $dbTotalBytes,
                'data_bytes'      => $dbDataBytes,
                'index_bytes'     => $dbIndexBytes,
                'total_gb'        => $toGb($dbTotalBytes),
                'total_mb'        => round($dbTotalBytes / 1048576, 2),
                'syslog_bytes'    => $syslogBytes,
                'syslog_mb'       => round($syslogBytes / 1048576, 2),
                'syslog_gb'       => $toGb($syslogBytes),
                'approx_rows'     => $syslogRows,
                'partitioned'     => $isPartitioned,
                'partition_count' => count($partitions),
                'oldest_date'     => $oldestDate,
                'newest_date'     => $newestDate,
                'rows_in_pmax'    => $rowsInPmax,
            ],
            'forecast' => [
                'retention_days'    => $retentionDays,
                'buffer_pct'        => $bufferPct,
                'active_days_seen'  => $activeDays,
                'avg_daily_bytes'   => $avgDailyBytes,
                'avg_daily_gb'      => round($avgDailyBytes / 1073741824, 3),
                'avg_daily_rows'    => $avgDailyRows,
                'required_raw_gb'   => $toGb($rawRequiredBytes),
                'buffer_gb'         => $toGb($bufferBytes),
                'required_total_gb' => $toGb($requiredBytes),
                'projected_free_gb' => $toGb($projectedFreeB),
                'headroom_gb'       => $toGb($headroomBytes),
                'days_until_full'   => $daysUntilFull,
                'sufficient'        => !($requiredBytes > 0 && $headroomBytes < 0),
            ],
            'generated_at' => date('Y-m-d H:i:s'),
        ];
    }

    /**
     * ดึงรายชื่ออุปกรณ์ทั้งหมดที่มีในฐานข้อมูล (สำหรับ Dropdown เลือกดูรายอุปกรณ์)
     *
     * @return list<array{hostname:string,device_name:string}>
     */
    public function getDeviceList(int $limit = 100): array
    {
        $sql = "SELECT
                    hostname,
                    COALESCE(NULLIF(MAX(device_name), ''), hostname) AS device_name
                FROM syslog_entries
                GROUP BY hostname
                ORDER BY device_name ASC, hostname ASC
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * สรุปสถิติแยกตามรายอุปกรณ์ทั้งหมดที่ส่ง Log เข้ามา (สำหรับหน้า public/devices.php)
     *
     * @return list<array<string, mixed>>
     */
    public function getDevicesSummary(int $hours = 24, string $search = ''): array
    {
        $conditions = [];
        $params = [];

        if ($hours > 0) {
            $conditions[] = 'log_timestamp >= :since';
            $params[':since'] = date('Y-m-d H:i:s', time() - ($hours * 3600));
        }

        $q = trim($search);
        if ($q !== '') {
            $conditions[]      = '(hostname LIKE :q_host OR device_name LIKE :q_dev)';
            $params[':q_host'] = '%' . $q . '%';
            $params[':q_dev']  = '%' . $q . '%';
        }

        $where = $conditions !== [] ? 'WHERE ' . implode(' AND ', $conditions) : '';

        $sql = "SELECT
                    hostname,
                    COALESCE(NULLIF(device_name, ''), hostname) AS device_name,
                    COUNT(*) AS total_logs,
                    SUM(CASE WHEN priority IN ('Emergency','Alert','Critical','Error') THEN 1 ELSE 0 END) AS error_logs,
                    SUM(CASE WHEN event_type = 'FIREWALL_DROP' THEN 1 ELSE 0 END) AS drop_logs,
                    SUM(CASE WHEN event_type = 'AUTH_FAIL' THEN 1 ELSE 0 END) AS auth_fail_logs,
                    SUM(CASE WHEN event_type IN ('CONFIG_CHANGE','INTERFACE_DOWN') THEN 1 ELSE 0 END) AS ops_logs,
                    COUNT(DISTINCT NULLIF(src_ip, '')) AS unique_src_ips,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes,
                    MIN(log_timestamp) AS first_seen,
                    MAX(log_timestamp) AS last_seen
                FROM syslog_entries
                {$where}
                GROUP BY hostname, COALESCE(NULLIF(device_name, ''), hostname)
                ORDER BY total_logs DESC";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);

        return $stmt->fetchAll();
    }

    /**
     * ภาพรวมสถิติ Traffic & Usage Analytics (รองรับกรอง IP / User / Device)
     *
     * @return array{total_events:int,total_bytes:int,unique_src_ips:int,unique_dst_ips:int,unique_domains:int,unique_users:int}
     */
    public function getAnalyticsOverview(int $hours = 24, string $eventType = '', string $searchQuery = '', string $device = ''): array
    {
        $conditions = [];
        $params = [];
        $this->appendAnalyticsFilters($conditions, $params, $hours, $eventType, $searchQuery, $device);
        $where = $conditions !== [] ? 'WHERE ' . implode(' AND ', $conditions) : '';

        $sql = "SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes,
                    COUNT(DISTINCT NULLIF(src_ip, '')) AS unique_src_ips,
                    COUNT(DISTINCT NULLIF(dst_ip, '')) AS unique_dst_ips,
                    COUNT(DISTINCT NULLIF(dst_domain, '')) AS unique_domains,
                    COUNT(DISTINCT NULLIF(username, '')) AS unique_users
                FROM syslog_entries
                {$where}";

        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        $r = $stmt->fetch() ?: [];

        return [
            'total_events'   => (int) ($r['total_events'] ?? 0),
            'total_bytes'    => (int) ($r['total_bytes'] ?? 0),
            'unique_src_ips' => (int) ($r['unique_src_ips'] ?? 0),
            'unique_dst_ips' => (int) ($r['unique_dst_ips'] ?? 0),
            'unique_domains' => (int) ($r['unique_domains'] ?? 0),
            'unique_users'   => (int) ($r['unique_users'] ?? 0),
        ];
    }

    /**
     * Top Source IPs ที่ใช้งานมากสุด -> น้อยสุด (เรียงตามจำนวนครั้ง หรือ Bandwidth)
     *
     * @return list<array<string, mixed>>
     */
    public function getTopSourceIpsUsage(int $hours = 24, string $sortBy = 'hits', int $limit = 20, string $eventType = '', string $searchQuery = '', string $device = ''): array
    {
        $conditions = ["src_ip IS NOT NULL AND src_ip <> ''"];
        $params = [];
        $this->appendAnalyticsFilters($conditions, $params, $hours, $eventType, $searchQuery, $device);
        $where   = 'WHERE ' . implode(' AND ', $conditions);
        $orderBy = $sortBy === 'bytes' ? 'total_bytes DESC, hits DESC' : 'hits DESC, total_bytes DESC';

        $sql = "SELECT
                    src_ip,
                    COUNT(*) AS hits,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes,
                    COUNT(DISTINCT dst_ip) AS unique_dst,
                    SUM(CASE WHEN event_type = 'FIREWALL_DROP' THEN 1 ELSE 0 END) AS dropped_hits,
                    MAX(username) AS sample_user,
                    MAX(log_timestamp) AS last_seen
                FROM syslog_entries
                {$where}
                GROUP BY src_ip
                ORDER BY {$orderBy}
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * Top Websites / Domains ที่ถูกเข้าใช้งานมากสุด -> น้อยสุด
     *
     * @return list<array<string, mixed>>
     */
    public function getTopWebsitesUsage(int $hours = 24, string $sortBy = 'hits', int $limit = 20, string $eventType = '', string $searchQuery = '', string $device = ''): array
    {
        $conditions = ["dst_domain IS NOT NULL AND dst_domain <> ''"];
        $params = [];
        $this->appendAnalyticsFilters($conditions, $params, $hours, $eventType, $searchQuery, $device);
        $where   = 'WHERE ' . implode(' AND ', $conditions);
        $orderBy = $sortBy === 'bytes' ? 'total_bytes DESC, hits DESC' : 'hits DESC, total_bytes DESC';

        $sql = "SELECT
                    dst_domain,
                    COUNT(*) AS hits,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes,
                    COUNT(DISTINCT src_ip) AS unique_src,
                    SUM(CASE WHEN event_type = 'FIREWALL_DROP' THEN 1 ELSE 0 END) AS dropped_hits,
                    MAX(log_timestamp) AS last_seen
                FROM syslog_entries
                {$where}
                GROUP BY dst_domain
                ORDER BY {$orderBy}
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * Top Destination IPs (ปลายทาง/เซิร์ฟเวอร์เว็บ) ที่ถูกเชื่อมต่อมากสุด -> น้อยสุด
     *
     * @return list<array<string, mixed>>
     */
    public function getTopDestinationIpsUsage(int $hours = 24, string $sortBy = 'hits', int $limit = 20, string $eventType = '', string $searchQuery = '', string $device = ''): array
    {
        $conditions = ["dst_ip IS NOT NULL AND dst_ip <> ''"];
        $params = [];
        $this->appendAnalyticsFilters($conditions, $params, $hours, $eventType, $searchQuery, $device);
        $where   = 'WHERE ' . implode(' AND ', $conditions);
        $orderBy = $sortBy === 'bytes' ? 'total_bytes DESC, hits DESC' : 'hits DESC, total_bytes DESC';

        $sql = "SELECT
                    dst_ip,
                    MAX(dst_country) AS dst_country,
                    MAX(app_service) AS sample_service,
                    MAX(dst_port) AS sample_port,
                    COUNT(*) AS hits,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes,
                    COUNT(DISTINCT src_ip) AS unique_src,
                    SUM(CASE WHEN event_type = 'FIREWALL_DROP' THEN 1 ELSE 0 END) AS dropped_hits,
                    MAX(log_timestamp) AS last_seen
                FROM syslog_entries
                {$where}
                GROUP BY dst_ip
                ORDER BY {$orderBy}
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * Top Users (ผู้ใช้งาน เช่น อีเมล/บัญชี RADIUS) ที่ใช้งานมากสุด -> น้อยสุด
     *
     * @return list<array<string, mixed>>
     */
    public function getTopUsersUsage(int $hours = 24, string $sortBy = 'hits', int $limit = 20, string $eventType = '', string $searchQuery = '', string $device = ''): array
    {
        $conditions = ["username IS NOT NULL AND username <> ''"];
        $params = [];
        $this->appendAnalyticsFilters($conditions, $params, $hours, $eventType, $searchQuery, $device);
        $where   = 'WHERE ' . implode(' AND ', $conditions);
        $orderBy = $sortBy === 'bytes' ? 'total_bytes DESC, hits DESC' : 'hits DESC, total_bytes DESC';

        $sql = "SELECT
                    username,
                    COUNT(*) AS hits,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes,
                    COUNT(DISTINCT src_ip) AS unique_src,
                    COUNT(DISTINCT dst_ip) AS unique_dst,
                    SUM(CASE WHEN event_type = 'FIREWALL_DROP' THEN 1 ELSE 0 END) AS dropped_hits,
                    MAX(log_timestamp) AS last_seen
                FROM syslog_entries
                {$where}
                GROUP BY username
                ORDER BY {$orderBy}
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * Top Applications / Services ที่ถูกใช้งานมากสุด -> น้อยสุด
     *
     * @return list<array{app_service:string,hits:int,total_bytes:int}>
     */
    public function getTopAppServicesUsage(int $hours = 24, string $sortBy = 'hits', int $limit = 12, string $eventType = '', string $searchQuery = '', string $device = ''): array
    {
        $conditions = ["app_service IS NOT NULL AND app_service <> ''"];
        $params = [];
        $this->appendAnalyticsFilters($conditions, $params, $hours, $eventType, $searchQuery, $device);
        $where   = 'WHERE ' . implode(' AND ', $conditions);
        $orderBy = $sortBy === 'bytes' ? 'total_bytes DESC, hits DESC' : 'hits DESC, total_bytes DESC';

        $sql = "SELECT
                    app_service,
                    COUNT(*) AS hits,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes
                FROM syslog_entries
                {$where}
                GROUP BY app_service
                ORDER BY {$orderBy}
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        $rows = [];
        foreach ($stmt->fetchAll() as $r) {
            $rows[] = [
                'app_service' => (string) $r['app_service'],
                'hits'        => (int) $r['hits'],
                'total_bytes' => (int) $r['total_bytes'],
            ];
        }
        return $rows;
    }

    /**
     * Top Destination Countries (ประเทศปลายทางที่เชื่อมต่อมากสุด -> น้อยสุด)
     *
     * @return list<array{dst_country:string,hits:int,total_bytes:int}>
     */
    public function getTopCountriesUsage(int $hours = 24, string $sortBy = 'hits', int $limit = 12, string $eventType = '', string $searchQuery = '', string $device = ''): array
    {
        $conditions = ["dst_country IS NOT NULL AND dst_country <> '' AND dst_country <> 'Reserved'"];
        $params = [];
        $this->appendAnalyticsFilters($conditions, $params, $hours, $eventType, $searchQuery, $device);
        $where   = 'WHERE ' . implode(' AND ', $conditions);
        $orderBy = $sortBy === 'bytes' ? 'total_bytes DESC, hits DESC' : 'hits DESC, total_bytes DESC';

        $sql = "SELECT
                    dst_country,
                    COUNT(*) AS hits,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes
                FROM syslog_entries
                {$where}
                GROUP BY dst_country
                ORDER BY {$orderBy}
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        $rows = [];
        foreach ($stmt->fetchAll() as $r) {
            $rows[] = [
                'dst_country' => (string) $r['dst_country'],
                'hits'        => (int) $r['hits'],
                'total_bytes' => (int) $r['total_bytes'],
            ];
        }
        return $rows;
    }

    /**
     * Top Destination Ports (พอร์ตปลายทางที่ถูกใช้งานมากสุด -> น้อยสุด)
     *
     * @return list<array<string, mixed>>
     */
    public function getTopPortsUsage(int $hours = 24, string $sortBy = 'hits', int $limit = 20, string $eventType = '', string $searchQuery = '', string $device = ''): array
    {
        $conditions = ['dst_port IS NOT NULL AND dst_port > 0'];
        $params = [];
        $this->appendAnalyticsFilters($conditions, $params, $hours, $eventType, $searchQuery, $device);
        $where   = 'WHERE ' . implode(' AND ', $conditions);
        $orderBy = $sortBy === 'bytes' ? 'total_bytes DESC, hits DESC' : 'hits DESC, total_bytes DESC';

        $sql = "SELECT
                    dst_port,
                    MAX(app_service) AS sample_service,
                    COUNT(*) AS hits,
                    COALESCE(SUM(bytes_total), 0) AS total_bytes,
                    COUNT(DISTINCT src_ip) AS unique_src,
                    COUNT(DISTINCT dst_ip) AS unique_dst,
                    SUM(CASE WHEN event_type = 'FIREWALL_DROP' THEN 1 ELSE 0 END) AS dropped_hits,
                    MAX(log_timestamp) AS last_seen
                FROM syslog_entries
                {$where}
                GROUP BY dst_port
                ORDER BY {$orderBy}
                LIMIT :limit";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * สร้างเงื่อนไขเวลา, Event Type, Device และการค้นหา IP / User สำหรับหน้า Traffic Analytics
     *
     * @param list<string> $conditions
     * @param array<string, string> $params
     */
    private function appendAnalyticsFilters(
        array &$conditions,
        array &$params,
        int $hours,
        string $eventType,
        string $searchQuery,
        string $device = ''
    ): void {
        $this->appendDashboardFilters($conditions, $params, $hours, '', $eventType, $device);

        $q = trim($searchQuery);
        if ($q === '') {
            return;
        }

        if (filter_var($q, FILTER_VALIDATE_IP) !== false) {
            $conditions[]     = '(src_ip = :q_src OR dst_ip = :q_dst)';
            $params[':q_src'] = $q;
            $params[':q_dst'] = $q;
        } else {
            $conditions[]      = '(src_ip LIKE :q_src OR dst_ip LIKE :q_dst OR username LIKE :q_user)';
            $params[':q_src']  = $q . '%';
            $params[':q_dst']  = $q . '%';
            $params[':q_user'] = '%' . $q . '%';
        }
    }

    /**
     * สร้าง WHERE Clause แบบปลอดภัยด้วย Named Parameters
     *
     * @param array<string, string> $filters
     * @return array{0:string,1:array<string,string>}
     */
    private function buildFilterClause(array $filters): array
    {
        $conditions = [];
        $params = [];

        if (!empty($filters['start_dt'])) {
            $start = str_replace('T', ' ', trim($filters['start_dt']));
            if (strlen($start) === 16) {
                $start .= ':00';
            }
            $conditions[] = 'log_timestamp >= :start_dt';
            $params[':start_dt'] = $start;
        }

        if (!empty($filters['end_dt'])) {
            $end = str_replace('T', ' ', trim($filters['end_dt']));
            if (strlen($end) === 16) {
                $end .= ':59';
            }
            $conditions[] = 'log_timestamp <= :end_dt';
            $params[':end_dt'] = $end;
        }

        if (!empty($filters['hostname'])) {
            $conditions[]       = '(hostname LIKE :hostname OR device_name LIKE :devname)';
            $params[':hostname'] = '%' . trim($filters['hostname']) . '%';
            $params[':devname']  = '%' . trim($filters['hostname']) . '%';
        }

        if (!empty($filters['src_ip'])) {
            $conditions[] = 'src_ip LIKE :src_ip';
            $params[':src_ip'] = '%' . trim($filters['src_ip']) . '%';
        }

        if (!empty($filters['dst_ip'])) {
            $conditions[] = 'dst_ip LIKE :dst_ip';
            $params[':dst_ip'] = '%' . trim($filters['dst_ip']) . '%';
        }

        if (isset($filters['dst_port']) && $filters['dst_port'] !== '' && ctype_digit(trim($filters['dst_port']))) {
            $conditions[] = 'dst_port = :dst_port';
            $params[':dst_port'] = trim($filters['dst_port']);
        }

        if (!empty($filters['dst_domain'])) {
            $conditions[] = 'dst_domain LIKE :dst_domain';
            $params[':dst_domain'] = '%' . trim($filters['dst_domain']) . '%';
        }

        if (!empty($filters['username'])) {
            $conditions[] = 'username LIKE :username';
            $params[':username'] = '%' . trim($filters['username']) . '%';
        }

        if (!empty($filters['app_service'])) {
            $conditions[] = 'app_service = :app_service';
            $params[':app_service'] = trim($filters['app_service']);
        }

        if (!empty($filters['priority'])) {
            $conditions[] = 'priority = :priority';
            $params[':priority'] = trim($filters['priority']);
        }

        if (!empty($filters['event_type'])) {
            $conditions[] = 'event_type = :event_type';
            $params[':event_type'] = trim($filters['event_type']);
        }

        if (!empty($filters['keyword'])) {
            $conditions[] = 'message LIKE :keyword';
            $params[':keyword'] = '%' . trim($filters['keyword']) . '%';
        }

        $whereSql = $conditions !== [] ? 'WHERE ' . implode(' AND ', $conditions) : '';

        return [$whereSql, $params];
    }
}
