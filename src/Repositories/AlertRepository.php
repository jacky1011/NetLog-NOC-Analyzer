<?php
declare(strict_types=1);

namespace App\Repositories;

use PDO;

/**
 * Alert Rules & Alert History Repository
 */
final class AlertRepository
{
    public function __construct(private readonly PDO $pdo) {}

    /**
     * ดึงกฎแจ้งเตือนทั้งหมด
     *
     * @return list<array<string, mixed>>
     */
    public function getAllRules(): array
    {
        $stmt = $this->pdo->query(
            'SELECT * FROM alert_rules ORDER BY is_active DESC, id ASC'
        );
        return $stmt->fetchAll();
    }

    /**
     * ดึงเฉพาะกฎแจ้งเตือนที่เปิดใช้งานอยู่
     *
     * @return list<array<string, mixed>>
     */
    public function getActiveRules(): array
    {
        $stmt = $this->pdo->query(
            'SELECT * FROM alert_rules WHERE is_active = 1 ORDER BY id ASC'
        );
        return $stmt->fetchAll();
    }

    /**
     * เพิ่มกฎแจ้งเตือนใหม่
     *
     * @param array<string, mixed> $data
     */
    public function createRule(array $data): int
    {
        $groupBy = in_array($data['group_by_field'] ?? 'none', ['none', 'src_ip', 'hostname'], true)
            ? (string) $data['group_by_field']
            : 'none';

        $stmt = $this->pdo->prepare(
            'INSERT INTO alert_rules
                (rule_name, keyword, event_type, severity_filter, threshold_count, time_window_minutes, group_by_field, cooldown_minutes, is_active)
             VALUES
                (:rule_name, :keyword, :event_type, :severity_filter, :threshold_count, :time_window_minutes, :group_by_field, :cooldown_minutes, :is_active)'
        );

        $stmt->execute([
            ':rule_name'           => mb_substr(trim((string) $data['rule_name']), 0, 100),
            ':keyword'             => trim((string) ($data['keyword'] ?? '')) ?: null,
            ':event_type'          => trim((string) ($data['event_type'] ?? '')) ?: null,
            ':severity_filter'     => trim((string) ($data['severity_filter'] ?? '')) ?: null,
            ':threshold_count'     => max(1, (int) ($data['threshold_count'] ?? 1)),
            ':time_window_minutes' => max(1, min(1440, (int) ($data['time_window_minutes'] ?? 5))),
            ':group_by_field'      => $groupBy,
            ':cooldown_minutes'    => max(1, min(1440, (int) ($data['cooldown_minutes'] ?? 10))),
            ':is_active'           => !empty($data['is_active']) ? 1 : 0,
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    public function toggleRule(int $id, bool $isActive): void
    {
        $stmt = $this->pdo->prepare('UPDATE alert_rules SET is_active = :active WHERE id = :id');
        $stmt->execute([':active' => $isActive ? 1 : 0, ':id' => $id]);
    }

    public function deleteRule(int $id): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM alert_rules WHERE id = :id');
        $stmt->execute([':id' => $id]);
    }

    /**
     * ประเมินกฎแจ้งเตือน 1 ข้อกับข้อมูลใน syslog_entries ช่วงเวลาล่าสุด
     * คืนรายการกลุ่มที่เกิดซ้ำถึงเกณฑ์ threshold_count
     *
     * @param array<string, mixed> $rule
     * @return list<array{
     *     group_value: string,
     *     matched_count: int,
     *     latest_id: int,
     *     latest_timestamp: string,
     *     latest_hostname: string,
     *     latest_src_ip: ?string,
     *     sample_message: string
     * }>
     */
    public function evaluateRule(array $rule): array
    {
        $windowMinutes = max(1, (int) $rule['time_window_minutes']);
        $threshold     = max(1, (int) $rule['threshold_count']);
        $since         = date('Y-m-d H:i:s', time() - ($windowMinutes * 60));

        $conditions = ['log_timestamp >= :since'];
        $params = [':since' => $since];

        $keyword   = trim((string) ($rule['keyword'] ?? ''));
        $eventType = trim((string) ($rule['event_type'] ?? ''));
        $severity  = trim((string) ($rule['severity_filter'] ?? ''));

        if ($keyword !== '' && $eventType !== '') {
            $conditions[] = '(event_type = :event_type OR message LIKE :keyword)';
            $params[':event_type'] = $eventType;
            $params[':keyword']    = '%' . $keyword . '%';
        } elseif ($eventType !== '') {
            $conditions[] = 'event_type = :event_type';
            $params[':event_type'] = $eventType;
        } elseif ($keyword !== '') {
            $conditions[] = 'message LIKE :keyword';
            $params[':keyword'] = '%' . $keyword . '%';
        }

        if ($severity !== '') {
            $conditions[] = 'priority = :severity';
            $params[':severity'] = $severity;
        }

        $groupByField = (string) ($rule['group_by_field'] ?? 'none');
        if ($groupByField === 'src_ip') {
            $conditions[] = "src_ip IS NOT NULL AND src_ip <> ''";
            $groupExpr = 'src_ip';
            $groupSql  = 'GROUP BY src_ip';
        } elseif ($groupByField === 'hostname') {
            $groupExpr = 'hostname';
            $groupSql  = 'GROUP BY hostname';
        } else {
            $groupExpr = "'ALL'";
            $groupSql  = '';
        }

        $whereSql = 'WHERE ' . implode(' AND ', $conditions);

        $sql = "SELECT
                    {$groupExpr} AS group_value,
                    COUNT(*) AS matched_count,
                    MAX(id) AS latest_id,
                    MAX(log_timestamp) AS latest_timestamp
                FROM syslog_entries
                {$whereSql}
                {$groupSql}
                HAVING COUNT(*) >= :threshold
                ORDER BY matched_count DESC";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':threshold', $threshold, PDO::PARAM_INT);
        $stmt->execute();

        $matches = $stmt->fetchAll();
        if ($matches === []) {
            return [];
        }

        // ดึงข้อความตัวอย่างจากรายการล่าสุด (latest_id) พร้อมเงื่อนไข log_timestamp เพื่อให้ Partition Pruning ทำงาน
        $sampleStmt = $this->pdo->prepare(
            'SELECT hostname, src_ip, message, log_timestamp
             FROM syslog_entries
             WHERE id = :id AND log_timestamp >= :since
             LIMIT 1'
        );

        $results = [];
        foreach ($matches as $m) {
            $sampleStmt->execute([
                ':id'    => (int) $m['latest_id'],
                ':since' => $since,
            ]);
            $sample = $sampleStmt->fetch() ?: [];

            $results[] = [
                'group_value'      => (string) $m['group_value'],
                'matched_count'    => (int) $m['matched_count'],
                'latest_id'        => (int) $m['latest_id'],
                'latest_timestamp' => (string) ($sample['log_timestamp'] ?? $m['latest_timestamp']),
                'latest_hostname'  => (string) ($sample['hostname'] ?? '-'),
                'latest_src_ip'    => isset($sample['src_ip']) ? (string) $sample['src_ip'] : null,
                'sample_message'   => (string) ($sample['message'] ?? ''),
            ];
        }

        return $results;
    }

    /**
     * ตรวจสอบว่ากฎและกลุ่มเป้าหมายนี้เพิ่งส่งแจ้งเตือนไปแล้วในช่วง Cooldown หรือไม่
     */
    public function isInCooldown(int $ruleId, string $groupValue, int $cooldownMinutes): bool
    {
        $since = date('Y-m-d H:i:s', time() - (max(1, $cooldownMinutes) * 60));

        $stmt = $this->pdo->prepare(
            'SELECT COUNT(*)
             FROM alert_history
             WHERE rule_id = :rule_id
               AND group_value = :group_value
               AND triggered_at >= :since'
        );
        $stmt->execute([
            ':rule_id'     => $ruleId,
            ':group_value' => $groupValue,
            ':since'       => $since,
        ]);

        return ((int) $stmt->fetchColumn()) > 0;
    }

    /**
     * บันทึกประวัติการแจ้งเตือนและอัปเดต last_triggered_at ของกฎ
     */
    public function recordAlert(
        int $ruleId,
        string $groupValue,
        int $matchedCount,
        string $summaryMessage,
        bool $telegramSent
    ): void {
        $stmt = $this->pdo->prepare(
            'INSERT INTO alert_history (rule_id, group_value, matched_count, summary_message, telegram_sent)
             VALUES (:rule_id, :group_value, :matched_count, :summary_message, :telegram_sent)'
        );
        $stmt->execute([
            ':rule_id'         => $ruleId,
            ':group_value'     => mb_substr($groupValue, 0, 100),
            ':matched_count'   => $matchedCount,
            ':summary_message' => $summaryMessage,
            ':telegram_sent'   => $telegramSent ? 1 : 0,
        ]);

        $upd = $this->pdo->prepare('UPDATE alert_rules SET last_triggered_at = :now WHERE id = :id');
        $upd->execute([
            ':now' => date('Y-m-d H:i:s'),
            ':id'  => $ruleId,
        ]);
    }

    /**
     * ดึงประวัติการแจ้งเตือนล่าสุดสำหรับแสดงในหน้า Alerts
     *
     * @return list<array<string, mixed>>
     */
    public function getRecentHistory(int $limit = 30): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT h.id, h.rule_id, r.rule_name, r.event_type, h.group_value,
                    h.matched_count, h.summary_message, h.telegram_sent, h.triggered_at
             FROM alert_history h
             INNER JOIN alert_rules r ON r.id = h.rule_id
             ORDER BY h.triggered_at DESC, h.id DESC
             LIMIT :limit'
        );
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }
}
