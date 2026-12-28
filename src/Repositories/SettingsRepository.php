<?php
declare(strict_types=1);

namespace App\Repositories;

use PDO;

/**
 * Application Settings Repository (เก็บค่าตั้งต้นที่แอดมินปรับแต่งผ่านหน้าเว็บลง MySQL)
 * ใช้ร่วมกันได้ทันทีทั้งหน้าเว็บ (Apache/IIS) และสคริปต์ CLI (Task Scheduler)
 */
final class SettingsRepository
{
    public function __construct(private readonly PDO $pdo) {}

    /**
     * ดึงค่าตั้งต้นทั้งหมดจากตาราง app_settings
     *
     * @return array<string, string>
     */
    public function getAll(): array
    {
        $stmt = $this->pdo->query('SELECT setting_key, setting_value FROM app_settings');
        $map  = [];
        foreach ($stmt->fetchAll() as $row) {
            $map[(string) $row['setting_key']] = (string) ($row['setting_value'] ?? '');
        }
        return $map;
    }

    /**
     * บันทึกค่าตั้งต้นหลายรายการพร้อมกันใน Transaction เดียว
     *
     * @param array<string, string> $settings
     */
    public function saveMany(array $settings, string $updatedBy = 'admin'): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO app_settings (setting_key, setting_value, updated_by)
             VALUES (:key, :val, :by)
             ON DUPLICATE KEY UPDATE
                setting_value = VALUES(setting_value),
                updated_by    = VALUES(updated_by)'
        );

        $this->pdo->beginTransaction();
        try {
            foreach ($settings as $key => $val) {
                $stmt->execute([
                    ':key' => $key,
                    ':val' => $val,
                    ':by'  => mb_substr($updatedBy, 0, 50),
                ]);
            }
            $this->pdo->commit();
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    /**
     * โหลดค่าจากตาราง app_settings ไป Override ค่าใน app_config() ของ Process ปัจจุบัน
     */
    public static function applyOverrides(PDO $pdo): void
    {
        static $loaded = false;
        if ($loaded || !function_exists('app_config_set')) {
            return;
        }
        $loaded = true;

        $repo = new self($pdo);
        $rows = $repo->getAll();
        if ($rows === []) {
            return;
        }

        if (isset($rows['syslog.log_directory']) && trim($rows['syslog.log_directory']) !== '') {
            app_config_set('syslog.log_directory', trim($rows['syslog.log_directory']));
        }
        if (isset($rows['syslog.batch_size']) && ctype_digit($rows['syslog.batch_size'])) {
            app_config_set('syslog.batch_size', max(50, (int) $rows['syslog.batch_size']));
        }
        if (isset($rows['syslog.max_lines_per_run']) && ctype_digit($rows['syslog.max_lines_per_run'])) {
            app_config_set('syslog.max_lines_per_run', max(0, (int) $rows['syslog.max_lines_per_run']));
        }
        if (isset($rows['syslog.new_file_tail_mb']) && ctype_digit($rows['syslog.new_file_tail_mb'])) {
            app_config_set('syslog.new_file_tail_mb', max(0, (int) $rows['syslog.new_file_tail_mb']));
        }
        if (isset($rows['syslog.skip_fortigate_benign'])) {
            $patterns = (array) app_config('syslog.exclude_patterns', []);
            $fgPattern = '/\btype="traffic"\b.*\baction="(?:accept|close|client-rst|server-rst|timeout|ip-conn)"/i';
            if ($rows['syslog.skip_fortigate_benign'] === '1') {
                if (!in_array($fgPattern, $patterns, true)) {
                    $patterns[] = $fgPattern;
                }
            } else {
                $patterns = array_values(array_filter($patterns, static fn($p): bool => $p !== $fgPattern));
            }
            app_config_set('syslog.exclude_patterns', $patterns);
        }

        if (isset($rows['retention.keep_days']) && ctype_digit($rows['retention.keep_days'])) {
            app_config_set('retention.keep_days', max(1, (int) $rows['retention.keep_days']));
        }
        if (isset($rows['retention.cleanup_archive_gz'])) {
            app_config_set('retention.cleanup_archive_gz', $rows['retention.cleanup_archive_gz'] === '1');
        }

        if (isset($rows['telegram.enabled'])) {
            app_config_set('telegram.enabled', $rows['telegram.enabled'] === '1');
        }
        if (isset($rows['telegram.bot_token']) && trim($rows['telegram.bot_token']) !== '') {
            app_config_set('telegram.bot_token', trim($rows['telegram.bot_token']));
        }
        if (isset($rows['telegram.chat_id']) && trim($rows['telegram.chat_id']) !== '') {
            app_config_set('telegram.chat_id', trim($rows['telegram.chat_id']));
        }

        if (isset($rows['update.repo_url'])) {
            app_config_set('update.repo_url', trim($rows['update.repo_url']));
        }
        if (isset($rows['update.branch']) && trim($rows['update.branch']) !== '') {
            app_config_set('update.branch', trim($rows['update.branch']));
        }
        if (isset($rows['update.previous_commit'])) {
            app_config_set('update.previous_commit', trim($rows['update.previous_commit']));
        }
        if (isset($rows['update.last_updated_at'])) {
            app_config_set('update.last_updated_at', trim($rows['update.last_updated_at']));
        }
        if (isset($rows['update.last_updated_by'])) {
            app_config_set('update.last_updated_by', trim($rows['update.last_updated_by']));
        }
    }
}
