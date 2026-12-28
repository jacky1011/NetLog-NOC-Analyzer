<?php
declare(strict_types=1);

namespace App\Core;

use PDO;

/**
 * Automatic Database Schema & Migration Installer
 * ตรวจสอบและสร้างตาราง, คอลัมน์, Index และข้อมูลเริ่มต้น (Seed) ให้อัตโนมัติหากยังไม่มี
 * ทำงานแบบ Lightweight (เช็กเฉพาะตารางที่ขาด ไม่รัน DDL ซ้ำเมื่อทุกอย่างครบแล้ว)
 */
final class SchemaInstaller
{
    private static bool $verified = false;

    private const REQUIRED_TABLES = [
        'syslog_entries',
        'import_state',
        'alert_rules',
        'alert_history',
        'users',
        'app_settings',
        'login_attempts',
    ];

    /**
     * บังคับตรวจสอบและสร้างตาราง/คอลัมน์/Index ใหม่ทันที (ใช้หลัง Online Update)
     */
    public static function forceVerify(PDO $pdo): void
    {
        self::$verified = false;
        self::ensureInstalled($pdo);
    }

    /**
     * ตรวจสอบว่าทุกตารางและคอลัมน์สำคัญมีอยู่ครบแล้วหรือไม่ หากขาดจะสร้างให้อัตโนมัติ
     */
    public static function ensureInstalled(PDO $pdo): void
    {
        if (self::$verified) {
            return;
        }
        self::$verified = true;

        $existingTables = [];
        foreach ($pdo->query('SHOW TABLES') as $row) {
            $val = array_values($row)[0] ?? '';
            if (is_string($val) && $val !== '') {
                $existingTables[strtolower($val)] = true;
            }
        }

        $missingAnyTable = false;
        foreach (self::REQUIRED_TABLES as $tbl) {
            if (!isset($existingTables[$tbl])) {
                $missingAnyTable = true;
                break;
            }
        }

        if ($missingAnyTable) {
            self::createMissingTables($pdo, $existingTables);
            self::seedDefaultAlertRules($pdo);
            self::seedDefaultAdminUser($pdo);
        }

        // ตรวจสอบว่าตาราง syslog_entries มีคอลัมน์/Index สำหรับ Analytics ครบหรือไม่ (กรณีอัปเกรดจากเวอร์ชันเก่า)
        self::ensureAnalyticsColumnsAndIndexes($pdo);
    }

    /**
     * สร้างตารางที่ยังไม่มีในฐานข้อมูล
     *
     * @param array<string, bool> $existingTables
     */
    private static function createMissingTables(PDO $pdo, array $existingTables): void
    {
        if (!isset($existingTables['syslog_entries'])) {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS `syslog_entries` (
                    `id`            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                    `log_timestamp` DATETIME        NOT NULL,
                    `priority`      VARCHAR(20)     NOT NULL,
                    `hostname`      VARCHAR(100)    NOT NULL,
                    `device_name`   VARCHAR(100)    NULL DEFAULT NULL,
                    `src_ip`        VARCHAR(45)     NULL DEFAULT NULL,
                    `dst_ip`        VARCHAR(45)     NULL DEFAULT NULL,
                    `dst_port`      INT UNSIGNED    NULL DEFAULT NULL,
                    `dst_domain`    VARCHAR(255)    NULL DEFAULT NULL,
                    `app_service`   VARCHAR(100)    NULL DEFAULT NULL,
                    `username`      VARCHAR(120)    NULL DEFAULT NULL,
                    `dst_country`   VARCHAR(60)     NULL DEFAULT NULL,
                    `bytes_total`   BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    `event_type`    VARCHAR(50)     NULL DEFAULT 'GENERAL',
                    `message`       TEXT            NOT NULL,
                    `created_at`    TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (`id`),
                    INDEX `idx_log_timestamp` (`log_timestamp`),
                    INDEX `idx_hostname` (`hostname`),
                    INDEX `idx_device_name` (`device_name`),
                    INDEX `idx_priority` (`priority`),
                    INDEX `idx_src_ip` (`src_ip`),
                    INDEX `idx_dst_ip` (`dst_ip`),
                    INDEX `idx_dst_port` (`dst_port`),
                    INDEX `idx_dst_domain` (`dst_domain`),
                    INDEX `idx_app_service` (`app_service`),
                    INDEX `idx_username` (`username`),
                    INDEX `idx_dst_country` (`dst_country`),
                    INDEX `idx_event_type` (`event_type`),
                    INDEX `idx_event_time_ip` (`event_type`, `log_timestamp`, `src_ip`),
                    INDEX `idx_priority_time` (`priority`, `log_timestamp`),
                    INDEX `idx_host_time` (`hostname`, `log_timestamp`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            ");
        }

        if (!isset($existingTables['import_state'])) {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS `import_state` (
                    `id`               INT UNSIGNED    NOT NULL AUTO_INCREMENT,
                    `file_name`        VARCHAR(255)    NOT NULL,
                    `file_path`        VARCHAR(500)    NOT NULL,
                    `byte_offset`      BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    `last_line_number` BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    `file_size`        BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    `file_mtime`       INT UNSIGNED    NOT NULL DEFAULT 0,
                    `updated_at`       TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    PRIMARY KEY (`id`),
                    UNIQUE KEY `uq_file_name` (`file_name`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            ");
        }

        if (!isset($existingTables['alert_rules'])) {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS `alert_rules` (
                    `id`                  INT UNSIGNED                       NOT NULL AUTO_INCREMENT,
                    `rule_name`           VARCHAR(100)                       NOT NULL,
                    `keyword`             VARCHAR(255)                       NULL DEFAULT NULL,
                    `event_type`          VARCHAR(50)                        NULL DEFAULT NULL,
                    `severity_filter`     VARCHAR(20)                        NULL DEFAULT NULL,
                    `threshold_count`     INT UNSIGNED                       NOT NULL DEFAULT 1,
                    `time_window_minutes` INT UNSIGNED                       NOT NULL DEFAULT 5,
                    `group_by_field`      ENUM('none', 'src_ip', 'hostname') NOT NULL DEFAULT 'none',
                    `cooldown_minutes`    INT UNSIGNED                       NOT NULL DEFAULT 10,
                    `is_active`           TINYINT(1)                         NOT NULL DEFAULT 1,
                    `last_triggered_at`   DATETIME                           NULL DEFAULT NULL,
                    `created_at`          TIMESTAMP                          NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    `updated_at`          TIMESTAMP                          NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    PRIMARY KEY (`id`),
                    INDEX `idx_is_active` (`is_active`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            ");
        }

        if (!isset($existingTables['alert_history'])) {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS `alert_history` (
                    `id`              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                    `rule_id`         INT UNSIGNED    NOT NULL,
                    `group_value`     VARCHAR(100)    NULL DEFAULT NULL,
                    `matched_count`   INT UNSIGNED    NOT NULL DEFAULT 1,
                    `summary_message` TEXT            NOT NULL,
                    `telegram_sent`   TINYINT(1)      NOT NULL DEFAULT 0,
                    `triggered_at`    TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (`id`),
                    INDEX `idx_rule_group_time` (`rule_id`, `group_value`, `triggered_at`),
                    INDEX `idx_triggered_at` (`triggered_at`),
                    CONSTRAINT `fk_alert_history_rule`
                        FOREIGN KEY (`rule_id`) REFERENCES `alert_rules` (`id`)
                        ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            ");
        }

        if (!isset($existingTables['users'])) {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS `users` (
                    `id`            INT UNSIGNED            NOT NULL AUTO_INCREMENT,
                    `username`      VARCHAR(50)             NOT NULL,
                    `password_hash` VARCHAR(255)            NOT NULL,
                    `full_name`     VARCHAR(100)            NOT NULL,
                    `role`          ENUM('admin', 'viewer') NOT NULL DEFAULT 'admin',
                    `is_active`     TINYINT(1)              NOT NULL DEFAULT 1,
                    `last_login_at` DATETIME                NULL DEFAULT NULL,
                    `created_at`    TIMESTAMP               NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (`id`),
                    UNIQUE KEY `uq_username` (`username`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            ");
        }

        if (!isset($existingTables['app_settings'])) {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS `app_settings` (
                    `setting_key`   VARCHAR(100) NOT NULL,
                    `setting_value` TEXT         NULL,
                    `updated_by`    VARCHAR(50)  NULL DEFAULT NULL,
                    `updated_at`    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    PRIMARY KEY (`setting_key`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            ");
        }

        if (!isset($existingTables['login_attempts'])) {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS `login_attempts` (
                    `id`           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                    `ip_address`   VARCHAR(45)     NOT NULL,
                    `username`     VARCHAR(50)     NOT NULL,
                    `attempted_at` DATETIME        NOT NULL,
                    PRIMARY KEY (`id`),
                    INDEX `idx_ip_time` (`ip_address`, `attempted_at`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            ");
        }
    }

    /**
     * ตรวจสอบคอลัมน์และ Index ของ syslog_entries และเติมส่วนที่ขาดอัตโนมัติ
     */
    private static function ensureAnalyticsColumnsAndIndexes(PDO $pdo): void
    {
        $existingCols = [];
        foreach ($pdo->query('SHOW COLUMNS FROM `syslog_entries`') as $col) {
            $existingCols[strtolower((string) $col['Field'])] = true;
        }

        $columns = [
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
        foreach ($columns as $name => $ddl) {
            if (!isset($existingCols[$name])) {
                $alterParts[] = $ddl;
            }
        }
        if ($alterParts !== []) {
            $pdo->exec('ALTER TABLE `syslog_entries` ' . implode(', ', $alterParts));
        }

        $existingIdx = [];
        foreach ($pdo->query('SHOW INDEX FROM `syslog_entries`') as $idx) {
            $existingIdx[strtolower((string) $idx['Key_name'])] = true;
        }

        $indexes = [
            'idx_device_name' => 'CREATE INDEX `idx_device_name` ON `syslog_entries` (`device_name`)',
            'idx_dst_ip'      => 'CREATE INDEX `idx_dst_ip` ON `syslog_entries` (`dst_ip`)',
            'idx_dst_port'    => 'CREATE INDEX `idx_dst_port` ON `syslog_entries` (`dst_port`)',
            'idx_dst_domain'  => 'CREATE INDEX `idx_dst_domain` ON `syslog_entries` (`dst_domain`)',
            'idx_app_service' => 'CREATE INDEX `idx_app_service` ON `syslog_entries` (`app_service`)',
            'idx_username'    => 'CREATE INDEX `idx_username` ON `syslog_entries` (`username`)',
            'idx_dst_country' => 'CREATE INDEX `idx_dst_country` ON `syslog_entries` (`dst_country`)',
        ];

        foreach ($indexes as $name => $ddl) {
            if (!isset($existingIdx[$name])) {
                $pdo->exec($ddl);
            }
        }
    }

    /**
     * เติมกฎแจ้งเตือนเริ่มต้นหากตาราง alert_rules ยังว่าง
     */
    private static function seedDefaultAlertRules(PDO $pdo): void
    {
        $count = (int) $pdo->query('SELECT COUNT(*) FROM `alert_rules`')->fetchColumn();
        if ($count > 0) {
            return;
        }

        $stmt = $pdo->prepare(
            'INSERT INTO `alert_rules`
                (rule_name, keyword, event_type, severity_filter, threshold_count, time_window_minutes, group_by_field, cooldown_minutes, is_active)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );

        $defaults = [
            ['Brute Force Login Attempt', 'login failure', 'AUTH_FAIL', null, 5, 5, 'src_ip', 10, 1],
            ['Device Configuration Change', 'configured from', 'CONFIG_CHANGE', null, 1, 5, 'hostname', 5, 1],
            ['Network Interface Link Down', 'link down', 'INTERFACE_DOWN', null, 1, 5, 'hostname', 10, 1],
            ['Firewall Drop Burst', null, 'FIREWALL_DROP', null, 20, 5, 'src_ip', 15, 1],
        ];

        foreach ($defaults as $rule) {
            $stmt->execute($rule);
        }
    }

    /**
     * สร้างบัญชี admin เริ่มต้น (admin / Admin@1234) หากตาราง users ยังว่างอยู่
     */
    private static function seedDefaultAdminUser(PDO $pdo): void
    {
        $count = (int) $pdo->query('SELECT COUNT(*) FROM `users`')->fetchColumn();
        if ($count > 0) {
            return;
        }

        $stmt = $pdo->prepare(
            'INSERT INTO `users` (username, password_hash, full_name, role, is_active)
             VALUES (:username, :password_hash, :full_name, :role, 1)'
        );
        $stmt->execute([
            ':username'      => 'admin',
            ':password_hash' => password_hash('Admin@1234', PASSWORD_DEFAULT),
            ':full_name'     => 'NOC Administrator',
            ':role'          => 'admin',
        ]);
    }
}
