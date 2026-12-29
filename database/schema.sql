-- ============================================================================
-- Network Log Analyzer & Dashboard - Database Schema (GitHub Ready)
-- Compatible with MariaDB 10.11+ / MySQL 8.0+ (InnoDB / utf8mb4)
-- Preserves daily RANGE partitioning on syslog_entries by TO_DAYS(log_timestamp)
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `network_log_analyzer`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `network_log_analyzer`;

-- ----------------------------------------------------------------------------
-- 1. syslog_entries: Daily RANGE partitioned table for high-volume syslog ingestion
--    NOTE: Every PRIMARY / UNIQUE key on a partitioned table MUST include log_timestamp.
--    ops/netlog-partition-maint.sh keeps future pYYYYMMDD partitions created and drops
--    expired partitions older than NETLOG_RETENTION_DAYS instantaneously (zero table lock).
-- ----------------------------------------------------------------------------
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
    PRIMARY KEY (`id`, `log_timestamp`),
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
PARTITION BY RANGE (TO_DAYS(`log_timestamp`)) (
    PARTITION `p_init` VALUES LESS THAN (TO_DAYS('2026-01-01')),
    PARTITION `p20261229` VALUES LESS THAN (TO_DAYS('2026-12-30')),
    PARTITION `p20261230` VALUES LESS THAN (TO_DAYS('2026-12-31')),
    PARTITION `p20261231` VALUES LESS THAN (TO_DAYS('2027-01-01')),
    PARTITION `pmax` VALUES LESS THAN MAXVALUE
);

-- ----------------------------------------------------------------------------
-- 2. import_state: File offset tracking for streaming CSV/TXT imports
-- ----------------------------------------------------------------------------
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. alert_rules: Anomaly detection rules for cli/alert_monitor.php
-- ----------------------------------------------------------------------------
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. alert_history: Alert log & cooldown deduplication
-- ----------------------------------------------------------------------------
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. users: Operator & admin accounts (with first-login password rotation flag)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id`                   INT UNSIGNED             NOT NULL AUTO_INCREMENT,
    `username`             VARCHAR(50)              NOT NULL,
    `password_hash`        VARCHAR(255)             NOT NULL,
    `full_name`            VARCHAR(100)             NOT NULL,
    `role`                 ENUM('admin', 'viewer')  NOT NULL DEFAULT 'admin',
    `is_active`            TINYINT(1)               NOT NULL DEFAULT 1,
    `must_change_password` TINYINT(1)               NOT NULL DEFAULT 0,
    `last_login_at`        DATETIME                 NULL DEFAULT NULL,
    `created_at`           TIMESTAMP                NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. app_settings: Runtime settings managed via Admin Settings UI
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `app_settings` (
    `setting_key`   VARCHAR(100) NOT NULL,
    `setting_value` TEXT         NULL,
    `updated_by`    VARCHAR(50)  NULL DEFAULT NULL,
    `updated_at`    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`setting_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 7. login_attempts: Failed login tracking for brute-force rate limiting
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `login_attempts` (
    `id`           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `ip_address`   VARCHAR(45)     NOT NULL,
    `username`     VARCHAR(50)     NOT NULL,
    `attempted_at` DATETIME        NOT NULL,
    PRIMARY KEY (`id`),
    INDEX `idx_ip_time` (`ip_address`, `attempted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- Seed default alert rules (idempotent)
-- ----------------------------------------------------------------------------
INSERT INTO `alert_rules`
    (`rule_name`, `keyword`, `event_type`, `severity_filter`, `threshold_count`, `time_window_minutes`, `group_by_field`, `cooldown_minutes`, `is_active`)
SELECT * FROM (
    SELECT 'Brute Force Login Attempt' AS rule_name, 'login failure' AS keyword, 'AUTH_FAIL' AS event_type, NULL AS severity_filter, 5 AS threshold_count, 5 AS time_window_minutes, 'src_ip' AS group_by_field, 10 AS cooldown_minutes, 1 AS is_active
    UNION ALL
    SELECT 'Device Configuration Change', 'configured from', 'CONFIG_CHANGE', NULL, 1, 5, 'hostname', 5, 1
    UNION ALL
    SELECT 'Network Interface Link Down', 'link down', 'INTERFACE_DOWN', NULL, 1, 5, 'hostname', 10, 1
    UNION ALL
    SELECT 'Firewall Drop Burst', NULL, 'FIREWALL_DROP', NULL, 20, 5, 'src_ip', 15, 1
) AS seed_data
WHERE NOT EXISTS (SELECT 1 FROM `alert_rules` LIMIT 1);
