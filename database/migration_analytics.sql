-- ============================================================================
-- Migration: Add Traffic, Website, User & Bandwidth Analytics Columns
-- สำหรับฐานข้อมูลที่มีตาราง syslog_entries อยู่แล้ว
-- ============================================================================

USE `network_log_analyzer`;

ALTER TABLE `syslog_entries`
    ADD COLUMN IF NOT EXISTS `dst_ip`      VARCHAR(45)     NULL DEFAULT NULL AFTER `src_ip`,
    ADD COLUMN IF NOT EXISTS `dst_port`    INT UNSIGNED    NULL DEFAULT NULL AFTER `dst_ip`,
    ADD COLUMN IF NOT EXISTS `dst_domain`  VARCHAR(255)    NULL DEFAULT NULL AFTER `dst_port`,
    ADD COLUMN IF NOT EXISTS `app_service` VARCHAR(100)    NULL DEFAULT NULL AFTER `dst_domain`,
    ADD COLUMN IF NOT EXISTS `username`    VARCHAR(120)    NULL DEFAULT NULL AFTER `app_service`,
    ADD COLUMN IF NOT EXISTS `dst_country` VARCHAR(60)     NULL DEFAULT NULL AFTER `username`,
    ADD COLUMN IF NOT EXISTS `bytes_total` BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER `dst_country`;

-- สร้าง Index เพื่อคิวรี Top IP / Top Website / Top User ได้เร็วแม้ข้อมูลหลักล้านแถว
CREATE INDEX IF NOT EXISTS `idx_dst_ip`      ON `syslog_entries` (`dst_ip`);
CREATE INDEX IF NOT EXISTS `idx_dst_port`    ON `syslog_entries` (`dst_port`);
CREATE INDEX IF NOT EXISTS `idx_dst_domain`  ON `syslog_entries` (`dst_domain`);
CREATE INDEX IF NOT EXISTS `idx_app_service` ON `syslog_entries` (`app_service`);
CREATE INDEX IF NOT EXISTS `idx_username`    ON `syslog_entries` (`username`);
CREATE INDEX IF NOT EXISTS `idx_dst_country` ON `syslog_entries` (`dst_country`);
