-- ============================================================================
-- 03_safe_drop_indexes_template.sql
-- TEMPLATE ONLY — DO NOT RUN BLINDLY IN PRODUCTION!
--
-- Pre-drop checklist:
--   1. Run `database/02_index_audit.sql` after at least 7 days of real traffic.
--   2. Confirm `COUNT_READ = 0` (or near-zero) in performance_schema.
--   3. Confirm your covering composite index serves the same leading column.
--   4. Test slow queries with `EXPLAIN` before and after dropping.
--   5. Take a schema backup first:
--        mysqldump --no-data network_log_analyzer syslog_entries > /root/syslog_schema_backup.sql
-- ============================================================================

USE `network_log_analyzer`;

-- Candidate #1: `idx_event_type` (event_type) is a strict left-prefix of
--               `idx_event_time_ip` (event_type, log_timestamp, src_ip).
-- Uncomment ONLY after verifying with 02_index_audit.sql:
-- ALTER TABLE `syslog_entries` DROP INDEX `idx_event_type`, ALGORITHM=INPLACE, LOCK=NONE;

-- Candidate #2: `idx_priority` (priority) is a strict left-prefix of
--               `idx_priority_time` (priority, log_timestamp).
-- ALTER TABLE `syslog_entries` DROP INDEX `idx_priority`, ALGORITHM=INPLACE, LOCK=NONE;

-- Candidate #3: `idx_hostname` (hostname) is a strict left-prefix of
--               `idx_host_time` (hostname, log_timestamp).
-- ALTER TABLE `syslog_entries` DROP INDEX `idx_hostname`, ALGORITHM=INPLACE, LOCK=NONE;

-- Optional: Drop low-usage analytics indexes if disk I/O / write amplification is high
--           and you don't filter frequently by those columns:
-- ALTER TABLE `syslog_entries` DROP INDEX `idx_dst_country`, ALGORITHM=INPLACE, LOCK=NONE;
-- ALTER TABLE `syslog_entries` DROP INDEX `idx_dst_domain`,  ALGORITHM=INPLACE, LOCK=NONE;

-- ============================================================================
-- Rollback Statements (keep handy in case query latency rises)
-- ============================================================================
-- ALTER TABLE `syslog_entries` ADD INDEX `idx_event_type` (`event_type`), ALGORITHM=INPLACE, LOCK=NONE;
-- ALTER TABLE `syslog_entries` ADD INDEX `idx_priority` (`priority`), ALGORITHM=INPLACE, LOCK=NONE;
-- ALTER TABLE `syslog_entries` ADD INDEX `idx_hostname` (`hostname`), ALGORITHM=INPLACE, LOCK=NONE;
-- ALTER TABLE `syslog_entries` ADD INDEX `idx_dst_country` (`dst_country`), ALGORITHM=INPLACE, LOCK=NONE;
-- ALTER TABLE `syslog_entries` ADD INDEX `idx_dst_domain` (`dst_domain`), ALGORITHM=INPLACE, LOCK=NONE;
