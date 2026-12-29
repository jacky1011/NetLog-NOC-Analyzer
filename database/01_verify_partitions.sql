-- ============================================================================
-- 01_verify_partitions.sql
-- Verify daily RANGE partitioning on `syslog_entries` (TO_DAYS(log_timestamp))
-- Usage:
--   mysql -u root network_log_analyzer < database/01_verify_partitions.sql
-- ============================================================================

SELECT
    PARTITION_NAME,
    PARTITION_METHOD,
    PARTITION_EXPRESSION,
    PARTITION_DESCRIPTION AS less_than_to_days,
    CASE
        WHEN PARTITION_DESCRIPTION = 'MAXVALUE' THEN 'MAXVALUE'
        WHEN PARTITION_DESCRIPTION REGEXP '^[0-9]+$' THEN DATE_FORMAT(FROM_DAYS(CAST(PARTITION_DESCRIPTION AS UNSIGNED)), '%Y-%m-%d')
        ELSE PARTITION_DESCRIPTION
    END AS less_than_date,
    TABLE_ROWS AS approx_rows,
    ROUND(DATA_LENGTH / 1048576, 2)  AS data_mb,
    ROUND(INDEX_LENGTH / 1048576, 2) AS index_mb,
    ROUND((DATA_LENGTH + INDEX_LENGTH) / 1048576, 2) AS total_mb
FROM information_schema.PARTITIONS
WHERE TABLE_SCHEMA = DATABASE()
  AND TABLE_NAME = 'syslog_entries'
ORDER BY PARTITION_ORDINAL_POSITION ASC;

-- Summary & daily growth check
SELECT
    COUNT(*) AS total_partitions,
    SUM(TABLE_ROWS) AS approx_total_rows,
    ROUND(SUM(DATA_LENGTH) / 1073741824, 3)  AS total_data_gb,
    ROUND(SUM(INDEX_LENGTH) / 1073741824, 3) AS total_index_gb,
    ROUND(SUM(DATA_LENGTH + INDEX_LENGTH) / 1073741824, 3) AS total_size_gb,
    ROUND(SUM(INDEX_LENGTH) / NULLIF(SUM(DATA_LENGTH), 0) * 100, 1) AS index_to_data_pct
FROM information_schema.PARTITIONS
WHERE TABLE_SCHEMA = DATABASE()
  AND TABLE_NAME = 'syslog_entries';

-- Quick sanity check: rows currently stuck in `pmax` (should be 0 when maintenance cron is healthy)
SELECT
    COUNT(*) AS rows_in_pmax
FROM `syslog_entries` PARTITION (`pmax`);
