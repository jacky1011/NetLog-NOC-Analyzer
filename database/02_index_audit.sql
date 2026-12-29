-- ============================================================================
-- 02_index_audit.sql
-- Safe read-only index audit for `syslog_entries` (MariaDB 10.11+ / MySQL 8.0+)
-- Identifies index sizes, cardinality, redundant prefixes, and unused indexes.
-- Usage:
--   mysql -u root network_log_analyzer < database/02_index_audit.sql
-- ============================================================================

-- 1) All indexes & column order on syslog_entries
SELECT
    INDEX_NAME,
    NON_UNIQUE,
    SEQ_IN_INDEX,
    COLUMN_NAME,
    CARDINALITY,
    INDEX_TYPE
FROM information_schema.STATISTICS
WHERE TABLE_SCHEMA = DATABASE()
  AND TABLE_NAME = 'syslog_entries'
ORDER BY INDEX_NAME, SEQ_IN_INDEX;

-- 2) Estimated size per index (InnoDB stats)
SELECT
    s.database_name,
    s.table_name,
    s.index_name,
    s.stat_value AS pages,
    ROUND(s.stat_value * @@innodb_page_size / 1048576, 2) AS approx_mb
FROM mysql.innodb_index_stats s
WHERE s.database_name = DATABASE()
  AND s.table_name LIKE 'syslog_entries%'
  AND s.stat_name = 'size'
ORDER BY s.stat_value DESC;

-- 3) Detect potential redundant single-column prefix indexes
--    (e.g., idx_event_type on (event_type) vs idx_event_time_ip on (event_type, log_timestamp, src_ip))
SELECT
    a.INDEX_NAME AS single_or_prefix_index,
    a.COLUMN_NAME AS leading_col,
    b.INDEX_NAME AS covering_composite_index,
    'REVIEW_BEFORE_DROP' AS recommendation
FROM information_schema.STATISTICS a
JOIN information_schema.STATISTICS b
  ON a.TABLE_SCHEMA = b.TABLE_SCHEMA
 AND a.TABLE_NAME = b.TABLE_NAME
 AND a.SEQ_IN_INDEX = 1
 AND b.SEQ_IN_INDEX = 1
 AND a.COLUMN_NAME = b.COLUMN_NAME
 AND a.INDEX_NAME <> b.INDEX_NAME
WHERE a.TABLE_SCHEMA = DATABASE()
  AND a.TABLE_NAME = 'syslog_entries'
  AND a.INDEX_NAME <> 'PRIMARY'
  AND b.INDEX_NAME <> 'PRIMARY'
  AND (SELECT COUNT(*) FROM information_schema.STATISTICS x
       WHERE x.TABLE_SCHEMA = a.TABLE_SCHEMA
         AND x.TABLE_NAME = a.TABLE_NAME
         AND x.INDEX_NAME = a.INDEX_NAME)
    < (SELECT COUNT(*) FROM information_schema.STATISTICS y
       WHERE y.TABLE_SCHEMA = b.TABLE_SCHEMA
         AND y.TABLE_NAME = b.TABLE_NAME
         AND y.INDEX_NAME = b.INDEX_NAME)
ORDER BY a.INDEX_NAME;

-- 4) Index usage stats from Performance Schema (requires performance_schema = ON)
SELECT
    OBJECT_SCHEMA,
    OBJECT_NAME,
    INDEX_NAME,
    COUNT_READ,
    COUNT_WRITE,
    COUNT_FETCH,
    COUNT_INSERT,
    COUNT_DELETE
FROM performance_schema.table_io_waits_summary_by_index_usage
WHERE OBJECT_SCHEMA = DATABASE()
  AND OBJECT_NAME = 'syslog_entries'
ORDER BY COUNT_READ ASC, COUNT_WRITE DESC;
