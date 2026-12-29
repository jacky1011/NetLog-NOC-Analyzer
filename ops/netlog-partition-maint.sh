#!/usr/bin/env bash
# ============================================================================
# NetLog Daily RANGE Partition Maintenance (TO_DAYS(log_timestamp))
# - Pre-creates upcoming daily partitions `pYYYYMMDD` (ahead days, default 7)
#   by safely reorganizing `pmax`.
# - Drops expired partitions older than NETLOG_RETENTION_DAYS (default 14).
#   Zero table lock / instant disk reclamation on InnoDB file-per-table.
#
# Installed to: /usr/local/bin/netlog-partition-maint.sh
# Cron:         /etc/cron.d/netlog-partition
# ============================================================================
set -euo pipefail

ENV_FILE="${NETLOG_ENV_FILE:-/var/www/netlog/.env}"
if [[ -f "${ENV_FILE}" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "${ENV_FILE}"
    set +a
elif [[ -f /etc/default/netlog ]]; then
    set -a
    # shellcheck disable=SC1091
    source /etc/default/netlog
    set +a
fi

DB_HOST="${NETLOG_DB_HOST:-127.0.0.1}"
DB_PORT="${NETLOG_DB_PORT:-3306}"
DB_NAME="${NETLOG_DB_NAME:-network_log_analyzer}"
DB_USER="${NETLOG_DB_USER:-netlog_user}"
DB_PASS="${NETLOG_DB_PASS:-}"
RETENTION_DAYS="${NETLOG_RETENTION_DAYS:-14}"
AHEAD_DAYS="${NETLOG_PARTITION_AHEAD_DAYS:-7}"
DRY_RUN="${1:-}"

LOCK_FILE="/tmp/netlog_partition_maint.lock"
exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
    echo "[$(date '+%F %T')] SKIP: Another partition maintenance run is active."
    exit 0
fi

mysql_exec() {
    local sql="$1"
    MYSQL_PWD="${DB_PASS}" mysql -h "${DB_HOST}" -P "${DB_PORT}" -u "${DB_USER}" -N -B "${DB_NAME}" -e "${sql}"
}

log_msg() {
    echo "[$(date '+%F %T')] $*"
}

# Verify table is actually partitioned before modifying anything
PART_COUNT="$(mysql_exec "SELECT COUNT(*) FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA='${DB_NAME}' AND TABLE_NAME='syslog_entries' AND PARTITION_NAME IS NOT NULL;")"
if [[ "${PART_COUNT}" -eq 0 ]]; then
    log_msg "WARN: Table ${DB_NAME}.syslog_entries is not RANGE partitioned. Skipping."
    exit 0
fi

# 1) Create missing future partitions `pYYYYMMDD` by splitting `pmax`
HAS_PMAX="$(mysql_exec "SELECT COUNT(*) FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA='${DB_NAME}' AND TABLE_NAME='syslog_entries' AND PARTITION_NAME='pmax';")"
if [[ "${HAS_PMAX}" -eq 1 ]]; then
    NEW_PARTS=""
    for i in $(seq 0 "${AHEAD_DAYS}"); do
        PART_DAY="$(date -d "+${i} day" '+%Y%m%d')"
        NEXT_DAY="$(date -d "+$((i + 1)) day" '+%Y-%m-%d')"
        PART_NAME="p${PART_DAY}"

        EXISTS="$(mysql_exec "SELECT COUNT(*) FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA='${DB_NAME}' AND TABLE_NAME='syslog_entries' AND PARTITION_NAME='${PART_NAME}';")"
        if [[ "${EXISTS}" -eq 0 ]]; then
            # Only add if NEXT_DAY is newer than the current highest dated partition
            MAX_DESC="$(mysql_exec "SELECT IFNULL(MAX(CAST(PARTITION_DESCRIPTION AS UNSIGNED)), 0) FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA='${DB_NAME}' AND TABLE_NAME='syslog_entries' AND PARTITION_DESCRIPTION REGEXP '^[0-9]+$';")"
            NEXT_DAYS="$(mysql_exec "SELECT TO_DAYS('${NEXT_DAY}');")"
            if (( NEXT_DAYS > MAX_DESC )); then
                NEW_PARTS="${NEW_PARTS}PARTITION \`${PART_NAME}\` VALUES LESS THAN (TO_DAYS('${NEXT_DAY}')), "
            fi
        fi
    done

    if [[ -n "${NEW_PARTS}" ]]; then
        SQL="ALTER TABLE \`syslog_entries\` REORGANIZE PARTITION \`pmax\` INTO (${NEW_PARTS}PARTITION \`pmax\` VALUES LESS THAN MAXVALUE);"
        if [[ "${DRY_RUN}" == "--dry-run" ]]; then
            log_msg "DRY-RUN: ${SQL}"
        else
            mysql_exec "${SQL}"
            log_msg "CREATED future partitions: ${NEW_PARTS}"
        fi
    else
        log_msg "OK: All upcoming partitions for the next ${AHEAD_DAYS} days already exist."
    fi
else
    log_msg "WARN: Partition 'pmax' not found; cannot auto-create future partitions."
fi

# 2) Drop expired daily partitions older than RETENTION_DAYS
CUTOFF_DATE="$(date -d "-${RETENTION_DAYS} day" '+%Y%m%d')"
EXPIRED_PARTS="$(mysql_exec "
    SELECT PARTITION_NAME
    FROM information_schema.PARTITIONS
    WHERE TABLE_SCHEMA='${DB_NAME}'
      AND TABLE_NAME='syslog_entries'
      AND PARTITION_NAME REGEXP '^p[0-9]{8}$'
      AND CAST(SUBSTRING(PARTITION_NAME, 2) AS UNSIGNED) < ${CUTOFF_DATE}
    ORDER BY PARTITION_NAME ASC;
")"

if [[ -n "${EXPIRED_PARTS}" ]]; then
    while IFS= read -r PNAME; do
        [[ -z "${PNAME}" ]] && continue
        SQL="ALTER TABLE \`syslog_entries\` DROP PARTITION \`${PNAME}\`;"
        if [[ "${DRY_RUN}" == "--dry-run" ]]; then
            log_msg "DRY-RUN: ${SQL}"
        else
            mysql_exec "${SQL}"
            log_msg "DROPPED expired partition: ${PNAME} (older than ${RETENTION_DAYS} days)"
        fi
    done <<< "${EXPIRED_PARTS}"
else
    log_msg "OK: No expired partitions older than ${CUTOFF_DATE} (${RETENTION_DAYS}d retention)."
fi
