#!/usr/bin/env bash
# ============================================================================
# NetLog Disk-Space Monitor & Telegram Alert Script
# Checks filesystem usage on NETLOG_STORAGE_MOUNT (default /var/lib/mysql)
# and sends warning/critical alerts to Telegram with cooldown deduplication.
#
# Installed to: /usr/local/bin/netlog-disk-alert.sh
# Cron:         /etc/cron.d/netlog-disk-alert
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

MOUNT_PATH="${NETLOG_STORAGE_MOUNT:-/var/lib/mysql}"
if [[ ! -d "${MOUNT_PATH}" ]]; then
    MOUNT_PATH="/"
fi

WARN_PCT="${NETLOG_DISK_WARN_PCT:-75}"
CRIT_PCT="${NETLOG_DISK_CRIT_PCT:-85}"
COOLDOWN_SEC="${NETLOG_DISK_ALERT_COOLDOWN:-3600}"
STATE_FILE="/tmp/netlog_disk_alert.state"
HOST_NAME="$(hostname -f 2>/dev/null || hostname)"

DF_LINE="$(df -PBG "${MOUNT_PATH}" | awk 'NR==2 {print $2, $3, $4, $5}')"
TOTAL_GB="$(echo "${DF_LINE}" | awk '{print $1}')"
USED_GB="$(echo "${DF_LINE}" | awk '{print $2}')"
FREE_GB="$(echo "${DF_LINE}" | awk '{print $3}')"
USED_PCT="$(echo "${DF_LINE}" | awk '{print $4}' | tr -d '%')"

LEVEL="ok"
if (( USED_PCT >= CRIT_PCT )); then
    LEVEL="critical"
elif (( USED_PCT >= WARN_PCT )); then
    LEVEL="warning"
fi

echo "[$(date '+%F %T')] Disk ${MOUNT_PATH}: used=${USED_GB}/${TOTAL_GB} (${USED_PCT}%) free=${FREE_GB} level=${LEVEL}"

if [[ "${LEVEL}" == "ok" ]]; then
    rm -f "${STATE_FILE}"
    exit 0
fi

# Cooldown check to prevent spam
NOW_TS="$(date +%s)"
if [[ -f "${STATE_FILE}" ]]; then
    LAST_LEVEL="$(awk '{print $1}' "${STATE_FILE}" 2>/dev/null || echo "")"
    LAST_TS="$(awk '{print $2}' "${STATE_FILE}" 2>/dev/null || echo "0")"
    if [[ "${LAST_LEVEL}" == "${LEVEL}" ]] && (( (NOW_TS - LAST_TS) < COOLDOWN_SEC )); then
        echo "[$(date '+%F %T')] SKIP: Alert suppressed by cooldown (${COOLDOWN_SEC}s)."
        exit 0
    fi
fi

echo "${LEVEL} ${NOW_TS}" > "${STATE_FILE}"

# Send to local syslog
logger -t netlog-disk-alert -p "daemon.$( [[ "${LEVEL}" == "critical" ]] && echo crit || echo warning )" \
    "NetLog disk ${LEVEL} on ${HOST_NAME} (${MOUNT_PATH}): ${USED_PCT}% used, ${FREE_GB} free"

# Optional Telegram alert (if enabled & configured in .env)
if [[ "${TELEGRAM_ENABLED:-false}" == "true" && -n "${TELEGRAM_BOT_TOKEN:-}" && -n "${TELEGRAM_CHAT_ID:-}" ]]; then
    ICON="⚠️"
    [[ "${LEVEL}" == "critical" ]] && ICON="🚨"

    MSG="${ICON} <b>[NetLog Disk ${LEVEL^^}]</b>
• <b>Host:</b> <code>${HOST_NAME}</code>
• <b>Mount:</b> <code>${MOUNT_PATH}</code>
• <b>Usage:</b> <b>${USED_PCT}%</b> (${USED_GB} / ${TOTAL_GB})
• <b>Free:</b> <b>${FREE_GB}</b>
• <b>Threshold:</b> Warn ${WARN_PCT}% / Crit ${CRIT_PCT}%
• <b>Time:</b> $(date '+%Y-%m-%d %H:%M:%S')"

    curl -fsS --max-time 10 \
        -X POST "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage" \
        -d "chat_id=${TELEGRAM_CHAT_ID}" \
        -d "parse_mode=HTML" \
        --data-urlencode "text=${MSG}" >/dev/null || \
        echo "[$(date '+%F %T')] WARN: Failed to deliver Telegram disk alert."
fi
