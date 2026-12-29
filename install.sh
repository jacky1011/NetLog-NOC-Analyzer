#!/usr/bin/env bash
# ============================================================================
# NetLog NOC Analyzer — Idempotent One-Command Installer (Ubuntu 24.04 / 22.04)
#
# Key guarantees:
#   - Safe to re-run (idempotent): preserves existing .env, DB password, data,
#     and existing admin password on upgrades.
#   - No hardcoded permanent passwords: reads ADMIN_USER / ADMIN_PASS from .env
#     or generates a strong random bootstrap password on fresh install only,
#     with `must_change_password = 1` forcing immediate first-login rotation.
#   - Built-in self-checks: runs `php -l`, `bash -n`, `apache2ctl configtest`.
#
# Usage:
#   sudo bash install.sh
#   sudo NETLOG_SYSLOG_ALLOWED_IP=10.99.99.254 NETLOG_RETENTION_DAYS=14 bash install.sh
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Please run as root: sudo bash install.sh" >&2
    exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/var/www/netlog"
LOG_DIR="${NETLOG_SYSLOG_DIR:-/var/log/netlog}"
DB_NAME="${NETLOG_DB_NAME:-network_log_analyzer}"
DB_USER="${NETLOG_DB_USER:-netlog_user}"
SYSLOG_PORT="${NETLOG_COLLECTOR_PORT:-514}"
ALLOWED_SYSLOG_IP="${NETLOG_SYSLOG_ALLOWED_IP:-10.99.99.254}"
RETENTION_DAYS="${NETLOG_RETENTION_DAYS:-14}"
AHEAD_DAYS="${NETLOG_PARTITION_AHEAD_DAYS:-7}"
FLUSH_BATCH="${NETLOG_COLLECTOR_FLUSH_BATCH:-500}"
FLUSH_SECONDS="${NETLOG_COLLECTOR_FLUSH_SECONDS:-2}"

echo "============================================================"
echo "  NetLog NOC Analyzer — Ubuntu 24.04 Production Installer"
echo "============================================================"

echo "[1/11] Installing Apache2, PHP, MariaDB, UFW, curl, git, logrotate..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
    apache2 mariadb-server ufw curl git ca-certificates logrotate cron \
    php php-cli php-mysql php-curl php-mbstring php-xml php-opcache libapache2-mod-php

PHP_VER="$(php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;')"
echo "       Detected PHP ${PHP_VER}"

echo "[2/11] Syncing project files to ${APP_DIR} and preparing ${LOG_DIR}..."
mkdir -p "${APP_DIR}" "${LOG_DIR}/Archive"
if [[ "${SRC_DIR}" != "${APP_DIR}" ]]; then
    cp -a "${SRC_DIR}/." "${APP_DIR}/"
fi

# Normalize CRLF line endings if copied from Windows
find "${APP_DIR}" -maxdepth 3 \( -name "*.sh" -o -name "*.cron" -o -name "logrotate-*" -o -name "netlog-fw" -o -name "*.cnf" -o -name "*.ini" \) -exec sed -i 's/\r$//' {} + 2>/dev/null || true

chown -R www-data:www-data "${APP_DIR}" "${LOG_DIR}"
chmod -R 755 "${APP_DIR}"
chmod -R 775 "${LOG_DIR}"
git config --system --add safe.directory "${APP_DIR}" 2>/dev/null || true

echo "[3/11] Applying kernel UDP buffer, MariaDB tuning & PHP OPcache tuning..."
cat >/etc/sysctl.d/99-netlog-udp.conf <<'EOF'
net.core.rmem_max=26214400
net.core.rmem_default=8388608
EOF
sysctl --system >/dev/null 2>&1 || true

install -o root -g root -m 644 "${APP_DIR}/ops/99-netlog-tuning.cnf" /etc/mysql/mariadb.conf.d/99-netlog-tuning.cnf
mkdir -p /var/log/mysql
chown mysql:adm /var/log/mysql 2>/dev/null || true

if [[ -d "/etc/php/${PHP_VER}/apache2/conf.d" ]]; then
    install -o root -g root -m 644 "${APP_DIR}/ops/99-netlog-opcache.ini" "/etc/php/${PHP_VER}/apache2/conf.d/99-netlog-opcache.ini"
fi
if [[ -d "/etc/php/${PHP_VER}/cli/conf.d" ]]; then
    install -o root -g root -m 644 "${APP_DIR}/ops/99-netlog-opcache.ini" "/etc/php/${PHP_VER}/cli/conf.d/99-netlog-opcache.ini"
fi

systemctl enable --now mariadb
systemctl restart mariadb

echo "[4/11] Preparing .env (idempotent — preserves existing secrets)..."
ENV_FILE="${APP_DIR}/.env"
if [[ -f "${ENV_FILE}" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "${ENV_FILE}"
    set +a
fi

DB_PASS="${NETLOG_DB_PASS:-}"
if [[ -z "${DB_PASS}" || "${DB_PASS}" == "CHANGE_ME_STRONG_DB_PASSWORD" ]]; then
    DB_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 28)"
fi

ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_FULL_NAME="${ADMIN_FULL_NAME:-NOC Admin}"

if [[ ! -f "${ENV_FILE}" ]]; then
    cat >"${ENV_FILE}" <<EOF
NETLOG_APP_NAME="NetLog NOC Analyzer"
NETLOG_TIMEZONE="Asia/Bangkok"
NETLOG_COOKIE_SECURE="false"
NETLOG_AUTO_MIGRATE="true"

NETLOG_DB_HOST="127.0.0.1"
NETLOG_DB_PORT="3306"
NETLOG_DB_NAME="${DB_NAME}"
NETLOG_DB_USER="${DB_USER}"
NETLOG_DB_PASS="${DB_PASS}"

ADMIN_USER="${ADMIN_USER}"
ADMIN_PASS=""
ADMIN_FULL_NAME="${ADMIN_FULL_NAME}"

NETLOG_SYSLOG_DIR="${LOG_DIR}"
NETLOG_COLLECTOR_BIND="0.0.0.0"
NETLOG_COLLECTOR_PORT="${SYSLOG_PORT}"
NETLOG_COLLECTOR_FLUSH_BATCH="${FLUSH_BATCH}"
NETLOG_COLLECTOR_FLUSH_SECONDS="${FLUSH_SECONDS}"
NETLOG_COLLECTOR_WRITE_RAW="true"
NETLOG_COLLECTOR_INSERT_DB="true"

NETLOG_SYSLOG_ALLOWED_IP="${ALLOWED_SYSLOG_IP}"

NETLOG_RETENTION_DAYS="${RETENTION_DAYS}"
NETLOG_PARTITION_AHEAD_DAYS="${AHEAD_DAYS}"
NETLOG_ALERT_HISTORY_DAYS="180"
NETLOG_CLEANUP_ARCHIVE_GZ="false"

NETLOG_STORAGE_MOUNT="/var/lib/mysql"
NETLOG_STORAGE_BUFFER_PCT="25"
NETLOG_DISK_WARN_PCT="75"
NETLOG_DISK_CRIT_PCT="85"

TELEGRAM_ENABLED="false"
TELEGRAM_BOT_TOKEN=""
TELEGRAM_CHAT_ID=""

NETLOG_UPDATE_REPO_URL="${NETLOG_REPO_URL:-}"
NETLOG_UPDATE_BRANCH="${NETLOG_BRANCH:-main}"
EOF
fi

chown root:www-data "${ENV_FILE}"
chmod 640 "${ENV_FILE}"

# Load final .env values
set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

# Keep /etc/default/netlog synced for systemd/cron compatibility
cp "${ENV_FILE}" /etc/default/netlog
chown root:www-data /etc/default/netlog
chmod 640 /etc/default/netlog

echo "[5/11] Provisioning MariaDB database, dedicated user & partitioned schema..."
mysql <<EOF
CREATE DATABASE IF NOT EXISTS \`${NETLOG_DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${NETLOG_DB_USER}'@'127.0.0.1' IDENTIFIED BY '${NETLOG_DB_PASS}';
CREATE USER IF NOT EXISTS '${NETLOG_DB_USER}'@'localhost' IDENTIFIED BY '${NETLOG_DB_PASS}';
ALTER USER '${NETLOG_DB_USER}'@'127.0.0.1' IDENTIFIED BY '${NETLOG_DB_PASS}';
ALTER USER '${NETLOG_DB_USER}'@'localhost' IDENTIFIED BY '${NETLOG_DB_PASS}';
GRANT ALL PRIVILEGES ON \`${NETLOG_DB_NAME}\`.* TO '${NETLOG_DB_USER}'@'127.0.0.1';
GRANT ALL PRIVILEGES ON \`${NETLOG_DB_NAME}\`.* TO '${NETLOG_DB_USER}'@'localhost';
FLUSH PRIVILEGES;
EOF

mysql "${NETLOG_DB_NAME}" < "${APP_DIR}/database/schema.sql"

echo "[6/11] Checking / seeding initial admin account (idempotent)..."
EXISTING_USERS="$(MYSQL_PWD="${NETLOG_DB_PASS}" mysql -h "${NETLOG_DB_HOST}" -P "${NETLOG_DB_PORT}" -u "${NETLOG_DB_USER}" -N -B "${NETLOG_DB_NAME}" -e "SELECT COUNT(*) FROM users;")"
GENERATED_ADMIN_PASS=""
FRESH_ADMIN_CREATED="false"

if [[ "${EXISTING_USERS}" -eq 0 ]]; then
    if [[ -n "${ADMIN_PASS:-}" && ${#ADMIN_PASS} -ge 8 ]]; then
        GENERATED_ADMIN_PASS="${ADMIN_PASS}"
    else
        GENERATED_ADMIN_PASS="$(tr -dc 'A-Za-z0-9@#%!' </dev/urandom | head -c 16)"
    fi

    php "${APP_DIR}/cli/create_admin.php" \
        --username="${ADMIN_USER}" \
        --password="${GENERATED_ADMIN_PASS}" \
        --name="${ADMIN_FULL_NAME}" \
        --role="admin" \
        --must-change
    FRESH_ADMIN_CREATED="true"
else
    echo "       Existing user(s) found (${EXISTING_USERS}) — preserving current admin credentials."
fi

php -r '
require "'"${APP_DIR}"'/src/bootstrap.php";
$pdo = Database::getConnection();
$repo = new App\Repositories\SettingsRepository($pdo);
$data = [
    "syslog.log_directory" => "'"${NETLOG_SYSLOG_DIR}"'",
    "retention.keep_days"  => "'"${NETLOG_RETENTION_DAYS}"'",
];
$repoUrl = getenv("NETLOG_UPDATE_REPO_URL") ?: "";
$branch  = getenv("NETLOG_UPDATE_BRANCH") ?: "main";
if ($repoUrl !== "") {
    $data["update.repo_url"] = $repoUrl;
    $data["update.branch"]   = $branch;
}
$repo->saveMany($data, "installer");
'

echo "[7/11] Configuring Apache2 VirtualHost (${APP_DIR}/public)..."
a2enmod rewrite headers >/dev/null 2>&1 || true
a2dissite 000-default.conf >/dev/null 2>&1 || true

cat >/etc/apache2/sites-available/netlog.conf <<EOF
<VirtualHost *:80>
    ServerName _
    DocumentRoot ${APP_DIR}/public

    <Directory ${APP_DIR}/public>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>

    ErrorLog \${APACHE_LOG_DIR}/netlog_error.log
    CustomLog \${APACHE_LOG_DIR}/netlog_access.log combined
</VirtualHost>
EOF

a2ensite netlog.conf >/dev/null 2>&1
systemctl enable --now apache2
systemctl reload apache2

echo "[8/11] Installing whitelisted UFW helper (/usr/local/bin/netlog-fw) & ops scripts..."
install -o root -g root -m 755 "${APP_DIR}/deploy/ubuntu/netlog-fw" /usr/local/bin/netlog-fw
cat >/etc/sudoers.d/netlog-fw <<'EOF'
www-data ALL=(root) NOPASSWD: /usr/local/bin/netlog-fw *
EOF
chmod 440 /etc/sudoers.d/netlog-fw
visudo -cf /etc/sudoers.d/netlog-fw >/dev/null

install -o root -g root -m 755 "${APP_DIR}/ops/netlog-partition-maint.sh" /usr/local/bin/netlog-partition-maint.sh
install -o root -g root -m 755 "${APP_DIR}/ops/netlog-disk-alert.sh" /usr/local/bin/netlog-disk-alert.sh

/usr/local/bin/netlog-partition-maint.sh || true

echo "[9/11] Installing systemd service netlog-collector.service (UDP ${NETLOG_COLLECTOR_PORT}, batched)..."
cat >/etc/systemd/system/netlog-collector.service <<EOF
[Unit]
Description=NetLog Direct UDP Syslog Collector (Port ${NETLOG_COLLECTOR_PORT})
After=network-online.target mariadb.service
Wants=network-online.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=${APP_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=/usr/bin/php ${APP_DIR}/cli/syslog_server.php --bind=0.0.0.0 --port=${NETLOG_COLLECTOR_PORT}
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now netlog-collector.service

echo "[10/11] Installing cron jobs, logrotate rules & UFW firewall..."
install -o root -g root -m 644 "${APP_DIR}/ops/netlog-retention.cron" /etc/cron.d/netlog-retention
install -o root -g root -m 644 "${APP_DIR}/ops/netlog-partition.cron" /etc/cron.d/netlog-partition
install -o root -g root -m 644 "${APP_DIR}/ops/netlog-disk-alert.cron" /etc/cron.d/netlog-disk-alert

cat >/etc/cron.d/netlog-alerts <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
* * * * * www-data set -a && . ${ENV_FILE} && set +a && /usr/bin/php ${APP_DIR}/cli/alert_monitor.php >> ${NETLOG_SYSLOG_DIR}/alert_monitor.log 2>&1
0 8 * * * www-data set -a && . ${ENV_FILE} && set +a && /usr/bin/php ${APP_DIR}/cli/daily_digest.php >> ${NETLOG_SYSLOG_DIR}/daily_digest.log 2>&1
EOF
chmod 644 /etc/cron.d/netlog-alerts

install -o root -g root -m 644 "${APP_DIR}/ops/logrotate-netlog" /etc/logrotate.d/netlog
install -o root -g root -m 644 "${APP_DIR}/ops/logrotate-mariadb-slow" /etc/logrotate.d/mariadb-slow

ufw allow 22/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
if [[ -n "${NETLOG_SYSLOG_ALLOWED_IP}" ]]; then
    ufw allow from "${NETLOG_SYSLOG_ALLOWED_IP}" to any port "${NETLOG_COLLECTOR_PORT}" proto udp >/dev/null
else
    ufw allow "${NETLOG_COLLECTOR_PORT}/udp" >/dev/null
fi
ufw --force enable >/dev/null

echo "[11/11] Running self-checks (php -l, bash -n, apache2ctl configtest)..."
find "${APP_DIR}" -type f -name '*.php' -not -path '*/vendor/*' -print0 | xargs -0 -n1 php -l >/dev/null
bash -n "${APP_DIR}/install.sh"
bash -n "${APP_DIR}/deploy/ubuntu/netlog-fw"
bash -n "${APP_DIR}/ops/netlog-partition-maint.sh"
bash -n "${APP_DIR}/ops/netlog-disk-alert.sh"
apache2ctl configtest >/dev/null 2>&1

SERVER_IP="$(hostname -I | awk '{print $1}')"
SERVER_IP="${SERVER_IP:-<SERVER-IP>}"

echo ""
echo "============================================================"
echo "  NetLog NOC Analyzer Installed & Verified!"
echo "============================================================"
echo "  Web Dashboard   : http://${SERVER_IP}/"
echo "  Storage API     : http://${SERVER_IP}/api/storage-status.php"
echo "  Server & UFW UI : http://${SERVER_IP}/server.php"
echo "  Online Update   : http://${SERVER_IP}/update.php"
if [[ "${FRESH_ADMIN_CREATED}" == "true" ]]; then
    echo "  ----------------------------------------------------------"
    echo "  FRESH INSTALL ADMIN CREDENTIALS (SAVE NOW — NOT STORED IN GIT):"
    echo "    Username : ${ADMIN_USER}"
    echo "    Password : ${GENERATED_ADMIN_PASS}"
    echo "    Notice   : First login FORCES password rotation."
    echo "  ----------------------------------------------------------"
else
    echo "  Admin Account   : Existing user(s) preserved (unchanged)"
fi
echo "  Syslog Listen   : UDP ${NETLOG_COLLECTOR_PORT} (UFW allowed from: ${NETLOG_SYSLOG_ALLOWED_IP})"
echo "  Collector Batch : flush_batch=${NETLOG_COLLECTOR_FLUSH_BATCH}, flush_seconds=${NETLOG_COLLECTOR_FLUSH_SECONDS}"
echo "  Retention       : ${NETLOG_RETENTION_DAYS} days (daily RANGE partitions)"
echo "  Verify Parts    : mysql ${NETLOG_DB_NAME} < ${APP_DIR}/database/01_verify_partitions.sql"
echo "============================================================"
