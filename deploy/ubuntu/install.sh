#!/usr/bin/env bash
# ============================================================================
# NetLog NOC Analyzer — Ubuntu Server 22.04 / 24.04 One-Click Installer
# ติดตั้ง Apache2, PHP 8.2+, MariaDB, Direct UDP 514 Syslog Collector,
# UFW Firewall, Whitelisted Admin Firewall UI, Cron 90-day Retention
# และเปิดหน้าเว็บพร้อมล็อกอิน admin ผ่าน IP Address ของเครื่องได้ทันที
#
# วิธีใช้งาน (บน Ubuntu Server):
#   sudo bash deploy/ubuntu/install.sh
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "กรุณารันด้วยสิทธิ์ root: sudo bash deploy/ubuntu/install.sh" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
APP_DIR="/var/www/netlog"
LOG_DIR="/var/log/netlog"
DB_NAME="network_log_analyzer"
DB_USER="netlog_user"
ADMIN_USER="admin"
ADMIN_PASS="Admin@1234"
SYSLOG_PORT="514"

echo "============================================================"
echo "  NetLog NOC Analyzer — Ubuntu Dedicated Log Server Setup"
echo "============================================================"

echo "[1/9] อัปเดตแพ็กเกจและติดตั้ง Apache2, PHP, MariaDB, UFW..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
    apache2 mariadb-server ufw curl git ca-certificates \
    php php-cli php-mysql php-curl php-mbstring php-xml libapache2-mod-php

echo "[2/9] คัดลอกไฟล์โปรเจกต์ไปที่ ${APP_DIR} และสร้างโฟลเดอร์เก็บ Log ${LOG_DIR}..."
mkdir -p "${APP_DIR}" "${LOG_DIR}/Archive"
if [[ "${SRC_DIR}" != "${APP_DIR}" ]]; then
    cp -a "${SRC_DIR}/." "${APP_DIR}/"
fi
# แก้ CRLF (กรณีคัดลอกไฟล์มาจาก Windows) สำหรับสคริปต์ Linux
sed -i 's/\r$//' "${APP_DIR}/deploy/ubuntu/netlog-fw" "${APP_DIR}/deploy/ubuntu/install.sh" 2>/dev/null || true

chown -R www-data:www-data "${APP_DIR}" "${LOG_DIR}"
chmod -R 755 "${APP_DIR}"
chmod -R 775 "${LOG_DIR}"
git config --system --add safe.directory "${APP_DIR}" 2>/dev/null || true

echo "[3/9] ปรับแต่ง Linux Kernel UDP Buffer (รองรับทราฟฟิก Syslog สูงไม่ให้ Packet หาย)..."
cat >/etc/sysctl.d/99-netlog-udp.conf <<'EOF'
net.core.rmem_max=26214400
net.core.rmem_default=8388608
EOF
sysctl --system >/dev/null 2>&1 || true

echo "[4/9] ตั้งค่า MariaDB และสร้างผู้ใช้เฉพาะ ${DB_USER}..."
systemctl enable --now mariadb

if [[ -f /etc/default/netlog ]] && grep -q '^NETLOG_DB_PASS=' /etc/default/netlog; then
    DB_PASS="$(grep '^NETLOG_DB_PASS=' /etc/default/netlog | cut -d'=' -f2-)"
else
    DB_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)"
fi

mysql <<EOF
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'127.0.0.1';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
EOF

# เก็บตัวแปรฐานข้อมูลไว้ที่ /etc/default/netlog สำหรับ systemd, cron และ CLI
cat >/etc/default/netlog <<EOF
NETLOG_DB_HOST=127.0.0.1
NETLOG_DB_PORT=3306
NETLOG_DB_NAME=${DB_NAME}
NETLOG_DB_USER=${DB_USER}
NETLOG_DB_PASS=${DB_PASS}
EOF
chown root:www-data /etc/default/netlog
chmod 640 /etc/default/netlog

echo "[5/9] ตั้งค่า Apache VirtualHost ให้เข้าผ่าน IP เครื่อง Server ได้ทันที..."
a2enmod rewrite headers >/dev/null 2>&1 || true
a2dissite 000-default.conf >/dev/null 2>&1 || true

cat >/etc/apache2/sites-available/netlog.conf <<EOF
<VirtualHost *:80>
    ServerName _
    DocumentRoot ${APP_DIR}/public

    SetEnv NETLOG_DB_HOST 127.0.0.1
    SetEnv NETLOG_DB_PORT 3306
    SetEnv NETLOG_DB_NAME ${DB_NAME}
    SetEnv NETLOG_DB_USER ${DB_USER}
    SetEnv NETLOG_DB_PASS ${DB_PASS}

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

echo "[6/9] สร้างตารางฐานข้อมูล, ตั้งค่า log_directory=${LOG_DIR} และสร้างบัญชี admin เริ่มต้น..."
set -a
# shellcheck disable=SC1091
source /etc/default/netlog
set +a

php "${APP_DIR}/cli/create_admin.php" --username="${ADMIN_USER}" --password="${ADMIN_PASS}" --name="NOC Administrator" --role="admin"

# บันทึก log_directory และ Git Repo (สำหรับ 1-Click Online Update) ลงตาราง app_settings อัตโนมัติ
php -r '
require "'"${APP_DIR}"'/src/bootstrap.php";
$pdo = Database::getConnection();
$repo = new App\Repositories\SettingsRepository($pdo);
$data = [
    "syslog.log_directory" => "'"${LOG_DIR}"'",
    "retention.keep_days"  => "90",
];
$repoUrl = getenv("NETLOG_REPO_URL") ?: "";
$branch  = getenv("NETLOG_BRANCH") ?: "main";
if ($repoUrl !== "") {
    $data["update.repo_url"] = $repoUrl;
    $data["update.branch"]   = $branch;
}
$repo->saveMany($data, "installer");
'

echo "[7/9] ติดตั้งตัวช่วยจัดการ UFW Firewall (/usr/local/bin/netlog-fw) แบบจำกัดสิทธิ์ปลอดภัย..."
install -o root -g root -m 755 "${APP_DIR}/deploy/ubuntu/netlog-fw" /usr/local/bin/netlog-fw

cat >/etc/sudoers.d/netlog-fw <<'EOF'
www-data ALL=(root) NOPASSWD: /usr/local/bin/netlog-fw *
EOF
chmod 440 /etc/sudoers.d/netlog-fw
visudo -cf /etc/sudoers.d/netlog-fw >/dev/null

echo "[8/9] ติดตั้ง systemd Service สำหรับรับ Syslog ตรงบน UDP ${SYSLOG_PORT}..."
cat >/etc/systemd/system/netlog-collector.service <<EOF
[Unit]
Description=NetLog Direct UDP Syslog Collector (Port ${SYSLOG_PORT})
After=network-online.target mariadb.service
Wants=network-online.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=${APP_DIR}
EnvironmentFile=/etc/default/netlog
ExecStart=/usr/bin/php ${APP_DIR}/cli/syslog_server.php --bind=0.0.0.0 --port=${SYSLOG_PORT}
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

echo "[9/9] เปิดพอร์ต UFW Firewall (22/tcp, 80/tcp, 443/tcp, ${SYSLOG_PORT}/udp) และตั้ง Cron Jobs..."
ufw allow 22/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw allow "${SYSLOG_PORT}/udp" >/dev/null
ufw --force enable >/dev/null

cat >/etc/cron.d/netlog <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

# ตรวจจับ Alert และส่ง Telegram ทุก 1 นาที
* * * * * www-data set -a && . /etc/default/netlog && set +a && /usr/bin/php ${APP_DIR}/cli/alert_monitor.php >> /var/log/netlog/alert_monitor.log 2>&1

# ลบข้อมูลที่เก่าเกิน 90 วันอัตโนมัติ ทุกวันเวลา 02:00 น.
0 2 * * * www-data set -a && . /etc/default/netlog && set +a && /usr/bin/php ${APP_DIR}/cli/cleanup_logs.php >> /var/log/netlog/cleanup.log 2>&1

# ส่งสรุปประจำวันเข้า Telegram ทุกวันเวลา 08:00 น.
0 8 * * * www-data set -a && . /etc/default/netlog && set +a && /usr/bin/php ${APP_DIR}/cli/daily_digest.php >> /var/log/netlog/daily_digest.log 2>&1
EOF
chmod 644 /etc/cron.d/netlog

SERVER_IP="$(hostname -I | awk '{print $1}')"
SERVER_IP="${SERVER_IP:-<SERVER-IP>}"

echo ""
echo "============================================================"
echo "  ติดตั้ง NetLog NOC Analyzer บน Ubuntu Server สำเร็จแล้ว!"
echo "============================================================"
echo "  Web Dashboard : http://${SERVER_IP}/"
echo "  Username      : ${ADMIN_USER}"
echo "  Password      : ${ADMIN_PASS}   (แนะนำเปลี่ยนรหัสผ่านทันทีหลังเข้าสู่ระบบ)"
echo "  Syslog Listen : UDP ${SYSLOG_PORT} (netlog-collector.service = active)"
echo "  Raw Log Dir   : ${LOG_DIR}"
echo "  Retention     : 90 days (Auto-cleanup daily at 02:00)"
echo "  Firewall UI   : http://${SERVER_IP}/server.php"
echo "  Online Update : http://${SERVER_IP}/update.php"
echo "============================================================"
