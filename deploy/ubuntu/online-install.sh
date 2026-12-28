#!/usr/bin/env bash
# ============================================================================
# NetLog NOC Analyzer — aaPanel-Style 1-Line Online Installer for Ubuntu Server
#
# ตัวอย่างการติดตั้งบน Ubuntu Server 22.04 / 24.04 ในคำสั่งเดียว:
#   curl -fsSL "https://raw.githubusercontent.com/<USER>/<REPO>/main/deploy/ubuntu/online-install.sh" -o install_netlog.sh \
#     && sudo NETLOG_REPO_URL="https://github.com/<USER>/<REPO>.git" bash install_netlog.sh
# ============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "กรุณารันด้วยสิทธิ์ root: sudo bash install_netlog.sh" >&2
    exit 1
fi

REPO_URL="${NETLOG_REPO_URL:-}"
BRANCH="${NETLOG_BRANCH:-main}"
APP_DIR="/var/www/netlog"

cat <<'BANNER'
========================================================================
   _   _      _   _                _   _  ___   ____
  | \ | | ___| |_| |    ___   __ _| \ | |/ _ \ / ___|
  |  \| |/ _ \ __| |   / _ \ / _` |  \| | | | | |
  | |\  |  __/ |_| |__| (_) | (_| | |\  | |_| | |___
  |_| \_|\___|\__|_____\___/ \__, |_| \_|\___/ \____|
                             |___/
       Dedicated Network Log Server Installer (RERU by Jacky jack)
========================================================================
BANNER

if [[ -z "${REPO_URL}" ]]; then
    read -r -p "กรุณาระบุ Git Repository URL (https://github.com/USER/REPO.git): " REPO_URL
fi

if [[ ! "${REPO_URL}" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/[a-zA-Z0-9._/-]+(\.git)?$ ]]; then
    echo "ERROR: รูปแบบ Git Repository URL ไม่ถูกต้อง (ต้องขึ้นต้นด้วย https://)" >&2
    exit 1
fi

echo "[*] กำลังเตรียมเครื่องมือ git และ curl..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git curl ca-certificates

if [[ -d "${APP_DIR}/.git" ]]; then
    echo "[*] พบการติดตั้งเดิมที่ ${APP_DIR} — กำลังดึงโค้ดล่าสุดจาก ${BRANCH}..."
    git config --system --add safe.directory "${APP_DIR}" || true
    git -C "${APP_DIR}" remote set-url origin "${REPO_URL}"
    git -C "${APP_DIR}" fetch --prune origin "${BRANCH}"
    git -C "${APP_DIR}" reset --hard "origin/${BRANCH}"
else
    echo "[*] กำลังดาวน์โหลดโปรเจกต์จาก ${REPO_URL} (branch: ${BRANCH})..."
    rm -rf "${APP_DIR}"
    git clone --branch "${BRANCH}" --single-branch "${REPO_URL}" "${APP_DIR}"
    git config --system --add safe.directory "${APP_DIR}" || true
fi

sed -i 's/\r$//' "${APP_DIR}/deploy/ubuntu/install.sh" "${APP_DIR}/deploy/ubuntu/netlog-fw" 2>/dev/null || true

export NETLOG_REPO_URL="${REPO_URL}"
export NETLOG_BRANCH="${BRANCH}"

bash "${APP_DIR}/deploy/ubuntu/install.sh"
