# Network Log Analyzer & Dashboard (NetLog NOC Analyzer)

เว็บแอปพลิเคชันสำหรับวิเคราะห์และติดตาม Network Syslog จาก **SolarWinds Kiwi Syslog Server** พัฒนาด้วย **PHP 8.2+** และ **MySQL / MariaDB** ด้วยสถาปัตยกรรมแบบ Clean Architecture อย่างง่าย (ไม่พึ่งพา Framework หรือ Composer) เพื่อให้ติดตั้งและใช้งานบน **Windows Server (XAMPP / Laragon / IIS)** ได้ทันที

---

## ความสามารถหลัก

- **Streaming Log Importer (`cli/import_log.php`)**: อ่านไฟล์ `.csv` / `.txt` ของ Kiwi Syslog ทีละบรรทัดด้วย `fopen/fseek/fgets` พร้อมบันทึก `byte_offset` ล่าสุดลงตาราง `import_state` ไม่นำเข้าข้อมูลซ้ำ ประหยัด RAM และรองรับการรันแบบต่อเนื่อง
- **Regex Log Parsing & Event Classification (`src/Services/LogParser.php`)**:
  - สกัด `src_ip` (IPv4 / IPv6) จากข้อความ Syslog อัตโนมัติ
  - จัดหมวดหมู่เหตุการณ์ (`event_type`): `AUTH_FAIL`, `CONFIG_CHANGE`, `INTERFACE_DOWN`, `FIREWALL_DROP`, `GENERAL`
- **Real-time Alert Monitor (`cli/alert_monitor.php`)**: ตรวจสอบความผิดปกติตามเงื่อนไขใน `alert_rules` (เช่น Brute Force Login Fail เกิน 5 ครั้งใน 5 นาทีจาก IP เดียวกัน, การแก้ไข Config อุปกรณ์, Link Down) พร้อมระบบ Cooldown กันสแปม และส่งแจ้งเตือนสรุปเข้า **Telegram Bot API**
- **NOC Dashboard (`public/index.php`)**: กราฟสถิติด้วย Chart.js (Timeline, Severity Doughnut, Event Category Bar), KPI Cards, Top 10 Hostname / Source IP ที่เกิด Error สูงสุด และโหมด **Dark / Light Mode**
- **Log Explorer (`public/logs.php`)**: ค้นหาและกรองตามช่วงเวลา (`Start/End Datetime`), `Hostname`, `Source IP`, `Priority/Severity`, `Event Type`, และคำค้นหาใน `Message` พร้อม Pagination และ **Export CSV** (รองรับภาษาไทยใน Excel และป้องกัน CSV Formula Injection)
- **Security First**: ใช้ PDO Prepared Statements (`ATTR_EMULATE_PREPARES = false`) ทุกจุด, `htmlspecialchars()` ป้องกัน XSS, `password_hash()` / `password_verify()`, Session Hardening และ CSRF Token

---

## 1. ความต้องการของระบบ (Requirements)

- **PHP 8.2+** พร้อมเปิดใช้งาน Extensions:
  - `pdo_mysql`
  - `curl` (สำหรับส่งแจ้งเตือน Telegram)
  - `mbstring`
  - `openssl`
- **MySQL 8.0+** หรือ **MariaDB 10.6+**
- Web Server: **XAMPP (Apache)**, **Laragon**, หรือ **IIS**

---

## 2. ขั้นตอนการติดตั้ง

### 2.1 นำเข้าฐานข้อมูล
1. เปิด **phpMyAdmin** หรือ MySQL CLI แล้วนำเข้าไฟล์ `database/schema.sql`:
   ```powershell
   mysql -u root -p < C:\xampppp\htdocs\log\database\schema.sql
   ```
   สคริปต์จะสร้างฐานข้อมูล `network_log_analyzer`, ตารางทั้ง 5 ตาราง (`syslog_entries`, `import_state`, `alert_rules`, `alert_history`, `users`), Index ทั้งหมด และกฎแจ้งเตือนเริ่มต้น

### 2.2 ตั้งค่าการเชื่อมต่อฐานข้อมูลและแอปพลิเคชัน
1. แก้ไขไฟล์ `config/database.php` ให้ตรงกับ Host, Username และ Password ของ MySQL/MariaDB
2. แก้ไขไฟล์ `config/app.php`:
   - `syslog.log_directory`: ระบุโฟลเดอร์ที่ SolarWinds Kiwi Syslog Server เขียนไฟล์ Log ลงมา เช่น:
     ```php
     'log_directory' => 'C:\\Program Files (x86)\\Syslogd\\Logs',
     ```
     *(ค่าเริ่มต้นชี้ไปที่โฟลเดอร์ `samples/` เพื่อให้ทดสอบนำเข้าข้อมูลตัวอย่างได้ทันที)*
   - `telegram.enabled`: เปลี่ยนเป็น `true` และใส่ `bot_token` กับ `chat_id` ของคุณ

### 2.3 สร้างบัญชีผู้ดูแลระบบ (Admin)
เปิด PowerShell หรือ Command Prompt แล้วรัน:
```powershell
cd C:\xampppp\htdocs\log
php cli\create_admin.php
```
หรือระบุพารามิเตอร์โดยตรง:
```powershell
php cli\create_admin.php --username=admin --password="ChangeMe@2026!" --name="NOC Admin"
```

### 2.4 ทดสอบนำเข้าข้อมูลตัวอย่างและเข้าหน้า Dashboard
1. ทดสอบ Import ไฟล์ตัวอย่างใน `samples/`:
   ```powershell
   php cli\import_log.php
   ```
2. ทดสอบตัวตรวจจับ Alert แบบ Dry-Run:
   ```powershell
   php cli\alert_monitor.php --dry-run
   ```
3. เปิดเบราว์เซอร์ไปที่:
   - XAMPP: `http://localhost/log/public/login.php`
   - หรือตั้ง **DocumentRoot** (Apache VirtualHost / IIS Site Physical Path) ชี้ตรงมาที่ `C:\xampppp\htdocs\log\public` (แนะนำสูงสุดสำหรับ Production)

> **หมายเหตุสำหรับ IIS**: หากติดตั้งบน IIS แนะนำให้ตั้ง Physical Path ของ Site ชี้ไปที่โฟลเดอร์ `public` โดยตรง เพื่อให้โฟลเดอร์ `config`, `src`, `cli` และ `database` อยู่นอก Web Root อย่างสมบูรณ์

---

## 3. การตั้งค่า SolarWinds Kiwi Syslog Server ให้ส่งออกไฟล์ CSV (`yyyy-mm-dd`)

1. เปิด **Kiwi Syslog Service Manager** → เมนู **File** → **Setup**
2. ในโครงสร้างซ้ายมือไปที่ **Rules** → **Default** → **Actions** → **Log to file**
3. ตั้งค่า **Path and file name of log file** โดยใช้ตัวแปรวันที่แบบ ISO (`yyyy-mm-dd`):
   ```text
   C:\Program Files (x86)\Syslogd\Logs\SyslogCatchAll-%DateISO.csv
   ```
   *(Kiwi Syslog จะสร้างไฟล์รายวันอัตโนมัติ เช่น `SyslogCatchAll-2026-12-28.csv`)*
4. ที่ช่อง **Log file format** เลือก:
   - **`Comma delimited (CSV)`** (แนะนำ) หรือ **`Kiwi format ISO yyyy-mm-dd (Tab delimited)`** (`.txt`)
   - คอลัมน์มาตรฐานที่รองรับคือ: `Date, Time, Priority, Hostname, Message`
5. กด **Apply** และ **OK**
6. นำ Path โฟลเดอร์ (`C:\Program Files (x86)\Syslogd\Logs`) ไปกำหนดใน `config/app.php` ตรงคีย์ `syslog.log_directory`

---

## 4. การตั้งค่า Telegram Bot API

1. ทักหา `@BotFather` บน Telegram พิมพ์ `/newbot` เพื่อสร้าง Bot และรับ **Bot Token**
2. สร้างกลุ่มแจ้งเตือนทีม NOC แล้วเพิ่ม Bot เข้าไป จากนั้นส่งข้อความ 1 ครั้งในกลุ่ม
3. เปิด URL เพื่อดู `chat.id` ของกลุ่ม (มักขึ้นต้นด้วย `-100...`):
   `https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates`
4. นำ `bot_token` และ `chat_id` ไปใส่ใน `config/app.php` และตั้ง `'enabled' => true`
5. ทดสอบส่งข้อความแจ้งเตือนจาก CLI:
   ```powershell
   php cli\alert_monitor.php --test-telegram
   ```

> **กรณีติด SSL Certificate Error บน Windows (`cURL error 60`)**: ดาวน์โหลด `cacert.pem` จาก [curl.se/ca/cacert.pem](https://curl.se/ca/cacert.pem) มาวางในโฟลเดอร์ PHP แล้วตั้งค่า `curl.cainfo = "C:\xampp\php\extras\ssl\cacert.pem"` ในไฟล์ `php.ini`

---

## 5. การตั้งค่า Windows Task Scheduler

ตั้งค่า 2 งาน (Tasks) ให้รันสคริปต์ในโฟลเดอร์ `/cli` อัตโนมัติทุก 1 นาที *(เปลี่ยน Path ของ `php.exe` ให้ตรงกับเครื่องของคุณ เช่น `C:\xampppp\php\php.exe` หรือ `C:\laragon\bin\php\php-8.2.x\php.exe`)*

### วิธีที่ 1: สร้างผ่าน PowerShell (Run as Administrator)

**Task 1: นำเข้าไฟล์ Log ทุก 1 นาที (`import_log.php`)**
```powershell
schtasks /Create /TN "NetLog_Import_Syslog" /SC MINUTE /MO 1 /RU SYSTEM /RL HIGHEST /TR "\"C:\xampppp\php\php.exe\" -f \"C:\xampppp\htdocs\log\cli\import_log.php\"" /F
```

**Task 2: ตรวจสอบความผิดปกติและแจ้งเตือน Telegram ทุก 1 นาที (`alert_monitor.php`)**
```powershell
schtasks /Create /TN "NetLog_Alert_Monitor" /SC MINUTE /MO 1 /RU SYSTEM /RL HIGHEST /TR "\"C:\xampppp\php\php.exe\" -f \"C:\xampppp\htdocs\log\cli\alert_monitor.php\"" /F
```

**Task 3: ลบ Log ที่เก่าเกิน 90 วันอัตโนมัติ ทุกวันเวลา 02:00 น. (`cleanup_logs.php`)**
```powershell
schtasks /Create /TN "NetLog_Cleanup_90Days" /SC DAILY /ST 02:00 /RU SYSTEM /RL HIGHEST /TR "\"C:\xampppp\php\php.exe\" -f \"C:\xampppp\htdocs\log\cli\cleanup_logs.php\"" /F
```

**Task 4 (เสริม): ส่งสรุปสถิติประจำวันเข้า Telegram ทุกเช้าเวลา 08:00 น. (`daily_digest.php`)**
```powershell
schtasks /Create /TN "NetLog_Daily_Digest" /SC DAILY /ST 08:00 /RU SYSTEM /RL HIGHEST /TR "\"C:\xampppp\php\php.exe\" -f \"C:\xampppp\htdocs\log\cli\daily_digest.php\"" /F
```

### วิธีที่ 2: ตั้งค่าผ่านหน้าต่าง Task Scheduler (GUI)
1. เปิด **Task Scheduler** → คลิก **Create Task...**
2. แท็บ **General**:
   - Name: `NetLog_Import_Syslog` (และสร้างอีกงานชื่อ `NetLog_Alert_Monitor`)
   - เลือก **Run whether user is logged on or not** และติ๊ก **Run with highest privileges**
3. แท็บ **Triggers** → **New...**:
   - Begin the task: **On a schedule** → **Daily**
   - ติ๊ก **Repeat task every:** `1 minute` → **for a duration of:** `Indefinitely`
4. แท็บ **Actions** → **New...**:
   - Action: **Start a program**
   - Program/script: `C:\xampppp\php\php.exe`
   - Add arguments: `-f "C:\xampppp\htdocs\log\cli\import_log.php"` *(หรือ `alert_monitor.php`)*
   - Start in: `C:\xampppp\htdocs\log`
5. แท็บ **Settings**:
   - ติ๊ก **If the task is already running, then the following rule applies:** เลือก **`Do not start a new instance`** *(นอกจากนี้สคริปต์ยังมี `flock` ป้องกันการรันซ้อนในตัวแล้ว)*

---

## 6. การติดตั้งบน Ubuntu Server 22.04 / 24.04 (สไตล์ aaPanel + 1-Click Online Update)

หากต้องการนำระบบนี้ไปติดตั้งบน **Ubuntu Server โดยเฉพาะ** เพื่อรับ Syslog โดยตรงจากอุปกรณ์ (FortiGate / Switch / Router / Server) บนพอร์ต **UDP 514**, จัดการ Firewall (`UFW`) และ **คลิกอัปเดตออนไลน์** จากหน้าเว็บได้ทันที:

### วิธี A: ติดตั้งแบบ 1 บรรทัดเหมือน aaPanel (แนะนำ — หลังนำโค้ดขึ้น GitHub แล้ว)
1. สร้าง Repository บน GitHub (เช่น `https://github.com/YOUR_USER/netlog-noc-analyzer`) แล้ว Push โค้ดโปรเจกต์นี้ขึ้นไป
2. บนเครื่อง Ubuntu Server รันคำสั่งบรรทัดเดียว:
   ```bash
   curl -fsSL "https://raw.githubusercontent.com/YOUR_USER/netlog-noc-analyzer/main/deploy/ubuntu/online-install.sh" -o install_netlog.sh \
     && sudo NETLOG_REPO_URL="https://github.com/YOUR_USER/netlog-noc-analyzer.git" bash install_netlog.sh
   ```
3. เมื่อติดตั้งเสร็จ เปิดหน้าเว็บผ่าน **`http://<IP-เครื่อง-Ubuntu>/`** ล็อกอินด้วย `admin` / `Admin@1234` และสามารถกด **อัปเดตระบบ (Online Update)** จากมุมขวาบน → `อัปเดตระบบ` (`http://<IP>/update.php`) ได้ทันทีในคลิกเดียว

### วิธี B: ติดตั้งแบบออฟไลน์ (คัดลอกโฟลเดอร์ไปวางบนเครื่อง Ubuntu)
1. คัดลอกโฟลเดอร์โปรเจกต์ทั้งหมดไปวางบนเครื่อง Ubuntu Server (เช่น `/tmp/netlog`)
2. รันคำสั่งติดตั้งอัตโนมัติเพียงคำสั่งเดียว:
   ```bash
   cd /tmp/netlog
   sed -i 's/\r$//' deploy/ubuntu/install.sh deploy/ubuntu/netlog-fw
   sudo bash deploy/ubuntu/install.sh
   ```
3. สคริปต์จะดำเนินการให้ครบทุกขั้นตอนโดยอัตโนมัติ:
   - ติดตั้ง `Apache2`, `PHP 8.2+`, `MariaDB`, `UFW` และปรับ Kernel UDP Buffer (`25 MB`)
   - สร้างฐานข้อมูล `network_log_analyzer` + บัญชี MySQL เฉพาะ (`netlog_user`) พร้อมสร้างตารางและบัญชี **`admin` / `Admin@1234`** อัตโนมัติ
   - ตั้ง Apache VirtualHost ชี้ไปที่ `/var/www/netlog/public` เพื่อให้เปิดเข้าผ่าน **`http://<IP-เครื่อง-Ubuntu>/`** ได้ทันที
   - ติดตั้งและเปิด `netlog-collector.service` (`systemd`) รับ Syslog ตรงบน **UDP 514** + เขียน Raw Log รายวันลง `/var/log/netlog/` + บีบอัด `.txt.gz` อัตโนมัติเมื่อขึ้นวันใหม่
   - เปิดพอร์ต **UFW** (`22/tcp`, `80/tcp`, `443/tcp`, `514/udp`) และติดตั้ง `/usr/local/bin/netlog-fw` เพื่อให้แอดมินเปิด/ปิดพอร์ตหรือจำกัดเฉพาะ IP อุปกรณ์ได้จากเมนู **Server & Firewall** (`http://<IP>/server.php`)
   - ตั้ง Cron อัตโนมัติ (`alert_monitor.php` ทุก 1 นาที, `cleanup_logs.php` ลบเกิน 90 วันทุกวันตี 2, `daily_digest.php` 8 โมงเช้า)
4. หลังติดตั้งเสร็จ เปิดเบราว์เซอร์ไปที่ **`http://<IP-เครื่อง-Ubuntu>/`** แล้วล็อกอินด้วย `admin` / `Admin@1234` (แนะนำเปลี่ยนรหัสผ่านทันทีที่มุมขวาบน → **เปลี่ยนรหัสผ่าน**)

---

## 7. แนวทางดูแลและปรับแต่งสำหรับ Production

- **HTTPS**: เปิดใช้งาน HTTPS บน Apache/IIS แล้วเปลี่ยน `'cookie_secure' => true` ใน `config/app.php`
- **การจัดการขนาดฐานข้อมูล (Log Retention)**: หากมีปริมาณ Syslog สูงมาก แนะนำให้สร้าง Event หรือสคริปต์ลบข้อมูลเก่ากว่า 90 วัน เช่น:
  ```sql
  DELETE FROM syslog_entries WHERE log_timestamp < NOW() - INTERVAL 90 DAY LIMIT 50000;
  ```
- **ตรวจสอบสิทธิ์โฟลเดอร์**: ตรวจสอบให้ User ที่รัน Task Scheduler (`SYSTEM` หรือ Service Account) มีสิทธิ์ Read ในโฟลเดอร์ไฟล์ Log ของ Kiwi Syslog Server
#   N e t L o g - N O C - A n a l y z e r 
 
 