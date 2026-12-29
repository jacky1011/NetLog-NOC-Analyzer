# Network Log Analyzer & Dashboard (NetLog NOC Analyzer)

เว็บแอปพลิเคชันสำหรับวิเคราะห์และติดตาม Network Syslog จาก **SolarWinds Kiwi Syslog Server** และอุปกรณ์เครือข่าย พัฒนาด้วย **Core PHP 8.2+ / 8.3** และ **MySQL / MariaDB** แบบ Clean Architecture (ไม่พึ่งพา Framework หรือ Composer) รองรับทั้งการติดตั้งบน **Ubuntu 24.04 (Production)** และ **Windows Server (XAMPP / Laragon / IIS)**

---

## ความสามารถหลัก

- **Streaming Log Importer (`cli/import_log.php`):** อ่านไฟล์ `.csv` / `.txt` ของ Kiwi Syslog ทีละบรรทัดด้วย `fopen/fseek/fgets` พร้อมบันทึก `byte_offset` ล่าสุดลงตาราง `import_state` ไม่นำเข้าข้อมูลซ้ำ ประหยัด RAM และรองรับการรันแบบต่อเนื่อง
- **Regex Log Parsing & Event Classification (`src/Services/LogParser.php`):** สกัด `src_ip` (IPv4 / IPv6) จากข้อความ Syslog อัตโนมัติ และจัดหมวดหมู่เหตุการณ์ (`event_type`): `AUTH_FAIL`, `CONFIG_CHANGE`, `INTERFACE_DOWN`, `FIREWALL_DROP`, `GENERAL`
- **Real-time Alert Monitor (`cli/alert_monitor.php`):** ตรวจสอบความผิดปกติตามเงื่อนไขใน `alert_rules` (เช่น Brute Force Login Fail เกิน 5 ครั้งใน 5 นาทีจาก IP เดียวกัน, การแก้ไข Config อุปกรณ์, Link Down) พร้อมระบบ Cooldown กันสแปม และส่งแจ้งเตือนเข้า **Telegram Bot API**
- **NOC Dashboard (`public/index.php`):** กราฟสถิติด้วย Chart.js (Timeline, Severity Doughnut, Event Category Bar), KPI Cards, Top 10 Hostname / Source IP ที่เกิด Error สูงสุด และโหมด **Dark / Light Mode**
- **Log Explorer (`public/logs.php`):** ค้นหาและกรองตามช่วงเวลา (`Start/End Datetime`), `Hostname`, `Source IP`, `Priority/Severity`, `Event Type`, และคำค้นหาใน `Message` พร้อม Pagination และ **Export CSV** (รองรับภาษาไทยใน Excel และป้องกัน CSV Formula Injection)
- **Storage Forecast & Disk Alert (`public/api/storage-status.php`, `ops/`):** ตรวจสอบพื้นที่ดิสก์คงเหลือเทียบกับพื้นที่ที่ต้องเผื่อตาม Retention ของตาราง `syslog_entries` แบบ Daily Range Partition
- **Security First:** ใช้ PDO Prepared Statements (`ATTR_EMULATE_PREPARES = false`) ทุกจุด, `htmlspecialchars()` ป้องกัน XSS, `password_hash()` / `password_verify()`, Session Hardening และ CSRF Token

---

## 1. ความต้องการของระบบ (Requirements)

- **PHP 8.2+** พร้อมเปิดใช้งาน Extensions: `pdo_mysql`, `curl` (สำหรับแจ้งเตือน Telegram), `mbstring`, `openssl`
- **MySQL 8.0+** หรือ **MariaDB 10.6+**
- **Web Server:** Apache2 (Ubuntu 24.04), XAMPP (Apache), Laragon, หรือ IIS

---

## 2. ขั้นตอนการติดตั้ง

### 2.1 นำเข้าฐานข้อมูล
1. เปิด **phpMyAdmin** หรือ MySQL CLI แล้วนำเข้าไฟล์ `database/schema.sql`:
   ```powershell
   mysql -u root -p < C:\xamppp\htdocs\log\database\schema.sql
   ```
   สคริปต์จะสร้างฐานข้อมูล `network_log_analyzer`, ตารางหลัก (`syslog_entries`, `import_state`, `alert_rules`, `alert_history`, `users`), Index และกฎแจ้งเตือนเริ่มต้น

### 2.2 ตั้งค่าการเชื่อมต่อฐานข้อมูลและแอปพลิเคชัน
1. แก้ไขไฟล์ `config/database.php` ให้ตรงกับ Host, Username และ Password ของ MySQL/MariaDB
2. แก้ไขไฟล์ `config/app.php`:
   - `syslog.log_directory`: ระบุโฟลเดอร์ที่เก็บไฟล์ Log เช่น:
     ```php
     'log_directory' => 'C:\\Program Files (x86)\\Syslogd\\Logs',
     ```
     *(ค่าเริ่มต้นชี้ไปที่โฟลเดอร์ `samples/` เพื่อให้ทดสอบนำเข้าข้อมูลตัวอย่างได้ทันที)*
   - `telegram.enabled`: เปลี่ยนเป็น `true` และใส่ `bot_token` กับ `chat_id` ของคุณ

### 2.3 สร้างบัญชีผู้ดูแลระบบ (Admin)
เปิด PowerShell หรือ Command Prompt แล้วรัน:
```powershell
cd C:\xamppp\htdocs\log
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
   - **XAMPP:** `http://localhost/log/public/login.php`
   - หรือตั้ง **DocumentRoot** ชี้ตรงมาที่ `C:\xamppp\htdocs\log\public` *(แนะนำสูงสุดสำหรับ Production)*

> **หมายเหตุสำหรับ IIS:** หากติดตั้งบน IIS แนะนำให้ตั้งค่า Site Physical Path ชี้มาที่โฟลเดอร์ `public` และตรวจสอบ URL Rewrite / `web.config` ให้เรียบร้อย
