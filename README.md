# Network Log Analyzer & Dashboard (NetLog NOC Analyzer)

เว็บแอปพลิเคชันสำหรับวิเคราะห์และติดตาม Network Syslog จาก **SolarWinds Kiwi Syslog Server** และอุปกรณ์เครือข่าย พัฒนาด้วย **Core PHP 8.2+ / 8.3** และ **MySQL / MariaDB** แบบ Clean Architecture (ไม่พึ่งพา Framework หรือ Composer) รองรับทั้งการติดตั้งบน **Ubuntu Server 22.04 / 24.04 (Production)** และ **Windows Server (XAMPP / Laragon / IIS)**

| โหมดการใช้งาน | เป้าหมายหลัก | จุดเด่น |
| :--- | :--- | :--- |
| **Ubuntu Server** | รับ Syslog ตรงผ่าน UDP 514 + NOC Web | `install.sh`, `systemd` collector, UFW, Daily Range Partition, Storage Forecast API |
| **Windows Server** | อ่านไฟล์ Log จาก Kiwi Syslog | Streaming importer (`fopen/fseek/fgets`), Task Scheduler, CSV Export |

---

## ความสามารถหลัก

- **Streaming Log Importer (`cli/import_log.php`)**: อ่านไฟล์ `.csv` / `.txt` ของ Kiwi Syslog ทีละบรรทัดด้วย `fopen/fseek/fgets` พร้อมบันทึก `byte_offset` ล่าสุดลงตาราง `import_state` ไม่นำเข้าข้อมูลซ้ำ ประหยัด RAM และรองรับการรันต่อเนื่อง
- **Regex Log Parsing & Event Classification (`src/Services/LogParser.php`)**:
  - สกัด `src_ip` (IPv4 / IPv6) จากข้อความ Syslog อัตโนมัติ
  - จัดหมวดหมู่เหตุการณ์ (`event_type`): `AUTH_FAIL`, `CONFIG_CHANGE`, `INTERFACE_DOWN`, `FIREWALL_DROP`, `GENERAL`
- **Real-time Alert Monitor (`cli/alert_monitor.php`)**: ตรวจสอบความผิดปกติตามเงื่อนไขใน `alert_rules` (เช่น Brute Force Login Fail เกิน 5 ครั้งใน 5 นาทีจาก IP เดียวกัน, การแก้ไข Config อุปกรณ์, Link Down) พร้อม Cooldown กันสแปม และส่งแจ้งเตือนเข้า **Telegram Bot API**
- **NOC Dashboard (`public/index.php`)**: กราฟสถิติด้วย Chart.js (Timeline, Severity Doughnut, Event Category Bar), KPI Cards, Top 10 Hostname / Source IP ที่เกิด Error สูงสุด และโหมด **Dark / Light Mode**
- **Log Explorer (`public/logs.php`)**: ค้นหาและกรองตามช่วงเวลา (`Start/End Datetime`), `Hostname`, `Source IP`, `Priority/Severity`, `Event Type` และคำค้นหาใน `Message` พร้อม Pagination และ **Export CSV** (รองรับภาษาไทยใน Excel และป้องกัน CSV Formula Injection)
- **Storage Forecast & Partition Ops (`public/api/storage-status.php`, `ops/`)**: ตรวจพื้นที่ดิสก์เทียบกับพื้นที่ที่ต้องเผื่อตาม Retention ของ `syslog_entries` แบบ Daily Range Partition พร้อมสคริปต์แจ้งเตือนดิสก์และ `logrotate`
- **Security First**: ใช้ PDO Prepared Statements (`ATTR_EMULATE_PREPARES = false`) ทุกจุด, `htmlspecialchars()`, `password_hash()` / `password_verify()`, Session Hardening และ CSRF Token

---

## 1. ความต้องการของระบบ (Requirements)

- **PHP 8.2+ / 8.3** พร้อม Extensions: `pdo_mysql`, `curl`, `mbstring`, `openssl`
- **Database**: MySQL 8.0+ หรือ MariaDB 10.6+
- **Web Server**: Apache2 (Ubuntu), XAMPP (Apache), Laragon หรือ IIS

---

## 2. ขั้นตอนการติดตั้ง (Windows: XAMPP / Laragon / IIS)

### 2.1 นำเข้าฐานข้อมูล
เปิด **phpMyAdmin** หรือ MySQL CLI แล้วนำเข้า `database/schema.sql`:

```powershell
mysql -u root -p < C:\xamppp\htdocs\log\database\schema.sql
```

สคริปต์จะสร้างฐานข้อมูล `network_log_analyzer`, ตารางหลัก (`syslog_entries`, `import_state`, `alert_rules`, `alert_history`, `users`), Index และกฎแจ้งเตือนเริ่มต้น

### 2.2 ตั้งค่าการเชื่อมต่อฐานข้อมูลและแอปพลิเคชัน
1. แก้ไข `config/database.php` ให้ตรงกับ Host, Username และ Password ของ MySQL/MariaDB
2. แก้ไข `config/app.php`:
   - `syslog.log_directory`: ระบุโฟลเดอร์ไฟล์ Log ของ Kiwi Syslog (ค่าเริ่มต้นชี้ไปที่ `samples/`):
     ```php
     'log_directory' => 'C:\\Program Files (x86)\\Syslogd\\Logs',
     ```
   - `telegram.enabled`: เปลี่ยนเป็น `true` พร้อมกรอก `bot_token` และ `chat_id`

### 2.3 สร้างบัญชีผู้ดูแลระบบ (Admin)
```powershell
cd C:\xamppp\htdocs\log
php cli\create_admin.php --username=admin --password="ChangeMe@2026!" --name="NOC Admin"
```

### 2.4 ทดสอบนำเข้าข้อมูลและเข้าหน้า Dashboard
```powershell
php cli\import_log.php
php cli\alert_monitor.php --dry-run
```

เปิดเบราว์เซอร์ที่ `http://localhost/log/public/login.php` หรือตั้ง **DocumentRoot** ชี้ตรงมาที่ `public` (แนะนำสำหรับ Production)

> **หมายเหตุสำหรับ IIS**: ตั้ง Physical Path ของ Site ชี้ไปที่โฟลเดอร์ `public` เพื่อกันไม่ให้ `config/`, `src/`, `cli/` และ `database/` อยู่ใต้ Web Root

---

## 3. การตั้งค่า SolarWinds Kiwi Syslog Server (CSV `yyyy-mm-dd`)

1. เปิด **Kiwi Syslog Service Manager** → **File** → **Setup** → **Rules** → **Default** → **Actions** → **Log to file**
2. ตั้งค่าไฟล์ Log รายวัน:
   ```text
   C:\Program Files (x86)\Syslogd\Logs\SyslogCatchAll-%DateISO.csv
   ```
3. เลือก **Comma delimited (CSV)** (รองรับคอลัมน์ `Date, Time, Priority, Hostname, Message`) หรือ Kiwi ISO Tab-delimited (`.txt`)
4. กด **Apply** → **OK** แล้วนำ Path โฟลเดอร์ไปใส่ใน `config/app.php`

---

## 4. การตั้งค่า Telegram Bot API

1. สร้าง Bot กับ `@BotFather` เพื่อรับ **Bot Token**
2. เพิ่ม Bot เข้ากลุ่ม NOC แล้วส่งข้อความ 1 ครั้ง จากนั้นดู `chat.id` (มักขึ้นต้นด้วย `-100...`) ที่:
   ```text
   [https://api.telegram.org/bot](https://api.telegram.org/bot)<YOUR_BOT_TOKEN>/getUpdates
   ```
3. ตั้งค่า `bot_token`, `chat_id` และ `'enabled' => true` ใน `config/app.php` แล้วทดสอบ:
   ```powershell
   php cli\alert_monitor.php --test-telegram
   ```

> **ติด `cURL error 60` บน Windows**: วาง `cacert.pem` จาก [curl.se/ca/cacert.pem](https://curl.se/ca/cacert.pem) แล้วตั้งค่า `curl.cainfo` ใน `php.ini`

---

## 5. การตั้งค่า Windows Task Scheduler

เปลี่ยน Path ของ `php.exe` ให้ตรงกับเครื่องของคุณก่อนรัน (Run as Administrator):

| งาน | ความถี่ | สคริปต์ |
| :--- | :--- | :--- |
| `NetLog_Import_Syslog` | ทุก 1 นาที | `cli\import_log.php` |
| `NetLog_Alert_Monitor` | ทุก 1 นาที | `cli\alert_monitor.php` |
| `NetLog_Cleanup_90Days` | ทุกวัน 02:00 น. | `cli\cleanup_logs.php` |
| `NetLog_Daily_Digest` | ทุกวัน 08:00 น. | `cli\daily_digest.php` |

```powershell
schtasks /Create /TN "NetLog_Import_Syslog" /SC MINUTE /MO 1 /RU SYSTEM /RL HIGHEST /TR "\"C:\xamppp\php\php.exe\" -f \"C:\xamppp\htdocs\log\cli\import_log.php\"" /F
schtasks /Create /TN "NetLog_Alert_Monitor" /SC MINUTE /MO 1 /RU SYSTEM /RL HIGHEST /TR "\"C:\xamppp\php\php.exe\" -f \"C:\xamppp\htdocs\log\cli\alert_monitor.php\"" /F
schtasks /Create /TN "NetLog_Cleanup_90Days" /SC DAILY /ST 02:00 /RU SYSTEM /RL HIGHEST /TR "\"C:\xamppp\php\php.exe\" -f \"C:\xamppp\htdocs\log\cli\cleanup_logs.php\"" /F
schtasks /Create /TN "NetLog_Daily_Digest" /SC DAILY /ST 08:00 /RU SYSTEM /RL HIGHEST /TR "\"C:\xamppp\php\php.exe\" -f \"C:\xamppp\htdocs\log\cli\daily_digest.php\"" /F
```

ใน GUI Task Scheduler ให้ตั้ง **Do not start a new instance** ที่แท็บ Settings (สคริปต์มี `flock` ป้องกันการรันซ้อนอยู่แล้ว)

---

## 6. การติดตั้งบน Ubuntu Server 22.04 / 24.04

### วิธี A: ติดตั้งผ่าน GitHub (แนะนำ)
```bash
git clone [https://github.com/jacky1011/NetLog-NOC-Analyzer.git](https://github.com/jacky1011/NetLog-NOC-Analyzer.git) /opt/netlog-src
cd /opt/netlog-src
sudo bash install.sh
```

### วิธี B: ติดตั้งจากไฟล์ที่คัดลอกมาเอง
```bash
cd /tmp/netlog
sed -i 's/\r$//' deploy/ubuntu/install.sh deploy/ubuntu/netlog-fw ops/*.sh
sudo bash deploy/ubuntu/install.sh
```

สิ่งที่ตัวติดตั้งจัดเตรียมให้:
- ติดตั้ง `Apache2`, `PHP 8.2/8.3`, `MariaDB`, `UFW` และปรับ Kernel UDP Buffer (`25 MB`)
- สร้างฐานข้อมูล `network_log_analyzer`, ผู้ใช้ `netlog_user`, ตาราง และบัญชีเริ่มต้น **`admin` / `Admin@1234`** พร้อมเข้าใช้งานได้ทันที
- ตั้ง Apache VirtualHost ชี้ไปที่ `/var/www/netlog/public` และเปิด `netlog-collector.service` (`systemd`) รับ Syslog บน **UDP 514**
- ตั้งค่า UFW (`22/tcp`, `80/tcp`, `443/tcp`, `514/udp`), `/usr/local/bin/netlog-fw`, Cron และสคริปต์ดูแล Partition/Disk/Logrotate

หลังติดตั้งเสร็จ เปิด **`http://<IP-เครื่อง-Ubuntu>/`** แล้วล็อกอินด้วย `admin` / `Admin@1234` จากนั้นเปลี่ยนรหัสผ่านทันทีที่มุมขวาบน → **เปลี่ยนรหัสผ่าน**

---

## 7. แนวทางดูแลสำหรับ Production

- **HTTPS**: เปิด TLS บน Apache/IIS แล้วตั้ง `'cookie_secure' => true` ใน `config/app.php`
- **Log Retention**: หากไม่ได้ใช้ Partition ให้ลบข้อมูลเก่าเป็นชุด:
  ```sql
  DELETE FROM syslog_entries WHERE log_timestamp < NOW() - INTERVAL 90 DAY LIMIT 50000;
  ```
- **สิทธิ์โฟลเดอร์**: ตรวจสอบให้ `SYSTEM` / Service Account หรือ `www-data` มีสิทธิ์อ่าน/เขียนตามที่สคริปต์ใช้งาน
