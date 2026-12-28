<?php
declare(strict_types=1);

/**
 * Application Configuration
 * ปรับแต่งค่าให้เหมาะกับเซิร์ฟเวอร์ของคุณก่อนใช้งานจริง
 */
return [
    'app_name' => 'NetLog NOC Analyzer',
    'timezone' => 'Asia/Bangkok',

    // สร้าง Database, ตาราง และ Index ให้อัตโนมัติหากยังไม่มีเมื่อเชื่อมต่อครั้งแรก
    'database' => [
        'auto_migrate' => true,
    ],

    // การตั้งค่า Session เพื่อความปลอดภัย
    'session' => [
        'name'            => 'NETLOG_SID',
        'idle_timeout'    => 1800, // วินาที (30 นาที)
        'cookie_secure'   => false, // เปลี่ยนเป็น true เมื่อใช้งานผ่าน HTTPS
        'cookie_httponly' => true,
        'cookie_samesite' => 'Lax',
    ],

    // การตั้งค่าการนำเข้าไฟล์ Log จาก SolarWinds Kiwi Syslog Server
    'syslog' => [
        // โฟลเดอร์ที่ Kiwi Syslog เขียนไฟล์ Log ลงมา เช่น 'Y:\\GiWi SYSLOG' หรือ UNC Path '\\\\192.168.1.10\\Share\\GiWi SYSLOG'
        'log_directory'      => 'Y:\\GiWi SYSLOG',
        'allowed_extensions' => ['csv', 'txt', 'log'],
        'batch_size'         => 1000, // จำนวนแถวต่อ 1 Transaction
        'max_lines_per_run'  => 50000, // จำกัดจำนวนบรรทัดสูงสุดต่อรอบ Task Scheduler เพื่อไม่ให้รันค้างนาน (0 = ไม่จำกัด)
        // กรณีเจอไฟล์ใหม่ที่ยังไม่เคยนำเข้าและมีขนาดใหญ่กว่า 50 MB ให้เริ่มอ่านจากท้ายไฟล์ย้อนหลัง N MB (0 = อ่านตั้งแต่ไบต์ 0)
        'new_file_tail_mb'   => 10,
        // ตัวกรองข้ามบรรทัดที่ไม่ต้องการเก็บลง MySQL (ช่วยลดขนาดฐานข้อมูลมหาศาลสำหรับ FortiGate ที่มี Log หลาย GB/วัน)
        // หากต้องการเก็บทุกบรรทัดรวมถึงทราฟฟิกปกติ ให้เปลี่ยนเป็น []
        'exclude_patterns'   => [
            // ตัวอย่าง: ข้าม Forward Traffic ที่ผ่านปกติ (accept/close/timeout) ของ FortiGate แต่ยังเก็บ deny/drop/error/system/auth ครบ
            // '/\btype="traffic"\b.*\baction="(?:accept|close|client-rst|server-rst|timeout|ip-conn)"/i',
        ],
        'lock_file'          => sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_import.lock',
        'max_line_length'    => 65536, // 64 KB ต่อบรรทัด
    ],

    // การตั้งค่า Telegram Bot API สำหรับแจ้งเตือนผ่าน cli/alert_monitor.php
    'telegram' => [
        'enabled'         => false, // เปลี่ยนเป็น true เมื่อใส่ Bot Token และ Chat ID แล้ว
        'bot_token'       => getenv('TELEGRAM_BOT_TOKEN') ?: 'YOUR_TELEGRAM_BOT_TOKEN',
        'chat_id'         => getenv('TELEGRAM_CHAT_ID') ?: 'YOUR_TELEGRAM_CHAT_ID',
        'timeout_seconds' => 10,
        'verify_ssl'      => true, // บน Windows ที่ไม่มี CA bundle อาจตั้ง CA cert ใน php.ini (curl.cainfo)
    ],

    // การตั้งค่าหน้าตาราง Log และ Export
    'pagination' => [
        'per_page'        => 50,
        'max_export_rows' => 100000,
    ],

    // นโยบายเก็บข้อมูลย้อนหลัง (Log Retention) สำหรับ cli/cleanup_logs.php
    'retention' => [
        'keep_days'          => 90,    // เก็บข้อมูลในตาราง syslog_entries ไว้ 90 วัน หลังจากนั้นลบอัตโนมัติ
        'alert_history_days' => 180,   // เก็บประวัติการแจ้งเตือนไว้ 180 วัน
        'delete_batch_size'  => 10000, // จำนวนแถวที่ลบต่อ 1 รอบ (ป้องกัน MySQL Table Lock)
        'cleanup_archive_gz' => false, // ตั้งเป็น true หากต้องการให้ลบไฟล์ .txt.gz ในโฟลเดอร์ Archive ที่เก่ากว่า keep_days ด้วย
    ],

    // การตั้งค่าตัวรับ Syslog โดยตรงจากอุปกรณ์ (cli/syslog_server.php - แทน Kiwi Syslog Server)
    'collector' => [
        'bind_ip'         => '0.0.0.0',
        'udp_port'        => 514,
        'rcvbuf_bytes'    => 16777216, // 16 MB UDP Receive Buffer ป้องกัน Packet ตกหล่น
        'write_raw_files' => true,     // เขียนไฟล์ Raw Log รายวัน (SyslogCatchAll-yyyy-mm-dd.txt) + บีบอัด .txt.gz อัตโนมัติ
        'insert_to_db'    => true,     // Batch Insert ลง MySQL Real-time
        'flush_batch'     => 500,      // Flush ลงฐานข้อมูลทุก 500 แถว
        'flush_seconds'   => 2,        // หรือทุก 2 วินาที
        'stats_file'      => sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_collector_stats.json',
    ],

    // การตั้งค่าระบบอัปเดตออนไลน์ (GitHub / GitLab) สำหรับหน้า public/update.php
    'update' => [
        'repo_url' => '',     // เช่น https://github.com/your-org/netlog-noc-analyzer.git
        'branch'   => 'main', // ชื่อ Branch หลักที่ใช้ปล่อยอัปเดต
    ],
];
