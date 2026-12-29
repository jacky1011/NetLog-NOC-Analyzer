<?php
declare(strict_types=1);

/**
 * Application Configuration
 * อ่านค่าจาก Environment / .env เป็นหลัก (ไม่ฮาร์ดโค้ดรหัสผ่านหรือความลับลง Git)
 * ค่าบางส่วนสามารถ Override ผ่านตาราง app_settings (หน้า Settings) ได้
 */
$toBool = static fn(string|false $val, bool $default = false): bool =>
    $val === false ? $default : in_array(strtolower(trim($val)), ['1', 'true', 'yes', 'on'], true);

return [
    'app_name' => getenv('NETLOG_APP_NAME') ?: 'NetLog NOC Analyzer',
    'timezone' => getenv('NETLOG_TIMEZONE') ?: 'Asia/Bangkok',

    // สร้าง Database, ตาราง และ Index ให้อัตโนมัติหากยังไม่มีเมื่อเชื่อมต่อครั้งแรก
    'database' => [
        'auto_migrate' => $toBool(getenv('NETLOG_AUTO_MIGRATE'), true),
    ],

    // การตั้งค่า Session เพื่อความปลอดภัย
    'session' => [
        'name'            => 'NETLOG_SID',
        'idle_timeout'    => 1800, // วินาที (30 นาที)
        'cookie_secure'   => $toBool(getenv('NETLOG_COOKIE_SECURE'), false), // เปลี่ยนเป็น true เมื่อใช้งานผ่าน HTTPS
        'cookie_httponly' => true,
        'cookie_samesite' => 'Lax',
    ],

    // การตั้งค่าการนำเข้าไฟล์ Log (Kiwi Syslog CSV/TXT หรือ Raw Daily File)
    'syslog' => [
        'log_directory'      => getenv('NETLOG_SYSLOG_DIR') ?: (dirname(__DIR__) . DIRECTORY_SEPARATOR . 'samples'),
        'allowed_extensions' => ['csv', 'txt', 'log'],
        'batch_size'         => 1000, // จำนวนแถวต่อ 1 Transaction
        'max_lines_per_run'  => 50000, // จำกัดจำนวนบรรทัดสูงสุดต่อรอบ Task Scheduler เพื่อไม่ให้รันค้างนาน (0 = ไม่จำกัด)
        'new_file_tail_mb'   => 10,
        'exclude_patterns'   => [
            // ตัวอย่าง: ข้าม Forward Traffic ปกติของ FortiGate
            // '/\btype="traffic"\b.*\baction="(?:accept|close|client-rst|server-rst|timeout|ip-conn)"/i',
        ],
        'lock_file'          => sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_import.lock',
        'max_line_length'    => 65536, // 64 KB ต่อบรรทัด
    ],

    // การตั้งค่า Telegram Bot API สำหรับแจ้งเตือนผ่าน cli/alert_monitor.php และ ops/netlog-disk-alert.sh
    'telegram' => [
        'enabled'         => $toBool(getenv('TELEGRAM_ENABLED'), false),
        'bot_token'       => getenv('TELEGRAM_BOT_TOKEN') ?: '',
        'chat_id'         => getenv('TELEGRAM_CHAT_ID') ?: '',
        'timeout_seconds' => 10,
        'verify_ssl'      => true,
    ],

    // การตั้งค่าหน้าตาราง Log และ Export
    'pagination' => [
        'per_page'        => 50,
        'max_export_rows' => 100000,
    ],

    // นโยบายเก็บข้อมูลย้อนหลัง (Log Retention) และ Daily Range Partitioning
    'retention' => [
        'keep_days'            => max(1, (int) (getenv('NETLOG_RETENTION_DAYS') ?: 14)),
        'partition_ahead_days' => max(1, (int) (getenv('NETLOG_PARTITION_AHEAD_DAYS') ?: 7)),
        'alert_history_days'   => max(1, (int) (getenv('NETLOG_ALERT_HISTORY_DAYS') ?: 180)),
        'delete_batch_size'    => 10000,
        'cleanup_archive_gz'   => $toBool(getenv('NETLOG_CLEANUP_ARCHIVE_GZ'), false),
    ],

    // การตั้งค่าพยากรณ์พื้นที่จัดเก็บ (Storage Forecasting API & Dashboard Card)
    'storage' => [
        'mount_path' => getenv('NETLOG_STORAGE_MOUNT') ?: '',
        'buffer_pct' => max(0, min(100, (int) (getenv('NETLOG_STORAGE_BUFFER_PCT') ?: 25))),
        'warn_pct'   => max(1, min(99, (int) (getenv('NETLOG_DISK_WARN_PCT') ?: 75))),
        'crit_pct'   => max(1, min(99, (int) (getenv('NETLOG_DISK_CRIT_PCT') ?: 85))),
    ],

    // การตั้งค่าตัวรับ Syslog โดยตรงจากอุปกรณ์ (cli/syslog_server.php)
    'collector' => [
        'bind_ip'         => getenv('NETLOG_COLLECTOR_BIND') ?: '0.0.0.0',
        'udp_port'        => (int) (getenv('NETLOG_COLLECTOR_PORT') ?: 514),
        'allowed_source'  => getenv('NETLOG_SYSLOG_ALLOWED_IP') ?: '10.99.99.254',
        'rcvbuf_bytes'    => 16777216, // 16 MB UDP Receive Buffer ป้องกัน Packet ตกหล่น
        'write_raw_files' => $toBool(getenv('NETLOG_COLLECTOR_WRITE_RAW'), true),
        'insert_to_db'    => $toBool(getenv('NETLOG_COLLECTOR_INSERT_DB'), true),
        'flush_batch'     => max(50, (int) (getenv('NETLOG_COLLECTOR_FLUSH_BATCH') ?: 500)),
        'flush_seconds'   => max(1, (int) (getenv('NETLOG_COLLECTOR_FLUSH_SECONDS') ?: 2)),
        'stats_file'      => sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_collector_stats.json',
    ],

    // การตั้งค่าระบบอัปเดตออนไลน์ (GitHub / GitLab) สำหรับหน้า public/update.php
    'update' => [
        'repo_url' => getenv('NETLOG_UPDATE_REPO_URL') ?: '',
        'branch'   => getenv('NETLOG_UPDATE_BRANCH') ?: 'main',
    ],
];
