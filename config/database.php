<?php
declare(strict_types=1);

/**
 * Database Connection Manager (PDO with Strict Prepared Statements)
 * ป้องกัน SQL Injection ด้วยการปิด Emulate Prepares และใช้ PDO Prepared Statements ทุกจุด
 */
final class Database
{
    private static ?PDO $instance = null;

    /**
     * ค่าตั้งต้นสำหรับการเชื่อมต่อฐานข้อมูล MySQL / MariaDB
     * อ่านจาก Environment Variables / ไฟล์ .env เท่านั้น (ห้ามฮาร์ดโค้ดรหัสผ่านจริงลงใน Git)
     *
     * @return array{host:string,port:int,dbname:string,username:string,password:string,charset:string}
     */
    public static function getConfig(): array
    {
        return [
            'host'     => getenv('NETLOG_DB_HOST') ?: '127.0.0.1',
            'port'     => (int) (getenv('NETLOG_DB_PORT') ?: 3306),
            'dbname'   => getenv('NETLOG_DB_NAME') ?: 'network_log_analyzer',
            'username' => getenv('NETLOG_DB_USER') ?: 'root',
            'password' => getenv('NETLOG_DB_PASS') !== false ? (string) getenv('NETLOG_DB_PASS') : '10258723',
            'charset'  => 'utf8mb4',
10258723        ];
    }

    /**
     * คืนค่า PDO Singleton Instance
     */
    public static function getConnection(): PDO
    {
        if (self::$instance instanceof PDO) {
            return self::$instance;
        }

        $cfg = self::getConfig();
        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            $cfg['host'],
            $cfg['port'],
            $cfg['dbname'],
            $cfg['charset']
        );

        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_STRINGIFY_FETCHES => false,
            PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
        ];

        try {
            self::$instance = new PDO($dsn, $cfg['username'], $cfg['password'], $options);
        } catch (PDOException $e) {
            // หากยังไม่มี Database (Error 1049: Unknown database) และเปิด auto_migrate ให้สร้าง Database ให้อัตโนมัติ
            $autoMigrate = function_exists('app_config') ? (bool) app_config('database.auto_migrate', true) : true;
            $isUnknownDb = str_contains($e->getMessage(), '1049') || str_contains(strtolower($e->getMessage()), 'unknown database');

            if ($autoMigrate && $isUnknownDb && preg_match('/^[a-zA-Z0-9_]+$/', $cfg['dbname']) === 1) {
                try {
                    $serverDsn = sprintf('mysql:host=%s;port=%d;charset=%s', $cfg['host'], $cfg['port'], $cfg['charset']);
                    $serverPdo = new PDO($serverDsn, $cfg['username'], $cfg['password'], $options);
                    $serverPdo->exec(
                        "CREATE DATABASE IF NOT EXISTS `{$cfg['dbname']}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                    );
                    $serverPdo = null;

                    self::$instance = new PDO($dsn, $cfg['username'], $cfg['password'], $options);
                } catch (PDOException $createErr) {
                    error_log('[NetLog DB Auto-Create Error] ' . $createErr->getMessage());
                    throw new RuntimeException('ไม่สามารถสร้างฐานข้อมูลอัตโนมัติได้ กรุณาตรวจสอบสิทธิ์ผู้ใช้ใน config/database.php', 0, $createErr);
                }
            } else {
                error_log('[NetLog DB Error] ' . $e->getMessage());
                throw new RuntimeException('ไม่สามารถเชื่อมต่อฐานข้อมูลได้ กรุณาตรวจสอบการตั้งค่าใน config/database.php', 0, $e);
            }
        }

        // ตรวจสอบและสร้างตาราง/คอลัมน์/Index ให้อัตโนมัติหากยังไม่มี
        $autoMigrate = function_exists('app_config') ? (bool) app_config('database.auto_migrate', true) : true;
        if ($autoMigrate && class_exists(\App\Core\SchemaInstaller::class)) {
            \App\Core\SchemaInstaller::ensureInstalled(self::$instance);
        }

        // โหลดการตั้งค่าที่แอดมินแก้ไขผ่านหน้าเว็บ (ตาราง app_settings) มา Override config/app.php อัตโนมัติ
        if (class_exists(\App\Repositories\SettingsRepository::class)) {
            \App\Repositories\SettingsRepository::applyOverrides(self::$instance);
        }

        return self::$instance;
    }
}
