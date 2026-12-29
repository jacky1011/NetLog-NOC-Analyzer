<?php
declare(strict_types=1);

/**
 * Lightweight Application Bootstrap & PSR-4 Autoloader (Zero External Dependencies)
 */

if (!defined('APP_ROOT')) {
    define('APP_ROOT', dirname(__DIR__));
}

// โหลดไฟล์ .env (หากมี) โดยไม่เขียนทับ Environment Variables ที่ถูกตั้งไว้แล้วจาก Apache/systemd/OS
(static function (): void {
    $envFile = APP_ROOT . DIRECTORY_SEPARATOR . '.env';
    if (!is_file($envFile) || !is_readable($envFile)) {
        return;
    }

    $lines = @file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        return;
    }

    foreach ($lines as $line) {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#') || !str_contains($trimmed, '=')) {
            continue;
        }

        [$key, $val] = explode('=', $trimmed, 2);
        $key = trim($key);
        $val = trim($val);

        if ($key === '' || preg_match('/^[A-Z0-9_]+$/', $key) !== 1) {
            continue;
        }

        // ตัดเครื่องหมายคำพูดครอบค่าออก (หากมี)
        if ((str_starts_with($val, '"') && str_ends_with($val, '"'))
            || (str_starts_with($val, "'") && str_ends_with($val, "'"))) {
            $val = substr($val, 1, -1);
        }

        if (getenv($key) === false) {
            putenv("{$key}={$val}");
            $_ENV[$key] = $val;
        }
    }
})();

// ป้องกันการรั่วไหลของ Path / Stack Trace ฝั่ง Web Browser (เช่นบน XAMPP ที่เปิด display_errors ไว้)
if (PHP_SAPI !== 'cli') {
    ini_set('display_errors', '0');
    ini_set('log_errors', '1');
    if (function_exists('header_remove')) {
        header_remove('X-Powered-By');
    }
}

/**
 * คลังเก็บค่า Config ในหน่วยความจำ เพื่อให้ SettingsRepository สามารถ Override ได้จากฐานข้อมูล
 *
 * @return array<string, mixed>
 */
function &app_config_store(): array
{
    static $config = null;

    if ($config === null) {
        $config = require APP_ROOT . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'app.php';
    }

    return $config;
}

/**
 * โหลดค่าตั้งต้นจาก config/app.php (รวมค่า Override จากตาราง app_settings) พร้อมรองรับ dot notation
 */
function app_config(?string $key = null, mixed $default = null): mixed
{
    $config = app_config_store();

    if ($key === null) {
        return $config;
    }

    $segments = explode('.', $key);
    $value = $config;
    foreach ($segments as $segment) {
        if (!is_array($value) || !array_key_exists($segment, $value)) {
            return $default;
        }
        $value = $value[$segment];
    }

    return $value;
}

/**
 * อัปเดตค่า Config ในหน่วยความจำด้วย dot notation เช่น app_config_set('syslog.log_directory', 'Y:\\GiWi SYSLOG')
 */
function app_config_set(string $key, mixed $value): void
{
    $config = &app_config_store();
    $segments = explode('.', $key);
    $ref = &$config;

    foreach ($segments as $segment) {
        if (!isset($ref[$segment]) || !is_array($ref[$segment])) {
            $ref[$segment] = [];
        }
        $ref = &$ref[$segment];
    }

    $ref = $value;
}

// ตั้งค่า Timezone ตาม config/app.php
date_default_timezone_set((string) app_config('timezone', 'Asia/Bangkok'));

// โหลด Database class
require_once APP_ROOT . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'database.php';

// ลงทะเบียน PSR-4 Autoloader สำหรับ namespace App\ -> src/
spl_autoload_register(static function (string $class): void {
    $prefix = 'App\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relativeClass = substr($class, strlen($prefix));
    $file = APP_ROOT . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR
        . str_replace('\\', DIRECTORY_SEPARATOR, $relativeClass) . '.php';

    if (is_file($file)) {
        require_once $file;
    }
});
