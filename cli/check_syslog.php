<?php
declare(strict_types=1);

/**
 * CLI Diagnostic Tool: ตรวจสอบการเข้าถึงโฟลเดอร์ Log, ขนาดไฟล์, PHP 64-bit และทดสอบ LogParser
 *
 * วิธีใช้งาน:
 *   php cli/check_syslog.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Services\LogParser;

// โหลดการตั้งค่าจากตาราง app_settings (หากเชื่อมต่อฐานข้อมูลได้)
try {
    Database::getConnection();
} catch (Throwable) {
}

$dir  = (string) app_config('syslog.log_directory');
$exts = array_map('strtolower', (array) app_config('syslog.allowed_extensions', ['csv', 'txt', 'log']));

echo "=== NetLog Syslog Diagnostic ===\n";
echo 'PHP Version     : ' . PHP_VERSION . ' (' . (PHP_INT_SIZE * 8) . "-bit)\n";
echo 'Configured Dir  : ' . $dir . "\n";
echo 'is_dir()        : ' . (is_dir($dir) ? 'YES' : 'NO') . "\n";
echo 'is_readable()   : ' . (is_readable($dir) ? 'YES' : 'NO') . "\n";

if (!is_dir($dir) || !is_readable($dir)) {
    echo "ERROR: PHP cannot read the configured directory.\n";
    exit(1);
}

$files = [];
foreach (new DirectoryIterator($dir) as $info) {
    if ($info->isDot() || !$info->isFile()) {
        continue;
    }
    $ext = strtolower($info->getExtension());
    if (in_array($ext, $exts, true)) {
        $files[] = $info->getPathname();
    }
}
sort($files, SORT_NATURAL | SORT_FLAG_CASE);

echo 'Matched Files   : ' . count($files) . "\n";
foreach ($files as $f) {
    $size = @filesize($f);
    $sizeGb = $size !== false ? sprintf('%.2f GB (%d bytes)', $size / 1073741824, $size) : 'OVERFLOW/ERROR';
    echo '  - ' . basename($f) . ' | ' . $sizeGb . "\n";
}

if ($files === []) {
    exit(0);
}

$sampleFile = end($files);
echo "\n--- Testing first 5 lines of " . basename($sampleFile) . " ---\n";

$fp = @fopen($sampleFile, 'rb');
if ($fp === false) {
    echo "ERROR: Cannot open file for reading.\n";
    exit(1);
}

$parser = new LogParser();
for ($i = 1; $i <= 5; $i++) {
    $line = fgets($fp, 65536);
    if ($line === false) {
        break;
    }
    $parsed = $parser->parseLine($line);
    echo "[Line {$i}] RAW   : " . trim(mb_substr($line, 0, 180)) . "\n";
    if ($parsed === null) {
        echo "[Line {$i}] PARSED: (skipped/header)\n";
    } else {
        echo sprintf(
            "[Line %d] PARSED: time=%s | pri=%s | host=%s | src_ip=%s | type=%s\n",
            $i,
            $parsed['log_timestamp'],
            $parsed['priority'],
            $parsed['hostname'],
            $parsed['src_ip'] ?? 'NULL',
            $parsed['event_type']
        );
    }
}
fclose($fp);
