<?php
declare(strict_types=1);

/**
 * CLI Script: Daily NOC Security & Usage Digest (ส่งสรุปประจำวันเข้า Telegram)
 * แนะนำให้ตั้ง Windows Task Scheduler รันทุกเช้าเวลา 08:00 น.
 *
 * ตัวอย่างการใช้งาน:
 *   php cli/daily_digest.php
 *   php cli/daily_digest.php --dry-run
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Repositories\SyslogRepository;
use App\Services\TelegramNotifier;

$options = getopt('', ['dry-run', 'hours::']);
$dryRun  = array_key_exists('dry-run', $options);
$hours   = isset($options['hours']) && is_numeric($options['hours']) ? max(1, (int) $options['hours']) : 24;

$fmtBytes = static function (int $bytes): string {
    if ($bytes >= 1073741824) {
        return number_format($bytes / 1073741824, 2) . ' GB';
    }
    if ($bytes >= 1048576) {
        return number_format($bytes / 1048576, 2) . ' MB';
    }
    if ($bytes >= 1024) {
        return number_format($bytes / 1024, 1) . ' KB';
    }
    return $bytes . ' B';
};

$esc = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

try {
    $pdo        = Database::getConnection();
    $syslogRepo = new SyslogRepository($pdo);
    $telegram   = new TelegramNotifier();

    $summary   = $syslogRepo->getDashboardSummary($hours);
    $overview  = $syslogRepo->getAnalyticsOverview($hours);
    $topSrc    = $syslogRepo->getTopSourceIpsUsage($hours, 'hits', 5);
    $topDrops  = $syslogRepo->getTopSourceIpsUsage($hours, 'hits', 5, 'FIREWALL_DROP');
    $topUsers  = $syslogRepo->getTopUsersUsage($hours, 'hits', 5);

    $lines = [
        "📊 <b>[NetLog NOC Daily Digest]</b> (" . date('Y-m-d H:i') . ")",
        "ช่วงเวลา: {$hours} ชั่วโมงล่าสุด",
        "━━━━━━━━━━━━━━━━━━━━",
        "• <b>Total Logs:</b> " . number_format($summary['total_logs']),
        "• <b>Errors / Critical:</b> " . number_format($summary['error_logs']),
        "• <b>Auth Failures:</b> " . number_format($summary['auth_fails']),
        "• <b>Config / Link Down:</b> " . number_format($summary['config_changes']) . " / " . number_format($summary['interface_downs']),
        "• <b>Total Bandwidth:</b> " . $fmtBytes($overview['total_bytes']),
        "• <b>Unique Src / Dst IP:</b> " . number_format($overview['unique_src_ips']) . " / " . number_format($overview['unique_dst_ips']),
    ];

    if ($topSrc !== []) {
        $lines[] = "\n🔝 <b>Top 5 Source IP (All Traffic):</b>";
        foreach ($topSrc as $i => $r) {
            $lines[] = sprintf(
                '%d. <code>%s</code> — %s hits (%s)',
                $i + 1,
                $esc((string) $r['src_ip']),
                number_format((int) $r['hits']),
                $fmtBytes((int) $r['total_bytes'])
            );
        }
    }

    if ($topDrops !== []) {
        $lines[] = "\n🛡️ <b>Top 5 Blocked IP (FIREWALL_DROP):</b>";
        foreach ($topDrops as $i => $r) {
            $lines[] = sprintf(
                '%d. <code>%s</code> — %s drops',
                $i + 1,
                $esc((string) $r['src_ip']),
                number_format((int) $r['hits'])
            );
        }
    }

    if ($topUsers !== []) {
        $lines[] = "\n👤 <b>Top 5 Active Users:</b>";
        foreach ($topUsers as $i => $r) {
            $lines[] = sprintf(
                '%d. <code>%s</code> — %s hits (%s)',
                $i + 1,
                $esc((string) $r['username']),
                number_format((int) $r['hits']),
                $fmtBytes((int) $r['total_bytes'])
            );
        }
    }

    $message = implode("\n", $lines);

    if ($dryRun) {
        echo "=== DRY-RUN TELEGRAM DIGEST ===\n";
        echo strip_tags($message) . "\n";
        exit(0);
    }

    if (!$telegram->isConfigured()) {
        echo '[' . date('Y-m-d H:i:s') . "] SKIP: Telegram is disabled or not configured in config/app.php\n";
        exit(0);
    }

    $res = $telegram->sendHtmlMessage($message);
    if ($res['ok']) {
        echo '[' . date('Y-m-d H:i:s') . "] SUCCESS: Daily digest sent to Telegram.\n";
        exit(0);
    }

    fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] FAILED: ' . ($res['error'] ?? 'Unknown error') . "\n");
    exit(1);
} catch (Throwable $e) {
    fwrite(STDERR, '[' . date('Y-m-d H:i:s') . '] FATAL: ' . $e->getMessage() . "\n");
    exit(1);
}
