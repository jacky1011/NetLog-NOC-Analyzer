<?php
declare(strict_types=1);

/**
 * CLI Script: Real-time Anomaly & Alert Monitor (Telegram Bot API)
 * รันผ่าน Windows Task Scheduler ทุก 1 นาที เพื่อตรวจสอบเงื่อนไขในตาราง alert_rules
 * เช่น Brute Force (Login Fail เกิน 5 ครั้งใน 5 นาทีจาก IP เดียวกัน), Config Change, Interface Down
 *
 * ตัวอย่างการใช้งาน:
 *   php cli/alert_monitor.php
 *   php cli/alert_monitor.php --dry-run        (ทดสอบตรวจจับโดยไม่ส่ง Telegram และไม่บันทึก Cooldown)
 *   php cli/alert_monitor.php --test-telegram  (ทดสอบส่งข้อความยืนยันการเชื่อมต่อ Telegram Bot)
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Repositories\AlertRepository;
use App\Services\TelegramNotifier;

$options      = getopt('', ['dry-run', 'test-telegram']);
$dryRun       = array_key_exists('dry-run', $options);
$testTelegram = array_key_exists('test-telegram', $options);

// โหลดการตั้งค่าจาก app_settings ก่อนสร้าง TelegramNotifier
try {
    Database::getConnection();
} catch (Throwable) {
    // ปล่อยให้จัดการต่อด้านล่างหากต่อ DB ไม่ได้
}

$telegram = new TelegramNotifier();

// โหมดทดสอบส่งข้อความ Telegram
if ($testTelegram) {
    $msg = "✅ <b>[NetLog NOC Analyzer]</b>\nทดสอบการเชื่อมต่อ Telegram Bot API สำเร็จ!\n🕒 Time: " . date('Y-m-d H:i:s');
    $res = $telegram->sendHtmlMessage($msg);
    if ($res['ok']) {
        alertLog('SUCCESS: Test Telegram message delivered.');
        exit(0);
    }
    alertLog('FAILED: ' . ($res['error'] ?? 'Unknown error'));
    exit(1);
}

// ป้องกันการรันซ้อนกันทุก 1 นาที
$lockPath   = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'netlog_alert_monitor.lock';
$lockHandle = fopen($lockPath, 'c+');
if ($lockHandle === false || !flock($lockHandle, LOCK_EX | LOCK_NB)) {
    alertLog('SKIP: Another alert_monitor.php instance is still running.');
    exit(0);
}

try {
    $pdo       = Database::getConnection();
    $alertRepo = new AlertRepository($pdo);
    $rules     = $alertRepo->getActiveRules();

    if ($rules === []) {
        alertLog('INFO: No active alert rules found.');
        exit(0);
    }

    $triggeredTotal = 0;
    $sentTotal      = 0;

    foreach ($rules as $rule) {
        $ruleId          = (int) $rule['id'];
        $ruleName        = (string) $rule['rule_name'];
        $groupByField    = (string) ($rule['group_by_field'] ?? 'none');
        $cooldownMinutes = (int) ($rule['cooldown_minutes'] ?? 10);

        $matches = $alertRepo->evaluateRule($rule);
        if ($matches === []) {
            continue;
        }

        $groupLabel = match ($groupByField) {
            'src_ip'   => 'Source IP',
            'hostname' => 'Device / Hostname',
            default    => 'Scope',
        };

        foreach ($matches as $match) {
            $groupValue = (string) $match['group_value'];

            // ตรวจสอบ Cooldown ป้องกัน Telegram แจ้งเตือนซ้ำทุก 1 นาทีสำหรับเหตุการณ์เดิม
            if (!$dryRun && $alertRepo->isInCooldown($ruleId, $groupValue, $cooldownMinutes)) {
                alertLog("COOLDOWN: Rule #{$ruleId} '{$ruleName}' [{$groupValue}] skipped (within {$cooldownMinutes}m cooldown).");
                continue;
            }

            $triggeredTotal++;

            $htmlMessage = $telegram->formatAlertMessage([
                'rule_name'           => $ruleName,
                'event_type'          => $rule['event_type'] ?: ($rule['keyword'] ?: 'CUSTOM'),
                'group_label'         => $groupLabel,
                'group_value'         => $groupValue,
                'matched_count'       => $match['matched_count'],
                'time_window_minutes' => $rule['time_window_minutes'],
                'latest_hostname'     => $match['latest_hostname'],
                'latest_src_ip'       => $match['latest_src_ip'] ?? '-',
                'latest_timestamp'    => $match['latest_timestamp'],
                'sample_message'      => $match['sample_message'],
            ]);

            $plainSummary = sprintf(
                '%s | %s=%s | %d hits in %dm | Host=%s | %s',
                $ruleName,
                $groupLabel,
                $groupValue,
                $match['matched_count'],
                (int) $rule['time_window_minutes'],
                $match['latest_hostname'],
                mb_substr($match['sample_message'], 0, 200)
            );

            if ($dryRun) {
                alertLog("[DRY-RUN ALERT] {$plainSummary}");
                continue;
            }

            $telegramSent = false;
            if ($telegram->isConfigured()) {
                $sendResult = $telegram->sendHtmlMessage($htmlMessage);
                $telegramSent = $sendResult['ok'];
                if ($telegramSent) {
                    $sentTotal++;
                    alertLog("ALERT SENT (Telegram): {$plainSummary}");
                } else {
                    alertLog("ALERT FAILED (Telegram): {$plainSummary} | Error: " . ($sendResult['error'] ?? 'Unknown'));
                }
            } else {
                alertLog("ALERT LOGGED (Telegram disabled): {$plainSummary}");
            }

            $alertRepo->recordAlert(
                $ruleId,
                $groupValue,
                (int) $match['matched_count'],
                $plainSummary,
                $telegramSent
            );
        }
    }

    alertLog(sprintf(
        'DONE: Checked %d active rules | Triggered: %d | Telegram sent: %d%s',
        count($rules),
        $triggeredTotal,
        $sentTotal,
        $dryRun ? ' (DRY-RUN)' : ''
    ));
} catch (Throwable $e) {
    alertLog('FATAL: ' . $e->getMessage());
    exit(1);
} finally {
    flock($lockHandle, LOCK_UN);
    fclose($lockHandle);
}

function alertLog(string $message): void
{
    echo '[' . date('Y-m-d H:i:s') . '] ' . $message . PHP_EOL;
}
