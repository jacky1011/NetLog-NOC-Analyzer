<?php
declare(strict_types=1);

namespace App\Services;

/**
 * Telegram Bot API Notifier สำหรับส่งแจ้งเตือนความผิดปกติจาก NOC Alert Monitor
 */
final class TelegramNotifier
{
    private bool $enabled;
    private string $botToken;
    private string $chatId;
    private int $timeout;
    private bool $verifySsl;

    public function __construct(?array $config = null)
    {
        $cfg = $config ?? (array) app_config('telegram', []);
        $this->enabled   = (bool) ($cfg['enabled'] ?? false);
        $this->botToken  = trim((string) ($cfg['bot_token'] ?? ''));
        $this->chatId    = trim((string) ($cfg['chat_id'] ?? ''));
        $this->timeout   = max(3, (int) ($cfg['timeout_seconds'] ?? 10));
        $this->verifySsl = (bool) ($cfg['verify_ssl'] ?? true);
    }

    public function isConfigured(): bool
    {
        return $this->enabled
            && $this->botToken !== ''
            && $this->botToken !== 'YOUR_TELEGRAM_BOT_TOKEN'
            && $this->chatId !== ''
            && $this->chatId !== 'YOUR_TELEGRAM_CHAT_ID';
    }

    /**
     * ส่งข้อความรูปแบบ HTML ไปยัง Telegram Chat/Group ที่ตั้งค่าไว้
     *
     * @return array{ok:bool,status_code:int,error:?string}
     */
    public function sendHtmlMessage(string $htmlMessage): array
    {
        if (!$this->isConfigured()) {
            return [
                'ok'          => false,
                'status_code' => 0,
                'error'       => 'Telegram notification is disabled or token/chat_id not configured.',
            ];
        }

        if (!function_exists('curl_init')) {
            return [
                'ok'          => false,
                'status_code' => 0,
                'error'       => 'PHP cURL extension is not enabled.',
            ];
        }

        $url = sprintf('https://api.telegram.org/bot%s/sendMessage', rawurlencode($this->botToken));
        $payload = [
            'chat_id'                  => $this->chatId,
            'text'                     => $htmlMessage,
            'parse_mode'               => 'HTML',
            'disable_web_page_preview' => true,
        ];

        $ch = curl_init($url);
        if ($ch === false) {
            return [
                'ok'          => false,
                'status_code' => 0,
                'error'       => 'Failed to initialize cURL session.',
            ];
        }

        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => http_build_query($payload),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $this->timeout,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => $this->verifySsl,
            CURLOPT_SSL_VERIFYHOST => $this->verifySsl ? 2 : 0,
        ]);

        $response = curl_exec($ch);
        $curlErr  = curl_error($ch);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($response === false) {
            return [
                'ok'          => false,
                'status_code' => $httpCode,
                'error'       => 'cURL error: ' . $curlErr,
            ];
        }

        $decoded = json_decode((string) $response, true);
        $ok = ($httpCode === 200 && is_array($decoded) && !empty($decoded['ok']));

        return [
            'ok'          => $ok,
            'status_code' => $httpCode,
            'error'       => $ok ? null : (string) ($decoded['description'] ?? ('HTTP ' . $httpCode)),
        ];
    }

    /**
     * จัดรูปแบบข้อความแจ้งเตือนเหตุการณ์ผิดปกติให้อ่านง่ายสำหรับทีม NOC
     *
     * @param array<string, mixed> $alertData
     */
    public function formatAlertMessage(array $alertData): string
    {
        $esc = static fn(string|int|null $v): string =>
            htmlspecialchars((string) ($v ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $ruleName   = $esc((string) ($alertData['rule_name'] ?? 'Security Alert'));
        $eventType  = $esc((string) ($alertData['event_type'] ?? 'CUSTOM'));
        $groupLabel = $esc((string) ($alertData['group_label'] ?? 'Source'));
        $groupValue = $esc((string) ($alertData['group_value'] ?? 'All'));
        $count      = (int) ($alertData['matched_count'] ?? 0);
        $window     = (int) ($alertData['time_window_minutes'] ?? 5);
        $hostname   = $esc((string) ($alertData['latest_hostname'] ?? '-'));
        $srcIp      = $esc((string) ($alertData['latest_src_ip'] ?? '-'));
        $latestTime = $esc((string) ($alertData['latest_timestamp'] ?? date('Y-m-d H:i:s')));
        $sampleMsg  = $esc(mb_substr((string) ($alertData['sample_message'] ?? ''), 0, 280));

        return implode("\n", [
            "🚨 <b>[NetLog NOC Alert] {$ruleName}</b>",
            "━━━━━━━━━━━━━━━━━━━━",
            "• <b>Event Type:</b> <code>{$eventType}</code>",
            "• <b>{$groupLabel}:</b> <code>{$groupValue}</code>",
            "• <b>Occurrences:</b> <b>{$count}</b> events in last {$window} min",
            "• <b>Latest Host:</b> <code>{$hostname}</code>",
            "• <b>Source IP:</b> <code>{$srcIp}</code>",
            "• <b>Latest Time:</b> {$latestTime}",
            "• <b>Sample Log:</b>",
            "<pre>{$sampleMsg}</pre>",
        ]);
    }
}
