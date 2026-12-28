<?php
declare(strict_types=1);

namespace App\Core;

/**
 * Software Attribution & License Integrity Guard
 * เข้ารหัสข้อความลิขสิทธิ์และตรวจสอบความครบถ้วนด้วย SHA-256 + Output Buffer Guard
 * หากมีการลบ แก้ไข หรือซ่อนข้อความลิขสิทธิ์ ระบบจะระงับการแสดงผลทันที (HTTP 403)
 */
final class LicenseGuard
{
    private const E_A = '556b565356513d3d';
    private const E_B = '536d466a61336b67616d466a61773d3d';
    private const SIG = '79183f960113288266c94863daa0ad4f47bf48e1be5bf6db706eb09b5c1551fb';

    private static bool $bufferStarted = false;

    /**
     * ถอดรหัสข้อมูลเจ้าของลิขสิทธิ์
     *
     * @return array{owner:string,author:string,phrase:string}
     */
    public static function decodeAttribution(): array
    {
        $ownerHex  = hex2bin(self::E_A);
        $authorHex = hex2bin(self::E_B);
        $owner     = $ownerHex !== false ? base64_decode($ownerHex, true) : false;
        $author    = $authorHex !== false ? base64_decode($authorHex, true) : false;

        if ($owner === false || $author === false) {
            return ['owner' => '', 'author' => '', 'phrase' => ''];
        }

        return [
            'owner'  => $owner,
            'author' => $author,
            'phrase' => $owner . ' by ' . $author,
        ];
    }

    /**
     * ตรวจสอบลายเซ็น SHA-256 ของข้อความลิขสิทธิ์ที่ถอดรหัสได้
     */
    public static function verifyIntegrity(): bool
    {
        $attr = self::decodeAttribution();
        if ($attr['owner'] === '' || $attr['author'] === '') {
            return false;
        }

        return hash_equals(self::SIG, hash('sha256', $attr['phrase']));
    }

    /**
     * แสดงข้อความลิขสิทธิ์สำหรับ Footer ของทุกหน้า
     */
    public static function renderFooterNotice(): string
    {
        if (!self::verifyIntegrity()) {
            return '';
        }

        $attr = self::decodeAttribution();
        $year = date('Y');

        return '<div class="mt-1" data-netlog-license="verified">&copy; ' . $year
            . ' <strong>' . View::e($attr['owner']) . '</strong> by <strong>'
            . View::e($attr['author']) . '</strong>. All rights reserved.</div>';
    }

    /**
     * แสดงข้อความลิขสิทธิ์สำหรับหน้า Login
     */
    public static function renderLoginNotice(): string
    {
        if (!self::verifyIntegrity()) {
            return '';
        }

        $attr = self::decodeAttribution();
        $year = date('Y');

        return '<span data-netlog-license="verified">&copy; ' . $year
            . ' <strong>' . View::e($attr['owner']) . '</strong> by <strong>'
            . View::e($attr['author']) . '</strong></span>';
    }

    /**
     * เริ่ม Output Buffer Guard เพื่อตรวจสอบว่าหน้า HTML ทุกหน้ายังคงแสดงข้อความลิขสิทธิ์ครบถ้วน
     */
    public static function startOutputGuard(): void
    {
        if (self::$bufferStarted || PHP_SAPI === 'cli') {
            return;
        }
        self::$bufferStarted = true;

        ob_start(static function (string $buffer): string {
            // ข้าม Response ที่ไม่ใช่หน้า HTML (เช่น Export CSV, JSON AJAX, Redirect เปล่า)
            if (stripos($buffer, '</html>') === false) {
                return $buffer;
            }

            if (!self::verifyIntegrity()) {
                return self::blockedHtmlResponse();
            }

            $attr = self::decodeAttribution();

            // 1) ต้องมี marker ลิขสิทธิ์และข้อความเจ้าของลิขสิทธิ์ครบถ้วนใน HTML
            $hasMarker = str_contains($buffer, 'data-netlog-license="verified"');
            $plainText = strip_tags($buffer);
            $hasPhrase = str_contains($plainText, $attr['phrase']);
            $hasOwner  = str_contains($plainText, $attr['owner']);
            $hasAuthor = str_contains($plainText, $attr['author']);

            // 2) ป้องกันการซ่อนข้อความลิขสิทธิ์ด้วย inline CSS
            $isHiddenInline = preg_match(
                '/data-netlog-license="verified"[^>]*style=["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|$)|font-size\s*:\s*0(?:\D|$))/i',
                $buffer
            ) === 1;

            if (!$hasMarker || !$hasOwner || !$hasAuthor || !$hasPhrase || $isHiddenInline) {
                return self::blockedHtmlResponse();
            }

            return $buffer;
        });
    }

    /**
     * หน้าแจ้งเตือนระงับการใช้งานทันทีหากตรวจพบการลบหรือแก้ไขลิขสิทธิ์
     */
    private static function blockedHtmlResponse(): string
    {
        http_response_code(403);
        return '<!DOCTYPE html><html lang="th"><head><meta charset="UTF-8">'
            . '<title>License Integrity Error</title>'
            . '<style>body{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;}'
            . '.box{max-width:520px;background:#111827;border:1px solid #ef4444;border-radius:12px;padding:28px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4);}'
            . 'h1{color:#f87171;font-size:1.35rem;margin:0 0 12px;}p{color:#cbd5e1;font-size:.95rem;line-height:1.6;margin:0;}</style>'
            . '</head><body><div class="box">'
            . '<h1>License Integrity Verification Failed</h1>'
            . '<p>ตรวจพบการแก้ไขหรือลบข้อความลิขสิทธิ์ของระบบ ระบบไม่สามารถทำงานต่อได้<br>'
            . 'กรุณาคงข้อความลิขสิทธิ์ต้นฉบับไว้ตามเดิมเพื่อใช้งานต่อ</p>'
            . '</div></body></html>';
    }
}
