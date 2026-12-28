<?php
declare(strict_types=1);

namespace App\Core;

/**
 * View & Output Escaping Helpers (XSS & CSV Injection Protection)
 */
final class View
{
    /**
     * ป้องกัน XSS ทุกครั้งที่แสดงผลข้อความลง HTML
     */
    public static function e(string|int|float|null $value): string
    {
        return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * คืนค่า Bootstrap 5 Badge class ตามระดับความรุนแรง (Priority/Severity)
     */
    public static function severityBadgeClass(string $priority): string
    {
        $p = strtolower(trim($priority));

        return match (true) {
            str_contains($p, 'emerg'), str_contains($p, 'alert'), str_contains($p, 'crit') => 'text-bg-danger',
            str_contains($p, 'err') => 'bg-danger-subtle text-danger-emphasis border border-danger-subtle',
            str_contains($p, 'warn') => 'text-bg-warning',
            str_contains($p, 'notice') => 'text-bg-info',
            str_contains($p, 'info') => 'text-bg-primary',
            str_contains($p, 'debug') => 'text-bg-secondary',
            default => 'text-bg-secondary',
        };
    }

    /**
     * คืนค่า Bootstrap 5 Badge class ตามหมวดหมู่เหตุการณ์ (Event Type)
     */
    public static function eventTypeBadgeClass(?string $eventType): string
    {
        return match (strtoupper((string) $eventType)) {
            'AUTH_FAIL'      => 'bg-danger text-white',
            'CONFIG_CHANGE'  => 'bg-warning text-dark',
            'INTERFACE_DOWN' => 'bg-purple text-white',
            'FIREWALL_DROP'  => 'bg-orange text-white',
            default          => 'bg-secondary-subtle text-secondary-emphasis',
        };
    }

    /**
     * ป้องกัน CSV Formula Injection เมื่อเปิดไฟล์ด้วย Microsoft Excel
     */
    public static function sanitizeCsvCell(string|int|float|null $value): string
    {
        $str = (string) ($value ?? '');
        if ($str !== '' && preg_match('/^[=+\-@\t\r]/', $str) === 1) {
            return "'" . $str;
        }
        return $str;
    }

    /**
     * สร้าง Query String โดยคงพารามิเตอร์เดิมไว้และแทนที่เฉพาะคีย์ที่ระบุ (สำหรับ Pagination/Export)
     *
     * @param array<string, mixed> $overrides
     */
    public static function buildQuery(array $overrides = []): string
    {
        $params = array_merge($_GET, $overrides);
        $params = array_filter($params, static fn(mixed $v): bool => $v !== null && $v !== '');
        return http_build_query($params);
    }
}
