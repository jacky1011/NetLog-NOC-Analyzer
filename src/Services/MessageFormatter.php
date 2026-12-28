<?php
declare(strict_types=1);

namespace App\Services;

use App\Core\View;

/**
 * แปลงข้อความ Syslog ดิบ (โดยเฉพาะ FortiGate key=value และ Cisco/Linux Syslog)
 * ให้แสดงผลเป็นสรุปภาษาไทยที่อ่านเข้าใจง่าย พร้อมปุ่มกางดู Raw Log ต้นฉบับ
 */
final class MessageFormatter
{
    /**
     * แยกข้อมูล key=value ออกจากข้อความ FortiGate / Structured Syslog
     *
     * @return array<string, string>
     */
    public static function parseKeyValues(string $message): array
    {
        $result = [];
        if (preg_match_all('/\b([a-zA-Z0-9_-]+)=(?:"([^"]*)"|\'([^\']*)\'|([^\s]+))/', $message, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $key = strtolower($m[1]);
                $val = $m[2] !== '' ? $m[2] : ($m[3] !== '' ? $m[3] : ($m[4] ?? ''));
                $result[$key] = $val;
            }
        }
        return $result;
    }

    /**
     * สร้าง HTML สรุปข้อความ Log ให้อ่านง่าย (ทุกค่าผ่าน View::e() ป้องกัน XSS 100%)
     */
    public static function renderHtml(string $message, ?string $eventType = null): string
    {
        $kv = self::parseKeyValues($message);

        // ตรวจสอบว่าเป็น Structured Log (เช่น FortiGate) หรือไม่
        $isStructured = count($kv) >= 4
            && (isset($kv['devname']) || isset($kv['srcip']) || isset($kv['dstip']) || isset($kv['action']) || isset($kv['logdesc']));

        if ($isStructured) {
            return self::renderStructuredHtml($kv, $message);
        }

        return self::renderGenericHtml($message, $eventType);
    }

    /**
     * แสดงผลแบบอ่านง่ายสำหรับ FortiGate / Firewall Structured Log
     *
     * @param array<string, string> $kv
     */
    private static function renderStructuredHtml(array $kv, string $rawMessage): string
    {
        $action   = strtolower($kv['action'] ?? '');
        $srcIp    = $kv['srcip'] ?? '';
        $srcPort  = $kv['srcport'] ?? '';
        $dstIp    = $kv['dstip'] ?? '';
        $dstPort  = $kv['dstport'] ?? '';
        $srcIntf  = $kv['srcintf'] ?? '';
        $dstIntf  = $kv['dstintf'] ?? '';
        $dstCtry  = $kv['dstcountry'] ?? '';
        $srcCtry  = $kv['srccountry'] ?? '';
        $service  = $kv['service'] ?? ($kv['app'] ?? '');
        $proto    = self::protocolName($kv['proto'] ?? '');
        $user     = $kv['user'] ?? ($kv['unauthuser'] ?? '');
        $devName  = $kv['devname'] ?? '';
        $policyId = $kv['policyid'] ?? '';
        $polType  = $kv['policytype'] ?? '';
        $subtype  = $kv['subtype'] ?? '';
        $logDesc  = $kv['logdesc'] ?? '';
        $msg      = $kv['msg'] ?? ($kv['reason'] ?? '');
        $crLevel  = strtolower($kv['crlevel'] ?? '');
        $sentByte = isset($kv['sentbyte']) ? (int) $kv['sentbyte'] : 0;
        $rcvdByte = isset($kv['rcvdbyte']) ? (int) $kv['rcvdbyte'] : 0;
        $duration = isset($kv['duration']) ? (int) $kv['duration'] : 0;

        // 1) Action Badge ภาษาไทย
        [$actionLabel, $actionClass] = self::formatAction($action);

        // 2) สร้างบรรทัดหลัก: Action + เส้นทาง IP ต้นทาง -> ปลายทาง + Service
        $headlineParts = [];
        if ($actionLabel !== '') {
            $headlineParts[] = '<span class="badge ' . $actionClass . ' me-1">' . View::e($actionLabel) . '</span>';
        }

        if ($srcIp !== '' && $dstIp !== '') {
            $srcText = $srcIp . ($srcPort !== '' ? ':' . $srcPort : '');
            $dstText = $dstIp . ($dstPort !== '' ? ':' . $dstPort : '');

            $flowHtml = '<span class="font-monospace fw-semibold">' . View::e($srcText) . '</span>'
                . ' <i class="bi bi-arrow-right text-body-secondary mx-1"></i> '
                . '<span class="font-monospace fw-semibold">' . View::e($dstText) . '</span>';

            $countryTag = '';
            if ($dstCtry !== '' && strtolower($dstCtry) !== 'reserved') {
                $countryTag = $dstCtry;
            } elseif ($srcCtry !== '' && strtolower($srcCtry) !== 'reserved') {
                $countryTag = 'จาก ' . $srcCtry;
            }
            if ($countryTag !== '') {
                $flowHtml .= ' <span class="text-body-secondary small">(' . View::e($countryTag) . ')</span>';
            }

            $headlineParts[] = $flowHtml;
        } elseif ($logDesc !== '') {
            $headlineParts[] = '<span class="fw-semibold">' . View::e($logDesc) . '</span>';
        }

        if ($service !== '' || $proto !== '') {
            $svcText = $service !== '' ? $service : $proto;
            if ($service !== '' && $proto !== '' && !str_contains(strtoupper($service), $proto)) {
                $svcText .= ' / ' . $proto;
            }
            $headlineParts[] = '<span class="badge bg-primary-subtle text-primary-emphasis border border-primary-subtle ms-1">'
                . View::e($svcText) . '</span>';
        }

        // 3) สร้างบรรทัดรายละเอียดย่อย (Chips)
        $chips = [];

        if ($user !== '') {
            $chips[] = '<span class="log-chip log-chip-user"><i class="bi bi-person-fill me-1"></i>' . View::e($user) . '</span>';
        }

        if ($msg !== '') {
            $chips[] = '<span class="log-chip log-chip-warn"><i class="bi bi-info-circle me-1"></i>' . View::e($msg) . '</span>';
        } elseif ($logDesc !== '' && $srcIp !== '' && $dstIp !== '') {
            $chips[] = '<span class="log-chip">' . View::e($logDesc) . '</span>';
        }

        if ($srcIntf !== '' || $dstIntf !== '') {
            $intfText = trim($srcIntf . ' → ' . $dstIntf, ' →');
            $chips[] = '<span class="log-chip"><i class="bi bi-ethernet me-1"></i>' . View::e($intfText) . '</span>';
        }

        if ($policyId !== '') {
            $polLabel = 'Policy #' . $policyId;
            if ($polType !== '' && $polType !== 'policy') {
                $polLabel .= ' (' . $polType . ')';
            }
            $chips[] = '<span class="log-chip"><i class="bi bi-shield me-1"></i>' . View::e($polLabel) . '</span>';
        }

        if ($sentByte > 0 || $rcvdByte > 0) {
            $traffic = 'ส่ง ' . self::formatBytes($sentByte) . ' / รับ ' . self::formatBytes($rcvdByte);
            if ($duration > 0) {
                $traffic .= ' (' . $duration . 's)';
            }
            $chips[] = '<span class="log-chip"><i class="bi bi-arrow-down-up me-1"></i>' . View::e($traffic) . '</span>';
        }

        if ($crLevel !== '' && in_array($crLevel, ['high', 'critical', 'medium'], true)) {
            $crClass = match ($crLevel) {
                'critical', 'high' => 'log-chip-danger',
                default            => 'log-chip-warn',
            };
            $chips[] = '<span class="log-chip ' . $crClass . '"><i class="bi bi-exclamation-triangle me-1"></i>ความเสี่ยง: ' . View::e(strtoupper($crLevel)) . '</span>';
        }

        if ($devName !== '') {
            $devText = $devName . ($subtype !== '' ? ' · ' . $subtype : '');
            $chips[] = '<span class="log-chip text-body-secondary"><i class="bi bi-hdd-network me-1"></i>' . View::e($devText) . '</span>';
        }

        $html = '<div class="log-readable">';
        $html .= '<div class="log-headline">' . implode(' ', $headlineParts) . '</div>';
        if ($chips !== []) {
            $html .= '<div class="log-chips mt-1">' . implode('', $chips) . '</div>';
        }
        $html .= self::renderRawToggle($rawMessage);
        $html .= '</div>';

        return $html;
    }

    /**
     * แสดงผลสำหรับ Syslog ทั่วไป (Cisco / Linux / MikroTik)
     */
    private static function renderGenericHtml(string $rawMessage, ?string $eventType): string
    {
        $prefix = match (strtoupper((string) $eventType)) {
            'AUTH_FAIL'      => '<span class="badge text-bg-danger me-1">เข้าสู่ระบบล้มเหลว</span>',
            'CONFIG_CHANGE'  => '<span class="badge text-bg-warning me-1">แก้ไขคอนฟิก</span>',
            'INTERFACE_DOWN' => '<span class="badge bg-purple text-white me-1">ลิงก์/พอร์ตล่ม</span>',
            'FIREWALL_DROP'  => '<span class="badge bg-orange text-white me-1">บล็อกทราฟฟิก</span>',
            default          => '',
        };

        return '<div class="log-readable">'
            . '<div>' . $prefix . '<span class="font-monospace small">' . View::e($rawMessage) . '</span></div>'
            . '</div>';
    }

    /**
     * ปุ่มกางดู Raw Log ต้นฉบับ
     */
    private static function renderRawToggle(string $rawMessage): string
    {
        return '<details class="log-raw-details mt-1">'
            . '<summary class="small text-body-secondary">ดู Raw Log</summary>'
            . '<div class="log-raw-box mt-1">' . View::e($rawMessage) . '</div>'
            . '</details>';
    }

    /**
     * @return array{0:string,1:string}
     */
    private static function formatAction(string $action): array
    {
        return match ($action) {
            'deny', 'drop', 'block', 'blocked', 'reject', 'utm-block', 'ips-block' => ['บล็อก (' . $action . ')', 'text-bg-danger'],
            'accept', 'pass', 'allow'                                              => ['อนุญาต (' . $action . ')', 'text-bg-success'],
            'close'                                                                => ['ปิดการเชื่อมต่อ (close)', 'bg-success-subtle text-success-emphasis border border-success-subtle'],
            'client-rst', 'server-rst', 'reset'                                    => ['รีเซ็ตการเชื่อมต่อ (' . $action . ')', 'text-bg-secondary'],
            'timeout', 'ip-conn'                                                   => ['หมดเวลา (' . $action . ')', 'text-bg-warning'],
            'login'                                                                => ['เข้าสู่ระบบ', 'text-bg-info'],
            'logout'                                                               => ['ออกจากระบบ', 'text-bg-secondary'],
            ''                                                                     => ['', 'text-bg-secondary'],
            default                                                                => [$action, 'text-bg-secondary'],
        };
    }

    private static function protocolName(string $proto): string
    {
        return match (trim($proto)) {
            '1'  => 'ICMP',
            '6'  => 'TCP',
            '17' => 'UDP',
            '47' => 'GRE',
            '50' => 'ESP',
            '58' => 'ICMPv6',
            ''   => '',
            default => 'Proto ' . $proto,
        };
    }

    private static function formatBytes(int $bytes): string
    {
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
    }
}
