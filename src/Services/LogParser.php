<?php
declare(strict_types=1);

namespace App\Services;

use DateTimeImmutable;
use Throwable;

/**
 * SolarWinds Kiwi Syslog Line Parser & Event Classifier
 * รองรับไฟล์ .csv (Comma-separated) และ .txt (Tab-separated) รวมถึง Syslog มาตรฐาน RFC3164
 */
final class LogParser
{
    /**
     * แปลง 1 บรรทัดจากไฟล์ Log ของ Kiwi Syslog เป็น Array พร้อมบันทึกลง syslog_entries
     * คืนค่า null หากเป็นบรรทัดว่าง หรือ Header ของไฟล์ CSV
     *
     * @return array{
     *     log_timestamp: string,
     *     priority: string,
     *     hostname: string,
     *     src_ip: ?string,
     *     event_type: string,
     *     message: string
     * }|null
     */
    public function parseLine(string $line): ?array
    {
        // ลบ UTF-8 BOM และช่องว่างท้ายบรรทัด
        $line = preg_replace('/^\xEF\xBB\xBF/', '', $line) ?? $line;
        $line = rtrim($line, "\r\n");

        if (trim($line) === '') {
            return null;
        }

        // ข้ามบรรทัด Header ของ Kiwi Syslog CSV/TXT
        if ($this->isHeaderLine($line)) {
            return null;
        }

        // 1) ลองแยกแบบ Tab-delimited (.txt มาตรฐานของ Kiwi Syslog)
        if (str_contains($line, "\t")) {
            $parsed = $this->parseTabLine($line);
            if ($parsed !== null) {
                return $parsed;
            }
        }

        // 2) ลองแยกแบบ CSV (Comma-delimited มาตรฐานของ Kiwi Syslog)
        $csvFields = str_getcsv($line, ',', '"', '\\');
        if (count($csvFields) >= 4) {
            $parsed = $this->parseStructuredFields($csvFields);
            if ($parsed !== null) {
                return $parsed;
            }
        }

        // 3) Fallback: รูปแบบ Syslog RFC3164 (เช่น "Dec 25 14:32:01 core-sw-01 %LINK-3-UPDOWN: ...")
        return $this->parseRfc3164Line($line);
    }

    /**
     * ตรวจว่าบรรทัดเป็น Header ของไฟล์ CSV/TXT หรือไม่
     */
    private function isHeaderLine(string $line): bool
    {
        $normalized = strtolower(trim($line, " \t\"'"));
        return str_starts_with($normalized, 'date,time,priority')
            || str_starts_with($normalized, 'date	time	priority')
            || str_starts_with($normalized, 'timestamp,priority')
            || str_starts_with($normalized, 'iso_date,');
    }

    /**
     * แยกบรรทัด Tab-delimited ของ Kiwi Syslog
     * ฟอร์แมตมาตรฐาน: Date \t Time \t Priority \t Hostname \t Message
     *
     * @return array{log_timestamp:string,priority:string,hostname:string,src_ip:?string,event_type:string,message:string}|null
     */
    private function parseTabLine(string $line): ?array
    {
        $parts = explode("\t", $line, 5);
        if (count($parts) === 5) {
            return $this->buildRecord(
                datePart: trim($parts[0], " \""),
                timePart: trim($parts[1], " \""),
                rawPriority: trim($parts[2], " \""),
                hostname: trim($parts[3], " \""),
                message: trim($parts[4])
            );
        }

        $parts4 = explode("\t", $line, 4);
        if (count($parts4) === 4) {
            return $this->buildRecord(
                datePart: trim($parts4[0], " \""),
                timePart: '',
                rawPriority: trim($parts4[1], " \""),
                hostname: trim($parts4[2], " \""),
                message: trim($parts4[3])
            );
        }

        return null;
    }

    /**
     * แยกบรรทัด CSV ที่แยกคอลัมน์แล้ว
     * รองรับทั้ง 5 คอลัมน์ (Date, Time, Priority, Hostname, Message) และ 4 คอลัมน์ (Datetime, Priority, Hostname, Message)
     *
     * @param list<string|null> $fields
     * @return array{log_timestamp:string,priority:string,hostname:string,src_ip:?string,event_type:string,message:string}|null
     */
    private function parseStructuredFields(array $fields): ?array
    {
        $f0 = trim((string) ($fields[0] ?? ''));
        $f1 = trim((string) ($fields[1] ?? ''));

        // กรณี 5+ คอลัมน์: Date, Time, Priority, Hostname, Message (ข้อความอาจมีเครื่องหมายจุลภาค)
        if (count($fields) >= 5 && $this->looksLikeDate($f0) && $this->looksLikeTime($f1)) {
            $rawPriority = trim((string) ($fields[2] ?? 'Info'));
            $hostname    = trim((string) ($fields[3] ?? 'unknown'));
            $message     = trim(implode(',', array_slice($fields, 4)));

            return $this->buildRecord($f0, $f1, $rawPriority, $hostname, $message);
        }

        // กรณี 4+ คอลัมน์: ISO Datetime, Priority, Hostname, Message
        if (count($fields) >= 4 && $this->looksLikeDateTime($f0)) {
            $rawPriority = trim((string) ($fields[1] ?? 'Info'));
            $hostname    = trim((string) ($fields[2] ?? 'unknown'));
            $message     = trim(implode(',', array_slice($fields, 3)));

            return $this->buildRecord($f0, '', $rawPriority, $hostname, $message);
        }

        return null;
    }

    /**
     * Fallback สำหรับ Syslog แบบ RFC3164
     *
     * @return array{log_timestamp:string,priority:string,hostname:string,src_ip:?string,event_type:string,message:string}|null
     */
    private function parseRfc3164Line(string $line): ?array
    {
        $pattern = '/^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/';
        if (preg_match($pattern, $line, $m) === 1) {
            $rawPri   = $m[1] !== '' ? '<' . $m[1] . '>' : 'Info';
            $dateStr  = date('Y') . ' ' . preg_replace('/\s+/', ' ', $m[2]);
            $hostname = $m[3];
            $message  = trim($m[4]);

            return $this->buildRecord($dateStr, '', $rawPri, $hostname, $message);
        }

        // หากไม่ตรงฟอร์แมตใดเลย บันทึกเป็น Raw Log เพื่อไม่ให้ข้อมูลหาย
        return $this->buildRecord(date('Y-m-d'), date('H:i:s'), 'Info', 'unknown', $line);
    }

    /**
     * ประกอบข้อมูลและเรียก Regex สกัด src_ip, event_type และข้อมูล Traffic/Web/User Analytics
     *
     * @return array{
     *     log_timestamp:string,
     *     priority:string,
     *     hostname:string,
     *     src_ip:?string,
     *     dst_ip:?string,
     *     dst_port:?int,
     *     dst_domain:?string,
     *     app_service:?string,
     *     username:?string,
     *     dst_country:?string,
     *     bytes_total:int,
     *     event_type:string,
     *     message:string
     * }
     */
    private function buildRecord(
        string $datePart,
        string $timePart,
        string $rawPriority,
        string $hostname,
        string $message
    ): array {
        $timestamp  = $this->normalizeTimestamp($datePart, $timePart);
        $priority   = $this->normalizePriority($rawPriority, $message);
        $hostname   = mb_substr($hostname !== '' ? $hostname : 'unknown', 0, 100);
        $deviceName = $this->extractDeviceName($message, $hostname);
        $srcIp      = $this->extractSourceIp($message);
        $eventType  = $this->classifyEventType($message, $priority);
        $meta       = $this->extractTrafficMetadata($message);

        return [
            'log_timestamp' => $timestamp,
            'priority'      => $priority,
            'hostname'      => $hostname,
            'device_name'   => $deviceName,
            'src_ip'        => $srcIp,
            'dst_ip'        => $meta['dst_ip'],
            'dst_port'      => $meta['dst_port'],
            'dst_domain'    => $meta['dst_domain'],
            'app_service'   => $meta['app_service'],
            'username'      => $meta['username'],
            'dst_country'   => $meta['dst_country'],
            'bytes_total'   => $meta['bytes_total'],
            'event_type'    => $eventType,
            'message'       => $message,
        ];
    }

    /**
     * สกัดชื่ออุปกรณ์จริงจากข้อความ Log (เช่น FortiGate devname="FG600F-RERU") หากไม่พบให้ใช้ hostname ของ Kiwi Syslog
     */
    public function extractDeviceName(string $message, string $hostname): string
    {
        if (preg_match('/\b(?:devname|device_name|dvc_host|host_name)=(?:"([^"]+)"|\'([^\']+)\'|([^\s,]+))/i', $message, $m) === 1) {
            $name = trim($m[1] !== '' ? $m[1] : ($m[2] !== '' ? $m[2] : ($m[3] ?? '')));
            if ($name !== '' && $name !== '-') {
                return mb_substr($name, 0, 100);
            }
        }

        return mb_substr($hostname !== '' ? $hostname : 'unknown', 0, 100);
    }

    /**
     * สกัดข้อมูล Traffic/Web/User/Bandwidth ออกจากข้อความ Log (รองรับ FortiGate, WebFilter, DNS, Proxy และ Syslog ทั่วไป)
     *
     * @return array{
     *     dst_ip:?string,
     *     dst_port:?int,
     *     dst_domain:?string,
     *     app_service:?string,
     *     username:?string,
     *     dst_country:?string,
     *     bytes_total:int
     * }
     */
    public function extractTrafficMetadata(string $message): array
    {
        $kv = [];
        if (preg_match_all('/\b([a-zA-Z0-9_-]+)=(?:"([^"]*)"|\'([^\']*)\'|([^\s]+))/', $message, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $k = strtolower($m[1]);
                $v = $m[2] !== '' ? $m[2] : ($m[3] !== '' ? $m[3] : ($m[4] ?? ''));
                $kv[$k] = $v;
            }
        }

        // 1) Destination IP
        $dstIp = null;
        foreach (['dstip', 'dst_ip', 'dst', 'dest_ip', 'remip'] as $ipKey) {
            if (!empty($kv[$ipKey]) && $this->isValidSourceIp($kv[$ipKey])) {
                $dstIp = $kv[$ipKey];
                break;
            }
        }

        // 2) Destination Port
        $dstPort = null;
        foreach (['dstport', 'dport', 'dest_port'] as $portKey) {
            if (isset($kv[$portKey]) && ctype_digit($kv[$portKey])) {
                $p = (int) $kv[$portKey];
                if ($p >= 1 && $p <= 65535) {
                    $dstPort = $p;
                    break;
                }
            }
        }

        // 3) Website / Domain (จาก WebFilter hostname, DNS qname, SSL sni หรือ URL)
        $dstDomain = null;
        foreach (['hostname', 'qname', 'sni', 'domain', 'dstname', 'host'] as $domKey) {
            if (!empty($kv[$domKey])) {
                $candidate = $this->normalizeDomain($kv[$domKey]);
                if ($candidate !== null) {
                    $dstDomain = $candidate;
                    break;
                }
            }
        }
        if ($dstDomain === null && !empty($kv['url'])) {
            $dstDomain = $this->normalizeDomain($kv['url']);
        }
        if ($dstDomain === null && preg_match('#https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})#i', $message, $um) === 1) {
            $dstDomain = $this->normalizeDomain($um[1]);
        }

        // 4) Application / Service (เช่น QUIC, HTTPS, YouTube, DNS)
        $appService = null;
        $rawApp = trim($kv['app'] ?? '');
        $rawSvc = trim($kv['service'] ?? '');
        if ($rawApp !== '' && !in_array(strtolower($rawApp), ['unscanned', 'unknown', 'other', '-'], true)) {
            $appService = mb_substr($rawApp, 0, 100);
        } elseif ($rawSvc !== '' && $rawSvc !== '-') {
            $appService = mb_substr($rawSvc, 0, 100);
        }

        // 5) Username (เช่น 68440102026@reru.ac.th)
        $username = null;
        foreach (['user', 'unauthuser', 'username', 'usr'] as $uKey) {
            $uVal = trim($kv[$uKey] ?? '');
            if ($uVal !== '' && $uVal !== '-') {
                $username = mb_substr($uVal, 0, 120);
                break;
            }
        }

        // 6) Destination Country
        $dstCountry = null;
        $rawCountry = trim($kv['dstcountry'] ?? '');
        if ($rawCountry !== '' && $rawCountry !== '-') {
            $dstCountry = mb_substr($rawCountry, 0, 60);
        }

        // 7) Total Bytes (sentbyte + rcvdbyte)
        $sentBytes  = isset($kv['sentbyte']) && ctype_digit($kv['sentbyte']) ? (int) $kv['sentbyte'] : 0;
        $rcvdBytes  = isset($kv['rcvdbyte']) && ctype_digit($kv['rcvdbyte']) ? (int) $kv['rcvdbyte'] : 0;
        $bytesTotal = max(0, $sentBytes + $rcvdBytes);

        return [
            'dst_ip'      => $dstIp,
            'dst_port'    => $dstPort,
            'dst_domain'  => $dstDomain,
            'app_service' => $appService,
            'username'    => $username,
            'dst_country' => $dstCountry,
            'bytes_total' => $bytesTotal,
        ];
    }

    private function normalizeDomain(string $raw): ?string
    {
        $val = trim($raw, " \t\"'/.");
        if ($val === '' || $val === '-') {
            return null;
        }
        if (str_contains($val, '://')) {
            $parsedHost = parse_url($val, PHP_URL_HOST);
            if (!is_string($parsedHost) || $parsedHost === '') {
                return null;
            }
            $val = $parsedHost;
        } elseif (str_contains($val, '/')) {
            $val = explode('/', $val, 2)[0];
        }
        $val = strtolower(rtrim($val, '.'));
        if (filter_var($val, FILTER_VALIDATE_IP) !== false) {
            return null;
        }
        if (!str_contains($val, '.') || preg_match('/^[a-z0-9.-]{3,253}$/', $val) !== 1) {
            return null;
        }
        return mb_substr($val, 0, 255);
    }

    /**
     * แปลงวันที่และเวลาเป็นรูปแบบ MySQL DATETIME (Y-m-d H:i:s)
     */
    private function normalizeTimestamp(string $datePart, string $timePart): string
    {
        $combined = trim($datePart . ' ' . $timePart);
        // ตัด millisecond หากมี เช่น 2026-12-25 14:32:01.123
        $combined = preg_replace('/\.\d+$/', '', $combined) ?? $combined;

        try {
            $dt = new DateTimeImmutable($combined);
            return $dt->format('Y-m-d H:i:s');
        } catch (Throwable) {
            return date('Y-m-d H:i:s');
        }
    }

    /**
     * แปลงค่า Priority ของ Kiwi Syslog (เช่น Local7.Error, Auth.Crit, <134>) เป็น Severity มาตรฐาน
     */
    public function normalizePriority(string $rawPriority, string $message = ''): string
    {
        $raw = trim($rawPriority);

        // กรณีเป็น PRI ตัวเลข RFC เช่น <134> -> Severity = PRI % 8
        if (preg_match('/^<(\d{1,3})>$/', $raw, $m) === 1) {
            $sevCode = ((int) $m[1]) % 8;
            return match ($sevCode) {
                0 => 'Emergency',
                1 => 'Alert',
                2 => 'Critical',
                3 => 'Error',
                4 => 'Warning',
                5 => 'Notice',
                6 => 'Info',
                default => 'Debug',
            };
        }

        // กรณี Kiwi Format: Facility.Severity เช่น "Local7.Error" หรือ "Auth.Warning"
        $target = str_contains($raw, '.') ? substr($raw, strrpos($raw, '.') + 1) : $raw;
        $lower  = strtolower(trim($target));

        $mapped = match (true) {
            str_starts_with($lower, 'emerg'), $lower === 'panic' => 'Emergency',
            str_starts_with($lower, 'alert')                     => 'Alert',
            str_starts_with($lower, 'crit')                      => 'Critical',
            str_starts_with($lower, 'err')                       => 'Error',
            str_starts_with($lower, 'warn')                      => 'Warning',
            str_starts_with($lower, 'notic')                     => 'Notice',
            str_starts_with($lower, 'info')                      => 'Info',
            str_starts_with($lower, 'debug')                     => 'Debug',
            default                                              => '',
        };

        // ลองอ่านระดับ Severity จริงจาก FortiGate (เช่น level="error", level="warning", level="critical")
        // เนื่องจาก Kiwi Syslog มักติดป้าย Local7.Notice ให้ทุกบรรทัดของ FortiGate
        if ($message !== '' && preg_match('/\blevel=["\']?(emergency|alert|critical|error|warning|notice|information|info|debug)["\']?/i', $message, $fgm) === 1) {
            $fgLevel = strtolower($fgm[1]);
            $fgMapped = match ($fgLevel) {
                'emergency'           => 'Emergency',
                'alert'               => 'Alert',
                'critical'            => 'Critical',
                'error'               => 'Error',
                'warning'             => 'Warning',
                'notice'              => 'Notice',
                'information', 'info' => 'Info',
                'debug'               => 'Debug',
                default               => '',
            };
            if ($fgMapped !== '') {
                return $fgMapped;
            }
        }

        if ($mapped !== '') {
            return $mapped;
        }

        // ลองอ่านระดับ Severity จาก Cisco Syslog %FACILITY-SEVERITY-MNEMONIC เช่น %SEC-4-LOGIN_FAIL
        if ($message !== '' && preg_match('/%[A-Z0-9_]+-([0-7])-[A-Z0-9_]+/', $message, $cm) === 1) {
            return $this->normalizePriority('<' . $cm[1] . '>');
        }

        return mb_substr($raw !== '' ? $raw : 'Info', 0, 20);
    }

    /**
     * สกัด IP Address ต้นทาง (src_ip) ออกจากข้อความ Log ด้วย Regex
     * ให้ความสำคัญกับ IP ที่มีป้ายกำกับต้นทางก่อน เช่น from 10.0.0.5, src=192.168.1.20, rhost=...
     */
    public function extractSourceIp(string $message): ?string
    {
        // 1) ค้นหา IPv4 ที่ตามหลังคีย์เวิร์ดต้นทาง (High Confidence - รองรับทั้งแบบมีและไม่มีเครื่องหมายคำพูด เช่น srcip="10.x.x.x")
        $labeledIpv4 = '/(?:\b(?:src(?:_?ip)?|source(?:_?ip)?|from|rhost|client(?:_?ip)?|peer|remote(?:_?ip)?|host|attacker|srcip)\b\s*(?:=|:|\s)\s*["\'\[]?|by\s+)((?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?/i';
        if (preg_match_all($labeledIpv4, $message, $matches)) {
            foreach ($matches[1] as $candidate) {
                if ($this->isValidSourceIp($candidate)) {
                    return $candidate;
                }
            }
        }

        // 2) ค้นหา IPv6 ที่มีป้ายกำกับต้นทาง
        $labeledIpv6 = '/\b(?:src(?:_?ip)?|source|from|rhost|client|peer)\b\s*(?:=|:|\s)\s*\[?((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{1,4})\]?/i';
        if (preg_match_all($labeledIpv6, $message, $matches6)) {
            foreach ($matches6[1] as $candidate) {
                if ($this->isValidSourceIp($candidate)) {
                    return $candidate;
                }
            }
        }

        // 3) Fallback: ค้นหา IPv4 แรกที่ถูกต้องในข้อความ
        if (preg_match_all('/\b((?:\d{1,3}\.){3}\d{1,3})\b/', $message, $allIpv4)) {
            foreach ($allIpv4[1] as $candidate) {
                if ($this->isValidSourceIp($candidate)) {
                    return $candidate;
                }
            }
        }

        return null;
    }

    /**
     * จัดหมวดหมู่ event_type อัตโนมัติด้วย Regex
     * หมวดหมู่: AUTH_FAIL, CONFIG_CHANGE, INTERFACE_DOWN, FIREWALL_DROP, GENERAL
     */
    public function classifyEventType(string $message, string $priority = ''): string
    {
        // 1) การเข้าสู่ระบบล้มเหลว / Brute Force (รองรับ Cisco, Linux SSH, FortiGate, MikroTik)
        if (preg_match(
            '/(?:login\s+fail(?:ed|ure)?|failed\s+(?:password|login|auth(?:entication)?)|authentication\s+fail(?:ed|ure)?|invalid\s+user|bad\s+password|access\s+denied|login_failed|auth_fail|wrong\s+password|permission\s+denied\s+for\s+user|ssh.*failed|logdesc=["\']?[^"\']*login\s+fail)/i',
            $message
        ) === 1) {
            return 'AUTH_FAIL';
        }

        // 2) การแก้ไขค่าคอนฟิกอุปกรณ์เครือข่าย
        if (preg_match(
            '/(?:configured\s+from|SYS-\d-CONFIG_I|config(?:uration)?\s+(?:change|changed|modified|updated|saved|committed|sync)|entered\s+configuration\s+mode|commit\s+complete|running-config|startup-config|policy\s+modified|logdesc=["\']?(?:Object\s+attribute\s+configured|Attribute\s+configured|Configuration\s+changed))/i',
            $message
        ) === 1) {
            return 'CONFIG_CHANGE';
        }

        // 3) พอร์ตหรือลิงก์เครือข่ายล่ม
        if (preg_match(
            '/(?:link\s+down|changed\s+state\s+to\s+(?:administratively\s+)?down|LINEPROTO-\d-UPDOWN.*\bdown\b|LINK-\d-UPDOWN.*\bdown\b|interface\s+\S+.*\bdown\b|port\s+\S+.*\bdown\b|carrier\s+lost|bgp.*neighbor.*\bdown\b|ospf.*adjchg.*\bdown\b|status=["\']?down["\']?)/i',
            $message
        ) === 1) {
            return 'INTERFACE_DOWN';
        }

        // 4) Firewall ปิดกั้น / Drop ทราฟฟิก (รองรับ FortiGate action="deny"/"blocked"/"drop" และยี่ห้ออื่น)
        if (preg_match(
            '/(?:action\s*=\s*["\']?(?:drop|deny|block|blocked|reject|utm-block|ips-block)["\']?|fw[_-]?drop|acl[_-]?(?:deny|drop)|firewall.*(?:drop|deny|block)|(?:packet|connection|traffic|session)\s+(?:dropped|denied|blocked)|%\S*DENY\S*|intrusion\s+prevent|ips.*(?:drop|block)|\bdenied\s+(?:tcp|udp|icmp|ip)\b)/i',
            $message
        ) === 1) {
            return 'FIREWALL_DROP';
        }

        return 'GENERAL';
    }

    /**
     * ตรวจสอบว่าเป็น IP ที่ถูกต้องและไม่ใช่ค่า Placeholder (0.0.0.0 / 255.255.255.255)
     */
    private function isValidSourceIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        if ($ip === '0.0.0.0' || $ip === '255.255.255.255') {
            return false;
        }

        // กันกรณี Subnet Mask เช่น 255.255.255.0 หลุดมาเป็น src_ip
        if (str_starts_with($ip, '255.')) {
            return false;
        }

        return true;
    }

    private function looksLikeDate(string $value): bool
    {
        return preg_match('/^\d{4}[-\/]\d{2}[-\/]\d{2}$|^\d{2}[-\/]\d{2}[-\/]\d{4}$/', $value) === 1;
    }

    private function looksLikeTime(string $value): bool
    {
        return preg_match('/^\d{2}:\d{2}:\d{2}(?:\.\d+)?$/', $value) === 1;
    }

    private function looksLikeDateTime(string $value): bool
    {
        return preg_match('/^\d{4}[-\/]\d{2}[-\/]\d{2}[ T]\d{2}:\d{2}:\d{2}/', $value) === 1;
    }
}
