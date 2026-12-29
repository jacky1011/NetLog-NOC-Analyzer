<?php
declare(strict_types=1);

namespace App\Core;

use App\Repositories\UserRepository;
use PDO;

/**
 * Authentication, Session Hardening & CSRF Protection
 */
final class Auth
{
    public const MAX_LOGIN_ATTEMPTS  = 5;
    public const LOCKOUT_WINDOW_MINS = 15;

    private static bool $headersSent = false;

    /**
     * ส่ง HTTP Security Headers ป้องกัน Clickjacking, MIME Sniffing และ XSS
     */
    public static function sendSecurityHeaders(): void
    {
        if (self::$headersSent || PHP_SAPI === 'cli' || headers_sent()) {
            return;
        }
        self::$headersSent = true;

        header('X-Frame-Options: DENY');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
        header(
            "Content-Security-Policy: default-src 'self'; "
            . "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            . "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            . "font-src 'self' https://cdn.jsdelivr.net; "
            . "img-src 'self' data:; "
            . "connect-src 'self'; "
            . "frame-ancestors 'none'; "
            . "base-uri 'self'; "
            . "form-action 'self'"
        );
    }

    /**
     * เริ่ม Session ด้วยค่าความปลอดภัยที่เหมาะสม
     */
    public static function startSession(): void
    {
        self::sendSecurityHeaders();
        LicenseGuard::startOutputGuard();

        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $sessionCfg = (array) app_config('session', []);
        $sessionName = (string) ($sessionCfg['name'] ?? 'NETLOG_SID');
        $secure = (bool) ($sessionCfg['cookie_secure'] ?? false);
        $httponly = (bool) ($sessionCfg['cookie_httponly'] ?? true);
        $samesite = (string) ($sessionCfg['cookie_samesite'] ?? 'Lax');

        // ตรวจจับ HTTPS อัตโนมัติถ้าเปิดผ่าน TLS
        if (!$secure && (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')) {
            $secure = true;
        }

        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');

        session_name($sessionName);
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $secure,
            'httponly' => $httponly,
            'samesite' => $samesite,
        ]);

        session_start();

        // ตรวจสอบ Idle Timeout
        $idleTimeout = (int) ($sessionCfg['idle_timeout'] ?? 1800);
        if (isset($_SESSION['user_id'], $_SESSION['last_activity'])) {
            if ((time() - (int) $_SESSION['last_activity']) > $idleTimeout) {
                self::logout();
                self::startSession();
                $_SESSION['flash_error'] = 'เซสชันหมดอายุเนื่องจากไม่มีการใช้งาน กรุณาเข้าสู่ระบบใหม่';
                return;
            }
            $_SESSION['last_activity'] = time();
        }
    }

    /**
     * ตรวจสอบรหัสผ่านและสร้าง Session ใหม่
     */
    public static function attemptLogin(PDO $pdo, string $username, string $password): bool
    {
        self::startSession();

        if (!LicenseGuard::verifyIntegrity()) {
            return false;
        }

        $username = trim($username);
        if ($username === '' || $password === '') {
            return false;
        }

        $repo = new UserRepository($pdo);
        $user = $repo->findByUsername($username);

        if ($user === null || (int) $user['is_active'] !== 1) {
            // ทำ dummy verify เพื่อลดความแตกต่างของเวลา (timing attack mitigation)
            password_verify($password, '$2y$10$abcdefghijklmnopqrstuv1234567890123456789012345678901');
            return false;
        }

        if (!password_verify($password, (string) $user['password_hash'])) {
            return false;
        }

        // Rehash อัตโนมัติหาก PHP อัปเกรดอัลกอริทึมหรือ cost (คงสถานะ must_change_password เดิมไว้)
        if (password_needs_rehash((string) $user['password_hash'], PASSWORD_DEFAULT)) {
            $repo->updatePasswordHash((int) $user['id'], password_hash($password, PASSWORD_DEFAULT), false);
        }

        session_regenerate_id(true);

        $_SESSION['user_id']              = (int) $user['id'];
        $_SESSION['username']             = (string) $user['username'];
        $_SESSION['full_name']            = (string) $user['full_name'];
        $_SESSION['role']                 = (string) $user['role'];
        $_SESSION['must_change_password'] = ((int) ($user['must_change_password'] ?? 0) === 1);
        $_SESSION['last_activity']        = time();
        $_SESSION['csrf_token']           = bin2hex(random_bytes(32));

        $repo->updateLastLogin((int) $user['id']);

        return true;
    }

    /**
     * ตรวจสอบว่าล็อกอินแล้วหรือไม่
     */
    public static function check(): bool
    {
        self::startSession();
        if (!LicenseGuard::verifyIntegrity()) {
            return false;
        }
        return isset($_SESSION['user_id']) && (int) $_SESSION['user_id'] > 0;
    }

    /**
     * คืนข้อมูลผู้ใช้ปัจจุบันใน Session
     *
     * @return array{id:int,username:string,full_name:string,role:string}|null
     */
    public static function user(): ?array
    {
        if (!self::check()) {
            return null;
        }

        return [
            'id'                   => (int) $_SESSION['user_id'],
            'username'             => (string) $_SESSION['username'],
            'full_name'            => (string) $_SESSION['full_name'],
            'role'                 => (string) $_SESSION['role'],
            'must_change_password' => !empty($_SESSION['must_change_password']),
        ];
    }

    /**
     * บังคับให้ต้องเข้าสู่ระบบก่อนใช้งานหน้าเว็บ และบังคับเปลี่ยนรหัสผ่านเมื่อ must_change_password = 1
     */
    public static function requireAuth(bool $allowPendingPasswordChange = false): void
    {
        if (!self::check()) {
            header('Location: login.php');
            exit;
        }

        if (!$allowPendingPasswordChange && !empty($_SESSION['must_change_password'])) {
            $script = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
            if ($script !== 'change_password.php' && $script !== 'logout.php') {
                $_SESSION['flash_warning'] = 'กรุณาเปลี่ยนรหัสผ่านเริ่มต้นก่อนเริ่มใช้งานระบบ (First-Login Security Rotation)';
                header('Location: change_password.php');
                exit;
            }
        }
    }

    /**
     * ตรวจสอบว่าผู้ใช้ปัจจุบันถูกบังคับเปลี่ยนรหัสผ่านหรือไม่
     */
    public static function mustChangePassword(): bool
    {
        self::startSession();
        return !empty($_SESSION['must_change_password']);
    }

    /**
     * เคลียร์ flag บังคับเปลี่ยนรหัสผ่านใน Session หลังเปลี่ยนสำเร็จ
     */
    public static function clearMustChangePassword(): void
    {
        self::startSession();
        $_SESSION['must_change_password'] = false;
    }

    /**
     * บังคับให้ต้องเป็นสิทธิ์ admin เท่านั้น
     */
    public static function requireAdmin(): void
    {
        self::requireAuth();
        if (($_SESSION['role'] ?? '') !== 'admin') {
            http_response_code(403);
            exit('Forbidden: Admin privileges required.');
        }
    }

    /**
     * ออกจากระบบและทำลาย Session Cookie
     */
    public static function logout(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            self::startSession();
        }

        $_SESSION = [];

        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                [
                    'expires'  => time() - 42000,
                    'path'     => $params['path'],
                    'domain'   => $params['domain'],
                    'secure'   => (bool) $params['secure'],
                    'httponly' => (bool) $params['httponly'],
                    'samesite' => $params['samesite'] ?? 'Lax',
                ]
            );
        }

        session_destroy();
    }

    /**
     * สร้างหรือดึง CSRF Token ประจำ Session
     */
    public static function csrfToken(): string
    {
        self::startSession();
        if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }

        return $_SESSION['csrf_token'];
    }

    /**
     * ตรวจสอบความถูกต้องของ CSRF Token
     */
    public static function verifyCsrf(?string $token): bool
    {
        self::startSession();
        if ($token === null || $token === '' || empty($_SESSION['csrf_token'])) {
            return false;
        }

        return hash_equals((string) $_SESSION['csrf_token'], $token);
    }

    /**
     * ตรวจสอบว่า IP ปัจจุบันถูกล็อกชั่วคราวเนื่องจากล็อกอินผิดเกินกำหนดหรือไม่
     * คืนจำนวนวินาทีที่ต้องรอ (0 = ไม่ถูกล็อก)
     */
    public static function getLockoutRemainingSeconds(PDO $pdo): int
    {
        $ip     = self::getClientIp();
        $window = self::LOCKOUT_WINDOW_MINS * 60;
        $since  = date('Y-m-d H:i:s', time() - $window);

        $stmt = $pdo->prepare(
            'SELECT COUNT(*) AS cnt, MIN(attempted_at) AS first_at
             FROM login_attempts
             WHERE ip_address = :ip AND attempted_at >= :since'
        );
        $stmt->execute([':ip' => $ip, ':since' => $since]);
        $row = $stmt->fetch();

        if ($row === false || (int) $row['cnt'] < self::MAX_LOGIN_ATTEMPTS) {
            return 0;
        }

        $firstTs = strtotime((string) $row['first_at']);
        if ($firstTs === false) {
            return 60;
        }

        return max(1, ($firstTs + $window) - time());
    }

    /**
     * บันทึกการล็อกอินที่ล้มเหลวเพื่อป้องกัน Brute-Force
     */
    public static function recordFailedLogin(PDO $pdo, string $username): void
    {
        $ip = self::getClientIp();

        $stmt = $pdo->prepare(
            'INSERT INTO login_attempts (ip_address, username, attempted_at)
             VALUES (:ip, :username, :now)'
        );
        $stmt->execute([
            ':ip'       => $ip,
            ':username' => mb_substr(trim($username), 0, 50),
            ':now'      => date('Y-m-d H:i:s'),
        ]);

        // ล้าง record เก่ากว่า 1 วันเป็นระยะ
        $cleanup = $pdo->prepare('DELETE FROM login_attempts WHERE attempted_at < :cutoff');
        $cleanup->execute([':cutoff' => date('Y-m-d H:i:s', time() - 86400)]);
    }

    /**
     * ล้างประวัติการล็อกอินผิดของ IP ปัจจุบันเมื่อล็อกอินสำเร็จ
     */
    public static function clearFailedLogins(PDO $pdo): void
    {
        $stmt = $pdo->prepare('DELETE FROM login_attempts WHERE ip_address = :ip');
        $stmt->execute([':ip' => self::getClientIp()]);
    }

    /**
     * คืนค่า IP จริงของ Client (ใช้ REMOTE_ADDR เสมอเพื่อป้องกันการปลอม X-Forwarded-For)
     */
    public static function getClientIp(): string
    {
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        return filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : '0.0.0.0';
    }

    /**
     * ดึง Flash message และลบทิ้งทันที
     */
    public static function pullFlash(string $key): ?string
    {
        self::startSession();
        if (!isset($_SESSION[$key])) {
            return null;
        }
        $msg = (string) $_SESSION[$key];
        unset($_SESSION[$key]);
        return $msg;
    }
}
