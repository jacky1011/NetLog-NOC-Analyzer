<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\View;
use App\Repositories\UserRepository;

Auth::startSession();

if (Auth::check()) {
    header('Location: index.php');
    exit;
}

$error             = Auth::pullFlash('flash_error');
$infoNotice        = null;
$freshInstallUser  = null;
$usernameVal       = '';

try {
    $pdo      = Database::getConnection();
    $userRepo = new UserRepository($pdo);

    if ($userRepo->countUsers() === 0) {
        $infoNotice = 'ยังไม่มีบัญชีผู้ดูแลระบบในฐานข้อมูล กรุณารัน sudo bash install.sh หรือ php cli/create_admin.php เพื่อสร้างบัญชีแอดมินแรก';
    } else {
        // แสดงสรุปเฉพาะโหมดติดตั้งใหม่ (เมื่อบัญชีแอดมินยังถูกตั้ง must_change_password = 1)
        // หมายเหตุ: ไม่แสดงรหัสผ่านจริงในหน้า HTML เพื่อความปลอดภัย
        $freshRow = $pdo->query(
            "SELECT username FROM users WHERE role = 'admin' AND is_active = 1 AND must_change_password = 1 ORDER BY id ASC LIMIT 1"
        )->fetch();
        if (is_array($freshRow) && !empty($freshRow['username'])) {
            $freshInstallUser = (string) $freshRow['username'];
        }
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $csrf        = $_POST['csrf_token'] ?? null;
        $usernameVal = trim((string) ($_POST['username'] ?? ''));
        $password    = (string) ($_POST['password'] ?? '');

        if (!Auth::verifyCsrf(is_string($csrf) ? $csrf : null)) {
            $error = 'คำขอไม่ถูกต้อง (Invalid CSRF Token) กรุณาลองใหม่อีกครั้ง';
        } elseif (($waitSec = Auth::getLockoutRemainingSeconds($pdo)) > 0) {
            $waitMin = (int) ceil($waitSec / 60);
            $error = "มีการพยายามเข้าสู่ระบบผิดพลาดเกินกำหนด กรุณารอประมาณ {$waitMin} นาทีแล้วลองใหม่อีกครั้ง";
        } elseif (Auth::attemptLogin($pdo, $usernameVal, $password)) {
            Auth::clearFailedLogins($pdo);
            header('Location: index.php');
            exit;
        } else {
            Auth::recordFailedLogin($pdo, $usernameVal);
            $error = 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง';
        }
    }
} catch (Throwable $e) {
    $error = 'ไม่สามารถเชื่อมต่อฐานข้อมูลได้ กรุณาตรวจสอบ config/database.php และนำเข้า database/schema.sql แล้ว';
}

$appName   = (string) app_config('app_name', 'NetLog NOC Analyzer');
$csrfToken = Auth::csrfToken();
?>
<!DOCTYPE html>
<html lang="th" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>เข้าสู่ระบบ — <?= View::e($appName) ?></title>
    <script>
        (function () {
            const savedTheme = localStorage.getItem('netlog-theme') || 'dark';
            document.documentElement.setAttribute('data-bs-theme', savedTheme);
        })();
    </script>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" crossorigin="anonymous">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" crossorigin="anonymous">
    <link href="assets/css/style.css" rel="stylesheet">
</head>
<body class="d-flex align-items-center justify-content-center min-vh-100 p-3">

<div class="card shadow-lg border noc-login-card">
    <div class="card-body p-4 p-sm-5">
        <div class="d-flex justify-content-between align-items-start mb-4">
            <div class="d-flex align-items-center gap-3">
                <span class="noc-brand-icon d-inline-flex align-items-center justify-content-center rounded-3" style="width:44px;height:44px;font-size:1.35rem;">
                    <i class="bi bi-activity"></i>
                </span>
                <div>
                    <h1 class="h5 mb-0 fw-bold"><?= View::e($appName) ?></h1>
                    <p class="text-body-secondary small mb-0">NOC Syslog Dashboard Sign In</p>
                </div>
            </div>
            <button type="button" class="btn btn-sm btn-outline-secondary" id="themeToggleBtn" title="สลับโหมด Dark / Light">
                <i class="bi bi-sun-fill" id="themeToggleIcon"></i>
            </button>
        </div>

        <?php if ($freshInstallUser !== null): ?>
            <div class="alert alert-warning small py-2" role="alert">
                <div class="fw-semibold mb-1">
                    <i class="bi bi-stars me-1"></i> โหมดติดตั้งใหม่ (Fresh Install Setup)
                </div>
                <div>
                    บัญชีผู้ดูแลระบบเริ่มต้น: <code><?= View::e($freshInstallUser) ?></code><br>
                    ใช้รหัสผ่านเริ่มต้นที่กำหนดไว้ใน <code>.env</code> หรือที่แสดงตอนรัน <code>install.sh</code> —
                    <strong>ระบบจะบังคับเปลี่ยนรหัสผ่านทันทีหลังเข้าสู่ระบบครั้งแรก</strong>
                </div>
            </div>
        <?php endif; ?>

        <?php if ($infoNotice !== null): ?>
            <div class="alert alert-info small py-2" role="alert">
                <i class="bi bi-info-circle me-1"></i>
                <?= View::e($infoNotice) ?>
            </div>
        <?php endif; ?>

        <?php if ($error !== null): ?>
            <div class="alert alert-danger small py-2" role="alert">
                <i class="bi bi-exclamation-triangle me-1"></i>
                <?= View::e($error) ?>
            </div>
        <?php endif; ?>

        <form method="post" action="login.php" autocomplete="off" novalidate>
            <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">

            <div class="mb-3">
                <label for="username" class="form-label small fw-semibold">ชื่อผู้ใช้ (Username)</label>
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-person"></i></span>
                    <input
                        type="text"
                        class="form-control"
                        id="username"
                        name="username"
                        value="<?= View::e($usernameVal) ?>"
                        placeholder="admin"
                        required
                        autofocus
                    >
                </div>
            </div>

            <div class="mb-4">
                <label for="password" class="form-label small fw-semibold">รหัสผ่าน (Password)</label>
                <div class="input-group">
                    <span class="input-group-text"><i class="bi bi-lock"></i></span>
                    <input
                        type="password"
                        class="form-control"
                        id="password"
                        name="password"
                        placeholder="••••••••"
                        required
                    >
                </div>
            </div>

            <button type="submit" class="btn btn-primary w-100 py-2 fw-semibold">
                <i class="bi bi-box-arrow-in-right me-1"></i> เข้าสู่ระบบ
            </button>
        </form>
    </div>
    <div class="card-footer text-center small text-body-secondary py-2">
        <?= \App\Core\LicenseGuard::renderLoginNotice() ?>
    </div>
</div>

<script src="assets/js/app.js"></script>
</body>
</html>
