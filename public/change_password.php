<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\View;
use App\Repositories\UserRepository;

Auth::requireAuth(true);

$currentUser = Auth::user();
$mustRotate  = Auth::mustChangePassword();
$pdo         = Database::getConnection();
$userRepo    = new UserRepository($pdo);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf            = $_POST['csrf_token'] ?? null;
    $currentPassword = (string) ($_POST['current_password'] ?? '');
    $newPassword     = (string) ($_POST['new_password'] ?? '');
    $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

    if (!Auth::verifyCsrf(is_string($csrf) ? $csrf : null)) {
        $_SESSION['flash_error'] = 'คำขอไม่ถูกต้อง (Invalid CSRF Token) กรุณาลองใหม่อีกครั้ง';
        header('Location: change_password.php');
        exit;
    }

    $userRow = $userRepo->findById((int) $currentUser['id']);
    if ($userRow === null) {
        Auth::logout();
        header('Location: login.php');
        exit;
    }

    if ($currentPassword === '' || !password_verify($currentPassword, (string) $userRow['password_hash'])) {
        $_SESSION['flash_error'] = 'รหัสผ่านปัจจุบันไม่ถูกต้อง';
    } elseif (strlen($newPassword) < 8) {
        $_SESSION['flash_error'] = 'รหัสผ่านใหม่ต้องมีความยาวอย่างน้อย 8 ตัวอักษร';
    } elseif ($newPassword !== $confirmPassword) {
        $_SESSION['flash_error'] = 'รหัสผ่านใหม่และการยืนยันรหัสผ่านไม่ตรงกัน';
    } elseif (password_verify($newPassword, (string) $userRow['password_hash'])) {
        $_SESSION['flash_error'] = 'รหัสผ่านใหม่ต้องไม่ซ้ำกับรหัสผ่านปัจจุบัน';
    } else {
        $newHash = password_hash($newPassword, PASSWORD_DEFAULT);
        $userRepo->updatePasswordHash((int) $userRow['id'], $newHash, true);
        Auth::clearMustChangePassword();
        session_regenerate_id(true);
        $_SESSION['flash_success'] = 'เปลี่ยนรหัสผ่านเรียบร้อยแล้ว';
        if ($mustRotate) {
            header('Location: index.php');
            exit;
        }
    }

    header('Location: change_password.php');
    exit;
}

$flashSuccess = Auth::pullFlash('flash_success');
$flashWarning = Auth::pullFlash('flash_warning');
$flashError   = Auth::pullFlash('flash_error');
$csrfToken    = Auth::csrfToken();

$pageTitle = 'เปลี่ยนรหัสผ่าน';
$activeNav = 'password';

$extraScripts = <<<'HTML'
<script>
document.querySelectorAll('[data-toggle-password]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        const input = document.getElementById(btn.getAttribute('data-toggle-password'));
        const icon  = btn.querySelector('i');
        if (!input || !icon) return;
        const isHidden = input.type === 'password';
        input.type = isHidden ? 'text' : 'password';
        icon.className = isHidden ? 'bi bi-eye-slash' : 'bi bi-eye';
    });
});
</script>
HTML;

require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="row justify-content-center">
    <div class="col-12 col-md-8 col-lg-5">
        <div class="mb-3">
            <a href="index.php" class="small text-decoration-none text-body-secondary">
                <i class="bi bi-arrow-left me-1"></i> กลับหน้า Dashboard
            </a>
        </div>

        <div class="card shadow-sm">
            <div class="card-header bg-transparent py-3">
                <h1 class="h5 fw-bold mb-0">
                    <i class="bi bi-key me-2 text-primary"></i>เปลี่ยนรหัสผ่านผู้ดูแลระบบ
                </h1>
                <div class="small text-body-secondary mt-1">
                    บัญชีที่ใช้งานอยู่: <strong><?= View::e($currentUser['username']) ?></strong>
                    (<?= View::e($currentUser['full_name']) ?>)
                </div>
            </div>

            <div class="card-body p-4">
                <?php if ($mustRotate || $flashWarning !== null): ?>
                    <div class="alert alert-warning small py-2" role="alert">
                        <i class="bi bi-shield-exclamation me-1"></i>
                        <?= View::e($flashWarning ?? 'บัญชีนี้ใช้รหัสผ่านเริ่มต้น กรุณาเปลี่ยนรหัสผ่านใหม่ทันทีเพื่อความปลอดภัยก่อนเริ่มใช้งานระบบ') ?>
                    </div>
                <?php endif; ?>

                <?php if ($flashSuccess !== null): ?>
                    <div class="alert alert-success alert-dismissible fade show small py-2" role="alert">
                        <i class="bi bi-check-circle me-1"></i> <?= View::e($flashSuccess) ?>
                        <button type="button" class="btn-close btn-close-sm" data-bs-dismiss="alert"></button>
                    </div>
                <?php endif; ?>

                <?php if ($flashError !== null): ?>
                    <div class="alert alert-danger alert-dismissible fade show small py-2" role="alert">
                        <i class="bi bi-exclamation-triangle me-1"></i> <?= View::e($flashError) ?>
                        <button type="button" class="btn-close btn-close-sm" data-bs-dismiss="alert"></button>
                    </div>
                <?php endif; ?>

                <form method="post" action="change_password.php" autocomplete="off">
                    <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">

                    <div class="mb-3">
                        <label for="current_password" class="form-label small fw-semibold">รหัสผ่านปัจจุบัน *</label>
                        <div class="input-group">
                            <input type="password" class="form-control" id="current_password" name="current_password" required autofocus>
                            <button class="btn btn-outline-secondary" type="button" data-toggle-password="current_password" aria-label="แสดง/ซ่อนรหัสผ่าน">
                                <i class="bi bi-eye"></i>
                            </button>
                        </div>
                    </div>

                    <div class="mb-3">
                        <label for="new_password" class="form-label small fw-semibold">รหัสผ่านใหม่ (อย่างน้อย 8 ตัวอักษร) *</label>
                        <div class="input-group">
                            <input type="password" class="form-control" id="new_password" name="new_password" minlength="8" required>
                            <button class="btn btn-outline-secondary" type="button" data-toggle-password="new_password" aria-label="แสดง/ซ่อนรหัสผ่าน">
                                <i class="bi bi-eye"></i>
                            </button>
                        </div>
                    </div>

                    <div class="mb-4">
                        <label for="confirm_password" class="form-label small fw-semibold">ยืนยันรหัสผ่านใหม่ *</label>
                        <div class="input-group">
                            <input type="password" class="form-control" id="confirm_password" name="confirm_password" minlength="8" required>
                            <button class="btn btn-outline-secondary" type="button" data-toggle-password="confirm_password" aria-label="แสดง/ซ่อนรหัสผ่าน">
                                <i class="bi bi-eye"></i>
                            </button>
                        </div>
                    </div>

                    <div class="d-grid gap-2">
                        <button type="submit" class="btn btn-primary fw-semibold">
                            <i class="bi bi-check2-circle me-1"></i> บันทึกรหัสผ่านใหม่
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
