<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\Updater;
use App\Core\View;

Auth::requireAdmin();

$currentUser = Auth::user();
$pdo         = Database::getConnection();
$checkResult = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? null;
    if (!Auth::verifyCsrf(is_string($csrf) ? $csrf : null)) {
        $_SESSION['flash_error'] = 'คำขอไม่ถูกต้อง (Invalid CSRF Token)';
        header('Location: update.php');
        exit;
    }

    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'save_repo') {
        $repoUrl = (string) ($_POST['repo_url'] ?? '');
        $branch  = (string) ($_POST['branch'] ?? 'main');
        $res     = Updater::saveRemoteConfig($pdo, $repoUrl, $branch, (string) $currentUser['username']);
        $_SESSION[$res['ok'] ? 'flash_success' : 'flash_error'] = $res['message'];
        header('Location: update.php');
        exit;
    }

    if ($action === 'check') {
        $checkResult = Updater::checkForUpdates();
        if (!$checkResult['ok']) {
            $_SESSION['flash_error'] = (string) ($checkResult['error'] ?? 'ตรวจสอบอัปเดตไม่สำเร็จ');
            header('Location: update.php');
            exit;
        }
    }

    if ($action === 'update_now') {
        $res = Updater::performUpdate($pdo, (string) $currentUser['username']);
        $_SESSION[$res['ok'] ? 'flash_success' : 'flash_error'] = $res['message'];
        header('Location: update.php');
        exit;
    }

    if ($action === 'rollback') {
        $res = Updater::rollback($pdo, (string) $currentUser['username']);
        $_SESSION[$res['ok'] ? 'flash_success' : 'flash_error'] = $res['message'];
        header('Location: update.php');
        exit;
    }
}

$flashSuccess = Auth::pullFlash('flash_success');
$flashError   = Auth::pullFlash('flash_error');
$status       = Updater::getLocalStatus();
$oneLiner     = Updater::buildOneLineInstallCommand((string) $status['repo_url'], (string) $status['branch']);
$csrfToken    = Auth::csrfToken();

$pageTitle = 'System Online Update';
$activeNav = 'update';
require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
    <div>
        <h1 class="h4 fw-bold mb-1">System Online Update &amp; 1-Line Installer</h1>
        <p class="text-body-secondary small mb-0">
            ตรวจสอบและอัปเดตโปรแกรมออนไลน์ในคลิกเดียวจาก GitHub / GitLab พร้อมสำรองค่าฐานข้อมูลและรัน Migration อัตโนมัติ
        </p>
    </div>
    <span class="badge text-bg-primary py-2 px-3 font-monospace">
        <i class="bi bi-tag me-1"></i> v<?= View::e((string) $status['version']) ?>
        <?= !empty($status['commit_short']) ? ' (' . View::e((string) $status['commit_short']) . ')' : '' ?>
    </span>
</div>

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

<div class="row g-4">
    <!-- Left Column: Version Status + Check & Run Update -->
    <div class="col-12 col-xl-7">
        <!-- Current Version & Action Card -->
        <div class="card shadow-sm mb-4">
            <div class="card-header bg-transparent d-flex justify-content-between align-items-center py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-cloud-arrow-down me-1 text-primary"></i> สถานะเวอร์ชันและการอัปเดตออนไลน์
                </h2>
                <?php if ($status['git_available']): ?>
                    <span class="badge text-bg-success">Git: Ready</span>
                <?php else: ?>
                    <span class="badge text-bg-warning">Git: Not Found</span>
                <?php endif; ?>
            </div>
            <div class="card-body">
                <dl class="row small mb-4">
                    <dt class="col-sm-4 text-body-secondary">เวอร์ชันปัจจุบัน</dt>
                    <dd class="col-sm-8 fw-bold font-monospace">v<?= View::e((string) $status['version']) ?></dd>

                    <dt class="col-sm-4 text-body-secondary">Git Commit / Branch</dt>
                    <dd class="col-sm-8 font-monospace">
                        <?= !empty($status['commit_short']) ? View::e((string) $status['commit_short']) : '<span class="text-body-secondary">ยังไม่เชื่อม .git</span>' ?>
                        &middot; branch: <code><?= View::e((string) $status['branch']) ?></code>
                    </dd>

                    <dt class="col-sm-4 text-body-secondary">อัปเดตล่าสุด</dt>
                    <dd class="col-sm-8 font-monospace">
                        <?= !empty($status['last_updated_at']) ? View::e((string) $status['last_updated_at'] . ' โดย ' . $status['last_updated_by']) : '-' ?>
                    </dd>
                </dl>

                <div class="d-flex flex-wrap gap-2">
                    <form method="post" action="update.php">
                        <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                        <input type="hidden" name="action" value="check">
                        <button type="submit" class="btn btn-primary" <?= !$status['git_available'] ? 'disabled' : '' ?>>
                            <i class="bi bi-arrow-repeat me-1"></i> ตรวจสอบอัปเดต (Check Now)
                        </button>
                    </form>

                    <?php if (!empty($status['previous_commit'])): ?>
                        <form method="post" action="update.php" onsubmit="return confirm('ยืนยันการ Rollback ย้อนกลับไปเวอร์ชันก่อนหน้า?');">
                            <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                            <input type="hidden" name="action" value="rollback">
                            <button type="submit" class="btn btn-outline-warning">
                                <i class="bi bi-arrow-counterclockwise me-1"></i> Rollback (<?= View::e(substr((string) $status['previous_commit'], 0, 7)) ?>)
                            </button>
                        </form>
                    <?php endif; ?>
                </div>

                <?php if ($checkResult !== null && $checkResult['ok']): ?>
                    <hr class="my-4">
                    <?php if ($checkResult['has_update']): ?>
                        <div class="alert alert-info mb-3">
                            <div class="fw-bold mb-1">
                                <i class="bi bi-stars me-1"></i>
                                พบเวอร์ชันใหม่!
                                <?= !empty($checkResult['remote_version']) ? 'v' . View::e((string) $checkResult['remote_version']) : '' ?>
                                (<code><?= View::e((string) $checkResult['remote_commit']) ?></code> &mdash; ใหม่กว่า <?= (int) $checkResult['behind_count'] ?> commit)
                            </div>
                            <?php if ($checkResult['commits'] !== []): ?>
                                <ul class="small font-monospace mb-3 ps-3">
                                    <?php foreach ($checkResult['commits'] as $line): ?>
                                        <li><?= View::e($line) ?></li>
                                    <?php endforeach; ?>
                                </ul>
                            <?php endif; ?>
                            <form method="post" action="update.php" onsubmit="return confirm('ยืนยันการอัปเดตระบบออนไลน์ตอนนี้? (ฐานข้อมูลและ config/database.php จะไม่ถูกลบ)');">
                                <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                                <input type="hidden" name="action" value="update_now">
                                <button type="submit" class="btn btn-success fw-semibold">
                                    <i class="bi bi-cloud-download me-1"></i> อัปเดตระบบตอนนี้ (1-Click Update)
                                </button>
                            </form>
                        </div>
                    <?php else: ?>
                        <div class="alert alert-success small mb-0">
                            <i class="bi bi-check-circle-fill me-1"></i>
                            ระบบของคุณเป็นเวอร์ชันล่าสุดแล้ว (v<?= View::e((string) $status['version']) ?> / <code><?= View::e((string) $checkResult['remote_commit']) ?></code>)
                        </div>
                    <?php endif; ?>
                <?php endif; ?>
            </div>
        </div>

        <!-- Git Repository Config Card -->
        <div class="card shadow-sm">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-git me-1 text-info"></i> ตั้งค่าแหล่งอัปเดต (Git Repository URL)
                </h2>
            </div>
            <div class="card-body">
                <form method="post" action="update.php" class="row g-3">
                    <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                    <input type="hidden" name="action" value="save_repo">

                    <div class="col-12 col-md-9">
                        <label class="form-label small fw-semibold mb-1">Repository URL (HTTPS)</label>
                        <input
                            type="url"
                            class="form-control form-control-sm font-monospace"
                            name="repo_url"
                            value="<?= View::e((string) $status['repo_url']) ?>"
                            placeholder="https://github.com/your-org/netlog-noc-analyzer.git"
                        >
                    </div>
                    <div class="col-12 col-md-3">
                        <label class="form-label small fw-semibold mb-1">Branch</label>
                        <input
                            type="text"
                            class="form-control form-control-sm font-monospace"
                            name="branch"
                            value="<?= View::e((string) $status['branch']) ?>"
                            placeholder="main"
                            required
                        >
                    </div>
                    <div class="col-12">
                        <button type="submit" class="btn btn-sm btn-outline-primary">
                            <i class="bi bi-save me-1"></i> บันทึกแหล่งอัปเดต
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <!-- Right Column: aaPanel-Style 1-Line Ubuntu Installer -->
    <div class="col-12 col-xl-5">
        <div class="card shadow-sm mb-4">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-terminal-fill me-1 text-success"></i> คำสั่งติดตั้ง 1 บรรทัดบน Ubuntu Server (สไตล์ aaPanel)
                </h2>
            </div>
            <div class="card-body small">
                <p class="text-body-secondary">
                    เมื่อนำโปรเจกต์ขึ้น GitHub แล้ว สามารถนำคำสั่งบรรทัดเดียวด้านล่างไปวางบนเครื่อง Ubuntu Server 22.04 / 24.04 เครื่องใหม่เพื่อติดตั้งครบชุด (Web + DB + UDP 514 + UFW + Auto-Update) ได้ทันที:
                </p>
                <?php if ($oneLiner !== null): ?>
                    <pre class="log-raw-box mb-3"><?= View::e($oneLiner) ?></pre>
                <?php else: ?>
                    <pre class="log-raw-box mb-3">curl -fsSL "https://raw.githubusercontent.com/&lt;USER&gt;/&lt;REPO&gt;/main/deploy/ubuntu/online-install.sh" -o install_netlog.sh &amp;&amp; sudo NETLOG_REPO_URL="https://github.com/&lt;USER&gt;/&lt;REPO&gt;.git" bash install_netlog.sh</pre>
                    <div class="text-body-secondary">
                        * ใส่ GitHub URL ด้านซ้ายแล้วกดบันทึก ระบบจะสร้างคำสั่งพร้อมคัดลอกให้อัตโนมัติครับ
                    </div>
                <?php endif; ?>
            </div>
        </div>

        <div class="card shadow-sm">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-shield-check me-1 text-primary"></i> สิ่งที่ระบบรับประกันระหว่างอัปเดต
                </h2>
            </div>
            <div class="card-body small">
                <ul class="mb-0 ps-3 d-grid gap-2">
                    <li>ข้อมูล Log ทั้งหมด, บัญชีผู้ใช้, กฎ Alert และค่าใน <code>app_settings</code> <strong>ไม่หาย</strong></li>
                    <li>สำรองและคืนค่า <code>config/database.php</code> ให้อัตโนมัติหลังดึงโค้ดใหม่</li>
                    <li>รัน <strong>Database Auto-Migration</strong> (`SchemaInstaller`) สร้างตาราง/คอลัมน์ใหม่ให้อัตโนมัติ</li>
                    <li>รีสตาร์ทตัวรับ Syslog (`netlog-collector.service`) ให้อัตโนมัติบน Ubuntu Server</li>
                    <li>บันทึก Commit เดิมไว้ให้กด <strong>Rollback</strong> ย้อนกลับได้ทันทีใน 1 คลิก</li>
                </ul>
            </div>
        </div>
    </div>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
