<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\View;
use App\Repositories\AlertRepository;
use App\Services\TelegramNotifier;

Auth::requireAuth();

$currentUser = Auth::user();
$isAdmin     = ($currentUser !== null && ($currentUser['role'] ?? '') === 'admin');

$pdo       = Database::getConnection();
$alertRepo = new AlertRepository($pdo);
$telegram  = new TelegramNotifier();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!$isAdmin) {
        http_response_code(403);
        $_SESSION['flash_error'] = 'เฉพาะผู้ดูแลระบบ (admin) เท่านั้นที่สามารถแก้ไขกฎแจ้งเตือนได้';
        header('Location: alerts.php');
        exit;
    }

    $csrf = $_POST['csrf_token'] ?? null;
    if (!Auth::verifyCsrf(is_string($csrf) ? $csrf : null)) {
        $_SESSION['flash_error'] = 'Invalid CSRF Token กรุณาลองใหม่อีกครั้ง';
        header('Location: alerts.php');
        exit;
    }

    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'create') {
        $ruleName  = trim((string) ($_POST['rule_name'] ?? ''));
        $keyword   = trim((string) ($_POST['keyword'] ?? ''));
        $eventType = trim((string) ($_POST['event_type'] ?? ''));
        $severity  = trim((string) ($_POST['severity_filter'] ?? ''));

        if ($ruleName === '' || ($keyword === '' && $eventType === '' && $severity === '')) {
            $_SESSION['flash_error'] = 'กรุณาระบุชื่อกฎ และเงื่อนไขอย่างน้อย 1 อย่าง (Keyword, Event Type หรือ Severity)';
        } else {
            $alertRepo->createRule([
                'rule_name'           => $ruleName,
                'keyword'             => $keyword,
                'event_type'          => $eventType,
                'severity_filter'     => $severity,
                'threshold_count'     => (int) ($_POST['threshold_count'] ?? 1),
                'time_window_minutes' => (int) ($_POST['time_window_minutes'] ?? 5),
                'group_by_field'      => (string) ($_POST['group_by_field'] ?? 'none'),
                'cooldown_minutes'    => (int) ($_POST['cooldown_minutes'] ?? 10),
                'is_active'           => 1,
            ]);
            $_SESSION['flash_success'] = 'เพิ่มกฎแจ้งเตือนเรียบร้อยแล้ว';
        }
    } elseif ($action === 'toggle') {
        $ruleId   = (int) ($_POST['rule_id'] ?? 0);
        $isActive = (int) ($_POST['is_active'] ?? 0) === 1;
        if ($ruleId > 0) {
            $alertRepo->toggleRule($ruleId, $isActive);
            $_SESSION['flash_success'] = $isActive ? 'เปิดใช้งานกฎแจ้งเตือนแล้ว' : 'ปิดใช้งานกฎแจ้งเตือนชั่วคราวแล้ว';
        }
    } elseif ($action === 'delete') {
        $ruleId = (int) ($_POST['rule_id'] ?? 0);
        if ($ruleId > 0) {
            $alertRepo->deleteRule($ruleId);
            $_SESSION['flash_success'] = 'ลบกฎแจ้งเตือนเรียบร้อยแล้ว';
        }
    }

    header('Location: alerts.php');
    exit;
}

$flashSuccess = Auth::pullFlash('flash_success');
$flashError   = Auth::pullFlash('flash_error');

$rules      = $alertRepo->getAllRules();
$history    = $alertRepo->getRecentHistory(25);
$csrfToken  = Auth::csrfToken();
$priorities = ['Emergency', 'Alert', 'Critical', 'Error', 'Warning', 'Notice', 'Info', 'Debug'];
$eventTypes = ['AUTH_FAIL', 'CONFIG_CHANGE', 'INTERFACE_DOWN', 'FIREWALL_DROP', 'GENERAL'];

$pageTitle = 'Alert Rules & History';
$activeNav = 'alerts';
require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
    <div>
        <h1 class="h4 fw-bold mb-1">Alert Rules &amp; Telegram Notifications</h1>
        <p class="text-body-secondary small mb-0">
            จัดการเงื่อนไขตรวจจับความผิดปกติสำหรับ <code>cli/alert_monitor.php</code> (รันทุก 1 นาทีผ่าน Task Scheduler)
        </p>
    </div>

    <div>
        <?php if ($telegram->isConfigured()): ?>
            <span class="badge text-bg-success py-2 px-3">
                <i class="bi bi-telegram me-1"></i> Telegram Bot: Enabled
            </span>
        <?php else: ?>
            <span class="badge text-bg-warning py-2 px-3">
                <i class="bi bi-telegram me-1"></i> Telegram Bot: Not Configured (ตั้งค่าที่ config/app.php)
            </span>
        <?php endif; ?>
    </div>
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

<!-- Create Alert Rule Form (Admin Only) -->
<?php if ($isAdmin): ?>
<div class="card shadow-sm mb-4">
    <div class="card-header bg-transparent py-3">
        <h2 class="h6 fw-semibold mb-0">
            <i class="bi bi-plus-circle me-1 text-primary"></i> เพิ่มกฎแจ้งเตือนใหม่
        </h2>
    </div>
    <div class="card-body">
        <form method="post" action="alerts.php" class="row g-3">
            <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
            <input type="hidden" name="action" value="create">

            <div class="col-12 col-md-4">
                <label class="form-label small fw-semibold mb-1">ชื่อกฎ (Rule Name) *</label>
                <input type="text" class="form-control form-control-sm" name="rule_name" placeholder="เช่น SSH Brute Force Detection" required>
            </div>

            <div class="col-12 col-md-4">
                <label class="form-label small fw-semibold mb-1">คำค้นหาใน Message (Keyword)</label>
                <input type="text" class="form-control form-control-sm" name="keyword" placeholder="เช่น login failure, link down, configured from">
            </div>

            <div class="col-12 col-md-2">
                <label class="form-label small fw-semibold mb-1">Event Type</label>
                <select class="form-select form-select-sm" name="event_type">
                    <option value="">-- ไม่ระบุ --</option>
                    <?php foreach ($eventTypes as $et): ?>
                        <option value="<?= View::e($et) ?>"><?= View::e($et) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="col-12 col-md-2">
                <label class="form-label small fw-semibold mb-1">Severity Filter</label>
                <select class="form-select form-select-sm" name="severity_filter">
                    <option value="">-- ทั้งหมด --</option>
                    <?php foreach ($priorities as $p): ?>
                        <option value="<?= View::e($p) ?>"><?= View::e($p) ?></option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="col-6 col-md-2">
                <label class="form-label small fw-semibold mb-1">เกิดซ้ำ (&ge; ครั้ง)</label>
                <input type="number" class="form-control form-control-sm" name="threshold_count" value="5" min="1" max="10000" required>
            </div>

            <div class="col-6 col-md-2">
                <label class="form-label small fw-semibold mb-1">ภายในกี่นาที</label>
                <input type="number" class="form-control form-control-sm" name="time_window_minutes" value="5" min="1" max="1440" required>
            </div>

            <div class="col-6 col-md-3">
                <label class="form-label small fw-semibold mb-1">จัดกลุ่มตาม (Group By)</label>
                <select class="form-select form-select-sm" name="group_by_field">
                    <option value="src_ip">Source IP (เหมาะกับ Brute Force)</option>
                    <option value="hostname">Hostname / อุปกรณ์</option>
                    <option value="none">ไม่แยกกลุ่ม (นับรวมทั้งหมด)</option>
                </select>
            </div>

            <div class="col-6 col-md-2">
                <label class="form-label small fw-semibold mb-1">Cooldown (นาที)</label>
                <input type="number" class="form-control form-control-sm" name="cooldown_minutes" value="10" min="1" max="1440" required>
            </div>

            <div class="col-12 col-md-3 d-flex align-items-end">
                <button type="submit" class="btn btn-sm btn-primary w-100">
                    <i class="bi bi-save me-1"></i> บันทึกกฎแจ้งเตือน
                </button>
            </div>
        </form>
        <div class="form-text mt-2">
            หมายเหตุ: หากระบุทั้ง Event Type และ Keyword ระบบจะตรวจจับเมื่อเข้าเงื่อนไขอย่างใดอย่างหนึ่ง เพื่อรองรับรูปแบบ Log หลากหลายยี่ห้อ
        </div>
    </div>
</div>
<?php endif; ?>

<!-- Existing Rules Table -->
<div class="card shadow-sm mb-4">
    <div class="card-header bg-transparent py-3">
        <h2 class="h6 fw-semibold mb-0">
            <i class="bi bi-list-check me-1 text-info"></i> รายการกฎแจ้งเตือนทั้งหมด (<?= count($rules) ?>)
        </h2>
    </div>
    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead class="noc-table-head">
                <tr>
                    <th class="ps-3">ชื่อกฎ</th>
                    <th>เงื่อนไข (Event / Keyword / Severity)</th>
                    <th>เกณฑ์แจ้งเตือน</th>
                    <th>Group By</th>
                    <th>Cooldown</th>
                    <th>แจ้งเตือนล่าสุด</th>
                    <th>สถานะ</th>
                    <th class="text-end pe-3">จัดการ</th>
                </tr>
            </thead>
            <tbody>
            <?php if ($rules === []): ?>
                <tr><td colspan="8" class="text-center text-body-secondary py-4">ยังไม่มีกฎแจ้งเตือน</td></tr>
            <?php else: ?>
                <?php foreach ($rules as $r): ?>
                    <tr>
                        <td class="ps-3 fw-semibold"><?= View::e((string) $r['rule_name']) ?></td>
                        <td class="small">
                            <?php if (!empty($r['event_type'])): ?>
                                <span class="badge <?= View::e(View::eventTypeBadgeClass((string) $r['event_type'])) ?> me-1">
                                    <?= View::e((string) $r['event_type']) ?>
                                </span>
                            <?php endif; ?>
                            <?php if (!empty($r['keyword'])): ?>
                                <code class="me-1"><?= View::e((string) $r['keyword']) ?></code>
                            <?php endif; ?>
                            <?php if (!empty($r['severity_filter'])): ?>
                                <span class="badge <?= View::e(View::severityBadgeClass((string) $r['severity_filter'])) ?>">
                                    <?= View::e((string) $r['severity_filter']) ?>
                                </span>
                            <?php endif; ?>
                        </td>
                        <td class="small">
                            &ge; <strong><?= (int) $r['threshold_count'] ?></strong> ครั้ง / <?= (int) $r['time_window_minutes'] ?> นาที
                        </td>
                        <td class="small font-monospace"><?= View::e((string) $r['group_by_field']) ?></td>
                        <td class="small"><?= (int) $r['cooldown_minutes'] ?> นาที</td>
                        <td class="small font-monospace text-body-secondary">
                            <?= !empty($r['last_triggered_at']) ? View::e((string) $r['last_triggered_at']) : '-' ?>
                        </td>
                        <td>
                            <?php if ((int) $r['is_active'] === 1): ?>
                                <span class="badge text-bg-success">Active</span>
                            <?php else: ?>
                                <span class="badge text-bg-secondary">Paused</span>
                            <?php endif; ?>
                        </td>
                        <td class="text-end pe-3 text-nowrap">
                            <?php if ($isAdmin): ?>
                                <form method="post" action="alerts.php" class="d-inline">
                                    <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                                    <input type="hidden" name="action" value="toggle">
                                    <input type="hidden" name="rule_id" value="<?= (int) $r['id'] ?>">
                                    <input type="hidden" name="is_active" value="<?= (int) $r['is_active'] === 1 ? '0' : '1' ?>">
                                    <button type="submit" class="btn btn-sm btn-outline-secondary py-0 px-2">
                                        <?= (int) $r['is_active'] === 1 ? 'ปิดชั่วคราว' : 'เปิดใช้งาน' ?>
                                    </button>
                                </form>
                                <form method="post" action="alerts.php" class="d-inline" onsubmit="return confirm('ยืนยันการลบกฎแจ้งเตือนนี้?');">
                                    <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                                    <input type="hidden" name="action" value="delete">
                                    <input type="hidden" name="rule_id" value="<?= (int) $r['id'] ?>">
                                    <button type="submit" class="btn btn-sm btn-outline-danger py-0 px-2">
                                        <i class="bi bi-trash"></i>
                                    </button>
                                </form>
                            <?php else: ?>
                                <span class="small text-body-secondary">Read-only</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Recent Alert History -->
<div class="card shadow-sm">
    <div class="card-header bg-transparent py-3">
        <h2 class="h6 fw-semibold mb-0">
            <i class="bi bi-clock-history me-1 text-warning"></i> ประวัติการตรวจจับและส่งแจ้งเตือนล่าสุด
        </h2>
    </div>
    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead class="noc-table-head">
                <tr>
                    <th class="ps-3" style="width:165px;">เวลาที่ตรวจพบ</th>
                    <th>กฎแจ้งเตือน</th>
                    <th>เป้าหมาย (IP/Host)</th>
                    <th class="text-end">จำนวนครั้ง</th>
                    <th>Telegram</th>
                    <th class="pe-3">รายละเอียดสรุป</th>
                </tr>
            </thead>
            <tbody>
            <?php if ($history === []): ?>
                <tr><td colspan="6" class="text-center text-body-secondary py-4">ยังไม่มีประวัติการแจ้งเตือน</td></tr>
            <?php else: ?>
                <?php foreach ($history as $h): ?>
                    <tr>
                        <td class="ps-3 small font-monospace text-nowrap"><?= View::e((string) $h['triggered_at']) ?></td>
                        <td class="small fw-semibold"><?= View::e((string) $h['rule_name']) ?></td>
                        <td class="small font-monospace"><?= View::e((string) $h['group_value']) ?></td>
                        <td class="text-end fw-bold text-danger"><?= number_format((int) $h['matched_count']) ?></td>
                        <td>
                            <?php if ((int) $h['telegram_sent'] === 1): ?>
                                <span class="badge text-bg-success">Sent</span>
                            <?php else: ?>
                                <span class="badge text-bg-secondary">Logged Only</span>
                            <?php endif; ?>
                        </td>
                        <td class="pe-3 small log-message-cell"><?= View::e((string) $h['summary_message']) ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
