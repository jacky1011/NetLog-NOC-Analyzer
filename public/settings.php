<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\View;
use App\Repositories\SettingsRepository;
use App\Services\LogParser;
use App\Services\TelegramNotifier;

Auth::requireAdmin();

$currentUser  = Auth::user();
$pdo          = Database::getConnection();
$settingsRepo = new SettingsRepository($pdo);

$testResult = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? null;
    if (!Auth::verifyCsrf(is_string($csrf) ? $csrf : null)) {
        $_SESSION['flash_error'] = 'คำขอไม่ถูกต้อง (Invalid CSRF Token) กรุณาลองใหม่อีกครั้ง';
        header('Location: settings.php');
        exit;
    }

    $action = (string) ($_POST['action'] ?? 'save');

    if ($action === 'backfill_analytics') {
        set_time_limit(120);
        $parser     = new LogParser();
        $selectStmt = $pdo->prepare(
            'SELECT id, hostname, message FROM syslog_entries
             WHERE id > :last_id
               AND (device_name IS NULL OR (dst_ip IS NULL AND app_service IS NULL AND dst_domain IS NULL))
             ORDER BY id ASC
             LIMIT 500'
        );
        $updateStmt = $pdo->prepare(
            'UPDATE syslog_entries
             SET device_name = :device_name,
                 dst_ip = :dst_ip,
                 dst_port = :dst_port,
                 dst_domain = :dst_domain,
                 app_service = :app_service,
                 username = :username,
                 dst_country = :dst_country,
                 bytes_total = :bytes_total
             WHERE id = :id'
        );

        $lastId    = 0;
        $updated   = 0;
        $maxPerReq = 25000;

        while ($updated < $maxPerReq) {
            $selectStmt->bindValue(':last_id', $lastId, PDO::PARAM_INT);
            $selectStmt->execute();
            $rows = $selectStmt->fetchAll();
            if ($rows === []) {
                break;
            }

            $pdo->beginTransaction();
            try {
                foreach ($rows as $r) {
                    $lastId     = (int) $r['id'];
                    $msg        = (string) $r['message'];
                    $host       = (string) $r['hostname'];
                    $deviceName = $parser->extractDeviceName($msg, $host);
                    $meta       = $parser->extractTrafficMetadata($msg);

                    $updateStmt->execute([
                        ':device_name' => $deviceName,
                        ':dst_ip'      => $meta['dst_ip'],
                        ':dst_port'    => $meta['dst_port'],
                        ':dst_domain'  => $meta['dst_domain'],
                        ':app_service' => $meta['app_service'],
                        ':username'    => $meta['username'],
                        ':dst_country' => $meta['dst_country'],
                        ':bytes_total' => $meta['bytes_total'],
                        ':id'          => $lastId,
                    ]);
                    $updated++;
                }
                $pdo->commit();
            } catch (Throwable $txErr) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $txErr;
            }
        }

        $_SESSION['flash_success'] = "สกัดข้อมูล Analytics ย้อนหลังเรียบร้อยแล้ว ({$updated} แถว) — เปิดดูที่หน้า Traffic Analytics ได้เลยครับ";
        header('Location: settings.php');
        exit;
    }

    if ($action === 'test_telegram') {
        $telegram = new TelegramNotifier();
        $msg = "✅ <b>[NetLog NOC Analyzer]</b>\nทดสอบส่งข้อความจากหน้า Admin Settings สำเร็จ!\n👤 โดย: "
            . htmlspecialchars((string) $currentUser['username'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
            . "\n🕒 เวลา: " . date('Y-m-d H:i:s');
        $res = $telegram->sendHtmlMessage($msg);

        if ($res['ok']) {
            $_SESSION['flash_success'] = 'ส่งข้อความทดสอบเข้า Telegram เรียบร้อยแล้ว!';
        } else {
            $_SESSION['flash_error'] = 'ส่ง Telegram ไม่สำเร็จ: ' . ($res['error'] ?? 'Unknown error');
        }
        header('Location: settings.php');
        exit;
    }

    // บันทึกการตั้งค่าทั้งหมด
    $logDir = trim((string) ($_POST['log_directory'] ?? ''));
    if ($logDir === '' || str_contains($logDir, "\0") || preg_match('#(^|[\\\\/])\.\.([\\\\/]|$)#', $logDir) === 1) {
        $_SESSION['flash_error'] = 'กรุณาระบุ Path ของ Log Directory ให้ถูกต้อง (ไม่อนุญาตให้มี ..)';
        header('Location: settings.php');
        exit;
    }

    // ตัดเครื่องหมาย \ หรือ / ท้ายสุดออก (ยกเว้นกรณี root เช่น C:\)
    if (strlen($logDir) > 3) {
        $logDir = rtrim($logDir, "\\/");
    }

    $batchSize     = max(50, min(5000, (int) ($_POST['batch_size'] ?? 1000)));
    $maxLinesRun   = max(0, min(500000, (int) ($_POST['max_lines_per_run'] ?? 50000)));
    $tailMb        = max(0, min(500, (int) ($_POST['new_file_tail_mb'] ?? 10)));
    $skipFgBenign  = !empty($_POST['skip_fortigate_benign']) ? '1' : '0';

    $keepDays      = max(1, min(3650, (int) ($_POST['retention_keep_days'] ?? 90)));
    $cleanArchive  = !empty($_POST['cleanup_archive_gz']) ? '1' : '0';

    $tgEnabled     = !empty($_POST['telegram_enabled']) ? '1' : '0';
    $tgChatId      = trim((string) ($_POST['telegram_chat_id'] ?? ''));
    $tgTokenInput  = trim((string) ($_POST['telegram_bot_token'] ?? ''));

    $toSave = [
        'syslog.log_directory'        => $logDir,
        'syslog.batch_size'           => (string) $batchSize,
        'syslog.max_lines_per_run'    => (string) $maxLinesRun,
        'syslog.new_file_tail_mb'     => (string) $tailMb,
        'syslog.skip_fortigate_benign' => $skipFgBenign,
        'retention.keep_days'         => (string) $keepDays,
        'retention.cleanup_archive_gz' => $cleanArchive,
        'telegram.enabled'            => $tgEnabled,
        'telegram.chat_id'            => $tgChatId,
    ];

    // อัปเดต Bot Token เฉพาะเมื่อมีการกรอกใหม่ (หากเว้นว่างไว้จะคง Token เดิม)
    if ($tgTokenInput !== '') {
        $toSave['telegram.bot_token'] = $tgTokenInput;
    }

    $settingsRepo->saveMany($toSave, (string) $currentUser['username']);
    $_SESSION['flash_success'] = 'บันทึกการตั้งค่าระบบเรียบร้อยแล้ว (มีผลทันทีกับหน้าเว็บและสคริปต์ CLI รอบถัดไป)';
    header('Location: settings.php');
    exit;
}

$flashSuccess = Auth::pullFlash('flash_success');
$flashError   = Auth::pullFlash('flash_error');

// อ่านค่าปัจจุบัน (รวม Override จากตาราง app_settings แล้ว)
$currentLogDir    = (string) app_config('syslog.log_directory', '');
$currentBatch     = (int) app_config('syslog.batch_size', 1000);
$currentMaxLines  = (int) app_config('syslog.max_lines_per_run', 50000);
$currentTailMb    = (int) app_config('syslog.new_file_tail_mb', 10);
$currentExcludes  = (array) app_config('syslog.exclude_patterns', []);
$skipFgChecked    = false;
foreach ($currentExcludes as $pat) {
    if (is_string($pat) && str_contains($pat, 'type="traffic"')) {
        $skipFgChecked = true;
        break;
    }
}

$currentKeepDays  = (int) app_config('retention.keep_days', 90);
$currentCleanGz   = (bool) app_config('retention.cleanup_archive_gz', false);

$tgEnabled        = (bool) app_config('telegram.enabled', false);
$tgTokenCurrent   = (string) app_config('telegram.bot_token', '');
$tgHasToken       = ($tgTokenCurrent !== '' && $tgTokenCurrent !== 'YOUR_TELEGRAM_BOT_TOKEN');
$tgChatIdCurrent  = (string) app_config('telegram.chat_id', '');
if ($tgChatIdCurrent === 'YOUR_TELEGRAM_CHAT_ID') {
    $tgChatIdCurrent = '';
}

// ตรวจสอบสถานะการเข้าถึง Log Directory ปัจจุบันจากฝั่ง Web Server
$allowedExts  = array_map('strtolower', (array) app_config('syslog.allowed_extensions', ['csv', 'txt', 'log']));
$dirExists    = ($currentLogDir !== '' && @is_dir($currentLogDir));
$dirReadable  = ($dirExists && @is_readable($currentLogDir));
$matchedFiles = [];

if ($dirReadable) {
    try {
        foreach (new DirectoryIterator($currentLogDir) as $fInfo) {
            if ($fInfo->isDot() || !$fInfo->isFile()) {
                continue;
            }
            if (in_array(strtolower($fInfo->getExtension()), $allowedExts, true)) {
                $size = @filesize($fInfo->getPathname());
                $matchedFiles[] = [
                    'name'  => $fInfo->getFilename(),
                    'size'  => $size !== false ? (int) $size : 0,
                    'mtime' => date('Y-m-d H:i:s', (int) $fInfo->getMTime()),
                ];
            }
        }
        usort($matchedFiles, static fn(array $a, array $b): int => strnatcasecmp($b['name'], $a['name']));
    } catch (Throwable) {
        $dirReadable = false;
    }
}

$fmtSize = static function (int $bytes): string {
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
};

$csrfToken = Auth::csrfToken();
$pageTitle = 'ตั้งค่าระบบ (System Settings)';
$activeNav = 'settings';
require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
    <div>
        <h1 class="h4 fw-bold mb-1">ตั้งค่าระบบ (Admin Settings)</h1>
        <p class="text-body-secondary small mb-0">
            แก้ไขตำแหน่งโฟลเดอร์ Log (`log_directory`), นโยบายเก็บข้อมูล 90 วัน และการแจ้งเตือน Telegram โดยไม่ต้องแก้ไฟล์โค้ด
        </p>
    </div>
    <span class="badge text-bg-primary py-2 px-3">
        <i class="bi bi-shield-lock me-1"></i> Admin Only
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
    <!-- Settings Form -->
    <div class="col-12 col-xl-8">
        <form method="post" action="settings.php" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
            <input type="hidden" name="action" value="save">

            <!-- 1. Kiwi Syslog Source Settings -->
            <div class="card shadow-sm mb-4">
                <div class="card-header bg-transparent py-3">
                    <h2 class="h6 fw-semibold mb-0">
                        <i class="bi bi-folder2-open me-1 text-primary"></i> 1. ตำแหน่งโฟลเดอร์ Log ของ SolarWinds Kiwi Syslog Server
                    </h2>
                </div>
                <div class="card-body">
                    <div class="mb-3">
                        <label for="log_directory" class="form-label small fw-semibold">
                            Log Directory Path (`syslog.log_directory`) *
                        </label>
                        <input
                            type="text"
                            class="form-control font-monospace"
                            id="log_directory"
                            name="log_directory"
                            value="<?= View::e($currentLogDir) ?>"
                            placeholder="เช่น Y:\GiWi SYSLOG หรือ \\192.168.1.10\Share\GiWi SYSLOG"
                            required
                        >
                        <div class="form-text">
                            รองรับทั้ง Local Path (เช่น <code>C:\Program Files (x86)\Syslogd\Logs</code>, <code>Y:\GiWi SYSLOG</code>)
                            และ Network UNC Path (เช่น <code>\\192.168.x.x\Share\GiWi SYSLOG</code>) — ใส่ <code>\</code> ตัวเดียวได้เลย ไม่ต้อง escape
                        </div>
                    </div>

                    <div class="row g-3 mb-3">
                        <div class="col-12 col-md-4">
                            <label for="batch_size" class="form-label small fw-semibold">Batch Size (แถว/Transaction)</label>
                            <input type="number" class="form-control form-control-sm" id="batch_size" name="batch_size" min="50" max="5000" value="<?= $currentBatch ?>">
                        </div>
                        <div class="col-12 col-md-4">
                            <label for="max_lines_per_run" class="form-label small fw-semibold">จำกัดบรรทัดต่อรอบ (0 = ไม่จำกัด)</label>
                            <input type="number" class="form-control form-control-sm" id="max_lines_per_run" name="max_lines_per_run" min="0" max="500000" value="<?= $currentMaxLines ?>">
                        </div>
                        <div class="col-12 col-md-4">
                            <label for="new_file_tail_mb" class="form-label small fw-semibold">ไฟล์ใหม่ใหญ่เกิน 50MB อ่านท้าย (MB)</label>
                            <input type="number" class="form-control form-control-sm" id="new_file_tail_mb" name="new_file_tail_mb" min="0" max="500" value="<?= $currentTailMb ?>">
                        </div>
                    </div>

                    <div class="form-check form-switch">
                        <input class="form-check-input" type="checkbox" id="skip_fortigate_benign" name="skip_fortigate_benign" value="1" <?= $skipFgChecked ? 'checked' : '' ?>>
                        <label class="form-check-label small" for="skip_fortigate_benign">
                            ข้าม Forward Traffic ปกติของ FortiGate (<code>accept/close/timeout</code>) เพื่อประหยัดพื้นที่ MySQL (ยังเก็บ <code>FIREWALL_DROP</code>, <code>AUTH_FAIL</code>, <code>Error/Warning</code>, <code>Config Change</code> ครบ)
                        </label>
                    </div>
                </div>
            </div>

            <!-- 2. Retention Settings -->
            <div class="card shadow-sm mb-4">
                <div class="card-header bg-transparent py-3">
                    <h2 class="h6 fw-semibold mb-0">
                        <i class="bi bi-calendar-check me-1 text-info"></i> 2. นโยบายเก็บข้อมูลย้อนหลัง (Log Retention)
                    </h2>
                </div>
                <div class="card-body">
                    <div class="row g-3 align-items-center">
                        <div class="col-12 col-md-4">
                            <label for="retention_keep_days" class="form-label small fw-semibold">เก็บข้อมูลในฐานข้อมูล (วัน)</label>
                            <input type="number" class="form-control form-control-sm" id="retention_keep_days" name="retention_keep_days" min="1" max="3650" value="<?= $currentKeepDays ?>">
                        </div>
                        <div class="col-12 col-md-8 pt-md-4">
                            <div class="form-check form-switch">
                                <input class="form-check-input" type="checkbox" id="cleanup_archive_gz" name="cleanup_archive_gz" value="1" <?= $currentCleanGz ? 'checked' : '' ?>>
                                <label class="form-check-label small" for="cleanup_archive_gz">
                                    ลบไฟล์บีบอัด <code>.txt.gz</code> ในโฟลเดอร์ <code>Archive</code> ที่เก่าเกินจำนวนวันที่กำหนดด้วย (ทำงานผ่าน <code>cli/cleanup_logs.php</code>)
                                </label>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- 3. Telegram Settings -->
            <div class="card shadow-sm mb-4">
                <div class="card-header bg-transparent py-3">
                    <h2 class="h6 fw-semibold mb-0">
                        <i class="bi bi-telegram me-1 text-primary"></i> 3. การแจ้งเตือนผ่าน Telegram Bot API
                    </h2>
                </div>
                <div class="card-body">
                    <div class="form-check form-switch mb-3">
                        <input class="form-check-input" type="checkbox" id="telegram_enabled" name="telegram_enabled" value="1" <?= $tgEnabled ? 'checked' : '' ?>>
                        <label class="form-check-label small fw-semibold" for="telegram_enabled">
                            เปิดใช้งานการแจ้งเตือนผ่าน Telegram
                        </label>
                    </div>

                    <div class="row g-3">
                        <div class="col-12 col-md-6">
                            <label for="telegram_bot_token" class="form-label small fw-semibold">
                                Bot Token <?= $tgHasToken ? '<span class="badge text-bg-success ms-1">ตั้งค่าแล้ว</span>' : '' ?>
                            </label>
                            <input
                                type="password"
                                class="form-control form-control-sm font-monospace"
                                id="telegram_bot_token"
                                name="telegram_bot_token"
                                placeholder="<?= $tgHasToken ? 'เว้นว่างไว้เพื่อใช้ Token เดิม' : '123456789:ABCdef...' ?>"
                            >
                        </div>
                        <div class="col-12 col-md-6">
                            <label for="telegram_chat_id" class="form-label small fw-semibold">Chat ID / Group ID</label>
                            <input
                                type="text"
                                class="form-control form-control-sm font-monospace"
                                id="telegram_chat_id"
                                name="telegram_chat_id"
                                value="<?= View::e($tgChatIdCurrent) ?>"
                                placeholder="เช่น -1001234567890"
                            >
                        </div>
                    </div>
                </div>
            </div>

            <div class="d-flex flex-wrap gap-2">
                <button type="submit" class="btn btn-primary px-4 fw-semibold">
                    <i class="bi bi-save me-1"></i> บันทึกการตั้งค่าทั้งหมด
                </button>
            </div>
        </form>
    </div>

    <!-- Live Status & Verification Sidebar -->
    <div class="col-12 col-xl-4">
        <!-- Directory Status Card -->
        <div class="card shadow-sm mb-4">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-check2-square me-1 text-success"></i> สถานะการเชื่อมต่อ Log Directory
                </h2>
            </div>
            <div class="card-body">
                <div class="small text-body-secondary mb-1">Path ที่ใช้งานปัจจุบัน:</div>
                <div class="font-monospace small p-2 rounded border bg-body-tertiary mb-3 text-break">
                    <?= View::e($currentLogDir) ?>
                </div>

                <?php if ($dirReadable): ?>
                    <div class="alert alert-success small py-2 mb-3">
                        <i class="bi bi-check-circle-fill me-1"></i>
                        เชื่อมต่อและอ่านโฟลเดอร์ได้ปกติ (พบไฟล์ Log <strong><?= count($matchedFiles) ?></strong> ไฟล์)
                    </div>

                    <?php if ($matchedFiles !== []): ?>
                        <div class="small fw-semibold mb-2">ไฟล์ Log ที่พบล่าสุด:</div>
                        <ul class="list-group list-group-flush small">
                            <?php foreach (array_slice($matchedFiles, 0, 6) as $mf): ?>
                                <li class="list-group-item px-0 bg-transparent d-flex justify-content-between align-items-start gap-2">
                                    <div class="text-truncate font-monospace" title="<?= View::e($mf['name']) ?>">
                                        <i class="bi bi-file-text me-1 text-primary"></i><?= View::e($mf['name']) ?>
                                        <div class="text-body-secondary" style="font-size:0.72rem;"><?= View::e($mf['mtime']) ?></div>
                                    </div>
                                    <span class="badge text-bg-secondary font-monospace"><?= View::e($fmtSize((int) $mf['size'])) ?></span>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                <?php else: ?>
                    <div class="alert alert-warning small py-2 mb-2">
                        <i class="bi bi-exclamation-triangle-fill me-1"></i>
                        Web Server (Apache/IIS) ไม่สามารถมองเห็น Path นี้ได้โดยตรง
                    </div>
                    <div class="small text-body-secondary">
                        <strong>หมายเหตุสำหรับ Windows:</strong> หาก Path เป็น Mapped Drive (เช่น <code>Y:\...</code>) ตัว Apache/Task Scheduler อาจมองไม่เห็นไดรฟ์ที่ Map ไว้ แนะนำให้ใช้ <strong>UNC Path</strong> เช่น <code>\\192.168.x.x\Share\GiWi SYSLOG</code> หรือทดสอบฝั่ง CLI ด้วยคำสั่ง:
                        <code class="d-block mt-1">php cli\check_syslog.php</code>
                    </div>
                <?php endif; ?>
            </div>
        </div>

        <!-- Telegram Quick Test Card -->
        <div class="card shadow-sm mb-4">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-send me-1 text-primary"></i> ทดสอบส่ง Telegram
                </h2>
            </div>
            <div class="card-body">
                <p class="small text-body-secondary mb-3">
                    หลังบันทึก Bot Token และ Chat ID ด้านซ้ายแล้ว สามารถกดปุ่มด้านล่างเพื่อทดสอบส่งข้อความแจ้งเตือนเข้ากลุ่ม NOC ได้ทันที
                </p>
                <form method="post" action="settings.php">
                    <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                    <input type="hidden" name="action" value="test_telegram">
                    <button type="submit" class="btn btn-sm btn-outline-primary w-100" <?= !$tgEnabled ? 'disabled' : '' ?>>
                        <i class="bi bi-telegram me-1"></i> ส่งข้อความทดสอบเข้า Telegram
                    </button>
                </form>
            </div>
        </div>

        <!-- Backfill Analytics Card -->
        <div class="card shadow-sm">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-arrow-repeat me-1 text-info"></i> สกัดข้อมูล Analytics ย้อนหลัง
                </h2>
            </div>
            <div class="card-body">
                <p class="small text-body-secondary mb-3">
                    หากย้ายฐานข้อมูลมาจากเวอร์ชันเก่าแล้วหน้า Traffic Analytics ยังไม่ขึ้น Dest IP / Port / User / Bandwidth กดปุ่มด้านล่างเพื่อสกัดข้อมูลย้อนหลังทันที (สูงสุด 25,000 แถวต่อครั้ง)
                </p>
                <form method="post" action="settings.php">
                    <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                    <input type="hidden" name="action" value="backfill_analytics">
                    <button type="submit" class="btn btn-sm btn-outline-info w-100">
                        <i class="bi bi-magic me-1"></i> สกัดข้อมูล Analytics ย้อนหลัง (Backfill)
                    </button>
                </form>
            </div>
        </div>
    </div>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
