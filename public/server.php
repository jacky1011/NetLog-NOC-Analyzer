<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\ServerManager;
use App\Core\View;

Auth::requireAdmin();

$pdo = Database::getConnection();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? null;
    if (!Auth::verifyCsrf(is_string($csrf) ? $csrf : null)) {
        $_SESSION['flash_error'] = 'คำขอไม่ถูกต้อง (Invalid CSRF Token)';
        header('Location: server.php');
        exit;
    }

    $action = (string) ($_POST['action'] ?? '');
    $res    = ['ok' => false, 'message' => 'ไม่รู้จักคำสั่งนี้'];

    if ($action === 'ufw_enable') {
        $res = ServerManager::enableFirewall();
    } elseif ($action === 'ufw_allow') {
        $port   = (int) ($_POST['port'] ?? 0);
        $proto  = (string) ($_POST['proto'] ?? 'udp');
        $source = (string) ($_POST['source_ip'] ?? '');
        $res    = ServerManager::allowPort($port, $proto, $source);
    } elseif ($action === 'ufw_delete') {
        $ruleNum = (int) ($_POST['rule_num'] ?? 0);
        $res     = ServerManager::deleteRule($ruleNum);
    } elseif (in_array($action, ['collector_start', 'collector_stop', 'collector_restart'], true)) {
        $sub = str_replace('collector_', '', $action);
        $res = ServerManager::controlCollectorService($sub);
    }

    $_SESSION[$res['ok'] ? 'flash_success' : 'flash_error'] = $res['message'];
    header('Location: server.php');
    exit;
}

$flashSuccess   = Auth::pullFlash('flash_success');
$flashError     = Auth::pullFlash('flash_error');
$metrics        = ServerManager::getSystemMetrics($pdo);
$fw             = ServerManager::getFirewallStatus();
$serviceStatus  = ServerManager::getCollectorServiceStatus();
$csrfToken      = Auth::csrfToken();

$fmtGb = static fn(int $bytes): string => number_format($bytes / 1073741824, 2) . ' GB';

$pageTitle = 'Server & Firewall';
$activeNav = 'server';
require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
    <div>
        <h1 class="h4 fw-bold mb-1">Dedicated Log Server &amp; Firewall Manager</h1>
        <p class="text-body-secondary small mb-0">
            ตรวจสอบสถานะเซิร์ฟเวอร์, ตัวรับ Syslog โดยตรง (UDP <?= (int) $metrics['udp_port'] ?>) และจัดการพอร์ต UFW Firewall บน Ubuntu Server
        </p>
    </div>
    <span class="badge text-bg-primary py-2 px-3">
        <i class="bi bi-hdd-rack me-1"></i> <?= View::e((string) $metrics['server_ip']) ?>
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

<!-- System Health KPI Cards -->
<div class="row g-3 mb-4">
    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body">
                <div class="text-body-secondary small text-uppercase fw-semibold">Disk Usage</div>
                <div class="fs-4 fw-bold mt-1"><?= View::e((string) $metrics['disk_pct']) ?>%</div>
                <div class="progress my-2" style="height:6px;">
                    <div class="progress-bar <?= $metrics['disk_pct'] > 85 ? 'bg-danger' : ($metrics['disk_pct'] > 70 ? 'bg-warning' : 'bg-success') ?>" style="width: <?= min(100, (float) $metrics['disk_pct']) ?>%"></div>
                </div>
                <div class="small text-body-secondary">ว่าง <?= View::e($fmtGb((int) $metrics['disk_free'])) ?> / <?= View::e($fmtGb((int) $metrics['disk_total'])) ?></div>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body">
                <div class="text-body-secondary small text-uppercase fw-semibold">MySQL Database</div>
                <div class="fs-4 fw-bold text-info mt-1"><?= number_format((float) $metrics['db_size_mb'], 2) ?> MB</div>
                <div class="small text-body-secondary mt-2">
                    Syslog Rows: <strong><?= number_format((int) $metrics['syslog_rows']) ?></strong>
                </div>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body">
                <div class="text-body-secondary small text-uppercase fw-semibold">Syslog Collector (UDP <?= (int) $metrics['udp_port'] ?>)</div>
                <div class="mt-2">
                    <?php if ($metrics['collector_alive'] || $serviceStatus === 'active'): ?>
                        <span class="badge text-bg-success fs-6"><i class="bi bi-broadcast me-1"></i> Running</span>
                    <?php else: ?>
                        <span class="badge text-bg-secondary fs-6"><i class="bi bi-pause-circle me-1"></i> Stopped</span>
                    <?php endif; ?>
                </div>
                <div class="small text-body-secondary mt-2">
                    <?php if (is_array($metrics['collector_stats'])): ?>
                        RX: <?= number_format((int) ($metrics['collector_stats']['packets_rx'] ?? 0)) ?> pkts
                    <?php else: ?>
                        รันผ่าน <code>netlog-collector.service</code>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body">
                <div class="text-body-secondary small text-uppercase fw-semibold">Server Environment</div>
                <div class="small fw-semibold mt-1 text-truncate" title="<?= View::e((string) $metrics['os']) ?>">
                    <?= View::e((string) $metrics['os']) ?>
                </div>
                <div class="small text-body-secondary mt-1">PHP <?= View::e((string) $metrics['php_version']) ?></div>
                <?php if ($metrics['ram_total_mb'] !== null): ?>
                    <div class="small text-body-secondary">RAM: <?= number_format((int) $metrics['ram_used_mb']) ?> / <?= number_format((int) $metrics['ram_total_mb']) ?> MB (<?= View::e((string) $metrics['ram_pct']) ?>%)</div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</div>

<div class="row g-4">
    <!-- Left Column: UFW Firewall Control -->
    <div class="col-12 col-xl-7">
        <div class="card shadow-sm mb-4">
            <div class="card-header bg-transparent d-flex flex-wrap justify-content-between align-items-center gap-2 py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-shield-check me-1 text-primary"></i> Ubuntu Firewall (UFW) — เปิด/ปิดพอร์ตและจำกัด IP อุปกรณ์
                </h2>
                <?php if ($fw['supported']): ?>
                    <?php if ($fw['active']): ?>
                        <span class="badge text-bg-success">UFW: Active</span>
                    <?php else: ?>
                        <form method="post" action="server.php" class="d-inline">
                            <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                            <input type="hidden" name="action" value="ufw_enable">
                            <button type="submit" class="btn btn-sm btn-warning">
                                <i class="bi bi-shield-fill-check me-1"></i> เปิดใช้งาน UFW
                            </button>
                        </form>
                    <?php endif; ?>
                <?php endif; ?>
            </div>

            <div class="card-body">
                <?php if (!$fw['supported']): ?>
                    <div class="alert alert-info small mb-0">
                        <i class="bi bi-info-circle me-1"></i> <?= View::e((string) $fw['error']) ?>
                    </div>
                <?php else: ?>
                    <?php if ($fw['error'] !== null): ?>
                        <div class="alert alert-warning small"><?= View::e($fw['error']) ?></div>
                    <?php endif; ?>

                    <!-- Add Port / Allow Device IP Form -->
                    <form method="post" action="server.php" class="row g-2 align-items-end mb-4 p-3 rounded border bg-body-tertiary">
                        <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                        <input type="hidden" name="action" value="ufw_allow">

                        <div class="col-6 col-md-3">
                            <label class="form-label small fw-semibold mb-1">Port *</label>
                            <input type="number" class="form-control form-control-sm" name="port" min="1" max="65535" value="514" required>
                        </div>
                        <div class="col-6 col-md-2">
                            <label class="form-label small fw-semibold mb-1">Protocol</label>
                            <select class="form-select form-select-sm" name="proto">
                                <option value="udp">UDP</option>
                                <option value="tcp">TCP</option>
                            </select>
                        </div>
                        <div class="col-12 col-md-4">
                            <label class="form-label small fw-semibold mb-1">อนุญาตเฉพาะ IP/Subnet (เว้นว่าง = ทุก IP)</label>
                            <input type="text" class="form-control form-control-sm font-monospace" name="source_ip" placeholder="เช่น 10.99.99.254 หรือ 10.99.99.0/24">
                        </div>
                        <div class="col-12 col-md-3">
                            <button type="submit" class="btn btn-sm btn-primary w-100">
                                <i class="bi bi-plus-circle me-1"></i> เปิดพอร์ต
                            </button>
                        </div>
                    </form>

                    <!-- Current Rules Table -->
                    <div class="table-responsive">
                        <table class="table table-hover table-sm align-middle mb-0">
                            <thead class="noc-table-head">
                                <tr>
                                    <th class="ps-2" style="width:55px;">#</th>
                                    <th>Port / Service</th>
                                    <th>Action</th>
                                    <th>From (ต้นทาง)</th>
                                    <th class="text-end pe-2">จัดการ</th>
                                </tr>
                            </thead>
                            <tbody>
                            <?php if ($fw['rules'] === []): ?>
                                <tr><td colspan="5" class="text-center text-body-secondary py-3 small">ยังไม่มีรายการกฎ UFW</td></tr>
                            <?php else: ?>
                                <?php foreach ($fw['rules'] as $rule): ?>
                                    <tr>
                                        <td class="ps-2 text-body-secondary font-monospace"><?= (int) $rule['num'] ?></td>
                                        <td class="fw-semibold font-monospace"><?= View::e($rule['to']) ?></td>
                                        <td><span class="badge text-bg-success"><?= View::e($rule['action']) ?></span></td>
                                        <td class="font-monospace small"><?= View::e($rule['from']) ?></td>
                                        <td class="text-end pe-2">
                                            <?php if ($rule['is_ssh']): ?>
                                                <span class="badge text-bg-secondary" title="ป้องกันการลบพอร์ต SSH เพื่อไม่ให้ล็อกตัวเองออกจากเครื่อง">Protected</span>
                                            <?php else: ?>
                                                <form method="post" action="server.php" class="d-inline" onsubmit="return confirm('ยืนยันการปิด/ลบกฎพอร์ตนี้?');">
                                                    <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                                                    <input type="hidden" name="action" value="ufw_delete">
                                                    <input type="hidden" name="rule_num" value="<?= (int) $rule['num'] ?>">
                                                    <button type="submit" class="btn btn-sm btn-outline-danger py-0 px-2">
                                                        <i class="bi bi-trash"></i>
                                                    </button>
                                                </form>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>

    <!-- Right Column: Collector Service Control + Device Config Snippets -->
    <div class="col-12 col-xl-5">
        <!-- Collector Service Card -->
        <div class="card shadow-sm mb-4">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-broadcast-pin me-1 text-success"></i> ควบคุมตัวรับ Syslog โดยตรง (`netlog-collector`)
                </h2>
            </div>
            <div class="card-body">
                <?php if (is_array($metrics['collector_stats'])): ?>
                    <?php $cs = $metrics['collector_stats']; ?>
                    <dl class="row small mb-3">
                        <dt class="col-5 text-body-secondary">Listen Address</dt>
                        <dd class="col-7 font-monospace"><?= View::e((string) ($cs['bind'] ?? '-')) ?> (UDP)</dd>
                        <dt class="col-5 text-body-secondary">Started At</dt>
                        <dd class="col-7 font-monospace"><?= View::e((string) ($cs['started_at'] ?? '-')) ?></dd>
                        <dt class="col-5 text-body-secondary">Last Packet</dt>
                        <dd class="col-7 font-monospace"><?= View::e((string) ($cs['last_packet_at'] ?? 'ยังไม่มีแพ็กเก็ตเข้า')) ?></dd>
                        <dt class="col-5 text-body-secondary">Received / Inserted</dt>
                        <dd class="col-7 font-monospace">
                            <?= number_format((int) ($cs['packets_rx'] ?? 0)) ?> / <?= number_format((int) ($cs['rows_inserted'] ?? 0)) ?>
                        </dd>
                    </dl>
                <?php endif; ?>

                <?php if ($fw['supported']): ?>
                    <div class="d-flex flex-wrap gap-2">
                        <form method="post" action="server.php">
                            <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                            <input type="hidden" name="action" value="collector_start">
                            <button type="submit" class="btn btn-sm btn-success"><i class="bi bi-play-fill me-1"></i> Start</button>
                        </form>
                        <form method="post" action="server.php">
                            <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                            <input type="hidden" name="action" value="collector_restart">
                            <button type="submit" class="btn btn-sm btn-primary"><i class="bi bi-arrow-clockwise me-1"></i> Restart</button>
                        </form>
                        <form method="post" action="server.php" onsubmit="return confirm('ต้องการหยุดตัวรับ Syslog ชั่วคราวหรือไม่?');">
                            <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                            <input type="hidden" name="action" value="collector_stop">
                            <button type="submit" class="btn btn-sm btn-outline-danger"><i class="bi bi-stop-fill me-1"></i> Stop</button>
                        </form>
                    </div>
                <?php else: ?>
                    <div class="small text-body-secondary">
                        สามารถทดสอบรันตัวรับ Log โดยตรงบนเครื่องนี้ผ่าน CLI ได้ด้วยคำสั่ง:
                        <code class="d-block mt-1">php cli/syslog_server.php --port=514</code>
                    </div>
                <?php endif; ?>
            </div>
        </div>

        <!-- Copy-Paste Device Config Snippets -->
        <div class="card shadow-sm">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-terminal me-1 text-info"></i> ตัวอย่างคำสั่งชี้ Syslog จากอุปกรณ์มาที่เซิร์ฟเวอร์นี้
                </h2>
            </div>
            <div class="card-body small">
                <div class="fw-semibold mb-1">FortiGate (CLI):</div>
                <pre class="log-raw-box mb-3">config log syslogd setting
    set status enable
    set server "<?= View::e((string) $metrics['server_ip']) ?>"
    set port <?= (int) $metrics['udp_port'] ?>
    set format default
end</pre>

                <div class="fw-semibold mb-1">Cisco IOS Switch / Router:</div>
                <pre class="log-raw-box mb-3">logging host <?= View::e((string) $metrics['server_ip']) ?>
logging trap informational
service timestamps log datetime msec</pre>

                <div class="fw-semibold mb-1">MikroTik RouterOS:</div>
                <pre class="log-raw-box mb-0">/system logging action add name=netlog target=remote remote=<?= View::e((string) $metrics['server_ip']) ?> remote-port=<?= (int) $metrics['udp_port'] ?>
/system logging add action=netlog topics=info,warning,error,critical</pre>
            </div>
        </div>
    </div>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
