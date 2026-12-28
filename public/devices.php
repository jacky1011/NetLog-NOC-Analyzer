<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\View;
use App\Repositories\SyslogRepository;

Auth::requireAuth();

$allowedRanges = [
    24  => '24 ชั่วโมงล่าสุด',
    168 => '7 วันล่าสุด',
    720 => '30 วันล่าสุด',
    0   => 'ข้อมูลทั้งหมด',
];

$hours = isset($_GET['hours']) ? (int) $_GET['hours'] : 24;
if (!array_key_exists($hours, $allowedRanges)) {
    $hours = 24;
}

$search = mb_substr(trim((string) ($_GET['q'] ?? '')), 0, 100);

$pdo        = Database::getConnection();
$syslogRepo = new SyslogRepository($pdo);
$devices    = $syslogRepo->getDevicesSummary($hours, $search);

$fmtBytes = static function (int $bytes): string {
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

$nowTs         = time();
$totalDevices  = count($devices);
$activeDevices = 0;
$totalLogsSum  = 0;
$totalErrSum   = 0;

foreach ($devices as $d) {
    $totalLogsSum += (int) $d['total_logs'];
    $totalErrSum  += (int) $d['error_logs'];
    $lastTs = strtotime((string) $d['last_seen']);
    if ($lastTs !== false && ($nowTs - $lastTs) <= 900) {
        $activeDevices++;
    }
}

$pageTitle = 'Devices & Multi-Host Logs';
$activeNav = 'devices';
require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-3 mb-4">
    <div>
        <h1 class="h4 fw-bold mb-1">Network Devices (แยก Log ตามรายอุปกรณ์)</h1>
        <p class="text-body-secondary small mb-0">
            รวมอุปกรณ์ทุกเครื่องที่ส่ง Syslog เข้ามาในระบบ &mdash; เลือกคลิกเพื่อดู Dashboard, Traffic Analytics หรือรายการ Log แยกเฉพาะเครื่องนั้น
        </p>
    </div>

    <div class="d-flex flex-wrap align-items-center gap-2">
        <form method="get" action="devices.php" class="d-flex align-items-center gap-1" role="search">
            <input type="hidden" name="hours" value="<?= $hours ?>">
            <div class="input-group input-group-sm" style="width: 240px;">
                <span class="input-group-text"><i class="bi bi-search"></i></span>
                <input
                    type="text"
                    class="form-control"
                    name="q"
                    value="<?= View::e($search) ?>"
                    placeholder="ค้นหาชื่ออุปกรณ์ / IP..."
                >
                <?php if ($search !== ''): ?>
                    <a href="devices.php?hours=<?= $hours ?>" class="btn btn-outline-secondary" title="ล้างคำค้นหา">
                        <i class="bi bi-x-lg"></i>
                    </a>
                <?php endif; ?>
            </div>
            <button type="submit" class="btn btn-sm btn-primary">ค้นหา</button>
        </form>

        <div class="btn-group btn-group-sm" role="group">
            <?php foreach ($allowedRanges as $hVal => $label): ?>
                <a href="devices.php?<?= View::e(View::buildQuery(['hours' => $hVal])) ?>" class="btn <?= $hours === $hVal ? 'btn-primary' : 'btn-outline-secondary' ?>">
                    <?= View::e($label) ?>
                </a>
            <?php endforeach; ?>
        </div>
    </div>
</div>

<!-- KPI Cards -->
<div class="row g-3 mb-4">
    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Total Devices</div>
                    <div class="fs-3 fw-bold mt-1"><?= number_format($totalDevices) ?></div>
                    <div class="small text-body-secondary">อุปกรณ์ที่พบในช่วงเวลานี้</div>
                </div>
                <span class="kpi-icon bg-primary-subtle text-primary"><i class="bi bi-router"></i></span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Active (&le; 15 นาที)</div>
                    <div class="fs-3 fw-bold text-success mt-1"><?= number_format($activeDevices) ?></div>
                    <div class="small text-body-secondary">กำลังส่ง Log เข้ามาต่อเนื่อง</div>
                </div>
                <span class="kpi-icon bg-success-subtle text-success"><i class="bi bi-broadcast"></i></span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Total Logs</div>
                    <div class="fs-3 fw-bold text-info mt-1"><?= number_format($totalLogsSum) ?></div>
                    <div class="small text-body-secondary">รวมทุกอุปกรณ์ในช่วง <?= View::e($allowedRanges[$hours]) ?></div>
                </div>
                <span class="kpi-icon bg-info-subtle text-info"><i class="bi bi-database"></i></span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Total Errors</div>
                    <div class="fs-3 fw-bold text-danger mt-1"><?= number_format($totalErrSum) ?></div>
                    <div class="small text-body-secondary">Emergency, Alert, Critical, Error</div>
                </div>
                <span class="kpi-icon bg-danger-subtle text-danger"><i class="bi bi-exclamation-octagon"></i></span>
            </div>
        </div>
    </div>
</div>

<!-- Device Table -->
<div class="card shadow-sm">
    <div class="card-header bg-transparent d-flex justify-content-between align-items-center py-3">
        <h2 class="h6 fw-semibold mb-0">
            <i class="bi bi-hdd-stack me-1 text-primary"></i> รายการอุปกรณ์ทั้งหมด (<?= number_format($totalDevices) ?> อุปกรณ์)
        </h2>
    </div>
    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead class="noc-table-head">
                <tr>
                    <th class="ps-3">สถานะ</th>
                    <th>ชื่ออุปกรณ์ (Device Name)</th>
                    <th>Sender IP / Hostname</th>
                    <th class="text-end">Total Logs</th>
                    <th class="text-end">Errors</th>
                    <th class="text-end">Drops</th>
                    <th class="text-end">Auth Fail</th>
                    <th class="text-end">Bandwidth</th>
                    <th>Log ล่าสุด</th>
                    <th class="text-end pe-3">แยกดูข้อมูลอุปกรณ์นี้</th>
                </tr>
            </thead>
            <tbody>
            <?php if ($devices === []): ?>
                <tr>
                    <td colspan="10" class="text-center text-body-secondary py-5">
                        ไม่พบอุปกรณ์ที่ส่ง Log เข้ามาในช่วงเวลานี้
                    </td>
                </tr>
            <?php else: ?>
                <?php foreach ($devices as $dev): ?>
                    <?php
                    $hostKey    = (string) $dev['hostname'];
                    $deviceName = (string) $dev['device_name'];
                    $lastTs     = strtotime((string) $dev['last_seen']);
                    $ageSec     = $lastTs !== false ? ($nowTs - $lastTs) : 999999;

                    if ($ageSec <= 900) {
                        $statusBadge = '<span class="badge text-bg-success"><i class="bi bi-circle-fill me-1" style="font-size:0.5rem;"></i>Active</span>';
                    } elseif ($ageSec <= 86400) {
                        $statusBadge = '<span class="badge text-bg-warning">Idle</span>';
                    } else {
                        $statusBadge = '<span class="badge text-bg-secondary">Silent</span>';
                    }
                    ?>
                    <tr>
                        <td class="ps-3"><?= $statusBadge ?></td>
                        <td class="fw-semibold">
                            <i class="bi bi-hdd-network me-1 text-primary"></i>
                            <?= View::e($deviceName) ?>
                        </td>
                        <td class="font-monospace small text-body-secondary"><?= View::e($hostKey) ?></td>
                        <td class="text-end fw-bold"><?= number_format((int) $dev['total_logs']) ?></td>
                        <td class="text-end <?= (int) $dev['error_logs'] > 0 ? 'text-danger fw-semibold' : 'text-body-secondary' ?>">
                            <?= number_format((int) $dev['error_logs']) ?>
                        </td>
                        <td class="text-end <?= (int) $dev['drop_logs'] > 0 ? 'text-warning fw-semibold' : 'text-body-secondary' ?>">
                            <?= number_format((int) $dev['drop_logs']) ?>
                        </td>
                        <td class="text-end <?= (int) $dev['auth_fail_logs'] > 0 ? 'text-danger fw-semibold' : 'text-body-secondary' ?>">
                            <?= number_format((int) $dev['auth_fail_logs']) ?>
                        </td>
                        <td class="text-end small font-monospace"><?= View::e($fmtBytes((int) $dev['total_bytes'])) ?></td>
                        <td class="small font-monospace text-body-secondary text-nowrap"><?= View::e((string) $dev['last_seen']) ?></td>
                        <td class="text-end pe-3 text-nowrap">
                            <a href="index.php?hours=<?= $hours ?>&amp;device=<?= urlencode($hostKey) ?>" class="btn btn-sm btn-outline-primary py-0 px-2" title="ดู Dashboard เฉพาะอุปกรณ์นี้">
                                <i class="bi bi-speedometer2 me-1"></i>Dashboard
                            </a>
                            <a href="analytics.php?hours=<?= $hours ?>&amp;device=<?= urlencode($hostKey) ?>" class="btn btn-sm btn-outline-info py-0 px-2" title="ดู Traffic Analytics เฉพาะอุปกรณ์นี้">
                                <i class="bi bi-bar-chart-line me-1"></i>Analytics
                            </a>
                            <a href="logs.php?hostname=<?= urlencode($hostKey) ?>" class="btn btn-sm btn-outline-secondary py-0 px-2" title="ดู Log ทั้งหมดของอุปกรณ์นี้">
                                <i class="bi bi-terminal me-1"></i>Logs
                            </a>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
