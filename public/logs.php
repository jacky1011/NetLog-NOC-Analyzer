<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\View;
use App\Repositories\SyslogRepository;
use App\Services\MessageFormatter;

Auth::requireAuth();

$pdo        = Database::getConnection();
$syslogRepo = new SyslogRepository($pdo);

$filters = [
    'start_dt'    => trim((string) ($_GET['start_dt'] ?? '')),
    'end_dt'      => trim((string) ($_GET['end_dt'] ?? '')),
    'hostname'    => trim((string) ($_GET['hostname'] ?? '')),
    'src_ip'      => trim((string) ($_GET['src_ip'] ?? '')),
    'dst_ip'      => trim((string) ($_GET['dst_ip'] ?? '')),
    'dst_port'    => trim((string) ($_GET['dst_port'] ?? '')),
    'dst_domain'  => trim((string) ($_GET['dst_domain'] ?? '')),
    'username'    => trim((string) ($_GET['username'] ?? '')),
    'app_service' => trim((string) ($_GET['app_service'] ?? '')),
    'priority'    => trim((string) ($_GET['priority'] ?? '')),
    'event_type'  => trim((string) ($_GET['event_type'] ?? '')),
    'keyword'     => trim((string) ($_GET['keyword'] ?? '')),
];

// โหมด Export CSV (Stream ทีละชุด ไม่กิน RAM + รองรับภาษาไทยใน Excel ด้วย UTF-8 BOM)
if (isset($_GET['export']) && $_GET['export'] === 'csv') {
    $maxExport = (int) app_config('pagination.max_export_rows', 100000);
    $filename  = 'network_logs_' . date('Ymd_His') . '.csv';

    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('Pragma: no-cache');
    header('Expires: 0');

    $out = fopen('php://output', 'wb');
    if ($out !== false) {
        // เขียน UTF-8 BOM สำหรับ Microsoft Excel
        fwrite($out, "\xEF\xBB\xBF");
        fputcsv($out, ['ID', 'Timestamp', 'Priority', 'Hostname', 'Source IP', 'Event Type', 'Message']);

        $syslogRepo->streamFilteredLogs($filters, $maxExport, static function (array $row) use ($out): void {
            fputcsv($out, [
                $row['id'],
                View::sanitizeCsvCell((string) $row['log_timestamp']),
                View::sanitizeCsvCell((string) $row['priority']),
                View::sanitizeCsvCell((string) $row['hostname']),
                View::sanitizeCsvCell((string) ($row['src_ip'] ?? '')),
                View::sanitizeCsvCell((string) ($row['event_type'] ?? 'GENERAL')),
                View::sanitizeCsvCell((string) $row['message']),
            ]);
        });

        fclose($out);
    }
    exit;
}

$page    = max(1, (int) ($_GET['page'] ?? 1));
$perPage = (int) ($_GET['per_page'] ?? app_config('pagination.per_page', 50));
if (!in_array($perPage, [25, 50, 100, 200], true)) {
    $perPage = 50;
}

$result        = $syslogRepo->searchLogs($filters, $page, $perPage);
$hostnamesList = $syslogRepo->getDistinctHostnames(150);

$priorities = ['Emergency', 'Alert', 'Critical', 'Error', 'Warning', 'Notice', 'Info', 'Debug'];
$eventTypes = ['AUTH_FAIL', 'CONFIG_CHANGE', 'INTERFACE_DOWN', 'FIREWALL_DROP', 'GENERAL'];

$exportQuery = View::buildQuery(['export' => 'csv', 'page' => null]);

$pageTitle = 'Log Explorer';
$activeNav = 'logs';
require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-4">
    <div>
        <h1 class="h4 fw-bold mb-1">Log Explorer &amp; Advanced Search</h1>
        <p class="text-body-secondary small mb-0">
            ค้นหา กรอง และส่งออกข้อมูล Syslog แบบละเอียด (พบทั้งหมด <strong><?= number_format($result['total']) ?></strong> รายการ)
        </p>
    </div>

    <div class="d-flex gap-2">
        <a href="logs.php?<?= View::e($exportQuery) ?>" class="btn btn-sm btn-success">
            <i class="bi bi-file-earmark-spreadsheet me-1"></i> Export CSV
        </a>
        <a href="logs.php" class="btn btn-sm btn-outline-secondary">
            <i class="bi bi-arrow-counterclockwise me-1"></i> ล้างตัวกรอง
        </a>
    </div>
</div>

<!-- Filter Form -->
<div class="card shadow-sm mb-4">
    <div class="card-body">
        <form method="get" action="logs.php" class="row g-3">
            <div class="col-12 col-md-6 col-xl-3">
                <label for="start_dt" class="form-label small fw-semibold mb-1">เวลาเริ่มต้น (Start Datetime)</label>
                <input type="datetime-local" class="form-control form-control-sm" id="start_dt" name="start_dt" value="<?= View::e($filters['start_dt']) ?>">
            </div>

            <div class="col-12 col-md-6 col-xl-3">
                <label for="end_dt" class="form-label small fw-semibold mb-1">เวลาสิ้นสุด (End Datetime)</label>
                <input type="datetime-local" class="form-control form-control-sm" id="end_dt" name="end_dt" value="<?= View::e($filters['end_dt']) ?>">
            </div>

            <div class="col-12 col-md-4 col-xl-2">
                <label for="hostname" class="form-label small fw-semibold mb-1">Hostname</label>
                <input type="text" class="form-control form-control-sm" id="hostname" name="hostname" list="hostnameOptions" placeholder="เช่น core-sw-01" value="<?= View::e($filters['hostname']) ?>">
                <datalist id="hostnameOptions">
                    <?php foreach ($hostnamesList as $h): ?>
                        <option value="<?= View::e($h) ?>"></option>
                    <?php endforeach; ?>
                </datalist>
            </div>

            <div class="col-12 col-md-4 col-xl-2">
                <label for="src_ip" class="form-label small fw-semibold mb-1">Source IP</label>
                <input type="text" class="form-control form-control-sm" id="src_ip" name="src_ip" placeholder="เช่น 10.220.27.83" value="<?= View::e($filters['src_ip']) ?>">
            </div>

            <div class="col-12 col-md-4 col-xl-2">
                <label for="dst_ip" class="form-label small fw-semibold mb-1">Destination IP</label>
                <input type="text" class="form-control form-control-sm" id="dst_ip" name="dst_ip" placeholder="เช่น 17.248.224.27" value="<?= View::e($filters['dst_ip']) ?>">
            </div>

            <div class="col-6 col-md-4 col-xl-2">
                <label for="dst_port" class="form-label small fw-semibold mb-1">Destination Port</label>
                <input type="number" class="form-control form-control-sm" id="dst_port" name="dst_port" min="1" max="65535" placeholder="เช่น 443, 53, 22" value="<?= View::e($filters['dst_port']) ?>">
            </div>

            <div class="col-12 col-md-4 col-xl-2">
                <label for="dst_domain" class="form-label small fw-semibold mb-1">Website / Domain</label>
                <input type="text" class="form-control form-control-sm" id="dst_domain" name="dst_domain" placeholder="เช่น youtube.com" value="<?= View::e($filters['dst_domain']) ?>">
            </div>

            <div class="col-12 col-md-4 col-xl-2">
                <label for="username" class="form-label small fw-semibold mb-1">Username</label>
                <input type="text" class="form-control form-control-sm" id="username" name="username" placeholder="เช่น @reru.ac.th" value="<?= View::e($filters['username']) ?>">
            </div>

            <div class="col-12 col-md-4 col-xl-2">
                <label for="priority" class="form-label small fw-semibold mb-1">Priority / Severity</label>
                <select class="form-select form-select-sm" id="priority" name="priority">
                    <option value="">-- ทั้งหมด --</option>
                    <?php foreach ($priorities as $p): ?>
                        <option value="<?= View::e($p) ?>" <?= $filters['priority'] === $p ? 'selected' : '' ?>>
                            <?= View::e($p) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="col-12 col-md-4 col-xl-2">
                <label for="event_type" class="form-label small fw-semibold mb-1">Event Type</label>
                <select class="form-select form-select-sm" id="event_type" name="event_type">
                    <option value="">-- ทั้งหมด --</option>
                    <?php foreach ($eventTypes as $et): ?>
                        <option value="<?= View::e($et) ?>" <?= $filters['event_type'] === $et ? 'selected' : '' ?>>
                            <?= View::e($et) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="col-12 col-md-5 col-xl-6">
                <label for="keyword" class="form-label small fw-semibold mb-1">คำค้นหาใน Message</label>
                <input type="text" class="form-control form-control-sm" id="keyword" name="keyword" placeholder="ค้นหาคำ เช่น login failure, link down, configured from..." value="<?= View::e($filters['keyword']) ?>">
            </div>

            <div class="col-6 col-md-3 col-xl-2">
                <label for="per_page" class="form-label small fw-semibold mb-1">แสดงต่อหน้า</label>
                <select class="form-select form-select-sm" id="per_page" name="per_page">
                    <?php foreach ([25, 50, 100, 200] as $pp): ?>
                        <option value="<?= $pp ?>" <?= $perPage === $pp ? 'selected' : '' ?>><?= $pp ?> แถว</option>
                    <?php endforeach; ?>
                </select>
            </div>

            <div class="col-6 col-xl-2 d-flex align-items-end">
                <button type="submit" class="btn btn-sm btn-primary w-100">
                    <i class="bi bi-search me-1"></i> ค้นหา
                </button>
            </div>
        </form>
    </div>
</div>

<!-- Results Table -->
<div class="card shadow-sm">
    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead class="noc-table-head">
                <tr>
                    <th class="ps-3" style="width:165px;">Timestamp</th>
                    <th style="width:105px;">Severity</th>
                    <th style="width:130px;">Event Type</th>
                    <th style="width:145px;">Hostname</th>
                    <th style="width:135px;">Source IP</th>
                    <th class="pe-3">Message</th>
                </tr>
            </thead>
            <tbody>
            <?php if ($result['rows'] === []): ?>
                <tr>
                    <td colspan="6" class="text-center text-body-secondary py-5">
                        <i class="bi bi-inbox fs-3 d-block mb-2"></i>
                        ไม่พบข้อมูล Log ที่ตรงตามเงื่อนไขการค้นหา
                    </td>
                </tr>
            <?php else: ?>
                <?php foreach ($result['rows'] as $row): ?>
                    <tr>
                        <td class="ps-3 small font-monospace text-nowrap"><?= View::e((string) $row['log_timestamp']) ?></td>
                        <td>
                            <span class="badge <?= View::e(View::severityBadgeClass((string) $row['priority'])) ?>">
                                <?= View::e((string) $row['priority']) ?>
                            </span>
                        </td>
                        <td>
                            <span class="badge <?= View::e(View::eventTypeBadgeClass((string) ($row['event_type'] ?? 'GENERAL'))) ?>">
                                <?= View::e((string) ($row['event_type'] ?? 'GENERAL')) ?>
                            </span>
                        </td>
                        <td class="font-monospace small">
                            <a href="logs.php?<?= View::e(View::buildQuery(['hostname' => (string) $row['hostname'], 'page' => 1])) ?>" class="text-decoration-none" title="กรองเฉพาะ Hostname นี้">
                                <?= View::e((string) $row['hostname']) ?>
                            </a>
                        </td>
                        <td class="font-monospace small">
                            <?php if (!empty($row['src_ip'])): ?>
                                <a href="logs.php?<?= View::e(View::buildQuery(['src_ip' => (string) $row['src_ip'], 'page' => 1])) ?>" class="text-decoration-none" title="กรองเฉพาะ Source IP นี้">
                                    <?= View::e((string) $row['src_ip']) ?>
                                </a>
                            <?php else: ?>
                                <span class="text-body-secondary">-</span>
                            <?php endif; ?>
                        </td>
                        <td class="pe-3 log-message-cell"><?= MessageFormatter::renderHtml((string) $row['message'], (string) ($row['event_type'] ?? 'GENERAL')) ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>

    <!-- Pagination Footer -->
    <?php if ($result['total'] > 0): ?>
        <div class="card-footer bg-transparent d-flex flex-wrap justify-content-between align-items-center gap-2 py-3">
            <div class="small text-body-secondary">
                หน้า <strong><?= $result['page'] ?></strong> จาก <strong><?= number_format($result['total_pages']) ?></strong>
                (ทั้งหมด <?= number_format($result['total']) ?> รายการ)
            </div>

            <nav aria-label="Log pagination">
                <ul class="pagination pagination-sm mb-0">
                    <?php
                    $cur   = $result['page'];
                    $total = $result['total_pages'];
                    $start = max(1, $cur - 2);
                    $end   = min($total, $cur + 2);
                    ?>
                    <li class="page-item <?= $cur <= 1 ? 'disabled' : '' ?>">
                        <a class="page-link" href="logs.php?<?= View::e(View::buildQuery(['page' => 1])) ?>">&laquo;</a>
                    </li>
                    <li class="page-item <?= $cur <= 1 ? 'disabled' : '' ?>">
                        <a class="page-link" href="logs.php?<?= View::e(View::buildQuery(['page' => max(1, $cur - 1)])) ?>">ก่อนหน้า</a>
                    </li>

                    <?php for ($p = $start; $p <= $end; $p++): ?>
                        <li class="page-item <?= $p === $cur ? 'active' : '' ?>">
                            <a class="page-link" href="logs.php?<?= View::e(View::buildQuery(['page' => $p])) ?>"><?= $p ?></a>
                        </li>
                    <?php endfor; ?>

                    <li class="page-item <?= $cur >= $total ? 'disabled' : '' ?>">
                        <a class="page-link" href="logs.php?<?= View::e(View::buildQuery(['page' => min($total, $cur + 1)])) ?>">ถัดไป</a>
                    </li>
                    <li class="page-item <?= $cur >= $total ? 'disabled' : '' ?>">
                        <a class="page-link" href="logs.php?<?= View::e(View::buildQuery(['page' => $total])) ?>">&raquo;</a>
                    </li>
                </ul>
            </nav>
        </div>
    <?php endif; ?>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
