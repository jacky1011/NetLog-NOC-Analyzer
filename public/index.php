<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\View;
use App\Repositories\SyslogRepository;
use App\Services\MessageFormatter;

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

$allowedEventTypes = ['FIREWALL_DROP', 'GENERAL', 'AUTH_FAIL', 'CONFIG_CHANGE', 'INTERFACE_DOWN'];
$eventTypeFilter   = strtoupper(trim((string) ($_GET['event_type'] ?? '')));
if (!in_array($eventTypeFilter, $allowedEventTypes, true)) {
    $eventTypeFilter = '';
}

$ipQuery         = mb_substr(trim((string) ($_GET['ip'] ?? '')), 0, 45);
$deviceFilter    = mb_substr(trim((string) ($_GET['device'] ?? '')), 0, 100);
$hasActiveFilter = ($ipQuery !== '' || $eventTypeFilter !== '' || $deviceFilter !== '');

$pdo        = Database::getConnection();
$syslogRepo = new SyslogRepository($pdo);

$deviceList     = $syslogRepo->getDeviceList(100);
$summary        = $syslogRepo->getDashboardSummary($hours, $ipQuery, $eventTypeFilter, $deviceFilter);
$severities     = $syslogRepo->getSeverityBreakdown($hours, $ipQuery, $eventTypeFilter, $deviceFilter);
$eventTypes     = $syslogRepo->getEventTypeBreakdown($hours, $ipQuery, $deviceFilter);
$timeline       = $syslogRepo->getTimelineSeries($hours, $ipQuery, $eventTypeFilter, $deviceFilter);
$topErrorHosts  = $syslogRepo->getTopErrorHosts($hours, 10, $ipQuery, $eventTypeFilter, $deviceFilter);
$topErrorIps    = $syslogRepo->getTopErrorSourceIps($hours, 10, $ipQuery, $eventTypeFilter, $deviceFilter);
$recentEvents   = $syslogRepo->getRecentCriticalEvents($hasActiveFilter ? 20 : 10, $ipQuery, $hours, $eventTypeFilter, $deviceFilter);
$importStates   = $syslogRepo->getRecentImportStates(5);
$storageStatus  = $syslogRepo->getStorageStatus();

$maxHostErrors = !empty($topErrorHosts) ? max(1, (int) $topErrorHosts[0]['error_count']) : 1;
$maxIpErrors   = !empty($topErrorIps) ? max(1, (int) $topErrorIps[0]['incident_count']) : 1;

$chartPayload = json_encode([
    'timeline'          => $timeline,
    'severities'        => $severities,
    'eventTypes'        => $eventTypes,
    'selectedEventType' => $eventTypeFilter,
    'hours'             => $hours,
    'ipQuery'           => $ipQuery,
    'deviceFilter'      => $deviceFilter,
], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE);

$pageTitle = 'NOC Dashboard';
$activeNav = 'dashboard';

$extraScripts = <<<HTML
<script>
(function () {
    const data = {$chartPayload};
    const charts = [];

    const severityPalette = {
        Emergency: '#b91c1c',
        Alert:     '#dc2626',
        Critical:  '#ef4444',
        Error:     '#f97316',
        Warning:   '#eab308',
        Notice:    '#06b6d4',
        Info:      '#3b82f6',
        Debug:     '#64748b'
    };

    const eventPalette = {
        AUTH_FAIL:      '#ef4444',
        CONFIG_CHANGE:  '#f59e0b',
        INTERFACE_DOWN: '#8b5cf6',
        FIREWALL_DROP:  '#f97316',
        GENERAL:        '#3b82f6'
    };

    function buildCharts() {
        while (charts.length) {
            charts.pop().destroy();
        }

        const theme = window.NetLogTheme.getChartColors();

        // 1. Timeline Chart
        const tlCanvas = document.getElementById('timelineChart');
        if (tlCanvas) {
            charts.push(new Chart(tlCanvas, {
                type: 'line',
                data: {
                    labels: data.timeline.map(r => r.bucket),
                    datasets: [
                        {
                            label: 'Total Logs',
                            data: data.timeline.map(r => r.total),
                            borderColor: '#3b82f6',
                            backgroundColor: 'rgba(59, 130, 246, 0.16)',
                            fill: true,
                            tension: 0.3,
                            borderWidth: 2,
                            pointRadius: 2
                        },
                        {
                            label: 'Errors / Critical',
                            data: data.timeline.map(r => r.errors),
                            borderColor: '#ef4444',
                            backgroundColor: 'rgba(239, 68, 68, 0.16)',
                            fill: true,
                            tension: 0.3,
                            borderWidth: 2,
                            pointRadius: 2
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    interaction: { mode: 'index', intersect: false },
                    plugins: {
                        legend: { labels: { color: theme.textColor } }
                    },
                    scales: {
                        x: {
                            ticks: { color: theme.textColor, maxRotation: 45 },
                            grid: { color: theme.gridColor }
                        },
                        y: {
                            beginAtZero: true,
                            ticks: { color: theme.textColor, precision: 0 },
                            grid: { color: theme.gridColor }
                        }
                    }
                }
            }));
        }

        // 2. Severity Doughnut Chart
        const sevCanvas = document.getElementById('severityChart');
        if (sevCanvas) {
            const labels = data.severities.map(r => r.priority);
            const values = data.severities.map(r => r.total);
            charts.push(new Chart(sevCanvas, {
                type: 'doughnut',
                data: {
                    labels: labels.length ? labels : ['No Data'],
                    datasets: [{
                        data: values.length ? values : [1],
                        backgroundColor: labels.length
                            ? labels.map(l => severityPalette[l] || '#64748b')
                            : ['rgba(148,163,184,0.25)'],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: '62%',
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: { color: theme.textColor, boxWidth: 12, padding: 12 }
                        }
                    }
                }
            }));
        }

        // 3. Event Category Bar Chart (คลิกที่แท่งกราฟเพื่อกรองดูเฉพาะหมวดนั้นได้ทันที)
        const evCanvas = document.getElementById('eventTypeChart');
        if (evCanvas) {
            const labels = data.eventTypes.map(r => r.event_type);
            const values = data.eventTypes.map(r => r.total);
            const selectedEt = data.selectedEventType || '';

            charts.push(new Chart(evCanvas, {
                type: 'bar',
                data: {
                    labels: labels,
                    datasets: [{
                        label: 'Events',
                        data: values,
                        backgroundColor: labels.map(l => {
                            const base = eventPalette[l] || '#0ea5e9';
                            if (selectedEt && selectedEt !== l) {
                                return base + '44';
                            }
                            return base;
                        }),
                        borderColor: labels.map(l => selectedEt === l ? '#ffffff' : 'transparent'),
                        borderWidth: labels.map(l => selectedEt === l ? 2 : 0),
                        borderRadius: 6,
                        maxBarThickness: 48
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    onHover: function (event, elements) {
                        event.native.target.style.cursor = elements.length ? 'pointer' : 'default';
                    },
                    onClick: function (_event, elements) {
                        if (!elements.length) return;
                        const clickedType = labels[elements[0].index];
                        const params = new URLSearchParams();
                        params.set('hours', String(data.hours));
                        if (data.deviceFilter) params.set('device', data.deviceFilter);
                        if (data.ipQuery) params.set('ip', data.ipQuery);
                        // คลิกซ้ำที่แท่งเดิม = ยกเลิกตัวกรองหมวดหมู่
                        if (clickedType !== selectedEt) {
                            params.set('event_type', clickedType);
                        }
                        window.location.href = 'index.php?' + params.toString();
                    },
                    plugins: {
                        legend: { display: false },
                        tooltip: {
                            callbacks: {
                                footer: function () {
                                    return 'คลิกที่แท่งกราฟเพื่อกรองดูเฉพาะหมวดหมู่นี้';
                                }
                            }
                        }
                    },
                    scales: {
                        x: {
                            ticks: { color: theme.textColor },
                            grid: { display: false }
                        },
                        y: {
                            beginAtZero: true,
                            ticks: { color: theme.textColor, precision: 0 },
                            grid: { color: theme.gridColor }
                        }
                    }
                }
            }));
        }
    }

    document.addEventListener('DOMContentLoaded', buildCharts);
    window.addEventListener('netlog:theme-changed', buildCharts);

    // Storage & 14-Day Forecast live refresh via api/storage-status.php
    function formatGb(val) {
        return Number(val || 0).toFixed(2) + ' GB';
    }

    async function refreshStorageCard() {
        const btn = document.getElementById('refreshStorageBtn');
        if (btn) btn.disabled = true;
        try {
            const res = await fetch('api/storage-status.php', { credentials: 'same-origin' });
            if (!res.ok) return;
            const st = await res.json();
            if (!st || !st.ok) return;

            const badge = document.getElementById('storageStatusBadge');
            if (badge) {
                const map = {
                    ok: ['text-bg-success', 'Healthy'],
                    warning: ['text-bg-warning', 'Warning'],
                    critical: ['text-bg-danger', 'Critical']
                };
                const [cls, txt] = map[st.status] || ['text-bg-secondary', 'Unknown'];
                badge.className = 'badge ' + cls;
                badge.textContent = txt;
            }

            const usedPct = Number(st.disk.used_pct || 0);
            const bar = document.getElementById('storageProgressBar');
            if (bar) {
                bar.style.width = Math.min(100, usedPct) + '%';
                bar.className = 'progress-bar ' + (usedPct >= st.disk.crit_pct ? 'bg-danger' : (usedPct >= st.disk.warn_pct ? 'bg-warning' : 'bg-success'));
            }

            const setText = (id, text) => {
                const el = document.getElementById(id);
                if (el) el.textContent = text;
            };
            setText('storageUsedText', formatGb(st.disk.used_gb) + ' / ' + formatGb(st.disk.total_gb) + ' (' + usedPct.toFixed(1) + '%)');
            setText('storageFreeText', formatGb(st.disk.free_gb));
            setText('storageDbText', formatGb(st.database.total_gb) + ' (' + Number(st.database.approx_rows || 0).toLocaleString() + ' rows)');
            setText('storageRateText', Number(st.forecast.avg_daily_gb || 0).toFixed(3) + ' GB/day');
            setText('storageReqText', formatGb(st.forecast.required_total_gb) + ' (' + st.forecast.retention_days + 'd + ' + st.forecast.buffer_pct + '%)');
            setText('storageDaysText', st.forecast.days_until_full === null ? 'N/A' : st.forecast.days_until_full + ' days');
            setText('storageUpdatedText', 'Updated ' + st.generated_at);
        } catch (_e) {
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    document.addEventListener('DOMContentLoaded', function () {
        const btn = document.getElementById('refreshStorageBtn');
        if (btn) btn.addEventListener('click', refreshStorageCard);
    });
})();
</script>
HTML;

require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-3 mb-3">
    <div>
        <h1 class="h4 fw-bold mb-1">Network Operations Dashboard</h1>
        <p class="text-body-secondary small mb-0">
            สรุปสถิติ Syslog และเหตุการณ์ความผิดปกติ &mdash; ช่วงเวลา: <strong><?= View::e($allowedRanges[$hours]) ?></strong>
        </p>
    </div>

    <div class="d-flex flex-wrap align-items-center gap-2">
        <form method="get" action="index.php" class="d-flex flex-wrap align-items-center gap-1" role="search">
            <input type="hidden" name="hours" value="<?= $hours ?>">
            <select name="device" class="form-select form-select-sm" style="width: 195px;" aria-label="เลือกอุปกรณ์" onchange="this.form.submit()">
                <option value="">-- ทุกอุปกรณ์ (<?= count($deviceList) ?>) --</option>
                <?php foreach ($deviceList as $devOpt): ?>
                    <?php
                    $devHost  = (string) $devOpt['hostname'];
                    $devLabel = (string) $devOpt['device_name'];
                    $optText  = ($devLabel !== '' && $devLabel !== $devHost) ? "{$devLabel} ({$devHost})" : $devHost;
                    ?>
                    <option value="<?= View::e($devHost) ?>" <?= $deviceFilter === $devHost ? 'selected' : '' ?>>
                        <?= View::e($optText) ?>
                    </option>
                <?php endforeach; ?>
            </select>
            <select name="event_type" class="form-select form-select-sm" style="width: 155px;" aria-label="กรองหมวดหมู่ Event Type" onchange="this.form.submit()">
                <option value="">-- ทุกหมวดหมู่ --</option>
                <?php foreach ($allowedEventTypes as $etOpt): ?>
                    <option value="<?= View::e($etOpt) ?>" <?= $eventTypeFilter === $etOpt ? 'selected' : '' ?>>
                        <?= View::e($etOpt) ?>
                    </option>
                <?php endforeach; ?>
            </select>
            <div class="input-group input-group-sm" style="width: 240px;">
                <span class="input-group-text"><i class="bi bi-search"></i></span>
                <input
                    type="text"
                    class="form-control font-monospace"
                    name="ip"
                    value="<?= View::e($ipQuery) ?>"
                    placeholder="ค้นหา IP เช่น 10.211.7.235"
                    aria-label="ค้นหา IP Address"
                >
                <?php if ($hasActiveFilter): ?>
                    <a href="index.php?hours=<?= $hours ?>" class="btn btn-outline-secondary" title="ล้างตัวกรองทั้งหมด">
                        <i class="bi bi-x-lg"></i>
                    </a>
                <?php endif; ?>
            </div>
            <button type="submit" class="btn btn-sm btn-primary text-nowrap">กรอง</button>
        </form>

        <div class="btn-group btn-group-sm" role="group" aria-label="Time range">
            <?php foreach ($allowedRanges as $hVal => $label): ?>
                <?php $rangeQuery = View::buildQuery([
                    'hours'      => $hVal,
                    'device'     => $deviceFilter !== '' ? $deviceFilter : null,
                    'ip'         => $ipQuery !== '' ? $ipQuery : null,
                    'event_type' => $eventTypeFilter !== '' ? $eventTypeFilter : null,
                ]); ?>
                <a href="index.php?<?= View::e($rangeQuery) ?>" class="btn <?= $hours === $hVal ? 'btn-primary' : 'btn-outline-secondary' ?>">
                    <?= View::e($label) ?>
                </a>
            <?php endforeach; ?>
        </div>
    </div>
</div>

<?php if ($hasActiveFilter): ?>
    <?php
    $explorerParams = array_filter([
        'hostname'   => $deviceFilter,
        'src_ip'     => $ipQuery,
        'event_type' => $eventTypeFilter,
    ], static fn(string $v): bool => $v !== '');
    $explorerUrl = 'logs.php?' . http_build_query($explorerParams);
    $exportUrl   = 'logs.php?' . http_build_query(array_merge($explorerParams, ['export' => 'csv']));
    ?>
    <div class="alert alert-primary d-flex flex-wrap justify-content-between align-items-center gap-2 py-2 px-3 mb-4" role="status">
        <div class="small">
            <i class="bi bi-funnel-fill me-1"></i>
            กำลังกรองข้อมูล:
            <?php if ($deviceFilter !== ''): ?>
                อุปกรณ์ <code class="fw-bold ms-1 me-2"><?= View::e($deviceFilter) ?></code>
            <?php endif; ?>
            <?php if ($eventTypeFilter !== ''): ?>
                <span class="badge <?= View::e(View::eventTypeBadgeClass($eventTypeFilter)) ?> ms-1"><?= View::e($eventTypeFilter) ?></span>
            <?php endif; ?>
            <?php if ($ipQuery !== ''): ?>
                IP <code class="fw-bold ms-1"><?= View::e($ipQuery) ?></code>
            <?php endif; ?>
            &mdash; พบ <strong><?= number_format($summary['total_logs']) ?></strong> รายการ (<?= View::e($allowedRanges[$hours]) ?>)
        </div>
        <div class="d-flex flex-wrap gap-2">
            <a href="<?= View::e($explorerUrl) ?>" class="btn btn-sm btn-primary">
                <i class="bi bi-terminal me-1"></i> ดูทั้งหมดใน Log Explorer
            </a>
            <a href="<?= View::e($exportUrl) ?>" class="btn btn-sm btn-success">
                <i class="bi bi-file-earmark-spreadsheet me-1"></i> Export CSV
            </a>
            <a href="index.php?hours=<?= $hours ?>" class="btn btn-sm btn-outline-secondary">
                ล้างตัวกรอง
            </a>
        </div>
    </div>
<?php endif; ?>

<!-- KPI Summary Cards -->
<div class="row g-3 mb-4">
    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Total Logs</div>
                    <div class="fs-3 fw-bold mt-1"><?= number_format($summary['total_logs']) ?></div>
                    <div class="small text-body-secondary">Active Hosts: <?= number_format($summary['active_hosts']) ?></div>
                </div>
                <span class="kpi-icon bg-primary-subtle text-primary">
                    <i class="bi bi-database"></i>
                </span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Errors / Critical</div>
                    <div class="fs-3 fw-bold text-danger mt-1"><?= number_format($summary['error_logs']) ?></div>
                    <div class="small text-body-secondary">Emergency, Alert, Critical, Error</div>
                </div>
                <span class="kpi-icon bg-danger-subtle text-danger">
                    <i class="bi bi-exclamation-octagon"></i>
                </span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Auth Failures</div>
                    <div class="fs-3 fw-bold text-warning mt-1"><?= number_format($summary['auth_fails']) ?></div>
                    <div class="small text-body-secondary">
                        <a href="logs.php?event_type=AUTH_FAIL" class="link-secondary text-decoration-none">
                            ดูรายการทั้งหมด <i class="bi bi-arrow-right-short"></i>
                        </a>
                    </div>
                </div>
                <span class="kpi-icon bg-warning-subtle text-warning">
                    <i class="bi bi-shield-exclamation"></i>
                </span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Config / Link Events</div>
                    <div class="fs-3 fw-bold text-info mt-1">
                        <?= number_format($summary['config_changes'] + $summary['interface_downs']) ?>
                    </div>
                    <div class="small text-body-secondary">
                        Config: <?= number_format($summary['config_changes']) ?> &middot; Link Down: <?= number_format($summary['interface_downs']) ?>
                    </div>
                </div>
                <span class="kpi-icon bg-info-subtle text-info">
                    <i class="bi bi-hdd-network"></i>
                </span>
            </div>
        </div>
    </div>
</div>

<!-- Server Storage & Retention Forecast Card -->
<?php
$stDisk = $storageStatus['disk'];
$stDb   = $storageStatus['database'];
$stFc   = $storageStatus['forecast'];
$stBadgeMap = [
    'ok'       => ['text-bg-success', 'Healthy'],
    'warning'  => ['text-bg-warning', 'Warning'],
    'critical' => ['text-bg-danger', 'Critical'],
];
[$stBadgeCls, $stBadgeTxt] = $stBadgeMap[$storageStatus['status']] ?? ['text-bg-secondary', 'Unknown'];
$stBarCls = $stDisk['used_pct'] >= $stDisk['crit_pct']
    ? 'bg-danger'
    : ($stDisk['used_pct'] >= $stDisk['warn_pct'] ? 'bg-warning' : 'bg-success');
?>
<div class="card shadow-sm mb-4">
    <div class="card-header bg-transparent d-flex flex-wrap justify-content-between align-items-center gap-2 py-2">
        <div class="d-flex align-items-center gap-2">
            <h2 class="h6 fw-semibold mb-0">
                <i class="bi bi-hdd-stack me-1 text-primary"></i>
                Server Storage &amp; <?= (int) $stFc['retention_days'] ?>-Day Retention Forecast
            </h2>
            <span id="storageStatusBadge" class="badge <?= View::e($stBadgeCls) ?>"><?= View::e($stBadgeTxt) ?></span>
            <?php if (!empty($stDb['partitioned'])): ?>
                <span class="badge bg-info-subtle text-info-emphasis border border-info-subtle">
                    RANGE Partitioned (<?= (int) $stDb['partition_count'] ?> parts)
                </span>
            <?php endif; ?>
        </div>
        <div class="d-flex align-items-center gap-2 small text-body-secondary">
            <span id="storageUpdatedText">Updated <?= View::e((string) $storageStatus['generated_at']) ?></span>
            <button type="button" id="refreshStorageBtn" class="btn btn-sm btn-outline-secondary py-0 px-2" title="Refresh via api/storage-status.php">
                <i class="bi bi-arrow-clockwise"></i>
            </button>
        </div>
    </div>
    <div class="card-body py-3">
        <?php if (!empty($storageStatus['alerts'])): ?>
            <div class="alert alert-<?= $storageStatus['status'] === 'critical' ? 'danger' : 'warning' ?> small py-2 mb-3">
                <i class="bi bi-exclamation-triangle-fill me-1"></i>
                <?= View::e(implode(' • ', (array) $storageStatus['alerts'])) ?>
            </div>
        <?php endif; ?>

        <div class="row g-3 align-items-center">
            <div class="col-12 col-lg-4">
                <div class="d-flex justify-content-between small mb-1">
                    <span class="text-body-secondary">Disk Usage (<code><?= View::e((string) $storageStatus['mount_path']) ?></code>)</span>
                    <span id="storageUsedText" class="fw-semibold font-monospace">
                        <?= number_format((float) $stDisk['used_gb'], 2) ?> GB / <?= number_format((float) $stDisk['total_gb'], 2) ?> GB (<?= number_format((float) $stDisk['used_pct'], 1) ?>%)
                    </span>
                </div>
                <div class="progress" style="height: 8px;">
                    <div id="storageProgressBar" class="progress-bar <?= $stBarCls ?>" style="width: <?= min(100, (float) $stDisk['used_pct']) ?>%"></div>
                </div>
                <div class="small text-body-secondary mt-1">
                    Free: <strong id="storageFreeText" class="font-monospace"><?= number_format((float) $stDisk['free_gb'], 2) ?> GB</strong>
                    &middot; Warn <?= (int) $stDisk['warn_pct'] ?>% / Crit <?= (int) $stDisk['crit_pct'] ?>%
                </div>
            </div>

            <div class="col-6 col-md-3 col-lg-2">
                <div class="small text-body-secondary">DB Size</div>
                <div id="storageDbText" class="fw-semibold font-monospace small">
                    <?= number_format((float) $stDb['total_gb'], 2) ?> GB (<?= number_format((int) $stDb['approx_rows']) ?> rows)
                </div>
            </div>

            <div class="col-6 col-md-3 col-lg-2">
                <div class="small text-body-secondary">Daily Growth</div>
                <div id="storageRateText" class="fw-semibold font-monospace small">
                    <?= number_format((float) $stFc['avg_daily_gb'], 3) ?> GB/day
                </div>
            </div>

            <div class="col-6 col-md-3 col-lg-2">
                <div class="small text-body-secondary">Required (<?= (int) $stFc['retention_days'] ?>d + <?= (int) $stFc['buffer_pct'] ?>%)</div>
                <div id="storageReqText" class="fw-semibold font-monospace small">
                    <?= number_format((float) $stFc['required_total_gb'], 2) ?> GB (<?= (int) $stFc['retention_days'] ?>d + <?= (int) $stFc['buffer_pct'] ?>%)
                </div>
            </div>

            <div class="col-6 col-md-3 col-lg-2">
                <div class="small text-body-secondary">Est. Days Until Full</div>
                <div id="storageDaysText" class="fw-semibold font-monospace small">
                    <?= $stFc['days_until_full'] === null ? 'N/A' : View::e($stFc['days_until_full'] . ' days') ?>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Charts Row 1 -->
<div class="row g-3 mb-4">
    <div class="col-12 col-lg-8">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent d-flex justify-content-between align-items-center py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-graph-up me-1 text-primary"></i> ปริมาณ Log และ Error ตามช่วงเวลา
                </h2>
                <a href="logs.php" class="btn btn-sm btn-outline-primary">เปิด Log Explorer</a>
            </div>
            <div class="card-body">
                <div class="chart-container">
                    <canvas id="timelineChart"></canvas>
                </div>
            </div>
        </div>
    </div>

    <div class="col-12 col-lg-4">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-pie-chart me-1 text-info"></i> สัดส่วนตามระดับความรุนแรง (Severity)
                </h2>
            </div>
            <div class="card-body">
                <div class="chart-container">
                    <canvas id="severityChart"></canvas>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Top 10 Devices & Top 10 Source IPs -->
<div class="row g-3 mb-4">
    <div class="col-12 col-lg-6">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-router me-1 text-danger"></i> Top 10 อุปกรณ์ (Hostname) ที่เกิด Error สูงสุด
                </h2>
            </div>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead class="noc-table-head">
                        <tr>
                            <th class="ps-3" style="width:40px;">#</th>
                            <th>Hostname</th>
                            <th style="width:160px;">สัดส่วน</th>
                            <th class="text-end">Errors</th>
                            <th class="text-end pe-3">ล่าสุด</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if ($topErrorHosts === []): ?>
                        <tr><td colspan="5" class="text-center text-body-secondary py-4">ไม่พบรายการ Error ในช่วงเวลานี้</td></tr>
                    <?php else: ?>
                        <?php foreach ($topErrorHosts as $idx => $host): ?>
                            <?php $pct = (int) round(((int) $host['error_count'] / $maxHostErrors) * 100); ?>
                            <tr>
                                <td class="ps-3 text-body-secondary"><?= $idx + 1 ?></td>
                                <td>
                                    <a href="logs.php?hostname=<?= urlencode((string) $host['hostname']) ?>" class="fw-semibold text-decoration-none font-monospace">
                                        <?= View::e((string) $host['hostname']) ?>
                                    </a>
                                </td>
                                <td>
                                    <div class="progress" style="height: 6px;">
                                        <div class="progress-bar bg-danger" style="width: <?= $pct ?>%"></div>
                                    </div>
                                </td>
                                <td class="text-end fw-bold text-danger"><?= number_format((int) $host['error_count']) ?></td>
                                <td class="text-end pe-3 small text-body-secondary font-monospace"><?= View::e((string) $host['last_seen']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="col-12 col-lg-6">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-globe2 me-1 text-warning"></i>
                    <?php if ($eventTypeFilter !== ''): ?>
                        Top 10 Source IP หมวด <code><?= View::e($eventTypeFilter) ?></code>
                    <?php else: ?>
                        Top 10 Source IP ที่เกิด Error / Auth Fail / Drop สูงสุด
                    <?php endif; ?>
                </h2>
            </div>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead class="noc-table-head">
                        <tr>
                            <th class="ps-3" style="width:40px;">#</th>
                            <th>Source IP</th>
                            <th style="width:160px;">สัดส่วน</th>
                            <th class="text-end">Events</th>
                            <th class="text-end pe-3">ล่าสุด</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if ($topErrorIps === []): ?>
                        <tr><td colspan="5" class="text-center text-body-secondary py-4">ไม่พบ Source IP ที่ผิดปกติในช่วงเวลานี้</td></tr>
                    <?php else: ?>
                        <?php foreach ($topErrorIps as $idx => $ipRow): ?>
                            <?php $pct = (int) round(((int) $ipRow['incident_count'] / $maxIpErrors) * 100); ?>
                            <tr>
                                <td class="ps-3 text-body-secondary"><?= $idx + 1 ?></td>
                                <td>
                                    <?php
                                    $dashIpUrl = 'index.php?' . http_build_query(array_filter([
                                        'hours'      => $hours,
                                        'ip'         => (string) $ipRow['src_ip'],
                                        'event_type' => $eventTypeFilter,
                                    ], static fn($v) => $v !== ''));
                                    $logIpUrl = 'logs.php?' . http_build_query(array_filter([
                                        'src_ip'     => (string) $ipRow['src_ip'],
                                        'event_type' => $eventTypeFilter,
                                    ], static fn($v) => $v !== ''));
                                    ?>
                                    <a href="<?= View::e($dashIpUrl) ?>" class="fw-semibold text-decoration-none font-monospace" title="วิเคราะห์ IP นี้บน Dashboard">
                                        <?= View::e((string) $ipRow['src_ip']) ?>
                                    </a>
                                    <a href="<?= View::e($logIpUrl) ?>" class="ms-1 small text-body-secondary" title="เปิดใน Log Explorer">
                                        <i class="bi bi-box-arrow-up-right"></i>
                                    </a>
                                </td>
                                <td>
                                    <div class="progress" style="height: 6px;">
                                        <div class="progress-bar bg-warning" style="width: <?= $pct ?>%"></div>
                                    </div>
                                </td>
                                <td class="text-end fw-bold text-warning"><?= number_format((int) $ipRow['incident_count']) ?></td>
                                <td class="text-end pe-3 small text-body-secondary font-monospace"><?= View::e((string) $ipRow['last_seen']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<!-- Event Categories + Import Status -->
<div class="row g-3 mb-4">
    <div class="col-12 col-lg-7">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent d-flex flex-wrap justify-content-between align-items-center gap-2 py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-tags me-1 text-primary"></i> จำนวน Log แยกตามหมวดหมู่ (Event Type)
                    <span class="small fw-normal text-body-secondary ms-1">(คลิกแท่งกราฟหรือปุ่มเพื่อกรอง)</span>
                </h2>
                <div class="d-flex flex-wrap gap-1">
                    <a href="index.php?<?= View::e(http_build_query(array_filter(['hours' => $hours, 'ip' => $ipQuery], static fn($v) => $v !== ''))) ?>"
                       class="btn btn-sm py-0 px-2 <?= $eventTypeFilter === '' ? 'btn-primary' : 'btn-outline-secondary' ?>">
                        ทั้งหมด
                    </a>
                    <?php foreach ($eventTypes as $etRow): ?>
                        <?php
                        $etName = (string) $etRow['event_type'];
                        $etUrl  = 'index.php?' . http_build_query(array_filter([
                            'hours'      => $hours,
                            'ip'         => $ipQuery,
                            'event_type' => $etName,
                        ], static fn($v) => $v !== ''));
                        ?>
                        <a href="<?= View::e($etUrl) ?>"
                           class="btn btn-sm py-0 px-2 <?= $eventTypeFilter === $etName ? 'btn-primary' : 'btn-outline-secondary' ?>">
                            <?= View::e($etName) ?> (<?= number_format((int) $etRow['total']) ?>)
                        </a>
                    <?php endforeach; ?>
                </div>
            </div>
            <div class="card-body">
                <div class="chart-container-sm">
                    <canvas id="eventTypeChart"></canvas>
                </div>
            </div>
        </div>
    </div>

    <div class="col-12 col-lg-5">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-file-earmark-arrow-up me-1 text-success"></i> สถานะการนำเข้าไฟล์ Kiwi Syslog ล่าสุด
                </h2>
            </div>
            <div class="table-responsive">
                <table class="table table-sm align-middle mb-0">
                    <thead class="noc-table-head">
                        <tr>
                            <th class="ps-3">ไฟล์ Log</th>
                            <th class="text-end">บรรทัด</th>
                            <th class="text-end">Offset</th>
                            <th class="text-end pe-3">อัปเดต</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if ($importStates === []): ?>
                        <tr>
                            <td colspan="4" class="text-center text-body-secondary py-4 small">
                                ยังไม่มีประวัติการนำเข้าไฟล์ &mdash; รัน <code>php cli/import_log.php</code>
                            </td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($importStates as $st): ?>
                            <tr>
                                <td class="ps-3 font-monospace small text-truncate" style="max-width: 190px;" title="<?= View::e((string) $st['file_name']) ?>">
                                    <?= View::e((string) $st['file_name']) ?>
                                </td>
                                <td class="text-end small"><?= number_format((int) $st['last_line_number']) ?></td>
                                <td class="text-end small font-monospace">
                                    <?= number_format((int) $st['byte_offset'] / 1024, 1) ?> KB
                                </td>
                                <td class="text-end pe-3 small text-body-secondary font-monospace">
                                    <?= View::e((string) $st['updated_at']) ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<!-- Recent Critical / Notable Events -->
<div class="card shadow-sm">
    <div class="card-header bg-transparent d-flex justify-content-between align-items-center py-3">
        <h2 class="h6 fw-semibold mb-0">
            <?php if ($hasActiveFilter): ?>
                <i class="bi bi-funnel-fill me-1 text-primary"></i> รายการ Log ล่าสุด
                <?php if ($eventTypeFilter !== ''): ?>
                    หมวด <code><?= View::e($eventTypeFilter) ?></code>
                <?php endif; ?>
                <?php if ($ipQuery !== ''): ?>
                    IP <code><?= View::e($ipQuery) ?></code>
                <?php endif; ?>
                (สูงสุด 20 รายการ)
            <?php else: ?>
                <i class="bi bi-lightning-charge me-1 text-danger"></i> เหตุการณ์สำคัญและ Error ล่าสุด
            <?php endif; ?>
        </h2>
        <?php
        $moreLogsUrl = 'logs.php' . ($hasActiveFilter
            ? '?' . http_build_query(array_filter(['src_ip' => $ipQuery, 'event_type' => $eventTypeFilter], static fn(string $v): bool => $v !== ''))
            : '');
        ?>
        <a href="<?= View::e($moreLogsUrl) ?>" class="small text-decoration-none">ดูทั้งหมด &rarr;</a>
    </div>
    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead class="noc-table-head">
                <tr>
                    <th class="ps-3" style="width:165px;">Timestamp</th>
                    <th style="width:105px;">Severity</th>
                    <th style="width:130px;">Event Type</th>
                    <th style="width:140px;">Hostname</th>
                    <th style="width:130px;">Source IP</th>
                    <th class="pe-3">Message</th>
                </tr>
            </thead>
            <tbody>
            <?php if ($recentEvents === []): ?>
                <tr><td colspan="6" class="text-center text-body-secondary py-4">ยังไม่มีข้อมูล Log ในระบบ</td></tr>
            <?php else: ?>
                <?php foreach ($recentEvents as $ev): ?>
                    <tr>
                        <td class="ps-3 small font-monospace text-nowrap"><?= View::e((string) $ev['log_timestamp']) ?></td>
                        <td>
                            <span class="badge <?= View::e(View::severityBadgeClass((string) $ev['priority'])) ?>">
                                <?= View::e((string) $ev['priority']) ?>
                            </span>
                        </td>
                        <td>
                            <span class="badge <?= View::e(View::eventTypeBadgeClass((string) $ev['event_type'])) ?>">
                                <?= View::e((string) $ev['event_type']) ?>
                            </span>
                        </td>
                        <td class="font-monospace small">
                            <a href="logs.php?hostname=<?= urlencode((string) $ev['hostname']) ?>" class="text-decoration-none">
                                <?= View::e((string) $ev['hostname']) ?>
                            </a>
                        </td>
                        <td class="font-monospace small">
                            <?php if (!empty($ev['src_ip'])): ?>
                                <a href="logs.php?src_ip=<?= urlencode((string) $ev['src_ip']) ?>" class="text-decoration-none">
                                    <?= View::e((string) $ev['src_ip']) ?>
                                </a>
                            <?php else: ?>
                                <span class="text-body-secondary">-</span>
                            <?php endif; ?>
                        </td>
                        <td class="pe-3 log-message-cell"><?= MessageFormatter::renderHtml((string) $ev['message'], (string) ($ev['event_type'] ?? 'GENERAL')) ?></td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
