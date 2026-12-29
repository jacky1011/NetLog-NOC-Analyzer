<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Core\View;
use App\Repositories\SyslogRepository;

Auth::requireAuth();

// AJAX endpoint แบบ On-Demand สำหรับ Reverse DNS Lookup ของ Destination IP (พร้อม Rate Limit กันยิงถี่)
if (isset($_GET['resolve_ip'])) {
    header('Content-Type: application/json; charset=UTF-8');
    $targetIp = trim((string) $_GET['resolve_ip']);
    if (filter_var($targetIp, FILTER_VALIDATE_IP, FILTER_FLAG_NO_RES_RANGE) === false) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'host' => null, 'error' => 'Invalid or reserved IP']);
        exit;
    }

    $now = time();
    $dnsTimestamps = array_values(array_filter(
        (array) ($_SESSION['dns_lookup_ts'] ?? []),
        static fn(mixed $ts): bool => is_int($ts) && ($now - $ts) < 60
    ));
    if (count($dnsTimestamps) >= 30) {
        http_response_code(429);
        echo json_encode(['ok' => false, 'host' => null, 'error' => 'Rate limit exceeded (max 30/min)']);
        exit;
    }
    $dnsTimestamps[] = $now;
    $_SESSION['dns_lookup_ts'] = $dnsTimestamps;

    $resolved = @gethostbyaddr($targetIp);
    $found    = ($resolved !== false && $resolved !== $targetIp);
    echo json_encode([
        'ok'   => true,
        'ip'   => $targetIp,
        'host' => $found ? $resolved : null,
    ]);
    exit;
}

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

$sortBy = ($_GET['sort'] ?? 'hits') === 'bytes' ? 'bytes' : 'hits';

$allowedEventTypes = ['FIREWALL_DROP', 'GENERAL', 'AUTH_FAIL', 'CONFIG_CHANGE', 'INTERFACE_DOWN'];
$eventTypeFilter   = strtoupper(trim((string) ($_GET['event_type'] ?? '')));
if (!in_array($eventTypeFilter, $allowedEventTypes, true)) {
    $eventTypeFilter = '';
}

$searchQuery  = mb_substr(trim((string) ($_GET['q'] ?? '')), 0, 120);
$deviceFilter = mb_substr(trim((string) ($_GET['device'] ?? '')), 0, 100);

$pdo        = Database::getConnection();
$syslogRepo = new SyslogRepository($pdo);

$deviceList    = $syslogRepo->getDeviceList(100);
$overview      = $syslogRepo->getAnalyticsOverview($hours, $eventTypeFilter, $searchQuery, $deviceFilter);
$topSrcIps     = $syslogRepo->getTopSourceIpsUsage($hours, $sortBy, 20, $eventTypeFilter, $searchQuery, $deviceFilter);
$topWebsites   = $syslogRepo->getTopWebsitesUsage($hours, $sortBy, 20, $eventTypeFilter, $searchQuery, $deviceFilter);
$topDstIps     = $syslogRepo->getTopDestinationIpsUsage($hours, $sortBy, 20, $eventTypeFilter, $searchQuery, $deviceFilter);
$topUsers      = $syslogRepo->getTopUsersUsage($hours, $sortBy, 20, $eventTypeFilter, $searchQuery, $deviceFilter);
$topServices   = $syslogRepo->getTopAppServicesUsage($hours, $sortBy, 10, $eventTypeFilter, $searchQuery, $deviceFilter);
$topCountries  = $syslogRepo->getTopCountriesUsage($hours, $sortBy, 10, $eventTypeFilter, $searchQuery, $deviceFilter);
$topPorts      = $syslogRepo->getTopPortsUsage($hours, $sortBy, 20, $eventTypeFilter, $searchQuery, $deviceFilter);
$storageStatus = $syslogRepo->getStorageStatus();

$knownPorts = [
    20    => 'FTP Data',
    21    => 'FTP Control',
    22    => 'SSH',
    23    => 'Telnet',
    25    => 'SMTP',
    53    => 'DNS',
    67    => 'DHCP Server',
    68    => 'DHCP Client',
    80    => 'HTTP',
    110   => 'POP3',
    123   => 'NTP',
    135   => 'MS RPC',
    137   => 'NetBIOS NS',
    138   => 'NetBIOS DGM',
    139   => 'NetBIOS SSN',
    143   => 'IMAP',
    161   => 'SNMP',
    389   => 'LDAP',
    443   => 'HTTPS / QUIC',
    445   => 'SMB / CIFS',
    465   => 'SMTPS',
    500   => 'IKE / IPsec VPN',
    514   => 'Syslog',
    587   => 'SMTP Submission',
    636   => 'LDAPS',
    993   => 'IMAPS',
    995   => 'POP3S',
    1194  => 'OpenVPN',
    1433  => 'MS SQL Server',
    1521  => 'Oracle DB',
    1812  => 'RADIUS Auth',
    1813  => 'RADIUS Acct',
    3306  => 'MySQL / MariaDB',
    3389  => 'RDP (Remote Desktop)',
    4500  => 'IPsec NAT-T',
    5060  => 'SIP',
    5432  => 'PostgreSQL',
    5900  => 'VNC',
    6379  => 'Redis',
    8080  => 'HTTP Proxy / Alt',
    8443  => 'HTTPS Alt',
    27017 => 'MongoDB',
];
$riskyPorts = [21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017];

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

$maxSrcVal = !empty($topSrcIps)
    ? max(1, (int) ($sortBy === 'bytes' ? $topSrcIps[0]['total_bytes'] : $topSrcIps[0]['hits']))
    : 1;
$maxDstVal = !empty($topDstIps)
    ? max(1, (int) ($sortBy === 'bytes' ? $topDstIps[0]['total_bytes'] : $topDstIps[0]['hits']))
    : 1;
$maxWebVal = !empty($topWebsites)
    ? max(1, (int) ($sortBy === 'bytes' ? $topWebsites[0]['total_bytes'] : $topWebsites[0]['hits']))
    : 1;
$maxUsrVal = !empty($topUsers)
    ? max(1, (int) ($sortBy === 'bytes' ? $topUsers[0]['total_bytes'] : $topUsers[0]['hits']))
    : 1;
$maxPortVal = !empty($topPorts)
    ? max(1, (int) ($sortBy === 'bytes' ? $topPorts[0]['total_bytes'] : $topPorts[0]['hits']))
    : 1;

$chartPayload = json_encode([
    'sortBy'    => $sortBy,
    'services'  => $topServices,
    'countries' => $topCountries,
    'ports'     => array_slice($topPorts, 0, 10),
], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE);

$pageTitle = 'Traffic & Web Analytics';
$activeNav = 'analytics';

$extraScripts = <<<HTML
<script>
(function () {
    const data = {$chartPayload};
    const charts = [];

    function buildAnalyticsCharts() {
        while (charts.length) {
            charts.pop().destroy();
        }
        const theme = window.NetLogTheme.getChartColors();
        const metricKey = data.sortBy === 'bytes' ? 'total_bytes' : 'hits';
        const metricLabel = data.sortBy === 'bytes' ? 'Bytes' : 'Events / Hits';

        // 1. Top Applications / Services
        const svcCanvas = document.getElementById('servicesChart');
        if (svcCanvas) {
            charts.push(new Chart(svcCanvas, {
                type: 'bar',
                data: {
                    labels: data.services.map(r => r.app_service),
                    datasets: [{
                        label: metricLabel,
                        data: data.services.map(r => r[metricKey]),
                        backgroundColor: '#3b82f6',
                        borderRadius: 6,
                        maxBarThickness: 28
                    }]
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: {
                            beginAtZero: true,
                            ticks: { color: theme.textColor, precision: 0 },
                            grid: { color: theme.gridColor }
                        },
                        y: {
                            ticks: { color: theme.textColor },
                            grid: { display: false }
                        }
                    }
                }
            }));
        }

        // 2. Top Destination Countries
        const ctryCanvas = document.getElementById('countriesChart');
        if (ctryCanvas) {
            charts.push(new Chart(ctryCanvas, {
                type: 'bar',
                data: {
                    labels: data.countries.map(r => r.dst_country),
                    datasets: [{
                        label: metricLabel,
                        data: data.countries.map(r => r[metricKey]),
                        backgroundColor: '#06b6d4',
                        borderRadius: 6,
                        maxBarThickness: 28
                    }]
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: {
                            beginAtZero: true,
                            ticks: { color: theme.textColor, precision: 0 },
                            grid: { color: theme.gridColor }
                        },
                        y: {
                            ticks: { color: theme.textColor },
                            grid: { display: false }
                        }
                    }
                }
            }));
        }

        // 3. Top Destination Ports
        const portCanvas = document.getElementById('portsChart');
        if (portCanvas) {
            charts.push(new Chart(portCanvas, {
                type: 'bar',
                data: {
                    labels: data.ports.map(r => 'Port ' + r.dst_port + (r.sample_service ? ' (' + r.sample_service + ')' : '')),
                    datasets: [{
                        label: metricLabel,
                        data: data.ports.map(r => r[metricKey]),
                        backgroundColor: '#8b5cf6',
                        borderRadius: 6,
                        maxBarThickness: 26
                    }]
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: {
                            beginAtZero: true,
                            ticks: { color: theme.textColor, precision: 0 },
                            grid: { color: theme.gridColor }
                        },
                        y: {
                            ticks: { color: theme.textColor },
                            grid: { display: false }
                        }
                    }
                }
            }));
        }
    }

    document.addEventListener('DOMContentLoaded', function () {
        buildAnalyticsCharts();

        // ปุ่ม Reverse DNS Lookup สำหรับ Destination IP
        document.querySelectorAll('[data-resolve-ip]').forEach(function (btn) {
            btn.addEventListener('click', async function () {
                const ip = btn.getAttribute('data-resolve-ip');
                const targetEl = document.getElementById('dns-' + ip.replace(/[^a-zA-Z0-9]/g, '_'));
                if (!ip || !targetEl) return;

                btn.disabled = true;
                btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
                try {
                    const res = await fetch('analytics.php?resolve_ip=' + encodeURIComponent(ip));
                    const json = await res.json();
                    if (json.ok && json.host) {
                        targetEl.textContent = json.host;
                        targetEl.className = 'small text-info font-monospace d-block';
                    } else {
                        targetEl.textContent = 'ไม่พบ PTR Record';
                        targetEl.className = 'small text-body-secondary d-block';
                    }
                } catch (_e) {
                    targetEl.textContent = 'Lookup ผิดพลาด';
                    targetEl.className = 'small text-danger d-block';
                } finally {
                    btn.remove();
                }
            });
        });
    });

    window.addEventListener('netlog:theme-changed', buildAnalyticsCharts);
})();
</script>
HTML;

require APP_ROOT . '/src/Views/layout/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-3 mb-3">
    <div>
        <h1 class="h4 fw-bold mb-1">Traffic, IP &amp; Website Usage Analytics</h1>
        <p class="text-body-secondary small mb-0">
            จัดอันดับการใช้งานจากมากสุด → น้อยสุด (Top Talkers, Top Websites, Top Destination IPs, Top Users &amp; Bandwidth)
        </p>
    </div>

    <div class="d-flex flex-wrap align-items-center gap-2">
        <form method="get" action="analytics.php" class="d-flex flex-wrap align-items-center gap-1" role="search">
            <input type="hidden" name="hours" value="<?= $hours ?>">
            <input type="hidden" name="sort" value="<?= View::e($sortBy) ?>">
            <select name="device" class="form-select form-select-sm" style="width: 190px;" aria-label="เลือกอุปกรณ์" onchange="this.form.submit()">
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
            <select name="event_type" class="form-select form-select-sm" style="width: 155px;" onchange="this.form.submit()">
                <option value="">-- ทุกหมวดหมู่ --</option>
                <?php foreach ($allowedEventTypes as $etOpt): ?>
                    <option value="<?= View::e($etOpt) ?>" <?= $eventTypeFilter === $etOpt ? 'selected' : '' ?>>
                        <?= View::e($etOpt) ?>
                    </option>
                <?php endforeach; ?>
            </select>
            <div class="input-group input-group-sm" style="width: 260px;">
                <span class="input-group-text"><i class="bi bi-search"></i></span>
                <input
                    type="text"
                    class="form-control"
                    name="q"
                    value="<?= View::e($searchQuery) ?>"
                    placeholder="ค้นหา IP หรือ User เช่น wannapa, 10.220."
                    aria-label="ค้นหา IP หรือ User"
                >
                <?php if ($searchQuery !== '' || $eventTypeFilter !== '' || $deviceFilter !== ''): ?>
                    <a href="analytics.php?hours=<?= $hours ?>&amp;sort=<?= View::e($sortBy) ?>" class="btn btn-outline-secondary" title="ล้างตัวกรอง">
                        <i class="bi bi-x-lg"></i>
                    </a>
                <?php endif; ?>
            </div>
            <button type="submit" class="btn btn-sm btn-primary text-nowrap">ค้นหา</button>
        </form>

        <div class="btn-group btn-group-sm" role="group" aria-label="Sort by">
            <a href="analytics.php?<?= View::e(View::buildQuery(['sort' => 'hits'])) ?>" class="btn <?= $sortBy === 'hits' ? 'btn-primary' : 'btn-outline-secondary' ?>">
                <i class="bi bi-sort-numeric-down-alt me-1"></i> จำนวนครั้ง
            </a>
            <a href="analytics.php?<?= View::e(View::buildQuery(['sort' => 'bytes'])) ?>" class="btn <?= $sortBy === 'bytes' ? 'btn-primary' : 'btn-outline-secondary' ?>">
                <i class="bi bi-hdd-stack me-1"></i> Bandwidth
            </a>
        </div>

        <div class="btn-group btn-group-sm" role="group" aria-label="Time range">
            <?php foreach ($allowedRanges as $hVal => $label): ?>
                <a href="analytics.php?<?= View::e(View::buildQuery(['hours' => $hVal])) ?>" class="btn <?= $hours === $hVal ? 'btn-primary' : 'btn-outline-secondary' ?>">
                    <?= View::e($label) ?>
                </a>
            <?php endforeach; ?>
        </div>
    </div>
</div>

<?php if ($searchQuery !== '' || $eventTypeFilter !== '' || $deviceFilter !== ''): ?>
    <?php
    $isIpSearch = ($searchQuery !== '' && (filter_var($searchQuery, FILTER_VALIDATE_IP) !== false || preg_match('/^\d{1,3}\.\d/', $searchQuery) === 1));
    $expParams = array_filter([
        'hostname'   => $deviceFilter,
        'src_ip'     => $isIpSearch ? $searchQuery : '',
        'username'   => (!$isIpSearch && $searchQuery !== '') ? $searchQuery : '',
        'event_type' => $eventTypeFilter,
    ], static fn(string $v): bool => $v !== '');
    $explorerLink = 'logs.php?' . http_build_query($expParams);
    $exportLink   = 'logs.php?' . http_build_query(array_merge($expParams, ['export' => 'csv']));
    ?>
    <div class="alert alert-primary d-flex flex-wrap justify-content-between align-items-center gap-2 py-2 px-3 mb-4" role="status">
        <div class="small">
            <i class="bi bi-funnel-fill me-1"></i>
            กำลังวิเคราะห์เฉพาะ:
            <?php if ($deviceFilter !== ''): ?>
                อุปกรณ์ <code class="fw-bold ms-1 me-2"><?= View::e($deviceFilter) ?></code>
            <?php endif; ?>
            <?php if ($searchQuery !== ''): ?>
                IP / User <code class="fw-bold ms-1"><?= View::e($searchQuery) ?></code>
            <?php endif; ?>
            <?php if ($eventTypeFilter !== ''): ?>
                <span class="badge <?= View::e(View::eventTypeBadgeClass($eventTypeFilter)) ?> ms-1"><?= View::e($eventTypeFilter) ?></span>
            <?php endif; ?>
            &mdash; พบ <strong><?= number_format($overview['total_events']) ?></strong> รายการ (Bandwidth: <?= View::e($fmtBytes($overview['total_bytes'])) ?>)
        </div>
        <div class="d-flex flex-wrap gap-2">
            <a href="<?= View::e($explorerLink) ?>" class="btn btn-sm btn-primary">
                <i class="bi bi-terminal me-1"></i> ดู Log ใน Log Explorer
            </a>
            <a href="<?= View::e($exportLink) ?>" class="btn btn-sm btn-success">
                <i class="bi bi-file-earmark-spreadsheet me-1"></i> Export CSV
            </a>
            <a href="analytics.php?hours=<?= $hours ?>&amp;sort=<?= View::e($sortBy) ?>" class="btn btn-sm btn-outline-secondary">
                ล้างตัวกรอง
            </a>
        </div>
    </div>
<?php endif; ?>

<!-- Overview KPI Cards -->
<?php if ($overview['total_events'] > 0 && $overview['unique_dst_ips'] === 0 && $overview['unique_users'] === 0 && $searchQuery === ''): ?>
    <div class="alert alert-warning d-flex flex-wrap justify-content-between align-items-center gap-2 py-2 px-3 mb-4 small" role="alert">
        <div>
            <i class="bi bi-exclamation-triangle-fill me-1"></i>
            พบข้อมูล Log เดิม <strong><?= number_format($overview['total_events']) ?></strong> รายการ แต่ยังไม่ได้สกัดข้อมูล Analytics (Dest IP / Port / User / Bandwidth)
        </div>
        <div class="d-flex gap-2">
            <a href="settings.php" class="btn btn-sm btn-warning">
                <i class="bi bi-magic me-1"></i> ไปกด Backfill ที่หน้า Settings
            </a>
        </div>
    </div>
<?php endif; ?>

<div class="row g-3 mb-4">
    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Total Sessions / Logs</div>
                    <div class="fs-3 fw-bold mt-1"><?= number_format($overview['total_events']) ?></div>
                    <div class="small text-body-secondary">Bandwidth รวม: <?= View::e($fmtBytes($overview['total_bytes'])) ?></div>
                </div>
                <span class="kpi-icon bg-primary-subtle text-primary"><i class="bi bi-bar-chart-line"></i></span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Unique Source IPs</div>
                    <div class="fs-3 fw-bold text-info mt-1"><?= number_format($overview['unique_src_ips']) ?></div>
                    <div class="small text-body-secondary">เครื่องลูกข่าย/ต้นทางทั้งหมด</div>
                </div>
                <span class="kpi-icon bg-info-subtle text-info"><i class="bi bi-pc-display"></i></span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Dest IPs / Websites</div>
                    <div class="fs-3 fw-bold text-success mt-1"><?= number_format($overview['unique_dst_ips']) ?></div>
                    <div class="small text-body-secondary">Web Domains: <?= number_format($overview['unique_domains']) ?></div>
                </div>
                <span class="kpi-icon bg-success-subtle text-success"><i class="bi bi-globe"></i></span>
            </div>
        </div>
    </div>

    <div class="col-12 col-sm-6 col-xl-3">
        <div class="card kpi-card h-100 shadow-sm">
            <div class="card-body d-flex justify-content-between align-items-center">
                <div>
                    <div class="text-body-secondary small text-uppercase fw-semibold">Active Users</div>
                    <div class="fs-3 fw-bold text-warning mt-1"><?= number_format($overview['unique_users']) ?></div>
                    <div class="small text-body-secondary">บัญชีผู้ใช้ที่พบใน Log</div>
                </div>
                <span class="kpi-icon bg-warning-subtle text-warning"><i class="bi bi-people"></i></span>
            </div>
        </div>
    </div>
</div>

<!-- Charts Row: Services, Ports & Countries -->
<div class="row g-3 mb-4">
    <div class="col-12 col-lg-4">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-app-indicator me-1 text-primary"></i> Top 10 Applications / Services
                </h2>
            </div>
            <div class="card-body">
                <div class="chart-container-sm">
                    <canvas id="servicesChart"></canvas>
                </div>
            </div>
        </div>
    </div>

    <div class="col-12 col-lg-4">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-plug me-1" style="color:#8b5cf6;"></i> Top 10 Destination Ports
                </h2>
            </div>
            <div class="card-body">
                <div class="chart-container-sm">
                    <canvas id="portsChart"></canvas>
                </div>
            </div>
        </div>
    </div>

    <div class="col-12 col-lg-4">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-geo-alt me-1 text-info"></i> Top 10 ประเทศปลายทาง (Countries)
                </h2>
            </div>
            <div class="card-body">
                <div class="chart-container-sm">
                    <canvas id="countriesChart"></canvas>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Top 20 Destination Ports Full Ranking Table -->
<div class="card shadow-sm mb-4">
    <div class="card-header bg-transparent d-flex flex-wrap justify-content-between align-items-center gap-2 py-3">
        <h2 class="h6 fw-semibold mb-0">
            <i class="bi bi-plug-fill me-1" style="color:#8b5cf6;"></i> Top 20 Destination Ports (พอร์ตที่ถูกใช้งานมากสุด → น้อยสุด)
        </h2>
        <span class="small text-body-secondary">คลิกหมายเลขพอร์ตเพื่อดูรายการ Log ทั้งหมดใน Log Explorer</span>
    </div>
    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead class="noc-table-head">
                <tr>
                    <th class="ps-3" style="width:40px;">#</th>
                    <th style="width:130px;">Port</th>
                    <th>บริการ / คำอธิบายพอร์ต</th>
                    <th style="width:150px;">สัดส่วน</th>
                    <th class="text-end">จำนวนครั้ง</th>
                    <th class="text-end">Bandwidth</th>
                    <th class="text-end">IP ต้นทาง</th>
                    <th class="text-end">IP ปลายทาง</th>
                    <th class="text-end pe-3">ถูกบล็อก</th>
                </tr>
            </thead>
            <tbody>
            <?php if ($topPorts === []): ?>
                <tr><td colspan="9" class="text-center text-body-secondary py-4">ไม่พบข้อมูล Destination Port ในช่วงเวลานี้</td></tr>
            <?php else: ?>
                <?php foreach ($topPorts as $idx => $pRow): ?>
                    <?php
                    $portNum = (int) $pRow['dst_port'];
                    $isRisky = in_array($portNum, $riskyPorts, true);
                    $portDesc = $knownPorts[$portNum] ?? (!empty($pRow['sample_service']) ? (string) $pRow['sample_service'] : 'Custom / Ephemeral Port');
                    $val = (int) ($sortBy === 'bytes' ? $pRow['total_bytes'] : $pRow['hits']);
                    $pct = (int) round(($val / $maxPortVal) * 100);
                    $portLogUrl = 'logs.php?' . http_build_query(array_filter([
                        'dst_port'   => (string) $portNum,
                        'event_type' => $eventTypeFilter,
                    ], static fn(string $v): bool => $v !== ''));
                    ?>
                    <tr>
                        <td class="ps-3 text-body-secondary"><?= $idx + 1 ?></td>
                        <td>
                            <a href="<?= View::e($portLogUrl) ?>" class="fw-bold font-monospace text-decoration-none">
                                Port <?= $portNum ?>
                            </a>
                            <?php if ($isRisky): ?>
                                <span class="badge text-bg-danger ms-1" title="พอร์ตเสี่ยงที่มักถูกสแกนหรือโจมตี">Risk</span>
                            <?php endif; ?>
                        </td>
                        <td class="small">
                            <span class="fw-semibold"><?= View::e($portDesc) ?></span>
                            <?php if (!empty($pRow['sample_service']) && $pRow['sample_service'] !== $portDesc): ?>
                                <span class="badge bg-secondary-subtle text-secondary-emphasis ms-1"><?= View::e((string) $pRow['sample_service']) ?></span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <div class="progress" style="height:6px;">
                                <div class="progress-bar <?= $isRisky ? 'bg-danger' : 'bg-purple' ?>" style="width: <?= $pct ?>%"></div>
                            </div>
                        </td>
                        <td class="text-end fw-semibold"><?= number_format((int) $pRow['hits']) ?></td>
                        <td class="text-end small font-monospace"><?= View::e($fmtBytes((int) $pRow['total_bytes'])) ?></td>
                        <td class="text-end small"><?= number_format((int) $pRow['unique_src']) ?></td>
                        <td class="text-end small"><?= number_format((int) $pRow['unique_dst']) ?></td>
                        <td class="text-end pe-3 small <?= (int) $pRow['dropped_hits'] > 0 ? 'text-danger fw-semibold' : 'text-body-secondary' ?>">
                            <?= number_format((int) $pRow['dropped_hits']) ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Top Source IPs & Top Destination IPs -->
<div class="row g-3 mb-4">
    <div class="col-12 col-xl-6">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-laptop me-1 text-info"></i> Top 20 Source IP (IP ต้นทางที่ใช้งานมากสุด → น้อยสุด)
                </h2>
            </div>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead class="noc-table-head">
                        <tr>
                            <th class="ps-3" style="width:36px;">#</th>
                            <th>Source IP / User</th>
                            <th style="width:110px;">สัดส่วน</th>
                            <th class="text-end">จำนวนครั้ง</th>
                            <th class="text-end">Bandwidth</th>
                            <th class="text-end pe-3">ถูกบล็อก</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if ($topSrcIps === []): ?>
                        <tr><td colspan="6" class="text-center text-body-secondary py-4">ไม่พบข้อมูลในช่วงเวลานี้</td></tr>
                    <?php else: ?>
                        <?php foreach ($topSrcIps as $idx => $row): ?>
                            <?php
                            $val = (int) ($sortBy === 'bytes' ? $row['total_bytes'] : $row['hits']);
                            $pct = (int) round(($val / $maxSrcVal) * 100);
                            ?>
                            <tr>
                                <td class="ps-3 text-body-secondary"><?= $idx + 1 ?></td>
                                <td>
                                    <a href="analytics.php?<?= View::e(View::buildQuery(['q' => (string) $row['src_ip']])) ?>" class="fw-semibold font-monospace text-decoration-none" title="วิเคราะห์เฉพาะ IP นี้">
                                        <?= View::e((string) $row['src_ip']) ?>
                                    </a>
                                    <a href="logs.php?src_ip=<?= urlencode((string) $row['src_ip']) ?><?= $eventTypeFilter !== '' ? '&amp;event_type=' . urlencode($eventTypeFilter) : '' ?>" class="ms-1 small text-body-secondary" title="เปิดใน Log Explorer">
                                        <i class="bi bi-box-arrow-up-right"></i>
                                    </a>
                                    <?php if (!empty($row['sample_user'])): ?>
                                        <div class="small text-body-secondary text-truncate" style="max-width:200px;">
                                            <a href="analytics.php?<?= View::e(View::buildQuery(['q' => (string) $row['sample_user']])) ?>" class="link-secondary text-decoration-none">
                                                <i class="bi bi-person me-1"></i><?= View::e((string) $row['sample_user']) ?>
                                            </a>
                                        </div>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <div class="progress" style="height:6px;">
                                        <div class="progress-bar bg-info" style="width: <?= $pct ?>%"></div>
                                    </div>
                                </td>
                                <td class="text-end fw-semibold"><?= number_format((int) $row['hits']) ?></td>
                                <td class="text-end small font-monospace"><?= View::e($fmtBytes((int) $row['total_bytes'])) ?></td>
                                <td class="text-end pe-3 small <?= (int) $row['dropped_hits'] > 0 ? 'text-danger fw-semibold' : 'text-body-secondary' ?>">
                                    <?= number_format((int) $row['dropped_hits']) ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="col-12 col-xl-6">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-hdd-network me-1 text-success"></i> Top 20 Destination IP (ปลายทาง/เซิร์ฟเวอร์ที่เข้ามากสุด → น้อยสุด)
                </h2>
            </div>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead class="noc-table-head">
                        <tr>
                            <th class="ps-3" style="width:36px;">#</th>
                            <th>Destination IP / ประเทศ / DNS</th>
                            <th style="width:100px;">สัดส่วน</th>
                            <th class="text-end">จำนวนครั้ง</th>
                            <th class="text-end pe-3">Bandwidth</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if ($topDstIps === []): ?>
                        <tr><td colspan="5" class="text-center text-body-secondary py-4">ไม่พบข้อมูล Destination IP ในช่วงเวลานี้</td></tr>
                    <?php else: ?>
                        <?php foreach ($topDstIps as $idx => $row): ?>
                            <?php
                            $dstIp  = (string) $row['dst_ip'];
                            $safeId = preg_replace('/[^a-zA-Z0-9]/', '_', $dstIp);
                            $val    = (int) ($sortBy === 'bytes' ? $row['total_bytes'] : $row['hits']);
                            $pct    = (int) round(($val / $maxDstVal) * 100);
                            ?>
                            <tr>
                                <td class="ps-3 text-body-secondary"><?= $idx + 1 ?></td>
                                <td>
                                    <div class="d-flex align-items-center flex-wrap gap-1">
                                        <a href="logs.php?dst_ip=<?= urlencode($dstIp) ?><?= $eventTypeFilter !== '' ? '&amp;event_type=' . urlencode($eventTypeFilter) : '' ?>" class="fw-semibold font-monospace text-decoration-none">
                                            <?= View::e($dstIp) ?>
                                        </a>
                                        <?php if (!empty($row['sample_service'])): ?>
                                            <span class="badge bg-primary-subtle text-primary-emphasis small"><?= View::e((string) $row['sample_service']) ?></span>
                                        <?php endif; ?>
                                        <button type="button" class="btn btn-sm btn-outline-secondary py-0 px-1" style="font-size:0.7rem;" data-resolve-ip="<?= View::e($dstIp) ?>" title="Reverse DNS ดูชื่อโดเมน">
                                            DNS
                                        </button>
                                    </div>
                                    <div class="small text-body-secondary">
                                        <?= !empty($row['dst_country']) && $row['dst_country'] !== 'Reserved' ? View::e((string) $row['dst_country']) : 'Local / Reserved' ?>
                                        &middot; <?= number_format((int) $row['unique_src']) ?> IP ต้นทาง
                                    </div>
                                    <span id="dns-<?= View::e((string) $safeId) ?>"></span>
                                </td>
                                <td>
                                    <div class="progress" style="height:6px;">
                                        <div class="progress-bar bg-success" style="width: <?= $pct ?>%"></div>
                                    </div>
                                </td>
                                <td class="text-end fw-semibold"><?= number_format((int) $row['hits']) ?></td>
                                <td class="text-end pe-3 small font-monospace"><?= View::e($fmtBytes((int) $row['total_bytes'])) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<!-- Top Websites / Domains & Top Users -->
<div class="row g-3">
    <div class="col-12 col-xl-6">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-globe2 me-1 text-primary"></i> Top 20 Websites / Domains ที่เข้าใช้งานมากสุด
                </h2>
            </div>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead class="noc-table-head">
                        <tr>
                            <th class="ps-3" style="width:36px;">#</th>
                            <th>Website / Domain</th>
                            <th style="width:110px;">สัดส่วน</th>
                            <th class="text-end">จำนวนครั้ง</th>
                            <th class="text-end pe-3">Bandwidth</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if ($topWebsites === []): ?>
                        <tr>
                            <td colspan="5" class="p-4 text-body-secondary small">
                                <div class="fw-semibold text-body mb-1">
                                    <i class="bi bi-info-circle text-info me-1"></i> ยังไม่พบชื่อเว็บไซต์ (<code>hostname</code> / <code>url</code> / <code>qname</code>) ใน Log ช่วงเวลานี้
                                </div>
                                <div>
                                    เนื่องจาก FortiGate Traffic Log ปกติจะส่งเฉพาะ IP ปลายทาง (ดูได้ในตาราง <strong>Top Destination IP</strong> ด้านบน และกดปุ่ม <code>DNS</code> เพื่อตรวจชื่อเว็บ)
                                    หากต้องการให้เก็บชื่อเว็บไซต์จริงโดยอัตโนมัติ ให้เปิด <strong>Web Filter Profile (Log All URLs)</strong> หรือ <strong>DNS Filter Log</strong> บน FortiGate Policy แล้วส่งเข้า Kiwi Syslog ระบบจะดึงชื่อเว็บขึ้นตารางนี้ให้อัตโนมัติทันทีครับ
                                </div>
                            </td>
                        </tr>
                    <?php else: ?>
                        <?php foreach ($topWebsites as $idx => $row): ?>
                            <?php
                            $val = (int) ($sortBy === 'bytes' ? $row['total_bytes'] : $row['hits']);
                            $pct = (int) round(($val / $maxWebVal) * 100);
                            ?>
                            <tr>
                                <td class="ps-3 text-body-secondary"><?= $idx + 1 ?></td>
                                <td>
                                    <a href="logs.php?dst_domain=<?= urlencode((string) $row['dst_domain']) ?>" class="fw-semibold font-monospace text-decoration-none">
                                        <?= View::e((string) $row['dst_domain']) ?>
                                    </a>
                                    <div class="small text-body-secondary"><?= number_format((int) $row['unique_src']) ?> IP ต้นทาง</div>
                                </td>
                                <td>
                                    <div class="progress" style="height:6px;">
                                        <div class="progress-bar bg-primary" style="width: <?= $pct ?>%"></div>
                                    </div>
                                </td>
                                <td class="text-end fw-semibold"><?= number_format((int) $row['hits']) ?></td>
                                <td class="text-end pe-3 small font-monospace"><?= View::e($fmtBytes((int) $row['total_bytes'])) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="col-12 col-xl-6">
        <div class="card shadow-sm h-100">
            <div class="card-header bg-transparent py-3">
                <h2 class="h6 fw-semibold mb-0">
                    <i class="bi bi-person-lines-fill me-1 text-warning"></i> Top 20 Users (ผู้ใช้งานที่มีกิจกรรมมากสุด → น้อยสุด)
                </h2>
            </div>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead class="noc-table-head">
                        <tr>
                            <th class="ps-3" style="width:36px;">#</th>
                            <th>Username</th>
                            <th style="width:110px;">สัดส่วน</th>
                            <th class="text-end">จำนวนครั้ง</th>
                            <th class="text-end">Bandwidth</th>
                            <th class="text-end pe-3">ถูกบล็อก</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if ($topUsers === []): ?>
                        <tr><td colspan="6" class="text-center text-body-secondary py-4">ไม่พบข้อมูล Username ในช่วงเวลานี้</td></tr>
                    <?php else: ?>
                        <?php foreach ($topUsers as $idx => $row): ?>
                            <?php
                            $val = (int) ($sortBy === 'bytes' ? $row['total_bytes'] : $row['hits']);
                            $pct = (int) round(($val / $maxUsrVal) * 100);
                            ?>
                            <tr>
                                <td class="ps-3 text-body-secondary"><?= $idx + 1 ?></td>
                                <td>
                                    <a href="analytics.php?<?= View::e(View::buildQuery(['q' => (string) $row['username']])) ?>" class="fw-semibold text-decoration-none" title="วิเคราะห์เฉพาะผู้ใช้นี้">
                                        <?= View::e((string) $row['username']) ?>
                                    </a>
                                    <a href="logs.php?username=<?= urlencode((string) $row['username']) ?><?= $eventTypeFilter !== '' ? '&amp;event_type=' . urlencode($eventTypeFilter) : '' ?>" class="ms-1 small text-body-secondary" title="เปิดใน Log Explorer">
                                        <i class="bi bi-box-arrow-up-right"></i>
                                    </a>
                                    <div class="small text-body-secondary">
                                        <?= number_format((int) $row['unique_src']) ?> เครื่อง &middot; <?= number_format((int) $row['unique_dst']) ?> ปลายทาง
                                    </div>
                                </td>
                                <td>
                                    <div class="progress" style="height:6px;">
                                        <div class="progress-bar bg-warning" style="width: <?= $pct ?>%"></div>
                                    </div>
                                </td>
                                <td class="text-end fw-semibold"><?= number_format((int) $row['hits']) ?></td>
                                <td class="text-end small font-monospace"><?= View::e($fmtBytes((int) $row['total_bytes'])) ?></td>
                                <td class="text-end pe-3 small <?= (int) $row['dropped_hits'] > 0 ? 'text-danger fw-semibold' : 'text-body-secondary' ?>">
                                    <?= number_format((int) $row['dropped_hits']) ?>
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

<!-- Storage & Partition Retention Quick Strip -->
<div class="alert alert-secondary d-flex flex-wrap justify-content-between align-items-center gap-2 py-2 px-3 mb-4 small" role="status">
    <div>
        <i class="bi bi-hdd-stack me-1 text-primary"></i>
        <strong>Storage:</strong>
        Free <span class="font-monospace"><?= number_format((float) $storageStatus['disk']['free_gb'], 2) ?> GB</span>
        / <?= number_format((float) $storageStatus['disk']['total_gb'], 2) ?> GB
        (<?= number_format((float) $storageStatus['disk']['used_pct'], 1) ?>% used)
        &middot; <strong>Forecast (<?= (int) $storageStatus['forecast']['retention_days'] ?>d + <?= (int) $storageStatus['forecast']['buffer_pct'] ?>%):</strong>
        <span class="font-monospace"><?= number_format((float) $storageStatus['forecast']['required_total_gb'], 2) ?> GB</span>
        <?php if (!empty($storageStatus['database']['partitioned'])): ?>
            &middot; <span class="badge bg-info-subtle text-info-emphasis"><?= (int) $storageStatus['database']['partition_count'] ?> Partitions</span>
        <?php endif; ?>
    </div>
    <div class="d-flex gap-2">
        <a href="api/storage-status.php" target="_blank" class="btn btn-sm btn-outline-secondary py-0 px-2">JSON API</a>
        <a href="index.php" class="btn btn-sm btn-outline-primary py-0 px-2">Dashboard</a>
    </div>
</div>

<?php require APP_ROOT . '/src/Views/layout/footer.php'; ?>
