<?php
declare(strict_types=1);

use App\Core\Auth;
use App\Core\View;

$pageTitle   = $pageTitle ?? 'Dashboard';
$activeNav   = $activeNav ?? 'dashboard';
$currentUser = Auth::user();
$appName     = (string) app_config('app_name', 'NetLog NOC Analyzer');
$csrfToken   = Auth::csrfToken();
?>
<!DOCTYPE html>
<html lang="th" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= View::e($pageTitle) ?> — <?= View::e($appName) ?></title>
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
<body class="d-flex flex-column min-vh-100">

<nav class="navbar navbar-expand-lg border-bottom sticky-top noc-navbar">
    <div class="container-fluid px-3 px-lg-4">
        <a class="navbar-brand d-flex align-items-center gap-2 fw-semibold" href="index.php">
            <span class="noc-brand-icon d-inline-flex align-items-center justify-content-center rounded-2">
                <i class="bi bi-activity"></i>
            </span>
            <span><?= View::e($appName) ?></span>
        </a>

        <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#nocNavbarContent" aria-controls="nocNavbarContent" aria-expanded="false" aria-label="Toggle navigation">
            <span class="navbar-toggler-icon"></span>
        </button>

        <div class="collapse navbar-collapse" id="nocNavbarContent">
            <ul class="navbar-nav me-auto mb-2 mb-lg-0 ms-lg-3 gap-lg-1">
                <li class="nav-item">
                    <a class="nav-link <?= $activeNav === 'dashboard' ? 'active fw-semibold' : '' ?>" href="index.php">
                        <i class="bi bi-speedometer2 me-1"></i> Dashboard
                    </a>
                </li>
                <li class="nav-item">
                    <a class="nav-link <?= $activeNav === 'devices' ? 'active fw-semibold' : '' ?>" href="devices.php">
                        <i class="bi bi-router me-1"></i> Devices
                    </a>
                </li>
                <li class="nav-item">
                    <a class="nav-link <?= $activeNav === 'analytics' ? 'active fw-semibold' : '' ?>" href="analytics.php">
                        <i class="bi bi-bar-chart-line me-1"></i> Traffic Analytics
                    </a>
                </li>
                <li class="nav-item">
                    <a class="nav-link <?= $activeNav === 'logs' ? 'active fw-semibold' : '' ?>" href="logs.php">
                        <i class="bi bi-terminal me-1"></i> Log Explorer
                    </a>
                </li>
                <li class="nav-item">
                    <a class="nav-link <?= $activeNav === 'alerts' ? 'active fw-semibold' : '' ?>" href="alerts.php">
                        <i class="bi bi-bell me-1"></i> Alert Rules
                    </a>
                </li>
                <?php if ($currentUser !== null && ($currentUser['role'] ?? '') === 'admin'): ?>
                    <li class="nav-item">
                        <a class="nav-link <?= $activeNav === 'server' ? 'active fw-semibold' : '' ?>" href="server.php">
                            <i class="bi bi-hdd-rack me-1"></i> Server &amp; Firewall
                        </a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link <?= $activeNav === 'settings' ? 'active fw-semibold' : '' ?>" href="settings.php">
                            <i class="bi bi-gear me-1"></i> Settings
                        </a>
                    </li>
                <?php endif; ?>
            </ul>

            <div class="d-flex align-items-center gap-2">
                <button type="button" class="btn btn-sm btn-outline-secondary" id="themeToggleBtn" title="สลับโหมด Dark / Light">
                    <i class="bi bi-sun-fill" id="themeToggleIcon"></i>
                </button>

                <?php if ($currentUser !== null): ?>
                    <div class="dropdown">
                        <button class="btn btn-sm btn-outline-secondary dropdown-toggle d-flex align-items-center gap-2" type="button" data-bs-toggle="dropdown" aria-expanded="false">
                            <i class="bi bi-person-circle"></i>
                            <span><?= View::e($currentUser['full_name']) ?></span>
                        </button>
                        <ul class="dropdown-menu dropdown-menu-end shadow-sm">
                            <li class="dropdown-header small">
                                <?= View::e($currentUser['username']) ?>
                                <span class="badge text-bg-secondary ms-1"><?= View::e($currentUser['role']) ?></span>
                            </li>
                            <li><hr class="dropdown-divider"></li>
                            <li>
                                <a class="dropdown-item <?= $activeNav === 'password' ? 'active' : '' ?>" href="change_password.php">
                                    <i class="bi bi-key me-1"></i> เปลี่ยนรหัสผ่าน
                                </a>
                            </li>
                            <?php if (($currentUser['role'] ?? '') === 'admin'): ?>
                                <li>
                                    <a class="dropdown-item <?= $activeNav === 'update' ? 'active' : '' ?>" href="update.php">
                                        <i class="bi bi-cloud-arrow-down me-1"></i> อัปเดตระบบ (Online Update)
                                    </a>
                                </li>
                            <?php endif; ?>
                            <li><hr class="dropdown-divider"></li>
                            <li>
                                <form method="post" action="logout.php" class="px-2">
                                    <input type="hidden" name="csrf_token" value="<?= View::e($csrfToken) ?>">
                                    <button type="submit" class="dropdown-item text-danger rounded">
                                        <i class="bi bi-box-arrow-right me-1"></i> ออกจากระบบ
                                    </button>
                                </form>
                            </li>
                        </ul>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>
</nav>

<main class="flex-grow-1 py-4">
    <div class="container-fluid px-3 px-lg-4">
