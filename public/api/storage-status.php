<?php
declare(strict_types=1);

require_once dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;
use App\Repositories\SyslogRepository;

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate');

Auth::startSession();

if (!Auth::check()) {
    http_response_code(401);
    echo json_encode([
        'ok'    => false,
        'error' => 'Unauthorized: please sign in first.',
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

try {
    $pdo        = Database::getConnection();
    $syslogRepo = new SyslogRepository($pdo);
    $status     = $syslogRepo->getStorageStatus();

    echo json_encode($status, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
} catch (Throwable $e) {
    error_log('[NetLog storage-status API] ' . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'ok'    => false,
        'error' => 'Unable to compute storage status.',
    ], JSON_UNESCAPED_UNICODE);
}
