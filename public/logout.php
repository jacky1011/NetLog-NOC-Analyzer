<?php
declare(strict_types=1);

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Core\Auth;

Auth::startSession();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? null;
    if (Auth::verifyCsrf(is_string($csrf) ? $csrf : null)) {
        Auth::logout();
    }
}

header('Location: login.php');
exit;
