<?php
declare(strict_types=1);

/**
 * CLI Utility: สร้างหรือรีเซ็ตรหัสผ่านบัญชีผู้ดูแลระบบ (Admin User)
 *
 * วิธีใช้งาน (Interactive):
 *   php cli/create_admin.php
 *
 * วิธีใช้งาน (ส่งพารามิเตอร์โดยตรง):
 *   php cli/create_admin.php --username=admin --password="StrongPassword123!" --name="NOC Administrator"
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI execution only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use App\Repositories\UserRepository;

$options    = getopt('', ['username::', 'password::', 'name::', 'role::', 'must-change']);
$username   = isset($options['username']) && is_string($options['username']) ? trim($options['username']) : '';
$password   = isset($options['password']) && is_string($options['password']) ? $options['password'] : '';
$fullName   = isset($options['name']) && is_string($options['name']) ? trim($options['name']) : '';
$role       = isset($options['role']) && in_array($options['role'], ['admin', 'viewer'], true) ? $options['role'] : 'admin';
$mustChange = array_key_exists('must-change', $options);

if ($username === '') {
    echo 'Username (default: admin): ';
    $input = trim((string) fgets(STDIN));
    $username = $input !== '' ? $input : 'admin';
}

if ($fullName === '') {
    echo 'Full Name (default: NOC Administrator): ';
    $input = trim((string) fgets(STDIN));
    $fullName = $input !== '' ? $input : 'NOC Administrator';
}

if ($password === '') {
    echo 'Password (min 8 characters): ';
    $password = rtrim((string) fgets(STDIN), "\r\n");
}

if (strlen($username) < 3 || strlen($username) > 50 || preg_match('/^[a-zA-Z0-9._-]+$/', $username) !== 1) {
    fwrite(STDERR, "ERROR: Username must be 3-50 characters (letters, numbers, ., _, -).\n");
    exit(1);
}

if (strlen($password) < 8) {
    fwrite(STDERR, "ERROR: Password must be at least 8 characters long.\n");
    exit(1);
}

try {
    $pdo  = Database::getConnection();
    $repo = new UserRepository($pdo);
    $hash = password_hash($password, PASSWORD_DEFAULT);

    $userId = $repo->upsertAdmin($username, $hash, $fullName, $role, $mustChange);

    echo "SUCCESS: User '{$username}' (ID: {$userId}, Role: {$role}) is ready.\n";
    echo "You can now sign in at /public/login.php\n";
} catch (Throwable $e) {
    fwrite(STDERR, 'ERROR: ' . $e->getMessage() . "\n");
    exit(1);
}
