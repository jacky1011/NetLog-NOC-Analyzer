<?php
declare(strict_types=1);

namespace App\Core;

use App\Repositories\SettingsRepository;
use PDO;

/**
 * Online Git-Based System Updater (1-Click Update & Rollback)
 * - ตรวจสอบเวอร์ชันล่าสุดจาก GitHub / GitLab / Internal Git Server
 * - สำรอง config/database.php อัตโนมัติก่อนอัปเดตเพื่อไม่ให้รหัสผ่านฐานข้อมูลหาย
 * - รัน SchemaInstaller::forceVerify() อัตโนมัติหลังอัปเดตเพื่อสร้างตาราง/คอลัมน์ใหม่
 * - รีสตาร์ท netlog-collector.service อัตโนมัติบน Ubuntu Server
 * - รองรับ 1-Click Rollback ย้อนกลับ Commit ก่อนหน้า
 */
final class Updater
{
    /**
     * อ่านข้อมูลเวอร์ชันและสถานะ Git ปัจจุบันของเครื่อง
     *
     * @return array<string, mixed>
     */
    public static function getLocalStatus(): array
    {
        $versionFile = APP_ROOT . DIRECTORY_SEPARATOR . 'VERSION';
        $version     = is_file($versionFile) ? trim((string) @file_get_contents($versionFile)) : '1.0.0';

        $gitAvailable = self::isGitAvailable();
        $isGitRepo    = $gitAvailable && is_dir(APP_ROOT . DIRECTORY_SEPARATOR . '.git');
        $commitShort  = null;
        $commitFull   = null;
        $commitDate   = null;
        $remoteUrl    = (string) app_config('update.repo_url', '');
        $branch       = (string) app_config('update.branch', 'main');

        if ($isGitRepo) {
            [$c1, $out1] = self::runGit(['rev-parse', '--short', 'HEAD']);
            if ($c1 === 0 && $out1 !== '') {
                $commitShort = trim($out1);
            }
            [$c2, $out2] = self::runGit(['rev-parse', 'HEAD']);
            if ($c2 === 0 && $out2 !== '') {
                $commitFull = trim($out2);
            }
            [$c3, $out3] = self::runGit(['log', '-1', '--format=%ci']);
            if ($c3 === 0 && $out3 !== '') {
                $commitDate = trim($out3);
            }
            if ($remoteUrl === '') {
                [$c4, $out4] = self::runGit(['remote', 'get-url', 'origin']);
                if ($c4 === 0 && $out4 !== '') {
                    $remoteUrl = trim($out4);
                }
            }
        }

        return [
            'version'         => $version !== '' ? $version : '1.0.0',
            'git_available'   => $gitAvailable,
            'is_git_repo'     => $isGitRepo,
            'commit_short'    => $commitShort,
            'commit_full'     => $commitFull,
            'commit_date'     => $commitDate,
            'repo_url'        => $remoteUrl,
            'branch'          => $branch !== '' ? $branch : 'main',
            'previous_commit' => (string) app_config('update.previous_commit', ''),
            'last_updated_at' => (string) app_config('update.last_updated_at', ''),
            'last_updated_by' => (string) app_config('update.last_updated_by', ''),
        ];
    }

    /**
     * ตรวจสอบและบันทึกการตั้งค่า Git Repository URL + Branch
     *
     * @return array{ok:bool,message:string}
     */
    public static function saveRemoteConfig(PDO $pdo, string $repoUrl, string $branch, string $updatedBy): array
    {
        $repoUrl = trim($repoUrl);
        $branch  = trim($branch) !== '' ? trim($branch) : 'main';

        if ($repoUrl !== '' && !self::isValidRepoUrl($repoUrl)) {
            return ['ok' => false, 'message' => 'URL ของ Git Repository ต้องขึ้นต้นด้วย https:// และรูปแบบถูกต้องเท่านั้น'];
        }
        if (!self::isValidBranch($branch)) {
            return ['ok' => false, 'message' => 'ชื่อ Branch ไม่ถูกต้อง (ใช้ได้เฉพาะตัวอักษร ตัวเลข . _ / -)'];
        }

        $repo = new SettingsRepository($pdo);
        $repo->saveMany([
            'update.repo_url' => $repoUrl,
            'update.branch'   => $branch,
        ], $updatedBy);

        app_config_set('update.repo_url', $repoUrl);
        app_config_set('update.branch', $branch);

        // หากเครื่องนี้เป็น Git Repo อยู่แล้วและระบุ URL ใหม่ ให้อัปเดต origin ด้วย
        if ($repoUrl !== '' && self::isGitAvailable() && is_dir(APP_ROOT . DIRECTORY_SEPARATOR . '.git')) {
            [$c, ] = self::runGit(['remote', 'get-url', 'origin']);
            if ($c === 0) {
                self::runGit(['remote', 'set-url', 'origin', $repoUrl]);
            } else {
                self::runGit(['remote', 'add', 'origin', $repoUrl]);
            }
        }

        return ['ok' => true, 'message' => 'บันทึกการตั้งค่า Git Repository สำหรับอัปเดตออนไลน์เรียบร้อยแล้ว'];
    }

    /**
     * ตรวจสอบเวอร์ชันใหม่จาก Remote Git Repository
     *
     * @return array{ok:bool,has_update:bool,behind_count:int,remote_version:?string,remote_commit:?string,commits:list<string>,error:?string}
     */
    public static function checkForUpdates(): array
    {
        $status = self::getLocalStatus();
        if (!$status['git_available']) {
            return [
                'ok' => false, 'has_update' => false, 'behind_count' => 0,
                'remote_version' => null, 'remote_commit' => null, 'commits' => [],
                'error' => 'ไม่พบคำสั่ง git บนเครื่อง Server กรุณาติดตั้ง Git ก่อนใช้งาน Online Update',
            ];
        }

        $repoUrl = (string) $status['repo_url'];
        $branch  = (string) $status['branch'];

        if ($repoUrl === '' || !self::isValidRepoUrl($repoUrl)) {
            return [
                'ok' => false, 'has_update' => false, 'behind_count' => 0,
                'remote_version' => null, 'remote_commit' => null, 'commits' => [],
                'error' => 'กรุณาระบุ Git Repository URL (https://...) และกดบันทึกก่อนตรวจสอบอัปเดต',
            ];
        }

        if (!$status['is_git_repo']) {
            $initRes = self::bootstrapGitRepo($repoUrl, $branch);
            if (!$initRes['ok']) {
                return [
                    'ok' => false, 'has_update' => false, 'behind_count' => 0,
                    'remote_version' => null, 'remote_commit' => null, 'commits' => [],
                    'error' => $initRes['message'],
                ];
            }
        }

        [$fetchCode, $fetchOut] = self::runGit(['fetch', '--prune', 'origin', $branch]);
        if ($fetchCode !== 0) {
            return [
                'ok' => false, 'has_update' => false, 'behind_count' => 0,
                'remote_version' => null, 'remote_commit' => null, 'commits' => [],
                'error' => 'ไม่สามารถเชื่อมต่อ Git Repository ได้: ' . $fetchOut,
            ];
        }

        $remoteRef = "origin/{$branch}";
        [$rc, $remoteCommit] = self::runGit(['rev-parse', '--short', $remoteRef]);
        if ($rc !== 0) {
            return [
                'ok' => false, 'has_update' => false, 'behind_count' => 0,
                'remote_version' => null, 'remote_commit' => null, 'commits' => [],
                'error' => "ไม่พบ Branch '{$branch}' บน Repository ปลายทาง",
            ];
        }

        [$vc, $remoteVer] = self::runGit(['show', "{$remoteRef}:VERSION"]);
        $remoteVersion    = ($vc === 0 && trim($remoteVer) !== '') ? trim($remoteVer) : null;

        // กรณีเพิ่ง init .git ใหม่และยังไม่มี HEAD
        $localHead = $status['commit_full'];
        if ($localHead === null) {
            return [
                'ok'             => true,
                'has_update'     => true,
                'behind_count'   => 1,
                'remote_version' => $remoteVersion,
                'remote_commit'  => trim($remoteCommit),
                'commits'        => ['พร้อมซิงก์โค้ดล่าสุดจาก ' . $remoteRef],
                'error'          => null,
            ];
        }

        [$cntCode, $cntOut] = self::runGit(['rev-list', '--count', "HEAD..{$remoteRef}"]);
        $behindCount = ($cntCode === 0 && ctype_digit(trim($cntOut))) ? (int) trim($cntOut) : 0;

        $commits = [];
        if ($behindCount > 0) {
            [$logCode, $logOut] = self::runGit(['log', '--oneline', '-n', '15', "HEAD..{$remoteRef}"]);
            if ($logCode === 0 && trim($logOut) !== '') {
                $commits = array_values(array_filter(preg_split('/\r?\n/', trim($logOut)) ?: []));
            }
        }

        return [
            'ok'             => true,
            'has_update'     => $behindCount > 0,
            'behind_count'   => $behindCount,
            'remote_version' => $remoteVersion,
            'remote_commit'  => trim($remoteCommit),
            'commits'        => $commits,
            'error'          => null,
        ];
    }

    /**
     * ดำเนินการอัปเดตระบบออนไลน์แบบปลอดภัย (Backup config/database.php -> Pull -> Restore -> Auto-Migrate -> Restart Collector)
     *
     * @return array{ok:bool,message:string}
     */
    public static function performUpdate(PDO $pdo, string $updatedBy): array
    {
        $status  = self::getLocalStatus();
        $repoUrl = (string) $status['repo_url'];
        $branch  = (string) $status['branch'];

        if (!$status['git_available']) {
            return ['ok' => false, 'message' => 'ไม่พบคำสั่ง git บนเครื่อง Server'];
        }
        if ($repoUrl === '' || !self::isValidRepoUrl($repoUrl)) {
            return ['ok' => false, 'message' => 'กรุณาระบุ Git Repository URL ก่อนทำการอัปเดต'];
        }
        if (!$status['is_git_repo']) {
            $initRes = self::bootstrapGitRepo($repoUrl, $branch);
            if (!$initRes['ok']) {
                return $initRes;
            }
        }

        $prevCommit = (string) ($status['commit_full'] ?? '');

        // 1) สำรอง config/database.php ไว้ในหน่วยความจำ (ป้องกันการเขียนทับรหัสฐานข้อมูลเครื่อง Local/XAMPP)
        $dbConfigPath   = APP_ROOT . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'database.php';
        $dbConfigBackup = is_file($dbConfigPath) ? @file_get_contents($dbConfigPath) : false;

        // 2) ดึงโค้ดล่าสุดจาก origin/<branch>
        [$fCode, $fOut] = self::runGit(['fetch', '--prune', 'origin', $branch]);
        if ($fCode !== 0) {
            return ['ok' => false, 'message' => 'git fetch ล้มเหลว: ' . $fOut];
        }

        [$rCode, $rOut] = self::runGit(['reset', '--hard', "origin/{$branch}"]);
        if ($rCode !== 0) {
            return ['ok' => false, 'message' => 'git reset ล้มเหลว: ' . $rOut];
        }

        // 3) คืนค่า config/database.php ของเครื่องนี้กลับคืน (หากไม่ใช่ Ubuntu ที่ใช้ env var เฉพาะ)
        if (is_string($dbConfigBackup) && $dbConfigBackup !== '') {
            @file_put_contents($dbConfigPath, $dbConfigBackup);
        }

        // 4) บังคับรัน Schema Auto-Migration เผื่อเวอร์ชันใหม่มีตารางหรือคอลัมน์เพิ่ม
        SchemaInstaller::forceVerify($pdo);

        // 5) รีสตาร์ทตัวรับ Syslog บน Ubuntu Server (ถ้าติดตั้งไว้)
        if (ServerManager::isFirewallHelperAvailable()) {
            ServerManager::controlCollectorService('restart');
        }

        // 6) บันทึกประวัติอัปเดตและ Commit เดิมสำหรับ Rollback
        $newStatus = self::getLocalStatus();
        $repo      = new SettingsRepository($pdo);
        $saveData  = [
            'update.last_updated_at' => date('Y-m-d H:i:s'),
            'update.last_updated_by' => $updatedBy,
        ];
        if ($prevCommit !== '') {
            $saveData['update.previous_commit'] = $prevCommit;
        }
        $repo->saveMany($saveData, $updatedBy);

        return [
            'ok'      => true,
            'message' => sprintf(
                'อัปเดตระบบสำเร็จ! เวอร์ชันปัจจุบัน: v%s (%s) และรัน Database Auto-Migration เรียบร้อยแล้ว',
                $newStatus['version'],
                $newStatus['commit_short'] ?? '-'
            ),
        ];
    }

    /**
     * ย้อนกลับไปยัง Commit ก่อนหน้า (1-Click Rollback)
     *
     * @return array{ok:bool,message:string}
     */
    public static function rollback(PDO $pdo, string $updatedBy): array
    {
        $prevCommit = trim((string) app_config('update.previous_commit', ''));
        if ($prevCommit === '' || preg_match('/^[0-9a-f]{7,40}$/i', $prevCommit) !== 1) {
            return ['ok' => false, 'message' => 'ไม่พบข้อมูลเวอร์ชันก่อนหน้าสำหรับ Rollback'];
        }
        if (!self::isGitAvailable() || !is_dir(APP_ROOT . DIRECTORY_SEPARATOR . '.git')) {
            return ['ok' => false, 'message' => 'โฟลเดอร์นี้ไม่ใช่ Git Repository'];
        }

        $dbConfigPath   = APP_ROOT . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'database.php';
        $dbConfigBackup = is_file($dbConfigPath) ? @file_get_contents($dbConfigPath) : false;

        [$code, $out] = self::runGit(['reset', '--hard', $prevCommit]);
        if ($code !== 0) {
            return ['ok' => false, 'message' => 'Rollback ล้มเหลว: ' . $out];
        }

        if (is_string($dbConfigBackup) && $dbConfigBackup !== '') {
            @file_put_contents($dbConfigPath, $dbConfigBackup);
        }

        if (ServerManager::isFirewallHelperAvailable()) {
            ServerManager::controlCollectorService('restart');
        }

        $repo = new SettingsRepository($pdo);
        $repo->saveMany([
            'update.previous_commit' => '',
            'update.last_updated_at' => date('Y-m-d H:i:s'),
            'update.last_updated_by' => $updatedBy . ' (rollback)',
        ], $updatedBy);

        return ['ok' => true, 'message' => 'ย้อนกลับไปยัง Commit ' . substr($prevCommit, 0, 7) . ' เรียบร้อยแล้ว'];
    }

    /**
     * แปลง GitHub Repo URL เป็นคำสั่งติดตั้ง 1 บรรทัดแบบ aaPanel
     */
    public static function buildOneLineInstallCommand(string $repoUrl, string $branch = 'main'): ?string
    {
        $clean = rtrim(trim($repoUrl), '/');
        if (preg_match('#^https://github\.com/([a-zA-Z0-9._-]+)/([a-zA-Z0-9._-]+?)(?:\.git)?$#', $clean, $m) === 1) {
            $rawUrl = sprintf(
                'https://raw.githubusercontent.com/%s/%s/%s/deploy/ubuntu/online-install.sh',
                $m[1],
                $m[2],
                $branch
            );
            return sprintf(
                'curl -fsSL "%s" -o install_netlog.sh && sudo NETLOG_REPO_URL="%s" NETLOG_BRANCH="%s" bash install_netlog.sh',
                $rawUrl,
                $clean,
                $branch
            );
        }
        return null;
    }

    /**
     * @return array{ok:bool,message:string}
     */
    private static function bootstrapGitRepo(string $repoUrl, string $branch): array
    {
        [$c1, $o1] = self::runGit(['init']);
        if ($c1 !== 0) {
            return ['ok' => false, 'message' => 'ไม่สามารถเริ่มต้น git init ได้: ' . $o1];
        }
        self::runGit(['branch', '-M', $branch]);
        [$c2, $o2] = self::runGit(['remote', 'add', 'origin', $repoUrl]);
        if ($c2 !== 0 && !str_contains($o2, 'already exists')) {
            return ['ok' => false, 'message' => 'ตั้งค่า git remote ไม่สำเร็จ: ' . $o2];
        }
        return ['ok' => true, 'message' => 'Initialized git repo'];
    }

    private static function isGitAvailable(): bool
    {
        $lines = [];
        $code  = 1;
        @exec('git --version 2>&1', $lines, $code);
        return $code === 0;
    }

    private static function isValidRepoUrl(string $url): bool
    {
        return preg_match('#^https://[a-zA-Z0-9.-]+(?::\d{1,5})?/[a-zA-Z0-9._/-]+(?:\.git)?$#', $url) === 1;
    }

    private static function isValidBranch(string $branch): bool
    {
        return preg_match('/^[a-zA-Z0-9._\/-]{1,80}$/', $branch) === 1;
    }

    /**
     * รันคำสั่ง git ภายในโฟลเดอร์ APP_ROOT พร้อม Escape ทุก Argument
     *
     * @param list<string> $args
     * @return array{0:int,1:string}
     */
    private static function runGit(array $args): array
    {
        $cmdParts = ['git', '-C', escapeshellarg(APP_ROOT)];
        foreach ($args as $arg) {
            $cmdParts[] = escapeshellarg($arg);
        }
        $cmd = implode(' ', $cmdParts) . ' 2>&1';

        $lines = [];
        $code  = 1;
        @exec($cmd, $lines, $code);

        return [$code, trim(implode("\n", $lines))];
    }
}
