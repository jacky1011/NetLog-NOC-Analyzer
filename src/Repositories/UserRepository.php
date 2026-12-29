<?php
declare(strict_types=1);

namespace App\Repositories;

use PDO;

/**
 * User Repository (PDO Prepared Statements)
 */
final class UserRepository
{
    public function __construct(private readonly PDO $pdo) {}

    /**
     * ค้นหาผู้ใช้จาก ID
     *
     * @return array<string, mixed>|null
     */
    public function findById(int $userId): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, username, password_hash, full_name, role, is_active, must_change_password, last_login_at
             FROM users
             WHERE id = :id
             LIMIT 1'
        );
        $stmt->execute([':id' => $userId]);
        $row = $stmt->fetch();

        return $row !== false ? $row : null;
    }

    /**
     * ค้นหาผู้ใช้จาก username
     *
     * @return array<string, mixed>|null
     */
    public function findByUsername(string $username): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, username, password_hash, full_name, role, is_active, must_change_password, last_login_at
             FROM users
             WHERE username = :username
             LIMIT 1'
        );
        $stmt->execute([':username' => $username]);
        $row = $stmt->fetch();

        return $row !== false ? $row : null;
    }

    /**
     * นับจำนวนผู้ใช้ทั้งหมดในระบบ (ใช้ตรวจสอบว่ามีการสร้าง Admin แรกแล้วหรือยัง)
     */
    public function countUsers(): int
    {
        $stmt = $this->pdo->query('SELECT COUNT(*) FROM users');
        return (int) $stmt->fetchColumn();
    }

    /**
     * สร้างหรืออัปเดตรหัสผ่านบัญชีผู้ดูแลระบบ
     */
    public function upsertAdmin(
        string $username,
        string $passwordHash,
        string $fullName,
        string $role = 'admin',
        bool $mustChangePassword = false
    ): int {
        $existing = $this->findByUsername($username);
        if ($existing !== null) {
            $stmt = $this->pdo->prepare(
                'UPDATE users
                 SET password_hash = :password_hash,
                     full_name = :full_name,
                     role = :role,
                     is_active = 1,
                     must_change_password = :must_change
                 WHERE id = :id'
            );
            $stmt->execute([
                ':password_hash' => $passwordHash,
                ':full_name'     => $fullName,
                ':role'          => $role,
                ':must_change'   => $mustChangePassword ? 1 : 0,
                ':id'            => (int) $existing['id'],
            ]);
            return (int) $existing['id'];
        }

        $stmt = $this->pdo->prepare(
            'INSERT INTO users (username, password_hash, full_name, role, is_active, must_change_password)
             VALUES (:username, :password_hash, :full_name, :role, 1, :must_change)'
        );
        $stmt->execute([
            ':username'      => $username,
            ':password_hash' => $passwordHash,
            ':full_name'     => $fullName,
            ':role'          => $role,
            ':must_change'   => $mustChangePassword ? 1 : 0,
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    public function updatePasswordHash(int $userId, string $passwordHash, bool $clearMustChange = true): void
    {
        if ($clearMustChange) {
            $stmt = $this->pdo->prepare('UPDATE users SET password_hash = :hash, must_change_password = 0 WHERE id = :id');
        } else {
            $stmt = $this->pdo->prepare('UPDATE users SET password_hash = :hash WHERE id = :id');
        }
        $stmt->execute([':hash' => $passwordHash, ':id' => $userId]);
    }

    public function updateLastLogin(int $userId): void
    {
        $stmt = $this->pdo->prepare('UPDATE users SET last_login_at = :now WHERE id = :id');
        $stmt->execute([':now' => date('Y-m-d H:i:s'), ':id' => $userId]);
    }
}
