-- ============================================================================
-- NetLog NOC Analyzer — Optional Admin Seed Template (No Hardcoded Secrets)
-- ============================================================================
-- RECOMMENDED: Do NOT put real passwords or hashes in Git.
-- `install.sh` automatically reads ADMIN_USER / ADMIN_PASS from `.env`
-- (or generates a strong random password on fresh install) and seeds the admin
-- via `cli/create_admin.php --must-change`.
--
-- If seeding manually, generate a bcrypt hash first:
--   php -r "echo password_hash('YourStrongPassword!', PASSWORD_BCRYPT) . PHP_EOL;"
-- Then replace __BCRYPT_HASH__ below and run:
--   mysql network_log_analyzer < database/seed_admin.sql
-- ============================================================================

USE `network_log_analyzer`;

INSERT INTO `users` (`username`, `password_hash`, `full_name`, `role`, `is_active`, `must_change_password`)
SELECT
    'admin',
    '__BCRYPT_HASH__',
    'NOC Admin',
    'admin',
    1,
    1
WHERE '__BCRYPT_HASH__' LIKE '$2y$%'
  AND NOT EXISTS (
      SELECT 1 FROM `users` WHERE `username` = 'admin' LIMIT 1
  );
