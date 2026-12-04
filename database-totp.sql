-- ==================================================
-- Migrasi 2FA (TOTP) untuk proyek_php_kom_siber
-- Jalankan di phpMyAdmin > pilih database lo > tab SQL
-- ==================================================

ALTER TABLE users
ADD COLUMN totp_secret VARCHAR(64) NULL,
ADD COLUMN totp_enabled TINYINT(1) NOT NULL DEFAULT 0;
