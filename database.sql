DROP DATABASE IF EXISTS lab_keamanan_php;

CREATE DATABASE lab_keamanan_php
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE lab_keamanan_php;

CREATE TABLE users (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    nama VARCHAR(100) NOT NULL,
    username VARCHAR(50) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role ENUM('admin', 'user') NOT NULL DEFAULT 'user',
    totp_secret VARCHAR(64) NULL,
    totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP
);

INSERT INTO users (nama, username, password, role)
VALUES
('Administrator', 'admin', 'BELUM_DIISI', 'admin');
-- CATATAN: password 'BELUM_DIISI' di atas bukan hash, jadi user admin
-- itu belum bisa login. Buat user pertama lewat PHP password_hash(),
-- atau update password-nya setelah database dibuat.
-- Contoh sekali jalan di PHP: password_hash('admin12345', PASSWORD_DEFAULT)
