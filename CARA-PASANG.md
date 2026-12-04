# Cara Pasang TOTP (Google Authenticator) - proyek_php_kom_siber

Dibuat tanpa Composer / library tambahan. Semua TOTP dihitung
di `totp/totp.php` dengan PHP murni (RFC 6238 + RFC 4226).
Logikanya sudah dites melawan vektor RFC 4226/6238
(counter 0-9 dan waktu 59, 1111111109, 1234567890, 2000000000).

## Yang belum selesai di zip lo, dan sudah dibenerin di sini

1. `totp/totp.php` di zip lo cuma berisi `base32_decode_custom()` yang
   rusak: `$key` manggil fungsi itu sendiri (rekursi tanpa henti),
   `$time` tidak ada, `$part` byte terakhir salah (`& 0x7F` harusnya
   `& 0xFF`), dan tidak ada `return`, tidak ada `% 1000000`.
   Sekarang file ini lengkap: `base32_decode_custom()`,
   `base32_encode()`, `generate_totp_secret(16)`,
   `get_totp_code()`, `verify_totp_code()`, `totp_verify_code()`,
   `make_totp_uri()`. `$key` sekarang ada di `get_totp_code()`,
   bukan di dalam decode.
2. `totp/verify.php` tidak ada di zip lo sama sekali.
   Ini halaman baru: setelah login, masukkan OTP 6 digit di sini.
3. `login/index.php` di zip lo selalu redirect ke `../totp/setup.php`
   dan sudah set `$_SESSION["user_id"]` sebelum OTP dicek, jadi OTP
   bisa dilewati dengan buka `../user/index.php` langsung.
   Sekarang: kalau 2FA aktif, login cuma set
   `$_SESSION["2fa_pending_user_id"]` lalu redirect ke
   `../totp/verify.php`. `user_id` baru di-set setelah OTP benar.
   Kalau 2FA belum aktif, login langsung ke `../user/index.php`.
4. `totp/setup.php`: `mysqli_execute()` diganti
   `mysqli_stmt_execute()`, link `../users/index.php` diganti
   `../user/index.php`, status yang tadinya kosong sekarang tampil
   "2FA AKTIF / Belum aktif", dan form sudah pakai CSRF token
   seperti login.
5. `database.sql`: kolom `totp_secret` dan `totp_enabled` sudah
   ditambahkan ke `CREATE TABLE users`, dan typo `s'admin'`
   diperbaiki jadi `'admin'`.

## File yang dikasih

- `totp/totp.php` - helper TOTP: buat secret, hitung kode, verifikasi kode, bikin URI
- `totp/setup.php` - halaman setup: tampilkan secret, masukkan manual
  di Google Authenticator (tanpa QR), konfirmasi kode 6 digit
- `totp/verify.php` - halaman verifikasi OTP saat login (langkah ke-2) - BARU
- `login/index.php` - login, sudah ditambah cabang 2FA
- `user/index.php` - ditambah link "Setup 2FA (Google Authenticator)"
- `database.sql` - sudah ada kolom TOTP
- `database-totp.sql` - SQL ALTER untuk database yang sudah ada

File lama lo yang tidak berubah: `config/database.php`,
`login/logout.php`, `index.php` di root.

## Langkah 1 - Database

Kalau database lo sudah ada, buka phpMyAdmin, pilih database lo,
tab SQL, jalankan isi `database-totp.sql`:

```sql
ALTER TABLE users
ADD COLUMN totp_secret VARCHAR(64) NULL,
ADD COLUMN totp_enabled TINYINT(1) NOT NULL DEFAULT 0;
```

Kalau kolom sudah ada, phpMyAdmin akan protes duplicate column,
itu artinya langkah ini sudah selesai, lanjut saja.

Kalau buat database dari nol, jalankan `database.sql` seperti biasa.
Catatan: password `'BELUM_DIISI'` di `database.sql` bukan hash,
jadi user admin itu belum bisa login. Buat user pertama lewat
`password_hash()` di PHP, atau update password-nya setelah database dibuat.

## Langkah 2 - Copy file

Copy semua file/folder ini ke project lo di XAMPP, timpa yang sama namanya:

```
C:\xampp\htdocs\proyek_php_kom_siber\
  totp\totp.php      <- baru, lengkap
  totp\setup.php     <- diperbaiki
  totp\verify.php    <- baru
  login\index.php    <- TIMPA file lama, backup dulu file lamanya
  user\index.php     <- timpa, sudah ada link Setup 2FA
  database.sql       <- kalau buat dari nol
```

Backup dulu `login/index.php` lama lo sebelum ditimpa,
misal copy jadi `login/index.php.bak`.

## Langkah 3 - Aktifkan 2FA (sekali saja, TANPA QR)

1. Start Apache + MySQL di XAMPP.
2. Login seperti biasa di `http://localhost/proyek_php_kom_siber/login/index.php`
3. Di halaman user, klik "Setup 2FA (Google Authenticator)",
   atau buka langsung `http://localhost/proyek_php_kom_siber/totp/setup.php`
4. Di Google Authenticator di HP: tekan `+` > `Enter a setup key`,
   isi Account dengan username lo, Key dengan secret yang tampil
   di halaman setup, Type: Time based. TIDAK ada QR di versi ini.
5. Masukkan kode 6 digit dari HP ke form di halaman setup,
   klik Verifikasi & aktifkan.
6. Kalau muncul pesan "TOTP berhasil diverifikasi dan diaktifkan",
   berarti secret sudah tersimpan di kolom `totp_secret`
   dan `totp_enabled = 1`.

## Langkah 4 - Uji login dengan OTP

1. Logout.
2. Login lagi dengan username + password + captcha.
3. Lo akan diarahkan ke `totp/verify.php`, bukan langsung ke user.
   Ini halaman yang lo minta: masukkan OTP di sini.
4. Masukkan kode 6 digit dari HP, klik Verifikasi dan Masuk.
5. Kalau benar, baru masuk ke `user/index.php`.
6. Coba kode salah 5x: lo akan dilempar balik ke halaman login
   dan harus login ulang dari awal.
7. Coba buka langsung `http://localhost/proyek_php_kom_siber/user/index.php`
   tanpa OTP: lo harusnya dilempar balik ke login, karena
   `$_SESSION["user_id"]` belum di-set.

## Kalau kode selalu salah

- Jam HP dan jam laptop harus sama. TOTP itu berbasis waktu.
- Secret di HP harus persis sama dengan di halaman setup, tanpa spasi.
- Jangan refresh halaman setup sebelum verifikasi selesai, dan
  jangan buat secret baru di tengah jalan.
- Kode berubah tiap 30 detik, jadi masukkan kode yang sedang tampil,
  bukan kode yang sudah lewat.

## Langkah 5 - Matikan 2FA (kalau perlu)

Form Matikan 2FA BELUM ada di `totp/setup.php` versi ini.
Kalau HP hilang / mau matikan sementara, pakai phpMyAdmin:
`UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE username = 'namauser';`
Form disable-nya bisa ditambah nanti sebagai langkah berikut.

## Catatan keamanan

- Ini versi laboratorium / localhost. Secret TOTP disimpan
  plain di DB, dan versi ini tidak pakai QR sama sekali.
  Untuk production: enkripsi `totp_secret` di DB dengan key
  dari `.env`, dan generate QR di server sendiri kalau QR dipakai.
- Kalau HP hilang dan 2FA aktif, user tidak bisa login.
  Untuk lab ini, admin bisa mematikan manual dari phpMyAdmin
  seperti di atas. Di versi lanjut, tambahkan backup codes sekali pakai.
