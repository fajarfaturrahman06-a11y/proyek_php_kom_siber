<?php
// ==================================================
// totp.php - Helper TOTP, PHP murni tanpa Composer
// Standar: RFC 6238 (TOTP) + RFC 4226 (HOTP)
// Dipakai oleh: totp/setup.php dan totp/verify.php
//
// Cara kerja dengan Google Authenticator:
//   secret (Base32) + waktu sekarang (tiap 30 detik)
//   -> HMAC-SHA1 -> kode 6 digit
//   HP dan server ngitung kode yang sama secara terpisah,
//   server tinggal bandingin, cocok atau tidak.
//   Tidak ada internet / API antara HP dan server.
// ==================================================

// ---------- 1. Base32 ----------
// Secret disimpan sebagai teks Base32, karena Google
// Authenticator bacanya dalam format itu.
// Huruf yang dipakai cuma A-Z dan 2-7.

// Fungsi lo yang kemarin, sudah dibenerin.
// Tugasnya cuma satu: Base32 -> bytes.
// $buffer, $bits_left, $result itu cara kerjanya:
// tiap huruf = 5 bit, ditumpuk ke $buffer,
// tiap kekumpul 8 bit, keluar 1 byte ke $result.
function base32_decode_custom($secret) {
    $alphabet   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    $secret     = strtoupper($secret);
    $secret     = preg_replace("/[^A-Z2-7]/", "", $secret);

    $buffer     = 0;
    $bits_left  = 0;
    $result     = "";

    for($i = 0; $i < strlen($secret); $i++) {
        $value  = strpos($alphabet, $secret[$i]);

        if($value === false) {
            continue;
        }

        $buffer = ($buffer << 5) | $value;
        $bits_left += 5;

        if($bits_left >= 8) {
            $bits_left -= 8;
            $result .= chr(($buffer >> $bits_left) & 0xFF);
        }
    }

    return $result;
}

// Nama pendeknya, biar kode lama yang pakai base32_decode() tetap jalan.
function base32_decode($secret) {
    return base32_decode_custom($secret);
}

function base32_encode($data) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $out = '';
    $bits = 0;
    $value = 0;
    $len = strlen($data);
    for ($i = 0; $i < $len; $i++) {
        $value = ($value << 8) | ord($data[$i]);
        $bits += 8;
        while ($bits >= 5) {
            $bits -= 5;
            $out .= $alphabet[($value >> $bits) & 31];
        }
    }
    if ($bits > 0) {
        $out .= $alphabet[($value << (5 - $bits)) & 31];
    }
    while (strlen($out) % 8 !== 0) {
        $out .= '=';
    }
    return $out;
}

// ---------- 2. Buat secret baru ----------
// $length = jumlah byte acak, BUKAN jumlah karakter hasil.
// generate_totp_secret(16) = 16 byte acak (128 bit)
// -> hasilnya 26 karakter Base32 (32 karakter sama padding '=').
function generate_totp_secret($length = 16) {
    if ($length < 16) {
        $length = 16;
    }
    return base32_encode(random_bytes($length));
}

// Alias nama lama.
function totp_generate_secret() {
    return generate_totp_secret(16);
}

// ---------- 3. Hitung kode 6 digit ----------
// $time_slice = floor(waktu_sekarang / 30)
// Jadi kode cuma berubah tiap 30 detik.
// Ini tempat yang benar buat $key, $time, $counter, $hash, $offset, $part.
// Di kode lo kemarin semuanya numpuk di dalam base32_decode_custom(),
// dan $key manggil fungsi itu sendiri sampai rekursi tanpa henti.
function get_totp_code($secret, $time_slice, $digits = 6, $period = 30) {
    // $key = hasil decode secret, BUKAN manggil diri sendiri.
    $key = base32_decode_custom($secret);
    if ($key === "" || $key === false) {
        return false;
    }

    // $time di kode lo kemarin tidak ada parameternya.
    // Di sini waktunya datang dari $time_slice.
    // $counter = $time_slice, dibikin 8 byte big-endian:
    // 4 byte nol + 4 byte $time_slice.
    // pack("N2", ...) di kode lo kemarin salah format, pakai ini.
    $time = pack('N*', 0) . pack('N*', $time_slice);
    $binary_counter = $time;

    $hash = hash_hmac("sha1", $binary_counter, $key, true);

    $offset = ord($hash[19]) & 0x0F;

    // Ini $part di kode lo kemarin, namanya di sini $binary.
    // Perbaikan: byte terakhir harus & 0xFF, bukan & 0x7F.
    // Yang & 0x7F cuma byte pertama, buat buang bit sign.
    $binary = (
        ((ord($hash[$offset]) & 0x7F) << 24) |
        ((ord($hash[$offset + 1]) & 0xFF) << 16) |
        ((ord($hash[$offset + 2]) & 0xFF) << 8) |
        (ord($hash[$offset + 3]) & 0xFF)
    );

    // Yang ini dulu tidak ada di kode lo: ambil 6 digit terakhir,
    // lalu pad dengan 0 di depan kalau hasilnya kurang dari 6 digit.
    $mod = pow(10, $digits);
    return str_pad((string) ($binary % $mod), $digits, '0', STR_PAD_LEFT);
}

// ---------- 4. Verifikasi kode dari user ----------
// $window = 1 artinya toleransi +-1 langkah waktu.
// Dicek kode untuk: 30 detik lalu, sekarang, 30 detik depan.
// Ini buat jaga-jaga jam HP dan jam server agak meleset.
function verify_totp_code($secret, $code, $window = 1, $digits = 6, $period = 30) {
    $code = trim((string) $code);
    if (!preg_match('/^[0-9]{' . $digits . '}$/', $code)) {
        return false;
    }
    $time_slice = (int) floor(time() / $period);
    for ($i = -$window; $i <= $window; $i++) {
        $expected = get_totp_code($secret, $time_slice + $i, $digits, $period);
        if ($expected !== false && hash_equals($expected, $code)) {
            return true;
        }
    }
    return false;
}

// setup.php lo pakai nama ini: totp_verify_code($secret, $code)
function totp_verify_code($secret, $code, $window = 1) {
    return verify_totp_code($secret, $code, $window);
}

// Alias nama lama.
function totp_verify($secret, $code, $window = 1) {
    return verify_totp_code($secret, $code, $window);
}

// ---------- 5. Provisioning URI buat Google Authenticator ----------
// Format otpauth:// ini yang dibaca Google Authenticator.
// setup.php lo pakai make_totp_uri($secret, $username),
// urutan argumennya secret dulu baru username.
// Tanpa QR, sesuai permintaan lo: URI ini cuma ditampilin
// sebagai teks di setup.php, user masukin secret manual di HP.
function get_totp_otpauth_url($username, $secret, $issuer = 'Proyek PHP Kom Siber') {
    $label_enc = rawurlencode($issuer . ':' . $username);
    $issuer_enc = rawurlencode($issuer);
    return 'otpauth://totp/' . $label_enc
        . '?secret=' . rawurlencode($secret)
        . '&issuer=' . $issuer_enc
        . '&digits=6&period=30';
}

function make_totp_uri($secret, $username, $issuer = 'Proyek PHP Kom Siber') {
    return get_totp_otpauth_url($username, $secret, $issuer);
}
