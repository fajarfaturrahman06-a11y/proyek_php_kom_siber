<?php
// ==================================================
// VERIFIKASI OTP SAAT LOGIN - totp/verify.php
// Halaman ini yang lo minta: setelah login password benar,
// user dipindah ke sini untuk memasukkan kode OTP 6 digit
// dari Google Authenticator.
//
// Dipanggil dari login/index.php setelah password benar
// dan user ternyata sudah mengaktifkan 2FA.
//
// Session yang dipakai di sini:
//   $_SESSION["2fa_pending_user_id"] = id user yang passwordnya
//                                      sudah benar, tapi belum
//                                      lolos OTP.
// Session user_id BELUM di-set di tahap ini, jadi halaman
// user/index.php tetap menolak akses sampai kode benar.
// ==================================================

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once "../config/database.php";
require_once "../totp/totp.php";

// Kalau sudah login penuh, langsung ke halaman user
if (isset($_SESSION["user_id"])) {
    header("Location: ../user/index.php");
    exit;
}

// Kalau tidak ada proses 2FA yang pending, balik ke login
if (!isset($_SESSION["2fa_pending_user_id"])) {
    header("Location: ../login/index.php");
    exit;
}

if (!isset($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

$error = "";
$pending_id = (int) $_SESSION["2fa_pending_user_id"];

// Batas percobaan: max 5x salah, lalu paksa login ulang dari awal
if (!isset($_SESSION["2fa_attempts"])) {
    $_SESSION["2fa_attempts"] = 0;
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $token = $_POST["csrf_token"] ?? "";
    // Sama seperti setup.php: field-nya 'code', verifier-nya totp_verify_code().
    $code = trim($_POST["code"] ?? "");

    if (!hash_equals($_SESSION["csrf_token"], $token)) {
        http_response_code(403);
        die("CSRF Token tidak valid.");
    }

    // Ambil data user + secret TOTP-nya
    $stmt = mysqli_prepare(
        $conn,
        "SELECT id, nama, username, role, totp_secret, totp_enabled
         FROM users WHERE id = ?"
    );

    if (!$stmt) {
        $error = "Terjadi kesalahan pada sistem.";
    } else {
        mysqli_stmt_bind_param($stmt, "i", $pending_id);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        $user = mysqli_fetch_assoc($result);
        mysqli_stmt_close($stmt);

        $secret = (string) ($user["totp_secret"] ?? "");
        $enabled = (int) ($user["totp_enabled"] ?? 0);

        if (!$user || $enabled !== 1 || $secret === "") {
            // 2FA ternyata tidak aktif (misal dimatikan dari sesi lain):
            // batalkan pending, suruh login ulang
            unset($_SESSION["2fa_pending_user_id"]);
            unset($_SESSION["2fa_attempts"]);
            header("Location: ../login/index.php");
            exit;
        }

        if (totp_verify_code($secret, $code, 1)) {
            // KODE BENAR: login penuh baru diberikan di sini
            session_regenerate_id(true);
            $_SESSION["user_id"] = $user["id"];
            $_SESSION["nama"] = $user["nama"];
            $_SESSION["username"] = $user["username"];
            $_SESSION["role"] = $user["role"];
            $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
            unset($_SESSION["2fa_pending_user_id"]);
            unset($_SESSION["2fa_attempts"]);
            header("Location: ../user/index.php");
            exit;
        } else {
            $_SESSION["2fa_attempts"]++;
            if ($_SESSION["2fa_attempts"] >= 5) {
                unset($_SESSION["2fa_pending_user_id"]);
                unset($_SESSION["2fa_attempts"]);
                header("Location: ../login/index.php");
                exit;
            }
            $error = "Kode OTP salah. Sisa percobaan: " . (5 - (int) $_SESSION["2fa_attempts"]);
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Verifikasi OTP</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f4; padding: 30px; }
        .container { max-width: 350px; margin: 50px auto; padding: 25px; background: white; border-radius: 8px; }
        input { width: 100%; padding: 10px; box-sizing: border-box; margin-top: 5px; }
        button { width: 100%; padding: 10px; margin-top: 15px; background: #1769aa; color: white; border: none; cursor: pointer; }
        .error { color: red; background: #fdeaea; padding: 10px; margin-bottom: 15px; }
        .field { margin-bottom: 15px; }
    </style>
</head>
<body>
<div class="container">
    <h2>Masukkan Kode OTP</h2>
    <p>Buka <strong>Google Authenticator</strong> di HP lo, masukkan kode 6 digit yang muncul untuk akun ini. Kode berubah tiap 30 detik.</p>

    <?php if ($error !== ""): ?>
        <div class="error"><?= htmlspecialchars($error, ENT_QUOTES, "UTF-8") ?></div>
    <?php endif; ?>

    <form method="POST">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8") ?>">
        <div class="field">
            <label>Kode 6 digit</label>
            <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="123456" required autofocus>
        </div>
        <button type="submit">Verifikasi dan Masuk</button>
    </form>

    <p style="font-size:13px;"><a href="../login/index.php">Batal, kembali ke login</a></p>
</div>
</body>
</html>
