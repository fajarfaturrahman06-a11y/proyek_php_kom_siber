<?php
session_start();
if(!isset($_SESSION['user_id'])){
    header("Location: ../login/index.php");
    exit();
}

require_once "../config/database.php";
require_once "../totp/totp.php";

$user_id    = (int) $_SESSION['user_id'];
$message    = "";
$error      = "";

// CSRF token, sama seperti di login/index.php lo.
if (!isset($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

$stmt = mysqli_prepare(
    $conn, 
    "SELECT id, username, totp_secret, totp_enabled
    FROM users
    WHERE id = ?"
);
mysqli_stmt_bind_param($stmt, "i", $user_id);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);
$user = mysqli_fetch_assoc($result);
mysqli_stmt_close($stmt);

if(!$user){
    die("User tidak ditemukan");
}

if($user["totp_secret"] === null || $user["totp_secret"] === ""){
    $secret = generate_totp_secret(16);
    $stmt = mysqli_prepare(
        $conn, 
        "UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?"
    );
    mysqli_stmt_bind_param($stmt, "si", $secret, $user_id);
    mysqli_stmt_execute($stmt);
    mysqli_stmt_close($stmt);
    $user["totp_secret"] = $secret;
    $user['totp_enabled'] = 0;
}

$secret = $user['totp_secret'];
$uri = make_totp_uri($secret, $user['username']);

if($_SERVER["REQUEST_METHOD"] == "POST"){
    $code = trim($_POST['code'] ?? "");
    $token = $_POST["csrf_token"] ?? "";

    if (!hash_equals($_SESSION["csrf_token"], $token)) {
        http_response_code(403);
        die("CSRF Token tidak valid.");
    }

    if(totp_verify_code($secret, $code)){
        $stmt = mysqli_prepare(
            $conn,
            "UPDATE users SET totp_enabled = 1 WHERE id = ?"
        );
        mysqli_stmt_bind_param($stmt, "i", $user_id);
        // Perbaikan: pakai mysqli_stmt_execute, bukan mysqli_execute.
        mysqli_stmt_execute($stmt);
        mysqli_stmt_close($stmt);

        $message =  "TOTP berhasil diverifikasi dan diaktifkan";
        $user['totp_enabled'] = 1;
    }else {
        $error = "Kode TOTP salah, cek lagi kode 6 digit di Google Authenticator.";
    }
}
?>


<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Setup TOTP</title>
</head>
<body>
    <h1>Setup TOTP</h1>
    <p>
        <a href="../user/index.php">Kembali ke users</a>

        <a href="../login/logout.php">Logout</a>
    </p>

    <p>
        <strong>LABORATORIUM</strong>
    </p>

    <?php if($message !== ""): ?>
        <p style="color: green;">
            <?php echo htmlspecialchars($message, ENT_QUOTES, "UTF-8"); ?>
        </p>
    <?php endif; ?>    

     <?php if($error !== ""): ?>
        <p style="color: red;">
            <?php echo htmlspecialchars($error, ENT_QUOTES, "UTF-8"); ?>
        </p>
    <?php endif; ?>

    <p>
        Status:
        <strong><?php echo ((int) $user['totp_enabled'] === 1) ? "2FA AKTIF" : "Belum aktif"; ?></strong>
    </p>

    <?php if ((int) $user['totp_enabled'] === 1): ?>
        <p>2FA sudah aktif. Setiap login lo wajib masukkan kode 6 digit dari Google Authenticator di halaman verifikasi OTP.</p>
        <p><a href="../user/index.php">Kembali ke halaman user</a></p>
    <?php else: ?>

    <h2>1. Secret</h2>

    <p>
        username :
        <strong><?php echo htmlspecialchars($user['username'], ENT_QUOTES, "UTF-8")?></strong>
    </p>

    <p>
        Secret :
        <strong><?php echo htmlspecialchars($secret, ENT_QUOTES, "UTF-8")?></strong>
    </p>

    <h2>2. Masukkan Secret ke Authenticator</h2>
    <p>
        Tanpa QR, masukin manual di Google Authenticator:
    </p>
    <ol>
        <li>Buka Google Authenticator di HP, tekan <strong>+</strong>.</li>
        <li>Pilih <strong>Enter a setup key / Masukkan kunci penyiapan</strong>.</li>
        <li>Account / Nama akun: isi <strong><?php echo htmlspecialchars($user['username'], ENT_QUOTES, "UTF-8")?></strong></li>
        <li>Key / Kunci: ketik secret di atas, persis sama, tanpa spasi.</li>
        <li>Type / Jenis: pilih <strong>Time based / Berbasis waktu</strong>, lalu simpan.</li>
    </ol>
    <p>
        Untuk melihat bentuk provisioning URI
    </p>

    <textarea rows="4" cols="100" readonly><?php echo htmlspecialchars($uri, ENT_QUOTES,"UTF-8")?></textarea>

    <h2>3. Verifikasi</h2>
    <p>
        Masukkan kode 6 digit yang sedang tampil di aplikasi authenticator
    </p>

    <form action="" method="post">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8"); ?>">
        <input type="text" name="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" required>
        <button type="submit">Verifikasi & aktifkan</button>
    </form>

    <?php endif; ?>
</body>
</html>
