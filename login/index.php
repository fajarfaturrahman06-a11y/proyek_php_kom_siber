
<?php

// ==========================================
// 1. SESSION
// ==========================================

session_start();
require_once "../config/database.php";

function buat_captha() {
    $angka1 = random_int(1, 9);
    $angka2 = random_int(1, 9);

    $_SESSION['captcha_answer']     = $angka1 + $angka2;
    $_SESSION['captcha_question']   = $angka1 . " + " . $angka2 . " = ?";
}

// buat captcha pertama kali
if(!isset($_SESSION['captcha_answer'])) {
    buat_captha();
}


// Jika sudah login, langsung ke halaman user
if (isset($_SESSION["user_id"])) {
    header("Location: ../user/index.php");
    exit;
}

// ==========================================
// 2. CSRF TOKEN
// ==========================================

if (!isset($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

// ==========================================
// 3. KONEKSI DATABASE
// ==========================================



$error = "";
$error_username = "";
$error_password = "";
$error_captcha  = ""; 

// ==========================================
// 4. PROSES LOGIN
// ==========================================

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $username = trim($_POST["username"] ?? "");
    $password = $_POST["password"] ?? "";
    $token = $_POST["csrf_token"] ?? "";
    $captcha = (int) ($_POST['captcha'] ?? 0);


    // Validasi CSRF Token
    if (!hash_equals($_SESSION["csrf_token"], $token)) {
        http_response_code(403);
        die("CSRF Token tidak valid.");
    }

   

    // Validasi field kosong
    if ($username === "") {
        $error_username = "Username wajib diisi.";
    }

    if ($password === "") {
        $error_password = "Password wajib diisi.";
    }

    if($captcha !== $_SESSION['captcha_answer']) {
        $error_captcha = "Captcha Salah! silahkan masukkan kembali captcha";

        buat_captha();
    }

    // Jika username dan password sudah diisi
    if ($username !== "" && $password !== "" && $error_captcha === "") {

        // Mengambil data user berdasarkan username
        // DITAMBAH (2FA): ambil juga totp_secret dan totp_enabled,
        // supaya login tahu user ini sudah aktif 2FA atau belum.
        $stmt = mysqli_prepare(
        $conn,
        "SELECT id, nama, username, password, role, totp_secret, totp_enabled
            FROM users
            WHERE username = ?"
        );

        if ($stmt) {

            mysqli_stmt_bind_param($stmt, "s", $username);
            mysqli_stmt_execute($stmt);

            $result = mysqli_stmt_get_result($stmt);
            $user = mysqli_fetch_assoc($result);

            // Memeriksa password
            if ($user && password_verify($password, $user["password"])) {

                // Mengganti Session ID setelah login berhasil
                session_regenerate_id(true);

                // ====== DITAMBAH (2FA) ======
                // Kalau user ini sudah mengaktifkan 2FA, JANGAN langsung
                // set $_SESSION["user_id"]. Simpan dulu id-nya sebagai
                // pending, lalu arahkan ke totp/verify.php (halaman OTP).
                // user/index.php tetap menolak karena user_id belum di-set.
                // Kalau langsung set user_id di sini, OTP bisa dilewati
                // dengan buka ../user/index.php langsung.
                $totp_enabled = (int) ($user["totp_enabled"] ?? 0);
                $totp_secret = (string) ($user["totp_secret"] ?? "");

                if ($totp_enabled === 1 && $totp_secret !== "") {
                    $_SESSION["2fa_pending_user_id"] = $user["id"];
                    $_SESSION["2fa_attempts"] = 0;
                    unset($_SESSION['captcha_answer']);
                    unset($_SESSION['captcha_question']);
                    header("Location: ../totp/verify.php");
                    exit;
                }
                // ====== AKHIR TAMBAHAN 2FA ======
                // Kalau 2FA belum aktif, login seperti biasa.
                // Setup 2FA-nya nanti dari ../totp/setup.php,
                // link-nya bisa ditambah di user/index.php.

                // Menyimpan data user ke session
                $_SESSION["user_id"] = $user["id"];
                $_SESSION["nama"] = $user["nama"];
                $_SESSION["username"] = $user["username"];
                $_SESSION["role"] = $user["role"];

                // Membuat CSRF Token baru
                $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

                unset($_SESSION['captcha_answer']);
                unset($_SESSION['captcha_question']);

                // Menuju halaman user
                header("Location: ../user/index.php");
                exit;

            } else {

                // Pesan error disatukan untuk keamanan
                $error = "Username atau password salah.";

            }

        mysqli_stmt_close($stmt);

        } else {
        $error = "Terjadi kesalahan pada sistem.";
        }
    }
        
}


?>

<!DOCTYPE html>
<html lang="id">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Login</title>

    <style>
        body {
            font-family: Arial, sans-serif;
            background: #f4f4f4;
            padding: 30px;
        }

        .container {
            max-width: 350px;
            margin: 50px auto;
            padding: 25px;
            background: white;
            border-radius: 8px;
        }

        input {
            width: 100%;
            padding: 10px;
            box-sizing: border-box;
            margin-top: 5px;
        }

        button {
            width: 100%;
            padding: 10px;
            margin-top: 15px;
            background: #1769aa;
            color: white;
            border: none;
            cursor: pointer;
        }

        .error {
            color: red;
            font-size: 13px;
            margin-top: 5px;
        }

        .pesan-error {
            color: red;
            background: #fdeaea;
            padding: 10px;
            margin-bottom: 15px;
        }

        .field {
            margin-bottom: 15px;
        }
    </style>

</head>

<body>

<div class="container">

    <h2>Login</h2>

    <?php if ($error !== ""): ?>
        <div class="pesan-error">
            <?= htmlspecialchars($error, ENT_QUOTES, "UTF-8") ?>
        </div>
    <?php endif; ?>

    <form method="POST">

        <!-- CSRF TOKEN -->
        <input
            type="hidden"
            name="csrf_token"
            value="<?= htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8") ?>"
        >

        <!-- USERNAME -->
        <div class="field">

            <label>Username</label>

            <input
                type="text"
                name="username"
                placeholder="Masukkan username"
                value="<?= htmlspecialchars($_POST["username"] ?? "", ENT_QUOTES, "UTF-8") ?>"
                
            >

            <?php if ($error_username !== ""): ?>
                <div class="error">
                    <?= htmlspecialchars($error_username, ENT_QUOTES, "UTF-8") ?>
                </div>
            <?php endif; ?>

        </div>

        <!-- PASSWORD -->
        <div class="field">

            <label>Password</label>

            <input
                type="password"
                name="password"
                placeholder="Masukkan password"
                
            >

            <?php if ($error_password !== ""): ?>
                <div class="error">
                    <?= htmlspecialchars($error_password, ENT_QUOTES, "UTF-8") ?>
                </div>
            <?php endif; ?>

        </div>

         <div class="field">

            <label>Captcha : <?= htmlspecialchars($_SESSION['captcha_question']) ?></label>

            <input
                type="number"
                name="captcha"
                placeholder="Masukkan Captcha"
            >
            
            <?php if ($error_captcha !== ""): ?>
                <div class="error">
                    <?= htmlspecialchars($error_captcha, ENT_QUOTES, "UTF-8") ?>
                </div>
            <?php endif; ?>
        </div>

        <button type="submit">Login</button>

    </form>

</div>

</body>
</html>
