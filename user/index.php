<?php

// ==================================================
// SESSION DAN CSRF TOKEN
// ==================================================

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

if (!isset($_SESSION["user_id"])) {

    header("Location: ../login/index.php");
    exit;

}

// Role user yang sedang login, diset di login/index.php dan totp/verify.php:
// $_SESSION["role"] = $user["role"]; // 'admin' atau 'user'
// Admin boleh semua aksi, user biasa hanya bisa lihat data.
$is_admin = (($_SESSION["role"] ?? "") === "admin");


// Membuat CSRF Token
if (!isset($_SESSION["csrf_token"])) {

    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));

}

// Memvalidasi CSRF Token UPDATE dan DELETE
if (
    $_SERVER["REQUEST_METHOD"] === "POST" &&
    in_array($_POST["aksi"] ?? "", ["update", "delete"], true)
) {

    $token = $_POST["csrf_token"] ?? "";

    if (!hash_equals($_SESSION["csrf_token"], $token)) {

        http_response_code(403);
        die("CSRF Token tidak valid. Permintaan ditolak.");

    }
}


// ==================================================
// KONEKSI DATABASE
// ==================================================
require_once "../config/database.php";

$pesan = "";
$error = "";

// Cek status 2FA user yang sedang login, buat sembunyikan link Setup 2FA
// kalau akun ini sudah aktif 2FA-nya.
$totp_enabled = 0;
$current_user_id = (int) $_SESSION["user_id"];
$stmt_2fa = mysqli_prepare($conn, "SELECT totp_enabled FROM users WHERE id = ?");
if ($stmt_2fa) {
    mysqli_stmt_bind_param($stmt_2fa, "i", $current_user_id);
    mysqli_stmt_execute($stmt_2fa);
    $result_2fa = mysqli_stmt_get_result($stmt_2fa);
    $row_2fa = mysqli_fetch_assoc($result_2fa);
    if ($row_2fa) {
        $totp_enabled = (int) $row_2fa["totp_enabled"];
    }
    mysqli_stmt_close($stmt_2fa);
}

// Mengambil ID edit dari URL
$edit_id = isset($_GET["edit"]) ? (int) $_GET["edit"] : 0;

// ====== BATASAN ROLE (server-side, yang paling penting) ======
// Sembunyikan tombol saja TIDAK cukup, karena user biasa bisa saja
// kirim POST langsung (misal pakai curl / edit HTML di browser).
// Jadi di sini, sebelum CREATE / UPDATE / DELETE jalan, dicek dulu:
// kalau bukan admin, aksinya dibatalkan dan $_POST["aksi"] dikosongkan,
// supaya blok CREATE / UPDATE / DELETE di bawah tidak jalan.
if (
    $_SERVER["REQUEST_METHOD"] === "POST" &&
    in_array($_POST["aksi"] ?? "", ["create", "update", "delete"], true) &&
    !$is_admin
) {
    $error = "Hanya admin yang boleh menambah, mengubah, atau menghapus data.";
    $_POST["aksi"] = "";
}

// User biasa juga tidak boleh buka form edit lewat ?edit=123
if (!$is_admin) {
    $edit_id = 0;
}


// ==================================================
// 1. PROSES CREATE / INSERT
// ==================================================
if (
    $_SERVER["REQUEST_METHOD"] === "POST" &&
    isset($_POST["aksi"]) &&
    $_POST["aksi"] === "create"
) {
    $nama = trim($_POST["nama"] ?? "");
    $username = trim($_POST["username"] ?? "");
    $password = $_POST["password"] ?? "";
    $role = $_POST["role"] ?? "user";

    // Validasi input
    if (!preg_match("/^[A-Za-z0-9 .-]{2,100}$/", $nama)) {
        $error = "Nama tidak valid.";
    } elseif (!preg_match("/^[a-z0-9._-]{3,50}$/", $username)) {
        $error = "Username tidak valid.";
    } elseif (strlen($password) < 8) {
        $error = "Password minimal 8 karakter.";
    } elseif (!preg_match("/^(admin|user)$/", $role)) {
        $error = "Role tidak valid.";
    } else {
        // Mengubah password menjadi hash sebelum disimpan
        $password_hash = password_hash($password, PASSWORD_DEFAULT);

        // Query INSERT
        $stmt = mysqli_prepare(
            $conn,
            "INSERT INTO users (nama, username, password, role)
             VALUES (?, ?, ?, ?)"
        );

        if (!$stmt) {
            $error = "Persiapan query INSERT gagal: " . mysqli_error($conn);
        } else {
            // Menghubungkan parameter
            mysqli_stmt_bind_param(
                $stmt,
                "ssss",
                $nama,
                $username,
                $password_hash,
                $role
            );

            // Menjalankan query INSERT
            if (mysqli_stmt_execute($stmt)) {
                $pesan = "Data berhasil ditambahkan.";
            } else {
                $error = "Data gagal ditambahkan: " .
                         mysqli_stmt_error($stmt);
            }

            mysqli_stmt_close($stmt);
        }
    }
}


// ==================================================
// 2. PROSES UPDATE
// ==================================================
if (
    $_SERVER["REQUEST_METHOD"] === "POST" &&
    isset($_POST["aksi"]) &&
    $_POST["aksi"] === "update"
) {
    $id = isset($_POST["id"]) ? (int) $_POST["id"] : 0;
    $nama = trim($_POST["nama"] ?? "");
    $username = trim($_POST["username"] ?? "");
    $password = $_POST["password"] ?? "";
    $role = $_POST["role"] ?? "user";

    // Validasi input
    if ($id <= 0) {
        $error = "ID tidak valid.";
    } elseif (!preg_match("/^[A-Za-z0-9 .-]{2,100}$/", $nama)) {
        $error = "Nama tidak valid.";
    } elseif (!preg_match("/^[a-z0-9._-]{3,50}$/", $username)) {
        $error = "Username tidak valid.";
    } elseif ($password !== "" && strlen($password) < 8) {
        $error = "Password baru minimal 8 karakter.";
    } elseif (!preg_match("/^(admin|user)$/", $role)) {
        $error = "Role tidak valid.";
    } else {
        // Jika password diisi, buat hash dan ikut perbarui password.
        // Jika kosong, password lama tetap dipertahankan.
        if ($password !== "") {
            $password_hash = password_hash($password, PASSWORD_ARGON2ID);

            $stmt = mysqli_prepare(
                $conn,
                "UPDATE users
                 SET nama = ?, username = ?, password = ?, role = ?
                 WHERE id = ?"
            );

            if ($stmt) {
                mysqli_stmt_bind_param(
                    $stmt,
                    "ssssi",
                    $nama,
                    $username,
                    $password_hash,
                    $role,
                    $id
                );
            }
        } else {
            $stmt = mysqli_prepare(
                $conn,
                "UPDATE users
                 SET nama = ?, username = ?, role = ?
                 WHERE id = ?"
            );

            if ($stmt) {
                mysqli_stmt_bind_param(
                    $stmt,
                    "sssi",
                    $nama,
                    $username,
                    $role,
                    $id
                );
            }
        }

        if (!$stmt) {
            $error = "Persiapan query UPDATE gagal: " . mysqli_error($conn);
            $edit_id = $id;
        } else {
            // Menjalankan query UPDATE
            if (mysqli_stmt_execute($stmt)) {
                $pesan = "Data berhasil diubah.";
                $edit_id = 0;
            } else {
                $error = "Data gagal diubah: " . mysqli_stmt_error($stmt);
                $edit_id = $id;
            }

            mysqli_stmt_close($stmt);
        }
    }
}


// ==================================================
// 3. PROSES DELETE
// ==================================================
if (
    $_SERVER["REQUEST_METHOD"] === "POST" &&
    isset($_POST["aksi"]) &&
    $_POST["aksi"] === "delete"
) {
    // Mengambil ID yang akan dihapus
    $id = isset($_POST["id"]) ? (int) $_POST["id"] : 0;

    // Validasi ID
    if ($id <= 0) {
        $error = "ID tidak valid.";
    } else {
        // Query DELETE
        $stmt = mysqli_prepare(
            $conn,
            "DELETE FROM users WHERE id = ?"
        );

        if (!$stmt) {
            $error = "Persiapan query DELETE gagal: " . mysqli_error($conn);
        } else {
            // Menghubungkan parameter ID
            mysqli_stmt_bind_param(
                $stmt,
                "i",
                $id
            );

            // Menjalankan query DELETE
            if (mysqli_stmt_execute($stmt)) {
                if (mysqli_stmt_affected_rows($stmt) > 0) {
                    $pesan = "Data berhasil dihapus.";

                    // Menutup form edit jika data yang sedang diedit dihapus
                    if ($edit_id === $id) {
                        $edit_id = 0;
                    }
                } else {
                    $error = "Data tidak ditemukan.";
                }
            } else {
                $error = "Data gagal dihapus: " .
                         mysqli_stmt_error($stmt);
            }

            // Menutup statement
            mysqli_stmt_close($stmt);
        }
    }
}


// ==================================================
// 4. MENGAMBIL DATA USER UNTUK FORM UPDATE
// ==================================================
$edit_user = null;

if ($edit_id > 0) {
    $stmt = mysqli_prepare(
        $conn,
        "SELECT id, nama, username, role
         FROM users
         WHERE id = ?"
    );

    if (!$stmt) {
        $error = "Persiapan query SELECT edit gagal: " . mysqli_error($conn);
        $edit_id = 0;
    } else {
        mysqli_stmt_bind_param($stmt, "i", $edit_id);
        mysqli_stmt_execute($stmt);

        $result_edit = mysqli_stmt_get_result($stmt);
        $edit_user = mysqli_fetch_assoc($result_edit);

        mysqli_stmt_close($stmt);

        if (!$edit_user) {
            $error = "Data dengan ID tersebut tidak ditemukan.";
            $edit_id = 0;
        }
    }
}



// ==================================================
// 5. MENGAMBIL SELURUH DATA USERS
// ==================================================
$result = mysqli_query(
    $conn,
    "SELECT id, nama, username, role, created_at, updated_at
     FROM users
     ORDER BY id ASC"
);

if (!$result) {
    die("Query SELECT gagal: " . mysqli_error($conn));
}
?>

<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Manajemen Users - Tahap 10</title>

    <style>
        body {
            font-family: Arial, sans-serif;
            padding: 30px;
            background: #f5f5f5;
            color: #222;
        }

        h1, h2 {
            color: #222;
        }

        .container {
            max-width: 1100px;
            margin: auto;
            background: #fff;
            padding: 25px;
            border-radius: 8px;
        }

        .pesan {
            padding: 10px;
            margin: 12px 0;
            background: #e7f7e7;
            border: 1px solid #8ac78a;
            color: #205c20;
        }

        .error {
            padding: 10px;
            margin: 12px 0;
            background: #fdeaea;
            border: 1px solid #e5a0a0;
            color: #8b1e1e;
        }

        input, select {
            padding: 8px;
            width: 100%;
            max-width: 350px;
            box-sizing: border-box;
        }

        button {
            padding: 8px 12px;
            border: 0;
            border-radius: 4px;
            cursor: pointer;
            background: #1769aa;
            color: white;
        }

   

        .btn-hapus {
            background: #c62828;
            display: inline-block;
            padding: 8px 12px;
            color: white;
            text-decoration: none;
            border-radius: 4px;
        }

        .btn-edit {
            display: inline-block;
            padding: 8px 12px;
            background: #1769aa;
            color: white;
            text-decoration: none;
            border-radius: 4px;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
            background: white;
        }

        th, td {
            border: 1px solid #ccc;
            padding: 10px;
            text-align: left;
        }

        th {
            background: #eeeeee;
        }

        .form-hapus {
            display: inline;
        }

        .aksi {
            white-space: nowrap;
        }

        hr {
            margin: 25px 0;
            border: 0;
            border-top: 1px solid #ddd;
        }
    </style>
</head>

<body>

<div class="container">
    <p>
        Selamat datang,
        <strong>
        <?= htmlspecialchars($_SESSION["nama"], ENT_QUOTES, "UTF-8") ?>
        </strong>
        (<?= htmlspecialchars($_SESSION["role"] ?? "user", ENT_QUOTES, "UTF-8") ?>)
    </p>

    <?php if ($totp_enabled !== 1): ?>
    <a href="../totp/setup.php">Setup 2FA (Google Authenticator)</a> |
    <?php else: ?>
    <span>2FA Aktif</span> |
    <?php endif; ?>
    <a href="../login/logout.php">Logout</a>

    <?php if (!$is_admin): ?>
        <p>Lo login sebagai user biasa. Lo hanya bisa lihat data, tidak bisa tambah, edit, atau hapus data.</p>
    <?php endif; ?>

        <hr>

    <h1>Manajemen Users</h1>

    <p>
        VERSI LABORATORIUM - localhost.<br>
        Password disimpan menggunakan password hashing.
    </p>

    <!-- PESAN BERHASIL -->
    <?php if ($pesan !== ""): ?>
        <div class="pesan">
            <?= htmlspecialchars($pesan, ENT_QUOTES, "UTF-8") ?>
        </div>
    <?php endif; ?>

    <!-- PESAN ERROR -->
    <?php if ($error !== ""): ?>
        <div class="error">
            <?= htmlspecialchars($error, ENT_QUOTES, "UTF-8") ?>
        </div>
    <?php endif; ?>


    <!-- ==================================================
         6. FORM UPDATE
    ================================================== -->

    <?php if ($edit_user && $is_admin): ?>

        <h2>Form UPDATE</h2>

        <form method="post">

            <input type="hidden" name="aksi" value="update">
            <input type="hidden" name="csrf_token"
       value="<?= htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8") ?>">

            <input
                type="hidden"
                name="id"
                value="<?= (int) $edit_user["id"] ?>"
            >

            <p>
                <label>Nama</label><br>
                <input
                    type="text"
                    name="nama"
                    value="<?= htmlspecialchars(
                        $edit_user["nama"],
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>"
                    required
                >
            </p>

            <p>
                <label>Username</label><br>
                <input
                    type="text"
                    name="username"
                    value="<?= htmlspecialchars(
                        $edit_user["username"],
                        ENT_QUOTES,
                        "UTF-8"
                    ) ?>"
                    required
                >
            </p>

            <p>
                <label>Password Baru</label><br>
                <input
                    type="password"
                    name="password"
                    minlength="8"
                    placeholder="Kosongkan jika tidak ingin mengubah password"
                >
                <small>Minimal 8 karakter jika ingin mengganti password.</small>
            </p>

            <p>
                <label>Role</label><br>
                <select name="role" required>
                    <option
                        value="user"
                        <?= $edit_user["role"] === "user" ? "selected" : "" ?>
                    >
                        User
                    </option>

                    <option
                        value="admin"
                        <?= $edit_user["role"] === "admin" ? "selected" : "" ?>
                    >
                        Admin
                    </option>
                </select>
            </p>

            <button type="submit">Simpan Perubahan</button>
            <a href="index.php">Batal</a>

        </form>

        <hr>

    <?php endif; ?>


    <!-- ==================================================
         7. FORM CREATE
    ================================================== -->

<?php if (!$edit_user && $is_admin) { ?>

    <h2>Form CREATE</h2>

    <form method="post">

        <input type="hidden" name="aksi" value="create">
        

        <p>
            <label>Nama</label><br>
            <input
                type="text"
                name="nama"
                required
            >
        </p>

        <p>
            <label>Username</label><br>
            <input
                type="text"
                name="username"
                required
            >
        </p>

        <p>
            <label>Password</label><br>
            <input
                type="password"
                name="password"
                required
            >
        </p>

        <p>
            <label>Role</label><br>
            <select name="role">
                <option value="user">User</option>
                <option value="admin">Admin</option>
            </select>
        </p>

        <button type="submit">Tambah User</button>

    </form>

    <hr>
<?php } ?>

    <!-- ==================================================
         8. TABEL DATA USERS
    ================================================== -->

    <h2>Data Users</h2>

    <table>
        <tr>
            <th>ID</th>
            <th>Nama</th>
            <th>Username</th>
            <th>Role</th>
            <th>Created</th>
            <th>Updated</th>
            <?php if ($is_admin): ?>
            <th>Aksi</th>
            <?php endif; ?>
        </tr>

        <?php if (mysqli_num_rows($result) > 0): ?>

            <?php while ($row = mysqli_fetch_assoc($result)): ?>

                <tr>
                    <td>
                        <?= (int) $row["id"] ?>
                    </td>

                    <td>
                        <?= htmlspecialchars($row["nama"], ENT_QUOTES, "UTF-8") ?>
                    </td>

                    <td>
                        <?= htmlspecialchars($row["username"], ENT_QUOTES, "UTF-8") ?>
                    </td>

                    <td>
                        <?= htmlspecialchars($row["role"], ENT_QUOTES, "UTF-8") ?>
                    </td>

                    <td>
                        <?= htmlspecialchars($row["created_at"] ?? "", ENT_QUOTES, "UTF-8") ?>
                    </td>

                    <td>
                        <?= htmlspecialchars($row["updated_at"] ?? "", ENT_QUOTES, "UTF-8") ?>
                    </td>

                    <?php if ($is_admin): ?>
                    <td class="aksi">

                        <!-- TOMBOL EDIT -->
                        <a
                            class="btn-edit"
                            href="index.php?edit=<?= (int) $row["id"] ?>"
                        >
                            Edit
                        </a>

                        <!-- TOMBOL DELETE -->
                        <form
                            method="post"
                            class="form-hapus"
                            onsubmit="return confirm('Yakin ingin menghapus data ini?');"
                        ><!-- CSRF TOKEN -->
                        <input
                            type="hidden"
                            name="csrf_token"
                            value="<?= htmlspecialchars($_SESSION["csrf_token"], ENT_QUOTES, "UTF-8") ?>">

                            <input
                                type="hidden"
                                name="aksi"
                                value="delete"
                            >

                            <input
                                type="hidden"
                                name="id"
                                value="<?= (int) $row["id"] ?>"
                            >

                            <button
                                type="submit"
                                class="btn-hapus"
                            >
                                Hapus
                            </button>

                        </form>

                    </td>
                    <?php endif; ?>
                </tr>

            <?php endwhile; ?>

        <?php else: ?>

            <tr>
                <td colspan="<?= $is_admin ? 7 : 6 ?>" style="text-align:center;">
                    Belum ada data users.
                </td>
            </tr>

        <?php endif; ?>

    </table>

</div>

</body>
</html>