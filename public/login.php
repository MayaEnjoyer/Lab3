<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/session_security.php';
require_once __DIR__ . '/../src/db.php';
require_once __DIR__ . '/../src/password_pbkdf2.php';

session_enforce_timeouts();

$error = '';
$ok = '';

if (isset($_GET['registered']) && $_GET['registered'] === '1') {
    $ok = 'Реєстрація успішна. Увійдіть у систему.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || $password === '') {
        $error = 'Заповніть всі поля.';
    } else {
        $user = db_fetch_one(
                'SELECT id, username, password_hash, role FROM users WHERE username = ? LIMIT 1',
                's',
                [$username]
        );

        if (!$user || !pbkdf2_verify_password($password, (string)$user['password_hash'])) {
            $error = 'Невірний логін або пароль.';
            app_log('login_failed', ['username' => $username]);
        } else {
            session_login((int)$user['id'], (string)$user['username'], (string)$user['role']);
            app_log('login_success', ['user_id' => (int)$user['id'], 'username' => (string)$user['username']]);
            header('Location: ' . base_url('public/dashboard.php'));
            exit;
        }
    }
}

?>
<!doctype html>
<html lang="uk">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login — Lab3</title>
    <style>
        body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial; margin:0; background:#f6f7fb; color:#111}
        .wrap{max-width:880px;margin:40px auto;padding:0 16px}
        .card{background:#fff;border:1px solid #e7e7ee;border-radius:14px;padding:20px;box-shadow:0 6px 22px rgba(17,17,17,.06)}
        h1{margin:0 0 14px;font-size:28px}
        .row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
        label{display:block;font-size:14px;color:#333;margin:10px 0 6px}
        input{width:100%;padding:12px 12px;border:1px solid #d9d9e6;border-radius:10px;font-size:14px}
        button{margin-top:14px;padding:12px 14px;border:0;border-radius:10px;background:#2f6cf6;color:#fff;font-weight:700;cursor:pointer}
        button:hover{filter:brightness(.95)}
        .msg{margin:12px 0;padding:12px;border-radius:10px}
        .err{background:#ffe9e9;border:1px solid #ffc3c3}
        .ok{background:#eaffef;border:1px solid #b8f2c6}
        .muted{color:#666;font-size:14px;margin-top:12px}
        a{color:#2f6cf6;text-decoration:none}
        a:hover{text-decoration:underline}
        @media (max-width:720px){.row{grid-template-columns:1fr}}
    </style>
</head>
<body>
<div class="wrap">
    <div class="card">
        <h1>Вхід</h1>

        <?php if ($ok !== ''): ?>
            <div class="msg ok"><?= htmlspecialchars($ok, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>

        <?php if ($error !== ''): ?>
            <div class="msg err"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>

        <form method="post" action="<?= htmlspecialchars(base_url('public/login.php'), ENT_QUOTES, 'UTF-8') ?>" autocomplete="off">
            <div class="row">
                <div>
                    <label>Username</label>
                    <input name="username" value="<?= htmlspecialchars((string)($_POST['username'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" required>
                </div>
                <div>
                    <label>Password</label>
                    <input name="password" type="password" required>
                </div>
            </div>
            <button type="submit">Login</button>
        </form>

        <div class="muted">
            Немає акаунта? <a href="<?= htmlspecialchars(base_url('public/register.php'), ENT_QUOTES, 'UTF-8') ?>">Реєстрація</a>
            · API: <a href="<?= htmlspecialchars(base_url('public/api/me.php'), ENT_QUOTES, 'UTF-8') ?>">/api/me</a>
        </div>
    </div>
</div>
</body>
</html>
