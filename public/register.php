<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/session_security.php';
require_once __DIR__ . '/../src/db.php';
require_once __DIR__ . '/../src/password_pbkdf2.php';

session_enforce_timeouts();

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string)($_POST['username'] ?? ''));
    $email = trim((string)($_POST['email'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || $email === '' || $password === '') {
        $error = 'Заповніть всі поля.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Невірний формат email.';
    } elseif (mb_strlen($password) < 8) {
        $error = 'Пароль має бути не менше 8 символів.';
    } else {
        $exists = db_fetch_one('SELECT id FROM users WHERE username = ? OR email = ? LIMIT 1', 'ss', [$username, $email]);
        if ($exists) {
            $error = 'Username або email вже використовується.';
        } else {
            $hash = pbkdf2_hash_password($password);
            db_exec(
                    'INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, NOW())',
                    'ssss',
                    [$username, $email, $hash, 'user']
            );
            app_log('register_success', ['username' => $username, 'email' => $email]);
            header('Location: ' . base_url('public/login.php?registered=1'));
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
    <title>Register — Lab3</title>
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
        .muted{color:#666;font-size:14px;margin-top:12px}
        a{color:#2f6cf6;text-decoration:none}
        a:hover{text-decoration:underline}
        @media (max-width:720px){.row{grid-template-columns:1fr}}
    </style>
</head>
<body>
<div class="wrap">
    <div class="card">
        <h1>Реєстрація</h1>

        <?php if ($error !== ''): ?>
            <div class="msg err"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
        <?php endif; ?>

        <form method="post" action="<?= htmlspecialchars(base_url('public/register.php'), ENT_QUOTES, 'UTF-8') ?>" autocomplete="off">
            <div class="row">
                <div>
                    <label>Username</label>
                    <input name="username" value="<?= htmlspecialchars((string)($_POST['username'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" required>
                </div>
                <div>
                    <label>Email</label>
                    <input name="email" value="<?= htmlspecialchars((string)($_POST['email'] ?? ''), ENT_QUOTES, 'UTF-8') ?>" required>
                </div>
                <div>
                    <label>Password</label>
                    <input name="password" type="password" required>
                </div>
            </div>
            <button type="submit">Create account</button>
        </form>

        <div class="muted">
            Вже є акаунт? <a href="<?= htmlspecialchars(base_url('public/login.php'), ENT_QUOTES, 'UTF-8') ?>">Увійти</a>
        </div>
    </div>
</div>
</body>
</html>
