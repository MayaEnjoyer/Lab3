<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/session_security.php';

session_enforce_timeouts();

if (!session_is_authenticated()) {
    header('Location: ' . base_url('public/login.php'));
    exit;
}

$user = session_user();
$oauth = $_SESSION['oauth_profile'] ?? null;

?>
<!doctype html>
<html lang="uk">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OAuth Account — Lab3</title>
    <style>
        body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial;margin:0;background:#f6f7fb;color:#111}
        .wrap{max-width:980px;margin:40px auto;padding:0 16px}
        .card{background:#fff;border:1px solid #e7e7ee;border-radius:14px;padding:20px;box-shadow:0 6px 22px rgba(17,17,17,.06)}
        h1{margin:0 0 12px;font-size:28px}
        .grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
        .box{border:1px solid #e7e7ee;border-radius:12px;padding:14px;background:#fbfbfe}
        .row{display:flex;gap:10px;flex-wrap:wrap;margin-top:10px}
        a.btn{display:inline-flex;align-items:center;justify-content:center;padding:10px 12px;border-radius:10px;border:1px solid #d9d9e6;background:#fff;color:#111;text-decoration:none;font-weight:700}
        a.btn.primary{background:#2f6cf6;border-color:#2f6cf6;color:#fff}
        a.btn:hover{filter:brightness(.97)}
        pre{white-space:pre-wrap;word-break:break-word;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:12px;overflow:auto}
        img{border-radius:12px;max-width:88px;height:auto;border:1px solid #e7e7ee}
        .muted{color:#666;font-size:14px}
        @media (max-width:860px){.grid{grid-template-columns:1fr}}
    </style>
</head>
<body>
<div class="wrap">
    <div class="card">
        <h1>OAuth результат</h1>
        <div class="muted">Локальна сесія активна. Користувач: <b><?= htmlspecialchars((string)($user['username'] ?? ''), ENT_QUOTES, 'UTF-8') ?></b></div>

        <div class="row">
            <a class="btn" href="<?= htmlspecialchars(base_url('public/dashboard.php'), ENT_QUOTES, 'UTF-8') ?>">Dashboard</a>
            <a class="btn" href="<?= htmlspecialchars(base_url('public/api/me.php'), ENT_QUOTES, 'UTF-8') ?>" target="_blank">/api/me</a>
            <a class="btn" href="<?= htmlspecialchars(base_url('public/logout.php'), ENT_QUOTES, 'UTF-8') ?>">Logout</a>
            <a class="btn primary" href="<?= htmlspecialchars(base_url('public/oauth_login.php'), ENT_QUOTES, 'UTF-8') ?>">Login with Google again</a>
        </div>

        <div style="height:14px"></div>

        <div class="grid">
            <div class="box">
                <h3 style="margin:0 0 8px">OAuth profile</h3>
                <?php if (is_array($oauth) && !empty($oauth['picture'])): ?>
                    <div style="display:flex;align-items:center;gap:12px;margin-bottom:10px">
                        <img src="<?= htmlspecialchars((string)$oauth['picture'], ENT_QUOTES, 'UTF-8') ?>" alt="avatar">
                        <div>
                            <div><b><?= htmlspecialchars((string)($oauth['name'] ?? ''), ENT_QUOTES, 'UTF-8') ?></b></div>
                            <div class="muted"><?= htmlspecialchars((string)($oauth['email'] ?? ''), ENT_QUOTES, 'UTF-8') ?></div>
                        </div>
                    </div>
                <?php endif; ?>
                <pre><?= htmlspecialchars(json_encode($oauth, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT), ENT_QUOTES, 'UTF-8') ?></pre>
            </div>

            <div class="box">
                <h3 style="margin:0 0 8px">Session auth</h3>
                <pre><?= htmlspecialchars(json_encode($user, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT), ENT_QUOTES, 'UTF-8') ?></pre>
            </div>
        </div>
    </div>
</div>
</body>
</html>
