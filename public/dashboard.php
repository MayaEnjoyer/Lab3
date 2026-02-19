<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/session_security.php';

session_enforce_timeouts();

if (!session_is_authenticated()) {
    header('Location: ' . base_url('public/login.php'));
    exit;
}

$user = session_user();
$username = (string)($user['username'] ?? 'unknown');
$role = (string)($user['role'] ?? 'user');

?>
<!doctype html>
<html lang="uk">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard — Lab3</title>
    <style>
        body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial; margin:0; background:#f6f7fb; color:#111}
        .wrap{max-width:980px;margin:40px auto;padding:0 16px}
        .card{background:#fff;border:1px solid #e7e7ee;border-radius:14px;padding:20px;box-shadow:0 6px 22px rgba(17,17,17,.06)}
        h1{margin:0 0 12px;font-size:28px}
        .grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
        .box{border:1px solid #e7e7ee;border-radius:12px;padding:14px;background:#fbfbfe}
        .muted{color:#666;font-size:14px}
        .row{display:flex;gap:10px;flex-wrap:wrap;margin-top:10px}
        a.btn, button.btn{display:inline-flex;align-items:center;justify-content:center;padding:10px 12px;border-radius:10px;border:1px solid #d9d9e6;background:#fff;color:#111;text-decoration:none;font-weight:700;cursor:pointer}
        a.btn.primary, button.btn.primary{background:#2f6cf6;border-color:#2f6cf6;color:#fff}
        a.btn:hover, button.btn:hover{filter:brightness(.97)}
        label{display:block;font-size:13px;color:#333;margin:10px 0 6px}
        input{width:100%;padding:12px;border:1px solid #d9d9e6;border-radius:10px;font-size:14px}
        pre{white-space:pre-wrap;word-break:break-word;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:12px;overflow:auto}
        @media (max-width:860px){.grid{grid-template-columns:1fr}}
    </style>
</head>
<body>
<div class="wrap">
    <div class="card">
        <h1>Dashboard</h1>
        <div class="muted">Ви увійшли як <b><?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?></b> (роль: <?= htmlspecialchars($role, ENT_QUOTES, 'UTF-8') ?>)</div>

        <div class="row">
            <a class="btn" href="<?= htmlspecialchars(base_url('public/logout.php'), ENT_QUOTES, 'UTF-8') ?>">Logout</a>
            <a class="btn" href="<?= htmlspecialchars(base_url('public/oauth_login.php'), ENT_QUOTES, 'UTF-8') ?>">Login with Google (OAuth)</a>
            <a class="btn" href="<?= htmlspecialchars(base_url('public/api/me.php'), ENT_QUOTES, 'UTF-8') ?>" target="_blank">Open /api/me</a>
        </div>

        <div style="height:14px"></div>

        <div class="grid">
            <div class="box">
                <h3 style="margin:0 0 8px">JWT (API Login)</h3>
                <div class="muted">Отримання JWT токена через <code>/public/api/login.php</code> та перевірка через <code>/public/api/me.php</code>.</div>

                <label>Username</label>
                <input id="u" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>">

                <label>Password</label>
                <input id="p" type="password" placeholder="Введіть пароль цього користувача">

                <div class="row">
                    <button class="btn primary" id="btnLogin">Get JWT</button>
                    <button class="btn" id="btnMe">Call /api/me</button>
                    <button class="btn" id="btnClear">Clear</button>
                </div>

                <div class="muted" style="margin-top:10px">Token зберігається тільки в памʼяті сторінки (не в cookies).</div>
            </div>

            <div class="box">
                <h3 style="margin:0 0 8px">Response</h3>
                <pre id="out">{}</pre>
            </div>
        </div>
    </div>
</div>

<script>
    let token = null;

    function setOut(obj){
        document.getElementById('out').textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
    }

    document.getElementById('btnLogin').addEventListener('click', async () => {
        const username = document.getElementById('u').value.trim();
        const password = document.getElementById('p').value;

        try{
            const res = await fetch('<?= htmlspecialchars(base_url('public/api/login.php'), ENT_QUOTES, 'UTF-8') ?>', {
                method: 'POST',
                headers: {'Content-Type':'application/json'},
                body: JSON.stringify({username, password})
            });
            const data = await res.json();
            if (res.ok && data.access_token) token = data.access_token;
            setOut({http_status: res.status, ...data});
        }catch(e){
            setOut({error: String(e)});
        }
    });

    document.getElementById('btnMe').addEventListener('click', async () => {
        try{
            const headers = token ? {'Authorization': 'Bearer ' + token} : {};
            const res = await fetch('<?= htmlspecialchars(base_url('public/api/me.php'), ENT_QUOTES, 'UTF-8') ?>', {headers});
            const data = await res.json();
            setOut({http_status: res.status, used_bearer: !!token, ...data});
        }catch(e){
            setOut({error: String(e)});
        }
    });

    document.getElementById('btnClear').addEventListener('click', () => {
        token = null;
        setOut({});
    });
</script>
</body>
</html>
