<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/oauth_google.php';
require_once __DIR__ . '/../src/db.php';
require_once __DIR__ . '/../src/password_pbkdf2.php';

session_enforce_timeouts();

$code = (string)($_GET['code'] ?? '');
$state = (string)($_GET['state'] ?? '');
$error = (string)($_GET['error'] ?? '');

if ($error !== '') {
    app_log('oauth_google_error', ['error' => $error, 'desc' => (string)($_GET['error_description'] ?? '')]);
    http_response_code(400);
    echo "<h1>OAuth error</h1><p>" . htmlspecialchars($error, ENT_QUOTES, 'UTF-8') . "</p>";
    exit;
}

if ($code === '' || $state === '') {
    http_response_code(400);
    echo "<h1>Bad request</h1><p>Missing code/state.</p>";
    exit;
}

session_bootstrap();
$meta = $_SESSION['oauth_google'] ?? null;

if (!is_array($meta) || (string)($meta['state'] ?? '') !== $state) {
    app_log('oauth_google_state_mismatch', ['got' => $state, 'expected' => is_array($meta) ? (string)($meta['state'] ?? '') : null]);
    http_response_code(400);
    echo "<h1>Security check failed</h1><p>Invalid state.</p>";
    exit;
}

$ex = oauth_google_exchange_code($code);
if (!$ex['ok']) {
    app_log('oauth_google_exchange_failed', ['details' => $ex]);
    http_response_code(400);
    echo "<h1>Token exchange failed</h1><pre>" . htmlspecialchars(json_encode($ex, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT), ENT_QUOTES, 'UTF-8') . "</pre>";
    exit;
}

$token = (array)$ex['token'];
$accessToken = (string)($token['access_token'] ?? '');

if ($accessToken === '') {
    app_log('oauth_google_no_access_token', ['token' => $token]);
    http_response_code(400);
    echo "<h1>OAuth failed</h1><p>Missing access_token.</p>";
    exit;
}

$ui = oauth_google_fetch_userinfo($accessToken);
if (!$ui['ok']) {
    app_log('oauth_google_userinfo_failed', ['details' => $ui]);
    http_response_code(400);
    echo "<h1>Userinfo failed</h1><pre>" . htmlspecialchars(json_encode($ui, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT), ENT_QUOTES, 'UTF-8') . "</pre>";
    exit;
}

$userinfo = (array)$ui['userinfo'];
$sub = (string)($userinfo['sub'] ?? '');
$email = (string)($userinfo['email'] ?? '');
$emailVerified = (bool)($userinfo['email_verified'] ?? false);
$name = (string)($userinfo['name'] ?? '');
$picture = (string)($userinfo['picture'] ?? '');

if ($sub === '' || $email === '') {
    app_log('oauth_google_missing_profile', ['userinfo' => $userinfo]);
    http_response_code(400);
    echo "<h1>OAuth profile error</h1><p>Missing sub/email.</p>";
    exit;
}

if (!$emailVerified) {
    app_log('oauth_google_email_not_verified', ['email' => $email]);
}

$existing = db_fetch_one('SELECT id, username, role FROM users WHERE email = ? LIMIT 1', 's', [$email]);

if (!$existing) {
    $base = preg_replace('/[^a-zA-Z0-9_]/', '_', explode('@', $email)[0] ?? 'user');
    if ($base === '') $base = 'user';
    $username = $base;

    $try = 0;
    while (true) {
        $check = db_fetch_one('SELECT id FROM users WHERE username = ? LIMIT 1', 's', [$username]);
        if (!$check) break;
        $try++;
        $username = $base . '_' . substr(bin2hex(random_bytes(6)), 0, 6);
        if ($try > 10) break;
    }

    $randomPass = bin2hex(random_bytes(16));
    $hash = pbkdf2_hash_password($randomPass);

    db_exec(
        'INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, NOW())',
        'ssss',
        [$username, $email, $hash, 'user']
    );

    $existing = db_fetch_one('SELECT id, username, role FROM users WHERE email = ? LIMIT 1', 's', [$email]);
    app_log('oauth_google_user_created', ['email' => $email, 'username' => $username]);
} else {
    app_log('oauth_google_user_existing', ['email' => $email, 'user_id' => (int)$existing['id']]);
}

if (!$existing) {
    http_response_code(500);
    echo "<h1>Server error</h1><p>Cannot create/find local user.</p>";
    exit;
}

$_SESSION['oauth_profile'] = [
    'provider' => 'google',
    'sub' => $sub,
    'email' => $email,
    'name' => $name,
    'picture' => $picture,
    'email_verified' => $emailVerified,
    'token_received_at' => time(),
];

session_login((int)$existing['id'], (string)$existing['username'], (string)$existing['role']);

unset($_SESSION['oauth_google']);

header('Location: ' . base_url('public/oauth_account.php'));
exit;
