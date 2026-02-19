<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

function session_bootstrap(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.cookie_httponly', '1');

    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443);

    session_set_cookie_params([
        'lifetime' => 0,
        'path' => BASE_PATH . '/',
        'domain' => '',
        'secure' => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_name('LAB3SESSID');
    session_start();
}

function session_enforce_timeouts(): void
{
    session_bootstrap();

    $now = time();

    if (!empty($_SESSION['_last_activity'])) {
        $last = (int)$_SESSION['_last_activity'];
        if (($now - $last) > SESSION_IDLE_SECONDS) {
            session_logout();
            session_bootstrap();
        }
    }

    $_SESSION['_last_activity'] = $now;
}

function session_login(int $userId, string $username, string $role): void
{
    session_bootstrap();

    session_regenerate_id(true);

    $_SESSION['auth'] = [
        'user_id' => $userId,
        'username' => $username,
        'role' => $role,
        'login_at' => time(),
    ];

    $_SESSION['_last_activity'] = time();
}

function session_logout(): void
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_bootstrap();
    }

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
    }

    session_destroy();
}

function session_is_authenticated(): bool
{
    session_bootstrap();
    return isset($_SESSION['auth']['user_id'], $_SESSION['auth']['username']);
}

function session_user(): ?array
{
    session_bootstrap();
    return $_SESSION['auth'] ?? null;
}

function session_require_auth(): void
{
    if (!session_is_authenticated()) {
        header('Location: ' . base_url('public/login.php'));
        exit;
    }
}
