<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/session_security.php';

session_bootstrap();

$user = session_user();
if ($user) {
    app_log('logout', ['user_id' => $user['user_id'] ?? null, 'username' => $user['username'] ?? null]);
}

session_logout();

header('Location: ' . base_url('login.php'));
exit;
