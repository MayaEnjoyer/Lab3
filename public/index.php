<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/session_security.php';

session_enforce_timeouts();

if (session_is_authenticated()) {
    header('Location: ' . base_url('public/dashboard.php'));
    exit;
}

header('Location: ' . base_url('public/login.php'));
exit;
