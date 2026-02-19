<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/oauth_google.php';

session_enforce_timeouts();

$url = oauth_google_build_auth_url();
if ($url === '') {
    http_response_code(500);
    echo "<h1>OAuth is not configured</h1>";
    echo "<p>Set environment variables: <b>GOOGLE_CLIENT_ID</b> and <b>GOOGLE_CLIENT_SECRET</b>.</p>";
    exit;
}

header('Location: ' . $url);
exit;
