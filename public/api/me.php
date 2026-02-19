<?php
declare(strict_types=1);

require_once __DIR__ . '/../../src/session_security.php';
require_once __DIR__ . '/../../src/jwt.php';

header('Content-Type: application/json; charset=utf-8');

$auth = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? '');
if ($auth === '' && function_exists('apache_request_headers')) {
    $headers = apache_request_headers();
    if (is_array($headers)) {
        foreach ($headers as $k => $v) {
            if (strtolower((string)$k) === 'authorization') {
                $auth = (string)$v;
                break;
            }
        }
    }
}

$bearer = '';
if (preg_match('/^\s*Bearer\s+(.+)\s*$/i', $auth, $m)) {
    $bearer = trim((string)$m[1]);
}

if ($bearer !== '') {
    $secret = getenv('LAB3_JWT_SECRET');
    if (!$secret && defined('JWT_SECRET')) $secret = (string)JWT_SECRET;
    if (!$secret) $secret = 'dev_only_change_me_32+chars_secret_key__lab3';

    $issuer = getenv('LAB3_JWT_ISSUER');
    if (!$issuer && defined('JWT_ISSUER')) $issuer = (string)JWT_ISSUER;
    if (!$issuer) $issuer = 'lab3.local';

    $res = jwt_decode_verify_hs256($bearer, $secret);

    if (!$res['valid']) {
        http_response_code(401);
        echo json_encode(['error' => $res['error']], JSON_UNESCAPED_UNICODE);
        exit;
    }

    $payload = (array)$res['payload'];

    if (($payload['iss'] ?? '') !== $issuer) {
        http_response_code(401);
        echo json_encode(['error' => 'Invalid issuer'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    if (($payload['type'] ?? '') !== 'access') {
        http_response_code(401);
        echo json_encode(['error' => 'Wrong token type'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    echo json_encode([
        'auth' => 'jwt',
        'user' => [
            'id' => (int)($payload['sub'] ?? 0),
            'username' => (string)($payload['username'] ?? ''),
            'role' => (string)($payload['role'] ?? ''),
        ],
        'exp' => (int)($payload['exp'] ?? 0)
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

session_enforce_timeouts();

if (!session_is_authenticated()) {
    http_response_code(401);
    echo json_encode(['error' => 'Unauthorized'], JSON_UNESCAPED_UNICODE);
    exit;
}

echo json_encode([
    'auth' => 'session',
    'user' => session_user()
], JSON_UNESCAPED_UNICODE);
