<?php
declare(strict_types=1);

require_once __DIR__ . '/../../src/db.php';
require_once __DIR__ . '/../../src/password_pbkdf2.php';
require_once __DIR__ . '/../../src/jwt.php';

header('Content-Type: application/json; charset=utf-8');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method Not Allowed'], JSON_UNESCAPED_UNICODE);
    exit;
}

$raw = file_get_contents('php://input') ?: '';
$data = json_decode($raw, true);
if (!is_array($data)) {
    $data = $_POST;
}

$username = trim((string)($data['username'] ?? ''));
$password = (string)($data['password'] ?? '');

if ($username === '' || $password === '') {
    http_response_code(400);
    echo json_encode(['error' => 'username and password are required'], JSON_UNESCAPED_UNICODE);
    exit;
}

$user = db_fetch_one(
    'SELECT id, username, password_hash, role FROM users WHERE username = ? LIMIT 1',
    's',
    [$username]
);

if (!$user || !pbkdf2_verify_password($password, (string)$user['password_hash'])) {
    http_response_code(401);
    echo json_encode(['error' => 'Invalid credentials'], JSON_UNESCAPED_UNICODE);
    exit;
}

$secret = getenv('LAB3_JWT_SECRET');
if (!$secret && defined('JWT_SECRET')) $secret = (string)JWT_SECRET;
if (!$secret) $secret = 'dev_only_change_me_32+chars_secret_key__lab3';

$issuer = getenv('LAB3_JWT_ISSUER');
if (!$issuer && defined('JWT_ISSUER')) $issuer = (string)JWT_ISSUER;
if (!$issuer) $issuer = 'lab3.local';

$now = time();

$accessTtl = 600;
$refreshTtl = 7 * 24 * 3600;

$accessPayload = [
    'iss' => $issuer,
    'sub' => (int)$user['id'],
    'username' => (string)$user['username'],
    'role' => (string)$user['role'],
    'type' => 'access',
    'iat' => $now,
    'exp' => $now + $accessTtl
];

$refreshPayload = [
    'iss' => $issuer,
    'sub' => (int)$user['id'],
    'type' => 'refresh',
    'iat' => $now,
    'exp' => $now + $refreshTtl
];

$accessToken = jwt_encode_hs256($accessPayload, $secret);
$refreshToken = jwt_encode_hs256($refreshPayload, $secret);

$tokenHash = hash('sha256', $refreshToken);
$expiresAt = date('Y-m-d H:i:s', $refreshPayload['exp']);

db_exec(
    'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)',
    'iss',
    [(int)$user['id'], $tokenHash, $expiresAt]
);

echo json_encode([
    'token_type' => 'Bearer',
    'expires_in' => $accessTtl,
    'access_token' => $accessToken,
    'refresh_token' => $refreshToken,
    'user' => [
        'id' => (int)$user['id'],
        'username' => (string)$user['username'],
        'role' => (string)$user['role']
    ]
], JSON_UNESCAPED_UNICODE);
