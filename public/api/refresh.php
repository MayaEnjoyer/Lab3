<?php
declare(strict_types=1);

require_once __DIR__ . '/../../src/db.php';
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

$refreshToken = trim((string)($data['refresh_token'] ?? ''));
if ($refreshToken === '') {
    http_response_code(400);
    echo json_encode(['error' => 'refresh_token is required'], JSON_UNESCAPED_UNICODE);
    exit;
}

$secret = getenv('LAB3_JWT_SECRET');
if (!$secret && defined('JWT_SECRET')) $secret = (string)JWT_SECRET;
if (!$secret) $secret = 'dev_only_change_me_32+chars_secret_key__lab3';

$issuer = getenv('LAB3_JWT_ISSUER');
if (!$issuer && defined('JWT_ISSUER')) $issuer = (string)JWT_ISSUER;
if (!$issuer) $issuer = 'lab3.local';

$decoded = jwt_decode_verify_hs256($refreshToken, $secret);
if (!$decoded['valid']) {
    http_response_code(401);
    echo json_encode(['error' => $decoded['error']], JSON_UNESCAPED_UNICODE);
    exit;
}

$payload = (array)$decoded['payload'];

if (($payload['iss'] ?? '') !== $issuer) {
    http_response_code(401);
    echo json_encode(['error' => 'Invalid issuer'], JSON_UNESCAPED_UNICODE);
    exit;
}

if (($payload['type'] ?? '') !== 'refresh') {
    http_response_code(401);
    echo json_encode(['error' => 'Wrong token type'], JSON_UNESCAPED_UNICODE);
    exit;
}

$userId = (int)($payload['sub'] ?? 0);
if ($userId <= 0) {
    http_response_code(401);
    echo json_encode(['error' => 'Invalid sub'], JSON_UNESCAPED_UNICODE);
    exit;
}

$tokenHash = hash('sha256', $refreshToken);

$row = db_fetch_one(
    'SELECT id, user_id, expires_at, revoked_at FROM refresh_tokens WHERE token_hash = ? LIMIT 1',
    's',
    [$tokenHash]
);

if (!$row) {
    http_response_code(401);
    echo json_encode(['error' => 'Refresh token not found'], JSON_UNESCAPED_UNICODE);
    exit;
}

if ((int)$row['user_id'] !== $userId) {
    http_response_code(401);
    echo json_encode(['error' => 'Refresh token user mismatch'], JSON_UNESCAPED_UNICODE);
    exit;
}

if (!empty($row['revoked_at'])) {
    http_response_code(401);
    echo json_encode(['error' => 'Refresh token revoked'], JSON_UNESCAPED_UNICODE);
    exit;
}

$nowTs = time();
$expiresTs = strtotime((string)$row['expires_at']) ?: 0;
if ($expiresTs > 0 && $nowTs >= $expiresTs) {
    http_response_code(401);
    echo json_encode(['error' => 'Refresh token expired (db)'], JSON_UNESCAPED_UNICODE);
    exit;
}

$user = db_fetch_one(
    'SELECT id, username, role FROM users WHERE id = ? LIMIT 1',
    'i',
    [$userId]
);

if (!$user) {
    http_response_code(401);
    echo json_encode(['error' => 'User not found'], JSON_UNESCAPED_UNICODE);
    exit;
}

db_exec(
    'UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = ? AND revoked_at IS NULL',
    'i',
    [(int)$row['id']]
);

$accessTtl = 600;
$refreshTtl = 7 * 24 * 3600;

$now = time();

$accessPayload = [
    'iss' => $issuer,
    'sub' => (int)$user['id'],
    'username' => (string)$user['username'],
    'role' => (string)$user['role'],
    'type' => 'access',
    'iat' => $now,
    'exp' => $now + $accessTtl
];

$newRefreshPayload = [
    'iss' => $issuer,
    'sub' => (int)$user['id'],
    'type' => 'refresh',
    'iat' => $now,
    'exp' => $now + $refreshTtl
];

$newAccess = jwt_encode_hs256($accessPayload, $secret);
$newRefresh = jwt_encode_hs256($newRefreshPayload, $secret);

$newHash = hash('sha256', $newRefresh);
$newExpiresAt = date('Y-m-d H:i:s', $newRefreshPayload['exp']);

db_exec(
    'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)',
    'iss',
    [(int)$user['id'], $newHash, $newExpiresAt]
);

echo json_encode([
    'token_type' => 'Bearer',
    'expires_in' => $accessTtl,
    'access_token' => $newAccess,
    'refresh_token' => $newRefresh
], JSON_UNESCAPED_UNICODE);
