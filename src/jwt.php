<?php
declare(strict_types=1);

function jwt_b64url_encode(string $data): string {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function jwt_b64url_decode(string $data): string {
    $remainder = strlen($data) % 4;
    if ($remainder) $data .= str_repeat('=', 4 - $remainder);
    $decoded = base64_decode(strtr($data, '-_', '+/'), true);
    return $decoded === false ? '' : $decoded;
}

function jwt_encode_hs256(array $payload, string $secret): string {
    $header = ['typ' => 'JWT', 'alg' => 'HS256'];
    $h = jwt_b64url_encode(json_encode($header, JSON_UNESCAPED_UNICODE));
    $p = jwt_b64url_encode(json_encode($payload, JSON_UNESCAPED_UNICODE));
    $sig = hash_hmac('sha256', $h . '.' . $p, $secret, true);
    $s = jwt_b64url_encode($sig);
    return $h . '.' . $p . '.' . $s;
}

function jwt_decode_verify_hs256(string $jwt, string $secret): array {
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) {
        return ['valid' => false, 'error' => 'Invalid token format'];
    }

    [$h, $p, $s] = $parts;

    $headerJson = jwt_b64url_decode($h);
    $payloadJson = jwt_b64url_decode($p);
    $sigBin = jwt_b64url_decode($s);

    if ($headerJson === '' || $payloadJson === '' || $sigBin === '') {
        return ['valid' => false, 'error' => 'Invalid base64url encoding'];
    }

    $header = json_decode($headerJson, true);
    $payload = json_decode($payloadJson, true);

    if (!is_array($header) || !is_array($payload)) {
        return ['valid' => false, 'error' => 'Invalid JSON'];
    }

    $alg = (string)($header['alg'] ?? '');
    if ($alg !== 'HS256') {
        return ['valid' => false, 'error' => 'Unsupported alg'];
    }

    $expected = hash_hmac('sha256', $h . '.' . $p, $secret, true);
    if (!hash_equals($expected, $sigBin)) {
        return ['valid' => false, 'error' => 'Invalid signature'];
    }

    $now = time();

    if (isset($payload['nbf']) && is_numeric($payload['nbf']) && $now < (int)$payload['nbf']) {
        return ['valid' => false, 'error' => 'Token not active yet'];
    }

    if (!isset($payload['exp']) || !is_numeric($payload['exp'])) {
        return ['valid' => false, 'error' => 'Missing exp claim'];
    }

    if ($now >= (int)$payload['exp']) {
        return ['valid' => false, 'error' => 'Token expired'];
    }

    return ['valid' => true, 'payload' => $payload];
}
