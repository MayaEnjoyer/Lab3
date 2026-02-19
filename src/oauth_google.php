<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/session_security.php';

function oauth_google_client_id(): string
{
    return (string)(getenv('GOOGLE_CLIENT_ID') ?: '');
}

function oauth_google_client_secret(): string
{
    return (string)(getenv('GOOGLE_CLIENT_SECRET') ?: '');
}

function oauth_google_redirect_uri(): string
{
    $host = (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    return $scheme . '://' . $host . base_url('public/oauth_callback.php');
}

function oauth_google_base64url(string $bin): string
{
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function oauth_google_pkce_verifier(): string
{
    return oauth_google_base64url(random_bytes(64));
}

function oauth_google_pkce_challenge(string $verifier): string
{
    return oauth_google_base64url(hash('sha256', $verifier, true));
}

function oauth_google_http_post_form(string $url, array $data): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query($data),
        CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
        CURLOPT_TIMEOUT => 20,
    ]);

    $body = curl_exec($ch);
    $err = curl_error($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    return [$code, (string)$body, (string)$err];
}

function oauth_google_http_get_json(string $url, array $headers = []): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_TIMEOUT => 20,
    ]);

    $body = curl_exec($ch);
    $err = curl_error($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    $json = json_decode((string)$body, true);
    if (!is_array($json)) $json = [];

    return [$code, $json, (string)$body, (string)$err];
}

function oauth_google_build_auth_url(): string
{
    session_bootstrap();

    $clientId = oauth_google_client_id();
    if ($clientId === '') {
        return '';
    }

    $state = oauth_google_base64url(random_bytes(24));
    $nonce = oauth_google_base64url(random_bytes(24));
    $verifier = oauth_google_pkce_verifier();
    $challenge = oauth_google_pkce_challenge($verifier);

    $_SESSION['oauth_google'] = [
        'state' => $state,
        'nonce' => $nonce,
        'verifier' => $verifier,
        'created_at' => time(),
    ];

    $params = [
        'client_id' => $clientId,
        'redirect_uri' => oauth_google_redirect_uri(),
        'response_type' => 'code',
        'scope' => 'openid email profile',
        'state' => $state,
        'nonce' => $nonce,
        'code_challenge' => $challenge,
        'code_challenge_method' => 'S256',
        'access_type' => 'offline',
        'prompt' => 'consent',
    ];

    return 'https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query($params);
}

function oauth_google_exchange_code(string $code): array
{
    $clientId = oauth_google_client_id();
    $clientSecret = oauth_google_client_secret();

    if ($clientId === '' || $clientSecret === '') {
        return ['ok' => false, 'error' => 'Missing GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET'];
    }

    session_bootstrap();
    $meta = $_SESSION['oauth_google'] ?? null;
    $verifier = is_array($meta) ? (string)($meta['verifier'] ?? '') : '';

    if ($verifier === '') {
        return ['ok' => false, 'error' => 'Missing PKCE verifier in session'];
    }

    $payload = [
        'code' => $code,
        'client_id' => $clientId,
        'client_secret' => $clientSecret,
        'redirect_uri' => oauth_google_redirect_uri(),
        'grant_type' => 'authorization_code',
        'code_verifier' => $verifier,
    ];

    [$http, $body, $err] = oauth_google_http_post_form('https://oauth2.googleapis.com/token', $payload);

    if ($err !== '') {
        return ['ok' => false, 'error' => 'cURL error: ' . $err];
    }

    $json = json_decode($body, true);
    if (!is_array($json)) {
        return ['ok' => false, 'error' => 'Invalid token JSON', 'http' => $http, 'raw' => $body];
    }

    if ($http < 200 || $http >= 300) {
        return ['ok' => false, 'error' => 'Token exchange failed', 'http' => $http, 'json' => $json];
    }

    return ['ok' => true, 'token' => $json];
}

function oauth_google_fetch_userinfo(string $accessToken): array
{
    [$http, $json, $raw, $err] = oauth_google_http_get_json(
        'https://openidconnect.googleapis.com/v1/userinfo',
        ['Authorization: Bearer ' . $accessToken]
    );

    if ($err !== '') {
        return ['ok' => false, 'error' => 'cURL error: ' . $err];
    }

    if ($http < 200 || $http >= 300) {
        return ['ok' => false, 'error' => 'userinfo failed', 'http' => $http, 'json' => $json, 'raw' => $raw];
    }

    return ['ok' => true, 'userinfo' => $json];
}
