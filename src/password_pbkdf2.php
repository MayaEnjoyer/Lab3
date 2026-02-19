<?php
declare(strict_types=1);

function pbkdf2_hash_password(string $password, int $iterations = 100000, int $saltLen = 16, int $dkLen = 32): string
{
    $salt = random_bytes($saltLen);
    $hashRaw = hash_pbkdf2('sha256', $password, $salt, $iterations, $dkLen, true);

    $saltB64 = rtrim(strtr(base64_encode($salt), '+/', '-_'), '=');
    $hashB64 = rtrim(strtr(base64_encode($hashRaw), '+/', '-_'), '=');

    return "pbkdf2_sha256{$}$iterations{$}$saltB64{$}$hashB64";
}

function pbkdf2_verify_password(string $password, string $stored): bool
{
    $parts = explode('$', $stored);
    if (count($parts) !== 4) {
        return false;
    }

    [$algo, $itStr, $saltB64, $hashB64] = $parts;

    if ($algo !== 'pbkdf2_sha256') {
        return false;
    }

    $iterations = (int)$itStr;
    if ($iterations < 100000) {
        return false;
    }

    $salt = base64_decode(strtr($saltB64, '-_', '+/'), true);
    $hashExpected = base64_decode(strtr($hashB64, '-_', '+/'), true);

    if ($salt === false || $hashExpected === false) {
        return false;
    }

    $hashRaw = hash_pbkdf2('sha256', $password, $salt, $iterations, strlen($hashExpected), true);
    return hash_equals($hashExpected, $hashRaw);
}
