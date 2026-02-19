<?php
declare(strict_types=1);

error_reporting(E_ALL);
ini_set('display_errors', '1');
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

const APP_NAME = 'Lab3';
const BASE_PATH = '/lab3';
const LOG_FILE = __DIR__ . '/../logs/app.log';

const DB_HOST = '127.0.0.1';
const DB_PORT = 3306;
const DB_NAME = 'lab3db';
const DB_USER = 'root';
const DB_PASS = '';

const SESSION_IDLE_SECONDS = 600;

function app_log(string $message, array $context = []): void
{
    $line = json_encode([
        'ts' => date('c'),
        'message' => $message,
        'context' => $context,
    ], JSON_UNESCAPED_UNICODE);

    if ($line === false) {
        return;
    }

    $dir = dirname(LOG_FILE);
    if (!is_dir($dir)) {
        @mkdir($dir, 0777, true);
    }

    @file_put_contents(LOG_FILE, $line . PHP_EOL, FILE_APPEND);
}

function base_url(string $path = ''): string
{
    $path = '/' . ltrim($path, '/');
    return rtrim(BASE_PATH, '/') . $path;
}
