<?php
$base = __DIR__ . '/wins-11-build';
$uri = $_SERVER['REQUEST_URI'];
$path = parse_url($uri, PHP_URL_PATH);

$file = $base . $path;
$real = realpath($file);

function serveFile($path) {
    $mime = [
        'js' => 'application/javascript',
        'css' => 'text/css',
        'png' => 'image/png',
        'ico' => 'image/x-icon',
        'svg' => 'image/svg+xml',
        'json' => 'application/json',
        'txt' => 'text/plain',
        'html' => 'text/html',
    ];
    $ext = pathinfo($path, PATHINFO_EXTENSION);
    if (isset($mime[$ext])) {
        header('Content-Type: ' . $mime[$ext]);
    }
    readfile($path);
    return true;
}

if ($real && str_starts_with($real, $base) && is_file($real)) {
    return serveFile($real);
}

if ($path === '/start.png') {
    $f = $base . '/start.png';
    if (is_file($f)) return serveFile($f);
}

if ($path === '/manifest.json') {
    $f = $base . '/manifest.json';
    if (is_file($f)) return serveFile($f);
}

if ($path === '/favicon.ico') {
    $f = $base . '/favicon.ico';
    if (is_file($f)) return serveFile($f);
}

return false;
