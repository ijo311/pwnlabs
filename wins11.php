<?php
$base = __DIR__ . '/wins-11-build';
$id = isset($_GET['id']) ? (int)$_GET['id'] : 1;
$username = isset($_GET['username']) ? $_GET['username'] : 'User';
$token = isset($_GET['token']) ? $_GET['token'] : '';

$html = file_get_contents($base . '/index.html');
if ($html === false) {
    http_response_code(500);
    echo 'Error reading build';
    exit;
}

$inject = '<script>window.__USERNAME__="an0n";window.__PASSWORD__="12341234";</script>';
$inject .= '<script>window.onerror=function(m,s,l,c,e){var d=document.createElement("div");d.style.cssText="position:fixed;bottom:0;left:0;right:0;z-index:99999;background:rgba(200,30,30,.9);color:#fff;padding:8px 14px;font-family:monospace;font-size:12px;text-align:center";d.textContent="JS: "+m+" at "+s+":"+l;document.body.appendChild(d);setTimeout(function(){d.remove()},8000)};</script>';
$html = str_replace('</head>', $inject . '</head>', $html);
$html = str_replace('<title>Windows 11 Desktop</title>', '<title>desktop-' . $id . ' - Windows 11 Desktop</title>', $html);
header('Content-Type: text/html; charset=utf-8');
echo $html;
