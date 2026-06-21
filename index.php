<?php
ini_set('display_errors', 1);
error_reporting(E_ALL);

$file = __DIR__ . "/users.json";

if (!file_exists($file)) {
    file_put_contents($file, "{}");
}

$raw = file_get_contents($file);
$users = json_decode($raw, true);

if (!is_array($users)) {
    $users = [];
}

function saveUsers($file, $users) {
    file_put_contents($file, json_encode($users));
}

/* -------------------------
   TOTP FUNCTIONS
------------------------- */
function base32_encode($data) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $binary = '';
    foreach (str_split($data) as $char) {
        $binary .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
    }
    $binary = str_pad($binary, ceil(strlen($binary) / 5) * 5, '0', STR_PAD_RIGHT);
    $result = '';
    foreach (str_split($binary, 5) as $chunk) {
        $result .= $alphabet[bindec(str_pad($chunk, 5, '0', STR_PAD_RIGHT))];
    }
    return $result;
}

function base32_decode($data) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $data = strtoupper(str_replace('=', '', $data));
    $binary = '';
    foreach (str_split($data) as $char) {
        $pos = strpos($alphabet, $char);
        if ($pos === false) continue;
        $binary .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $result = '';
    foreach (str_split($binary, 8) as $chunk) {
        if (strlen($chunk) < 8) break;
        $result .= chr(bindec($chunk));
    }
    return $result;
}

function totp($secret, $period = 30) {
    $secretBin = base32_decode(str_replace('=', '', strtoupper($secret)));
    $counter = pack('N*', 0) . pack('N*', (int)(time() / $period));
    $hash = hash_hmac('sha1', $counter, $secretBin, true);
    $offset = ord(substr($hash, -1)) & 0xf;
    $code = (ord($hash[$offset]) & 0x7f) << 24
          | (ord($hash[$offset+1]) & 0xff) << 16
          | (ord($hash[$offset+2]) & 0xff) << 8
          | (ord($hash[$offset+3]) & 0xff);
    return str_pad($code % 1000000, 6, '0', STR_PAD_LEFT);
}

function verify_totp($secret, $code) {
    $secretBin = base32_decode(str_replace('=', '', strtoupper($secret)));
    for ($i = -1; $i <= 1; $i++) {
        $counter = pack('N*', 0) . pack('N*', (int)(time() / 30) + $i);
        $hash = hash_hmac('sha1', $counter, $secretBin, true);
        $offset = ord(substr($hash, -1)) & 0xf;
        $computed = (ord($hash[$offset]) & 0x7f) << 24
                  | (ord($hash[$offset+1]) & 0xff) << 16
                  | (ord($hash[$offset+2]) & 0xff) << 8
                  | (ord($hash[$offset+3]) & 0xff);
        if (str_pad($computed % 1000000, 6, '0', STR_PAD_LEFT) === $code) {
            return true;
        }
    }
    return false;
}

/* -------------------------
   PREMIUM ASSETS
------------------------- */
$P = '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>SECUREPLATFORM</title>';
$P .= '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">';
$P .= '<style>';
$P .= '*{margin:0;padding:0;box-sizing:border-box}';
$P .= 'body{font-family:"Inter",system-ui,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#080818;overflow:hidden;position:relative}';
$P .= 'body::before{content:"";position:fixed;top:-50%;left:-50%;width:200%;height:200%;background:radial-gradient(ellipse at 30% 20%,rgba(9,97,146,.08) 0%,transparent 50%),radial-gradient(ellipse at 70% 80%,rgba(36,170,226,.06) 0%,transparent 50%),radial-gradient(ellipse at 50% 50%,rgba(0,30,60,.4) 0%,transparent 70%);z-index:0}';
$P .= '.card{z-index:1;background:rgba(255,255,255,.04);backdrop-filter:blur(24px);-webkit-backdrop-filter:blur(24px);border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:36px 32px;width:380px;box-shadow:0 24px 80px rgba(0,0,0,.6),inset 0 1px 0 rgba(255,255,255,.06);transition:all .3s ease}';
$P .= '.card:hover{box-shadow:0 28px 90px rgba(0,0,0,.7),inset 0 1px 0 rgba(255,255,255,.08);border-color:rgba(36,170,226,.15)}';
$P .= '.card-wide{width:480px}.card-dash{width:100%;max-width:880px;padding:28px}';
$P .= '.logo{text-align:center;margin-bottom:24px}';
$P .= '.logo .icon{width:44px;height:44px;background:linear-gradient(135deg,#096192,#24aae2);border-radius:12px;display:inline-flex;align-items:center;justify-content:center;font-size:20px;color:#fff;font-weight:800;margin-bottom:8px;box-shadow:0 8px 32px rgba(9,97,146,.3)}';
$P .= '.logo h1{color:#fff;font-size:22px;font-weight:700;letter-spacing:-.5px}';
$P .= '.logo p{color:rgba(255,255,255,.4);font-size:13px;font-weight:400;margin-top:2px}';
$P .= 'h3{color:#fff;font-size:20px;font-weight:700;text-align:center;margin-bottom:6px;letter-spacing:-.3px}';
$P .= 'p{color:rgba(255,255,255,.45);font-size:13px;text-align:center;line-height:1.5}';
$P .= '.field{position:relative;margin-bottom:14px}';
$P .= '.field input{width:100%;padding:12px 14px 12px 40px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.08);border-radius:10px;color:#fff;font-size:14px;outline:none;transition:all .25s ease;font-family:inherit}';
$P .= '.field input:focus{border-color:rgba(36,170,226,.5);background:rgba(255,255,255,.08);box-shadow:0 0 0 3px rgba(36,170,226,.1)}';
$P .= '.field input::placeholder{color:rgba(255,255,255,.25)}';
$P .= '.field .ico{position:absolute;left:13px;top:50%;transform:translateY(-50%);color:rgba(255,255,255,.25);font-size:15px;pointer-events:none;transition:color .25s ease}';
$P .= '.field:focus-within .ico{color:#24aae2}';
$P .= '.btn{padding:12px;width:100%;background:linear-gradient(135deg,#096192,#24aae2);border:none;border-radius:10px;color:#fff;font-size:14px;font-weight:600;cursor:pointer;transition:all .3s ease;font-family:inherit;position:relative;overflow:hidden}';
$P .= '.btn:hover{transform:translateY(-2px);box-shadow:0 8px 32px rgba(9,97,146,.35)}';
$P .= '.btn:active{transform:translateY(0)}';
$P .= '.btn-sm{width:auto;padding:8px 18px;font-size:13px}';
$P .= '.btn-outline{background:transparent;border:1px solid rgba(255,255,255,.12);color:rgba(255,255,255,.7)}';
$P .= '.btn-outline:hover{background:rgba(255,255,255,.06);border-color:rgba(36,170,226,.3);box-shadow:none}';
$P .= '.hr{border:none;height:1px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.08),transparent);margin:16px 0}';
$P .= '.link{background:none;border:none;color:#24aae2;cursor:pointer;font-size:13px;font-family:inherit;transition:color .2s;display:block;width:100%;text-align:center;padding:4px 0}';
$P .= '.link:hover{color:#fff}';
$P .= 'label{color:rgba(255,255,255,.5);font-size:13px;display:flex;align-items:center;gap:8px;margin-bottom:14px;cursor:pointer}';
$P .= 'label input[type=checkbox]{width:16px;height:16px;accent-color:#24aae2;cursor:pointer}';
$P .= '.mono{font-family:"SF Mono","Fira Code","Courier New",monospace;background:rgba(9,97,146,.1);border:1px solid rgba(9,97,146,.2);color:#24aae2;padding:8px 12px;border-radius:8px;font-size:12px;word-break:break-all;display:inline-block;margin:6px 0 2px;letter-spacing:1px;user-select:all}';
$P .= '.token-box{background:rgba(9,97,146,.08);border:1px solid rgba(9,97,146,.15);border-radius:8px;padding:10px 14px;margin:10px 0;word-break:break-all;font-size:12px}';
$P .= '.token-box code{color:#24aae2;font-family:"SF Mono",monospace;font-size:13px;letter-spacing:1px}';
$P .= '.token-box .label{color:rgba(255,255,255,.3);font-size:11px;margin-bottom:4px}';
$P .= '.toast{position:fixed;top:20px;right:20px;z-index:999;padding:14px 22px;border-radius:10px;color:#fff;font-size:13px;font-weight:500;opacity:0;transform:translateX(40px);animation:slideIn .4s ease forwards;font-family:"Inter",sans-serif;border:none}';
$P .= '.toast-success{background:#096192}';
$P .= '.toast-info{background:#24aae2}';
$P .= '@keyframes slideIn{to{opacity:1;transform:translateX(0)}}';
$P .= '.hidden{display:none}';
$P .= '.mt-4{margin-top:4px}.mt-8{margin-top:8px}.mt-12{margin-top:12px}.mb-8{margin-bottom:8px}.mb-12{margin-bottom:12px}';
$P .= '.status-msg{color:#24aae2;font-size:12px;margin-top:10px;text-align:center}';
$P .= '.hint{color:rgba(255,255,255,.25);font-size:11px;margin-top:6px;text-align:center}';

/* DESKTOP CARDS */
$P .= '.glass-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:16px;margin:16px 0 10px}';
$P .= '.glass-card{position:relative;background:rgba(255,255,255,.04);backdrop-filter:blur(20px) saturate(180%);-webkit-backdrop-filter:blur(20px)saturate(180%);border:1px solid rgba(255,255,255,.08);border-radius:14px;padding:20px 14px;text-align:center;cursor:pointer;transition:all .35s cubic-bezier(.4,0,.2,1);overflow:hidden;z-index:1;text-decoration:none;display:block}';
$P .= '.glass-card:hover{transform:translateY(-6px) scale(1.02);border-color:rgba(36,170,226,.25);box-shadow:0 16px 48px rgba(0,0,0,.4),0 0 40px rgba(36,170,226,.06)}';
$P .= '.glass-card:active{transform:translateY(-2px) scale(.98)}';
$P .= '.glass-card .g-icon{width:42px;height:42px;border-radius:12px;display:inline-flex;align-items:center;justify-content:center;font-size:18px;font-weight:700;margin-bottom:8px;color:#fff;z-index:1}';
$P .= '.glass-card .g-name{color:rgba(255,255,255,.8);font-size:12px;font-weight:500;z-index:1}';
$P .= '.glass-card .g-os{font-size:9px;color:rgba(255,255,255,.3);margin-top:3px;z-index:1}';
$P .= '.glass-card .g-badge{position:absolute;top:8px;right:8px;font-size:8px;padding:2px 6px;border-radius:6px;background:rgba(36,170,226,.15);color:#24aae2;z-index:1}';

$P .= '</style></head><body>';

$E = '</body></html>';

/* -------------------------
   RENDER HELPERS
------------------------- */
function showTotpSetup($username, $token, $secret) {
    global $P, $E;
    echo $P;
    echo '<div class="card card-wide"><div class="logo"><div class="icon">S</div><h1>Two-Factor Setup</h1></div>';
    echo '<p style="margin-bottom:8px">Your TOTP secret key:</p>';
    echo '<div style="text-align:center;margin-bottom:10px"><span class="mono" style="font-size:15px;letter-spacing:2px">' . htmlspecialchars($secret) . '</span></div>';
    echo '<p style="color:rgba(255,255,255,.3);font-size:11px;margin-bottom:14px">Use this secret to configure your authenticator app. TOTP will be required on future logins.</p>';
    echo '<div class="token-box mb-12"><div class="label">Session token:</div><code>' . htmlspecialchars($token) . '</code></div>';
    echo '<form method="post">';
    echo '<input type="hidden" name="setup_complete" value="1">';
    echo '<input type="hidden" name="username" value="' . htmlspecialchars($username) . '">';
    echo '<input type="hidden" name="token" value="' . htmlspecialchars($token) . '">';
    echo '<button class="btn">Continue</button>';
    echo '</form></div>';
    echo $E;
    exit;
}

function showTotpChallenge($username, $token) {
    global $P, $E;
    echo $P;
    echo '<div class="card"><div class="logo"><div class="icon">S</div><h1>Two-Factor Auth</h1><p>Enter the 6-digit code from your authenticator app</p></div>';
    echo '<style>.digits{display:flex;gap:8px;justify-content:center;margin:16px 0}.digits input{width:44px;height:52px;text-align:center;font-size:22px;font-weight:700;background:rgba(255,255,255,.1);border:1px solid rgba(255,255,255,.15);border-radius:10px;color:#fff;outline:none;transition:all .2s;font-family:monospace;caret-color:#24aae2}.digits input:focus{border-color:#24aae2;background:rgba(36,170,226,.15);box-shadow:0 0 0 3px rgba(36,170,226,.15)}</style>';
    echo '<form method="post" id="totpForm">';
    echo '<input type="hidden" name="totp" value="1">';
    echo '<input type="hidden" name="username" value="' . htmlspecialchars($username) . '">';
    echo '<input type="hidden" name="token" value="' . htmlspecialchars($token) . '">';
    echo '<input type="hidden" name="totp_code" id="totp_code">';
    echo '<div class="digits">';
    for ($i = 0; $i < 6; $i++) {
        echo '<input type="text" maxlength="1" class="dbox" data-idx="' . $i . '" autocomplete="off" inputmode="numeric" pattern="[0-9]">';
    }
    echo '</div>';
    echo '<script>document.querySelectorAll(".dbox").forEach(function(b,i){b.addEventListener("input",function(){var v=this.value.replace(/[^0-9]/g,"");this.value=v;if(v&&i<5)document.querySelectorAll(".dbox")[i+1].focus();var c="";document.querySelectorAll(".dbox").forEach(function(x){c+=x.value});document.getElementById("totp_code").value=c});b.addEventListener("keydown",function(e){if(e.key==="Backspace"&&!this.value&&i>0)document.querySelectorAll(".dbox")[i-1].focus()})})</script>';
    echo '<button class="btn">Verify</button>';
    echo '</form></div>';
    echo $E;
    exit;
}

function showUploadPage($username, $token) {
    global $P, $E;
    echo $P;
    echo '<div class="card card-dash"><div class="logo"><div class="icon">S</div><h1>Dashboard</h1><p>Welcome back, <strong style="color:rgba(255,255,255,.7)">' . htmlspecialchars($username) . '</strong></p></div>';
    echo '<div class="token-box mb-12"><div class="label">Authentication token:</div><code>' . htmlspecialchars($token) . '</code></div>';
    echo '<form method="post" enctype="multipart/form-data">';
    echo '<input type="hidden" name="token" value="' . htmlspecialchars($token) . '">';
    echo '<input type="hidden" name="username" value="' . htmlspecialchars($username) . '">';
    echo '<div class="file-upload">';
    echo '<input type="file" name="file" id="fileInput" onchange="document.getElementById(\'fileLabel\').querySelector(\'span:last-child\').textContent=this.files[0]?this.files[0].name:\'Choose a file...\'">';
    echo '<div class="file-label" id="fileLabel"><span style="color:#24aae2;font-weight:600">+</span><span>Choose a file...</span></div>';
    echo '</div>';
    echo '<button name="upload" value="1" class="btn">Upload File</button>';
    echo '</form>';
    echo '<hr class="hr">';
    echo '<p style="text-align:left;color:rgba(255,255,255,.4);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1px;margin-bottom:10px">Virtual Desktops</p>';
    echo '<div class="glass-grid" id="desktopGrid">';
    echo '<a class="glass-card" href="wins11.php?id=1&username=' . htmlspecialchars($username) . '&token=' . htmlspecialchars($token) . '" target="_blank" data-id="1">';
    echo '<div class="g-icon" style="background:#096192">W11</div>';
    echo '<div class="g-name">desktop-1</div>';
    echo '<div class="g-os">Windows 11 Pro</div>';
    echo '<div class="g-badge">LIVE</div>';
    echo '<div class="g-del" data-id="1">x</div>';
    echo '</a>';
    echo '<div class="glass-card glass-spawn" id="spawnBtn"><div class="g-icon" style="background:rgba(255,255,255,.06);border:1px dashed rgba(255,255,255,.12);font-size:24px;color:rgba(255,255,255,.3)">+</div><div class="g-name" style="color:rgba(255,255,255,.3)">New Desktop</div></div>';
    echo '</div>';
    echo '<div id="loadingBar" style="position:fixed;bottom:16px;right:16px;z-index:999;background:rgba(9,97,146,.15);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border:1px solid rgba(36,170,226,.2);border-radius:10px;padding:10px 16px;display:none;align-items:center;gap:10px;min-width:200px">';
    echo '<div style="width:16px;height:16px;border:2px solid #24aae2;border-top-color:transparent;border-radius:50%;animation:spin .6s linear infinite;flex-shrink:0"></div>';
    echo '<div style="flex:1"><div style="color:rgba(255,255,255,.7);font-size:12px;font-weight:500">Activating virtual desktop</div>';
    echo '<div style="margin-top:4px;height:3px;background:rgba(255,255,255,.08);border-radius:2px;overflow:hidden"><div style="height:100%;width:0%;background:linear-gradient(90deg,#096192,#24aae2);border-radius:2px;animation:loadBar 5s linear forwards"></div></div></div>';
    echo '</div>';
    echo '<div id="ctxMenu" style="display:none;position:fixed;z-index:1000;background:rgba(20,20,28,.95);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,.08);border-radius:10px;padding:4px;min-width:150px;box-shadow:0 8px 32px rgba(0,0,0,.4)"><div class="ctx-item" id="ctxCli"><span style="color:#24aae2">></span> Open via CLI</div></div>';
    echo '<style>';
    echo '@keyframes spin{to{transform:rotate(360deg)}}@keyframes loadBar{to{width:100%}}';
    echo '.glass-spawn{cursor:pointer}.glass-spawn:hover{border-color:rgba(36,170,226,.3)!important}';
    echo '.glass-card{position:relative}';
    echo '.g-del{position:absolute;top:-6px;right:-6px;width:20px;height:20px;border-radius:50%;background:rgba(255,60,60,.85);color:#fff;font-size:11px;font-weight:700;display:none;align-items:center;justify-content:center;cursor:pointer;z-index:5;line-height:1;border:2px solid rgba(20,20,28,.8);transition:all .15s}';
    echo '.g-del:hover{transform:scale(1.2);background:#ff3333}';
    echo '.glass-card:hover .g-del{display:flex}';
    echo '.ctx-item{padding:8px 14px;border-radius:6px;cursor:pointer;color:rgba(255,255,255,.7);font-size:12px;transition:all .12s;display:flex;align-items:center;gap:8px}';
    echo '.ctx-item:hover{background:rgba(255,255,255,.06);color:#fff}';
    echo '</style>';
    echo '<script>';
    echo 'var dg=document.getElementById("desktopGrid"),sb=document.getElementById("spawnBtn"),lb=document.getElementById("loadingBar"),ctx=document.getElementById("ctxMenu"),dc=1,ctxId=null;';
    echo 'var u=' . json_encode($username) . ',t=' . json_encode($token) . ';';
    echo 'sb.addEventListener("click",function(){lb.style.display="flex";setTimeout(function(){lb.style.display="none";dc++;var c=["#096192","#1a7ab5","#24aae2","#096192"][(dc-1)%4];var a=document.createElement("a");a.className="glass-card";a.href="wins11.php?id="+dc+"&username="+encodeURIComponent(u)+"&token="+encodeURIComponent(t);a.target="_blank";a.dataset.id=dc;a.innerHTML=\'<div class="g-icon" style="background:\'+c+\'">W11</div><div class="g-name">desktop-\'+dc+\'</div><div class="g-os">Windows 11 Pro</div><div class="g-badge">LIVE</div><div class="g-del" data-id="\'+dc+\'">x</div>\';a.addEventListener("contextmenu",function(e){e.preventDefault();ctxId=this.dataset.id;ctx.style.left=Math.min(e.clientX,window.innerWidth-160)+"px";ctx.style.top=Math.min(e.clientY,window.innerHeight-100)+"px";ctx.style.display="block"});dg.insertBefore(a,sb)},5000)});';
    echo 'document.addEventListener("click",function(e){if(ctx.style.display==="block"&&!ctx.contains(e.target))ctx.style.display="none"});';
    echo 'document.getElementById("ctxCli").addEventListener("click",function(){if(ctxId){var c="curl http://127.0.0.1:8000/wins11.php?id="+ctxId;alert("Open desktop-"+ctxId+" via CLI:\n\n"+c+"\n\nOr open in browser:\nxdg-open "+c);ctx.style.display="none"}});';
    echo 'dg.addEventListener("click",function(e){var d=e.target.closest(".g-del");if(d){e.preventDefault();e.stopPropagation();var id=d.dataset.id;var card=d.closest(".glass-card");if(card){if(confirm("Delete desktop-"+id+"?")){card.remove();if(dg.querySelectorAll(".glass-card:not(.glass-spawn)").length===0){dc=0;sb.click()}}}}});';
    echo 'dg.querySelectorAll(".glass-card:not(.glass-spawn)").forEach(function(c){c.addEventListener("contextmenu",function(e){e.preventDefault();ctxId=this.dataset.id;ctx.style.left=Math.min(e.clientX,window.innerWidth-160)+"px";ctx.style.top=Math.min(e.clientY,window.innerHeight-100)+"px";ctx.style.display="block"})});';
    echo '</script>';
    echo '</div>';
    echo $E;
    exit;
}

function showDesktop($username, $id) {
    $isNucleus = ((int)$id % 2 === 0);
    $osName = $isNucleus ? "Nucleus OS" : "Windows 10 Pro";
    $desktopName = "desktop-" . $id;

    if ($isNucleus) {
        $bg = "linear-gradient(135deg,#0a1a1a,#1a2e2e 30%,#0d4f3c 70%,#0a6b50)";
        $taskbarBg = "rgba(0,0,0,.75)";
        $taskbarHover = "rgba(255,255,255,.06)";
        $winTitleBg = "linear-gradient(90deg,#0d4f3c,#00c9a7)";
        $winBorder = "rgba(0,201,167,.15)";
        $winTitleColor = "#fff";
        $accent = "#00c9a7";
        $startIcon = "N";
        $dockBottom = true;
    } else {
        $bg = "linear-gradient(135deg,#0e1a3b,#1a2a5e 30%,#0078d7 70%,#005a9e)";
        $taskbarBg = "rgba(0,0,0,.85)";
        $taskbarHover = "rgba(255,255,255,.08)";
        $winTitleBg = "linear-gradient(90deg,#1e3a5f,#2b5a8a)";
        $winBorder = "rgba(255,255,255,.08)";
        $winTitleColor = "#fff";
        $accent = "#0078d7";
        $startIcon = "W";
        $dockBottom = true;
    }

    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>' . $desktopName . ' - ' . $osName . '</title>';
    echo '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=Ubuntu+Mono&display=swap" rel="stylesheet">';
    echo '<style>';
    echo '*{margin:0;padding:0;box-sizing:border-box;cursor:default}';
    echo 'body{font-family:"Inter",sans-serif;width:100vw;height:100vh;overflow:hidden;background:' . $bg . ';position:relative;user-select:none}';
    echo '#desktop{width:100%;height:100%;position:relative;background:' . $bg . ';background-size:cover}';
    echo '#desktop::before{content:"";position:absolute;width:100%;height:100%;background:radial-gradient(circle at 20% 30%,rgba(255,255,255,.03) 0%,transparent 40%),radial-gradient(circle at 80% 70%,rgba(255,255,255,.02) 0%,transparent 40%);pointer-events:none}';
    echo '.d-icon{position:absolute;display:flex;flex-direction:column;align-items:center;width:72px;padding:8px 4px;border-radius:8px;color:rgba(255,255,255,.85);font-size:11px;text-align:center;cursor:pointer;transition:all .15s;z-index:2}';
    echo '.d-icon:hover{background:rgba(255,255,255,.1)}';
    echo '.d-icon .i-box{width:44px;height:44px;border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:700;margin-bottom:4px;box-shadow:0 4px 12px rgba(0,0,0,.2)}';
    echo '.d-icon .i-label{text-shadow:0 1px 4px rgba(0,0,0,.6);line-height:1.2;white-space:nowrap}';
    echo '.window{position:absolute;min-width:360px;min-height:200px;background:rgba(30,30,40,.92);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border:1px solid ' . $winBorder . ';border-radius:10px;box-shadow:0 16px 64px rgba(0,0,0,.5);display:none;z-index:10;overflow:hidden;animation:winOpen .2s ease}';
    echo '@keyframes winOpen{0%{transform:scale(.92);opacity:0}100%{transform:scale(1);opacity:1}}';
    echo '.window.active{display:flex;flex-direction:column}';
    echo '.win-title{display:flex;align-items:center;padding:10px 14px;background:' . $winTitleBg . ';color:' . $winTitleColor . ';font-size:13px;font-weight:500;cursor:move;flex-shrink:0}';
    echo '.win-title .w-name{flex:1}.win-title .w-btn{width:30px;height:26px;display:flex;align-items:center;justify-content:center;border-radius:6px;cursor:pointer;font-size:12px;color:rgba(255,255,255,.6);transition:all .15s;margin-left:4px;border:none;background:transparent;font-family:inherit}';
    echo '.win-title .w-btn:hover{background:rgba(255,255,255,.1);color:#fff}';
    echo '.win-title .w-close:hover{background:#c44;color:#fff}';
    echo '.win-body{flex:1;padding:16px;overflow:auto;color:rgba(255,255,255,.8);font-size:13px;display:flex;flex-direction:column}';
    echo '#taskbar{position:absolute;bottom:0;left:0;width:100%;height:48px;background:' . $taskbarBg . ';backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border-top:1px solid rgba(255,255,255,.06);display:flex;align-items:center;padding:0 12px;z-index:100}';
    echo '#startBtn{width:40px;height:40px;border-radius:8px;background:linear-gradient(135deg,' . ($isNucleus ? "#00c9a7,#0d4f3c" : "#0078d7,#005a9e") . ');display:flex;align-items:center;justify-content:center;color:#fff;font-weight:800;font-size:14px;cursor:pointer;margin-right:8px;border:none;font-family:inherit}';
    echo '#startBtn:hover{filter:brightness(1.15)}';
    echo '.tb-item{width:40px;height:40px;border-radius:8px;display:flex;align-items:center;justify-content:center;color:rgba(255,255,255,.6);font-size:13px;cursor:pointer;transition:all .15s;margin:0 2px;border:none;background:transparent;font-family:inherit;font-weight:600}';
    echo '.tb-item:hover{background:' . $taskbarHover . ';color:#fff}';
    echo '.tb-sep{width:1px;height:28px;background:rgba(255,255,255,.08);margin:0 6px}';
    echo '#tbClock{margin-left:auto;color:rgba(255,255,255,.6);font-size:12px;padding:0 8px}';
    echo '#startMenu{position:absolute;bottom:52px;left:8px;width:320px;background:rgba(20,20,30,.95);backdrop-filter:blur(20px);border:1px solid rgba(255,255,255,.08);border-radius:12px;padding:12px;display:none;z-index:101;box-shadow:0 16px 48px rgba(0,0,0,.5)}';
    echo '#startMenu.open{display:block}';
    echo '.sm-item{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:8px;cursor:pointer;color:rgba(255,255,255,.7);font-size:13px;transition:all .15s}';
    echo '.sm-item:hover{background:rgba(255,255,255,.08);color:#fff}';
    echo '.sm-item .sm-icon{width:28px;height:28px;border-radius:6px;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:11px}';
    echo '.sm-item .sm-name{flex:1}.sm-item .sm-desc{color:rgba(255,255,255,.3);font-size:11px}';
    echo '.win-body::-webkit-scrollbar{width:6px}';
    echo '.win-body::-webkit-scrollbar-track{background:transparent}';
    echo '.win-body::-webkit-scrollbar-thumb{background:rgba(255,255,255,.1);border-radius:3px}';

    /* CALCULATOR */
    echo '.calc-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;padding:8px;max-width:260px;margin:0 auto}';
    echo '.calc-grid button{padding:14px 0;border:none;border-radius:8px;font-size:16px;font-weight:600;cursor:pointer;transition:all .1s;background:rgba(255,255,255,.05);color:rgba(255,255,255,.85);font-family:inherit}';
    echo '.calc-grid button:hover{background:rgba(255,255,255,.1)}';
    echo '.calc-grid button:active{transform:scale(.95)}';
    echo '.calc-grid .op{background:' . ($isNucleus ? "rgba(0,201,167,.15);color:#00c9a7" : "rgba(0,180,255,.12);color:#00b4ff") . '}';
    echo '.calc-grid .op:hover{background:rgba(0,201,167,.25)}';
    echo '.calc-grid .eq{background:linear-gradient(135deg,' . ($isNucleus ? "#00c9a7,#0d4f3c" : "#00b4ff,#7a3cff") . ');color:#fff}';
    echo '.calc-display{background:rgba(0,0,0,.2);border-radius:8px;padding:12px 16px;text-align:right;font-size:20px;font-weight:700;color:#fff;margin-bottom:4px;font-family:monospace;min-height:52px;display:flex;align-items:center;justify-content:flex-end;overflow:hidden}';

    /* TERMINAL */
    echo '.terminal{background:rgba(0,0,0,.45);border-radius:8px;padding:12px;flex:1;font-family:"Ubuntu Mono","Fira Code",monospace;font-size:13px;color:#4ade80;overflow-y:auto;white-space:pre-wrap;line-height:1.5;min-height:200px}';
    echo '.terminal .prompt{color:#00b4ff}.terminal .out{color:rgba(255,255,255,.7)}';
    echo '.terminal .err{color:#f87171}.terminal .info{color:#60a5fa}';
    echo '.term-input{display:flex;align-items:center;background:rgba(0,0,0,.2);border-radius:6px;padding:6px 10px;margin-top:6px}';
    echo '.term-input .prompt-sym{color:#00b4ff;margin-right:6px;font-size:13px;white-space:nowrap}';
    echo '.term-input input{flex:1;background:transparent;border:none;color:#4ade80;font-family:"Ubuntu Mono",monospace;font-size:13px;outline:none;caret-color:#4ade80}';

    /* TEXT EDITOR / NOTEPAD */
    echo '.editor textarea{width:100%;flex:1;background:rgba(0,0,0,.2);border:1px solid rgba(255,255,255,.06);border-radius:8px;padding:14px;color:#fff;font-family:"Ubuntu Mono",monospace;font-size:13px;outline:none;resize:none;line-height:1.6}';
    echo '.editor textarea:focus{border-color:' . $accent . '40}';
    echo '.editor-toolbar{display:flex;gap:6px;margin-bottom:8px;flex-wrap:wrap}';
    echo '.editor-toolbar button{padding:6px 12px;border:1px solid rgba(255,255,255,.08);border-radius:6px;background:rgba(255,255,255,.04);color:rgba(255,255,255,.7);cursor:pointer;font-size:12px;font-family:inherit;transition:all .15s}';
    echo '.editor-toolbar button:hover{background:rgba(255,255,255,.08);color:#fff}';
    echo '.editor-toolbar button.active{background:' . $accent . '20;color:' . $accent . ';border-color:' . $accent . '40}';

    /* FILE MANAGER */
    echo '.fm-side{width:160px;flex-shrink:0;background:rgba(0,0,0,.15);border-radius:8px;padding:8px;margin-right:10px;font-size:12px}';
    echo '.fm-side div{padding:6px 10px;border-radius:6px;cursor:pointer;color:rgba(255,255,255,.6);transition:all .15s}';
    echo '.fm-side div:hover{background:rgba(255,255,255,.06);color:#fff}';
    echo '.fm-side div.active{background:' . $accent . '15;color:' . $accent . '}';
    echo '.fm-content{flex:1;font-size:12px}';
    echo '.fm-content table{width:100%;border-collapse:collapse}';
    echo '.fm-content td{padding:6px 10px;border-bottom:1px solid rgba(255,255,255,.04);color:rgba(255,255,255,.6)}';
    echo '.fm-content td:first-child{color:rgba(255,255,255,.8)}';
    echo '.fm-content tr:hover td{background:rgba(255,255,255,.03)}';
    echo '.fm-bar{display:flex;align-items:center;gap:8px;margin-bottom:10px;padding:6px 10px;background:rgba(0,0,0,.15);border-radius:6px;font-size:12px;color:rgba(255,255,255,.4)}';

    /* SPREADSHEET */
    echo '.sheet-grid{display:grid;gap:2px;flex:1;overflow:auto;font-size:12px}';
    echo '.sheet-grid .sr{display:contents}';
    echo '.sheet-grid .sc{background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.04);padding:4px 6px;min-width:70px;outline:none;color:#fff;font-family:monospace;font-size:12px}';
    echo '.sheet-grid .sc:focus{background:rgba(0,201,167,.08);border-color:' . $accent . '60}';
    echo '.sheet-grid .sh{background:rgba(255,255,255,.06);color:rgba(255,255,255,.5);font-weight:600;font-size:10px;text-align:center;padding:4px;position:sticky;top:0;z-index:1}';
    echo '.sheet-toolbar{display:flex;gap:8px;margin-bottom:8px;align-items:center}';
    echo '.sheet-toolbar button{padding:6px 12px;border:1px solid rgba(255,255,255,.08);border-radius:6px;background:rgba(255,255,255,.04);color:rgba(255,255,255,.7);cursor:pointer;font-size:11px;font-family:inherit;transition:all .15s}';
    echo '.sheet-toolbar button:hover{background:rgba(255,255,255,.08);color:#fff}';
    echo '.sheet-toolbar span{color:rgba(255,255,255,.3);font-size:11px}';

    /* SETTINGS */
    echo '.settings-form{display:flex;flex-direction:column;gap:12px;max-width:380px}';
    echo '.settings-form label{color:rgba(255,255,255,.5);font-size:12px;margin-bottom:2px}';
    echo '.settings-form input{padding:10px 14px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.08);border-radius:8px;color:#fff;font-size:13px;outline:none;transition:all .2s;font-family:inherit}';
    echo '.settings-form input:focus{border-color:' . $accent . '60;background:rgba(255,255,255,.08)}';
    echo '.settings-form .sbtn{padding:10px;background:linear-gradient(135deg,' . ($isNucleus ? "#00c9a7,#0d4f3c" : "#0078d7,#005a9e") . ');border:none;border-radius:8px;color:#fff;font-weight:600;cursor:pointer;font-size:13px;transition:all .2s;font-family:inherit}';
    echo '.settings-form .sbtn:hover{filter:brightness(1.1)}';
    echo '.settings-form .msg{font-size:12px;padding:6px 10px;border-radius:6px;text-align:center}';
    echo '.settings-form .msg.ok{background:rgba(0,200,100,.12);color:#4ade80}';
    echo '.settings-form .msg.err{background:rgba(255,60,60,.12);color:#f87171}';

    echo '</style></head><body>';
    echo '<div id="desktop">';

    /* Desktop icons */
    $icons = $isNucleus ? [
        ["l"=>"Home","c"=>"linear-gradient(135deg,#00c9a7,#0d4f3c)","i"=>"~"],
        ["l"=>"Terminal","c"=>"linear-gradient(135deg,#0a1a1a,#1a2e2e)","i"=>">_"],
        ["l"=>"Docs","c"=>"linear-gradient(135deg,#0d4f3c,#00c9a7)","i"=>"D"],
        ["l"=>"Files","c"=>"linear-gradient(135deg,#0a6b50,#0d4f3c)","i"=>"F"]
    ] : [
        ["l"=>"This PC","c"=>"linear-gradient(135deg,#0078d7,#005a9e)","i"=>"PC"],
        ["l"=>"CMD","c"=>"linear-gradient(135deg,#1a1a1a,#333)","i"=>">_"],
        ["l"=>"Excel","c"=>"linear-gradient(135deg,#107c41,#0d6b37)","i"=>"X"],
        ["l"=>"Notepad","c"=>"linear-gradient(135deg,#2b5a8a,#1e3a5f)","i"=>"N"]
    ];
    $positions = [[20,20],[20,110],[110,20],[110,110]];
    foreach ($icons as $i=>$ic) {
        echo '<div class="d-icon" style="top:' . $positions[$i][0] . 'px;left:' . $positions[$i][1] . 'px" ondblclick="openApp(' . $i . ')"><div class="i-box" style="background:' . $ic["c"] . '">' . $ic["i"] . '</div><div class="i-label">' . $ic["l"] . '</div></div>';
    }

    /* Apps data */
    $apps = $isNucleus ? [
        ["id"=>0,"name"=>"Word Processor","icon"=>"W","bg"=>"linear-gradient(135deg,#0d4f3c,#00c9a7)","desc"=>"Create and edit documents"],
        ["id"=>1,"name"=>"Terminal","icon"=>">_","bg"=>"linear-gradient(135deg,#0a1a1a,#1a2e2e)","desc"=>"Command line interface"],
        ["id"=>2,"name"=>"Calculator","icon"=>"C","bg"=>"linear-gradient(135deg,#00c9a7,#0d4f3c)","desc"=>"Perform calculations"],
        ["id"=>3,"name"=>"Files","icon"=>"F","bg"=>"linear-gradient(135deg,#0a6b50,#0d4f3c)","desc"=>"Browse file system"],
        ["id"=>4,"name"=>"Spreadsheet","icon"=>"S","bg"=>"linear-gradient(135deg,#0d4f3c,#00c9a7)","desc"=>"Data sheets and formulas"],
        ["id"=>5,"name"=>"Settings","icon"=>"G","bg"=>"linear-gradient(135deg,#1a2e2e,#0a1a1a)","desc"=>"System preferences"],
        ["id"=>6,"name"=>"About","icon"=>"i","bg"=>"linear-gradient(135deg,#0d4f3c,#0a6b50)","desc"=>"System information"]
    ] : [
        ["id"=>0,"name"=>"Notepad","icon"=>"N","bg"=>"linear-gradient(135deg,#2b5a8a,#1e3a5f)","desc"=>"Text editor"],
        ["id"=>1,"name"=>"Command Prompt","icon"=>">_","bg"=>"linear-gradient(135deg,#1a1a1a,#333)","desc"=>"Command line"],
        ["id"=>2,"name"=>"Calculator","icon"=>"C","bg"=>"linear-gradient(135deg,#0078d7,#005a9e)","desc"=>"Scientific calculator"],
        ["id"=>3,"name"=>"File Explorer","icon"=>"F","bg"=>"linear-gradient(135deg,#2b5a8a,#1e3a5f)","desc"=>"Browse files"],
        ["id"=>4,"name"=>"Excel Viewer","icon"=>"X","bg"=>"linear-gradient(135deg,#107c41,#0d6b37)","desc"=>"Spreadsheet viewer"],
        ["id"=>5,"name"=>"Settings","icon"=>"G","bg"=>"linear-gradient(135deg,#1a1a1a,#333)","desc"=>"System preferences"],
        ["id"=>6,"name"=>"About","icon"=>"i","bg"=>"linear-gradient(135deg,#4a4a4a,#666)","desc"=>"System information"]
    ];
    $appWindows = ["wordWin","termWin","calcWin","fmWin","sheetWin","settingsWin","aboutWin"];
    $winTitles = [$apps[0]["name"],$apps[1]["name"],$apps[2]["name"],$apps[3]["name"],$apps[4]["name"],$apps[5]["name"],$apps[6]["name"]];

    /* WORD PROCESSOR / NOTEPAD */
    echo '<div class="window" id="' . $appWindows[0] . '" style="width:560px;height:400px;top:50px;left:60px">';
    echo '<div class="win-title" data-win="' . $appWindows[0] . '"><span class="w-name">' . $winTitles[0] . '</span><button class="w-btn" onclick="saveDoc()" title="Save">S</button><button class="w-btn" onclick="toggleWin(\'' . $appWindows[0] . '\')">_</button><button class="w-btn w-close" onclick="closeWin(\'' . $appWindows[0] . '\')">X</button></div>';
    echo '<div class="win-body" style="padding:10px">';
    echo '<div class="editor-toolbar"><button onclick="docCmd(\'bold\')" id="dB"><b>B</b></button><button onclick="docCmd(\'italic\')" id="dI"><i>I</i></button><button onclick="docCmd(\'underline\')" id="dU"><u>U</u></button><span style="color:rgba(255,255,255,.1)">|</span><button onclick="docCmd(\'clear\')">Clear</button></div>';
    echo '<div id="docBody" contenteditable="true" style="flex:1;background:rgba(0,0,0,.2);border:1px solid rgba(255,255,255,.06);border-radius:8px;padding:14px;color:#fff;font-size:14px;outline:none;overflow:auto;line-height:1.7">Welcome to ' . $winTitles[0] . '</div></div></div>';

    /* TERMINAL / CMD */
    echo '<div class="window" id="' . $appWindows[1] . '" style="width:560px;height:340px;top:80px;left:100px">';
    echo '<div class="win-title" data-win="' . $appWindows[1] . '"><span class="w-name">' . $winTitles[1] . '</span><button class="w-btn" onclick="toggleWin(\'' . $appWindows[1] . '\')">_</button><button class="w-btn w-close" onclick="closeWin(\'' . $appWindows[1] . '\')">X</button></div>';
    echo '<div class="win-body" style="padding:8px"><div class="terminal" id="termOut"><span class="info">Welcome to ' . $osName . ' Terminal</span>&#10;<span class="out">Type <span style="color:#fff">help</span> for available commands.</span></div>';
    echo '<div class="term-input"><span class="prompt-sym">$</span><input type="text" id="termInp" placeholder="type command..." onkeydown="if(event.key==\'Enter\'){event.preventDefault();termCmd()}"></div></div></div>';

    /* CALCULATOR */
    echo '<div class="window" id="' . $appWindows[2] . '" style="width:280px;height:360px;top:100px;left:140px">';
    echo '<div class="win-title" data-win="' . $appWindows[2] . '"><span class="w-name">' . $winTitles[2] . '</span><button class="w-btn" onclick="toggleWin(\'' . $appWindows[2] . '\')">_</button><button class="w-btn w-close" onclick="closeWin(\'' . $appWindows[2] . '\')">X</button></div>';
    echo '<div class="win-body" style="padding:8px"><div class="calc-display" id="calcDisplay">0</div>';
    echo '<div class="calc-grid">';
    $btns = [["7","7"],["8","8"],["9","9"],["/","op"],["4","4"],["5","5"],["6","6"],["*","op"],["1","1"],["2","2"],["3","3"],["-","op"],["0","0"],[".","."],["C","clear"],["+","op"]];
    foreach ($btns as $b) {
        $cls = $b[1] === "op" ? "op" : ($b[1] === "clear" ? "op" : "");
        echo '<button class="' . $cls . '" onclick="calc(\'' . $b[0] . '\')">' . $b[0] . '</button>';
    }
    echo '<button class="eq" onclick="calc(\'=\')" style="grid-column:span 2">=</button>';
    echo '</div></div></div>';

    /* FILE MANAGER */
    echo '<div class="window" id="' . $appWindows[3] . '" style="width:560px;height:340px;top:120px;left:180px">';
    echo '<div class="win-title" data-win="' . $appWindows[3] . '"><span class="w-name">' . $winTitles[3] . '</span><button class="w-btn" onclick="toggleWin(\'' . $appWindows[3] . '\')">_</button><button class="w-btn w-close" onclick="closeWin(\'' . $appWindows[3] . '\')">X</button></div>';
    echo '<div class="win-body" style="flex-direction:row;padding:10px"><div class="fm-side"><div class="active" onclick="fmBrowse(\'home\')">Home</div><div onclick="fmBrowse(\'docs\')">Documents</div><div onclick="fmBrowse(\'down\')">Downloads</div><div onclick="fmBrowse(\'etc\')">/etc</div><div onclick="fmBrowse(\'var\')">/var</div><div onclick="fmBrowse(\'tmp\')">/tmp</div></div>';
    echo '<div style="flex:1"><div class="fm-bar"><span>File Browser</span><span style="margin-left:auto" id="fmPath">~/home</span></div><div class="fm-content"><table><tbody id="fmBody"></tbody></table></div></div></div></div>';

    /* SPREADSHEET / EXCEL */
    echo '<div class="window" id="' . $appWindows[4] . '" style="width:620px;height:380px;top:140px;left:200px">';
    echo '<div class="win-title" data-win="' . $appWindows[4] . '"><span class="w-name">' . $winTitles[4] . '</span><button class="w-btn" onclick="sheetSave()" title="Save">S</button><button class="w-btn" onclick="toggleWin(\'' . $appWindows[4] . '\')">_</button><button class="w-btn w-close" onclick="closeWin(\'' . $appWindows[4] . '\')">X</button></div>';
    echo '<div class="win-body" style="padding:8px;overflow:hidden">';
    echo '<div class="sheet-toolbar"><button onclick="sheetAddRow()">+ Row</button><button onclick="sheetAddCol()">+ Col</button><span>Cell: <input type="text" id="sheetCellRef" style="width:50px;background:transparent;border:none;color:rgba(255,255,255,.5);font-size:11px;font-family:monospace" readonly value="A1"></span><span>Formula: <input type="text" id="sheetFormula" style="width:100px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.08);border-radius:4px;padding:2px 6px;color:#fff;font-size:11px;font-family:monospace" placeholder="=SUM(A1:A5)"></span></div>';
    echo '<div style="flex:1;overflow:auto" id="sheetContainer"></div></div></div>';

    /* SETTINGS */
    echo '<div class="window" id="' . $appWindows[5] . '" style="width:420px;height:340px;top:160px;left:240px">';
    echo '<div class="win-title" data-win="' . $appWindows[5] . '"><span class="w-name">' . $winTitles[5] . '</span><button class="w-btn" onclick="toggleWin(\'' . $appWindows[5] . '\')">_</button><button class="w-btn w-close" onclick="closeWin(\'' . $appWindows[5] . '\')">X</button></div>';
    echo '<div class="win-body" style="padding:14px">';
    echo '<div style="font-size:14px;font-weight:600;color:#fff;margin-bottom:12px">Account Settings</div>';
    echo '<div class="settings-form">';
    echo '<label>Username</label><div style="padding:10px 14px;background:rgba(255,255,255,.06);border-radius:8px;color:rgba(255,255,255,.7);font-size:13px">' . htmlspecialchars($username) . '</div>';
    echo '<label>New Password</label><input type="password" id="newPass" placeholder="Enter new password">';
    echo '<label>Confirm Password</label><input type="password" id="newPass2" placeholder="Confirm new password">';
    echo '<button class="sbtn" onclick="changePassword()">Change Password</button>';
    echo '<div id="passMsg" class="msg" style="display:none"></div>';
    echo '</div></div></div>';

    /* ABOUT */
    echo '<div class="window" id="' . $appWindows[6] . '" style="width:380px;height:280px;top:180px;left:280px">';
    echo '<div class="win-title" data-win="' . $appWindows[6] . '"><span class="w-name">' . $winTitles[6] . '</span><button class="w-btn" onclick="toggleWin(\'' . $appWindows[6] . '\')">_</button><button class="w-btn w-close" onclick="closeWin(\'' . $appWindows[6] . '\')">X</button></div>';
    echo '<div class="win-body" style="gap:8px;font-size:13px">';
    echo '<div style="text-align:center;margin-bottom:8px"><div style="width:56px;height:56px;background:linear-gradient(135deg,' . ($isNucleus ? "#00c9a7,#0d4f3c" : "#0078d7,#005a9e") . ');border-radius:14px;display:inline-flex;align-items:center;justify-content:center;font-size:24px;font-weight:800;color:#fff;box-shadow:0 8px 24px rgba(0,0,0,.3)">' . ($isNucleus ? "N" : "W") . '</div></div>';
    echo '<div style="display:grid;grid-template-columns:100px 1fr;gap:4px 12px;font-size:12px">';
    echo '<span style="color:rgba(255,255,255,.4)">OS:</span><span>' . $osName . '</span>';
    echo '<span style="color:rgba(255,255,255,.4)">Hostname:</span><span>' . $desktopName . '</span>';
    echo '<span style="color:rgba(255,255,255,.4)">Kernel:</span><span>' . ($isNucleus ? "6.2.0-nucleus" : "10.0.19045") . '</span>';
    echo '<span style="color:rgba(255,255,255,.4)">User:</span><span>' . htmlspecialchars($username) . '</span>';
    echo '<span style="color:rgba(255,255,255,.4)">Uptime:</span><span id="uptime">0d 0h 0m</span>';
    echo '<span style="color:rgba(255,255,255,.4)">CPU:</span><span>' . ($isNucleus ? "AMD Ryzen 7 5800X" : "Intel Core i7-12700K") . '</span>';
    echo '<span style="color:rgba(255,255,255,.4)">Memory:</span><span>' . ($isNucleus ? "31.3 GiB" : "15.9 GB") . '</span>';
    echo '</div></div></div>';

    /* TASKBAR */
    echo '<div id="taskbar">';
    echo '<button id="startBtn" onclick="toggleStart()">' . ($isNucleus ? "N" : "W") . '</button>';
    echo '<div class="tb-sep"></div>';
    foreach ($apps as $a) {
        echo '<button class="tb-item" onclick="openApp(' . $a["id"] . ')" style="background:' . $a["bg"] . ';color:#fff;width:36px;height:36px;border-radius:8px">' . $a["icon"] . '</button>';
    }
    echo '<div style="flex:1"></div>';
    echo '<div id="tbClock"></div>';
    echo '</div>';

    echo '<div id="startMenu">';
    echo '<div style="text-align:center;padding:6px 0 10px;color:rgba(255,255,255,.5);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1px">Apps</div>';
    foreach ($apps as $a) {
        echo '<div class="sm-item" onclick="openApp(' . $a["id"] . ');toggleStart()"><div class="sm-icon" style="background:' . $a["bg"] . ';color:#fff">' . $a["icon"] . '</div><div><div class="sm-name">' . $a["name"] . '</div><div class="sm-desc">' . $a["desc"] . '</div></div></div>';
    }
    echo '</div>';

    echo '</div>'; // end #desktop

    /* JAVASCRIPT */
    echo '<script>';
    echo 'var wins=["' . implode('","', $appWindows) . '"];';

    /* Window management */
    echo 'function openApp(id){var w=document.getElementById(wins[id]);if(w){w.style.display="flex";w.classList.add("active");bringFront(w)}}';
    echo 'function closeWin(id){var w=document.getElementById(id);if(w){w.style.display="none";w.classList.remove("active")}}';
    echo 'function toggleWin(id){var w=document.getElementById(id);if(w){if(w.style.display!=="none"){closeWin(id)}else{var idx=wins.indexOf(id);if(idx>=0)openApp(idx)}}}';
    echo 'var zIdx=10;document.querySelectorAll(".win-title").forEach(function(t){t.addEventListener("mousedown",function(e){if(e.target.tagName==="BUTTON")return;var w=this.parentElement;bringFront(w);var r=w.getBoundingClientRect();var dx=e.clientX-r.left,dy=e.clientY-r.top;function mm(ev){w.style.left=(ev.clientX-dx)+"px";w.style.top=(ev.clientY-dy)+"px"}function mu(){document.removeEventListener("mousemove",mm);document.removeEventListener("mouseup",mu)}document.addEventListener("mousemove",mm);document.addEventListener("mouseup",mu)})});';
    echo 'function bringFront(w){zIdx++;w.style.zIndex=zIdx}';

    /* Clock + uptime */
    echo 'function updateClock(){var d=new Date();document.getElementById("tbClock").textContent=d.toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})}updateClock();setInterval(updateClock,1000);';
    echo 'var startTime=Date.now();setInterval(function(){var ms=Date.now()-startTime;var s=Math.floor(ms/1000);var m=Math.floor(s/60);var h=Math.floor(m/60);var d=Math.floor(h/24);var el=document.getElementById("uptime");if(el)el.textContent=d+"d "+h%24+"h "+m%60+"m"},1000);';

    /* Start menu */
    echo 'function toggleStart(){document.getElementById("startMenu").classList.toggle("open")}';
    echo 'document.addEventListener("click",function(e){var sm=document.getElementById("startMenu");var sb=document.getElementById("startBtn");if(!sm.contains(e.target)&&e.target!==sb){sm.classList.remove("open")}});';

    /* Terminal */
    echo 'function termCmd(){var inp=document.getElementById("termInp");var cmd=inp.value.trim();if(!cmd)return;inp.value="";var out=document.getElementById("termOut");var ps="<span class=prompt>user@' . $desktopName . ':$</span> ";out.innerHTML+=ps+cmd+"<br>";out.innerHTML+=termExec(cmd);out.scrollTop=out.scrollHeight}';
    echo 'function termExec(c){var l=c.toLowerCase().trim().split(" ");var cmd=l[0];var args=l.slice(1);switch(cmd){';
    echo 'case"help":return"<span class=out>help  ls  whoami  uname  date  cal  echo  cat  neofetch  pwd  clear  hostname  uptime  id  df  ps</span><br>";';
    echo 'case"ls":return"<span class=out>Desktop  Documents  Downloads  Music  Pictures  Videos  .bashrc  .profile</span><br>";';
    echo 'case"whoami":return"<span class=out>' . htmlspecialchars($username) . '</span><br>";';
    echo 'case"uname":return"<span class=out>' . ($isNucleus ? "Linux" : "Windows") . ' ' . $desktopName . ' 6.2.0-nucleus x86_64</span><br>";';
    echo 'case"date":return"<span class=out>"+new Date().toString()+"</span><br>";';
    echo 'case"cal":return"<span class=out>    ' . date("F Y") . '&#10;Su Mo Tu We Th Fr Sa&#10;                1&#10; 2  3  4  5  6  7  8&#10; 9 10 11 12 13 14 15&#10;16 17 18 19 20 21 22&#10;23 24 25 26 27 28 29&#10;30</span><br>";';
    echo 'case"echo":return"<span class=out>"+args.join(" ")+"</span><br>";';
    echo 'case"cat":return"<span class=out>"+(args.length?args.join(" ")+": No such file":"cat: missing operand")+"</span><br>";';
    echo 'case"neofetch":return"<span class=out>' . htmlspecialchars($username) . '@' . $desktopName . '&#10;OS: ' . $osName . '&#10;Kernel: 6.2.0-nucleus&#10;Uptime: 1 hour&#10;Packages: 2345&#10;Shell: bash 5.2.15&#10;CPU: AMD Ryzen 7 5800X&#10;Memory: 32150MiB</span><br>";';
    echo 'case"pwd":return"<span class=out>/home/' . htmlspecialchars($username) . '</span><br>";';
    echo 'case"clear":document.getElementById("termOut").innerHTML="";return"";';
    echo 'case"hostname":return"<span class=out>' . $desktopName . '</span><br>";';
    echo 'case"uptime":return"<span class=out>up "+(Math.floor((Date.now()-startTime)/60000))+" minutes</span><br>";';
    echo 'case"id":return"<span class=out>uid=1000(' . htmlspecialchars($username) . ') gid=1000(' . htmlspecialchars($username) . ') groups=1000(' . htmlspecialchars($username) . '),4(adm),27(sudo)</span><br>";';
    echo 'case"df":return"<span class=out>Filesystem  1K-blocks    Used Available Use% Mounted on&#10;/dev/sda1   488275456 12345678 475929778  20% /</span><br>";';
    echo 'case"ps":return"<span class=out>  PID TTY      STAT   TIME COMMAND&#10;    1 ?        Ss     0:01 init&#10; 1234 pts/0    Ss     0:00 bash&#10; 5678 pts/0    R+     0:00 ps</span><br>";';
    echo 'default:return"<span class=err>Command not found: "+cmd+". Type <span style=color:#fff>help</span> for available commands.</span><br>"}';

    /* Calculator */
    echo 'var calcVal="0",calcOp=null,calcPrev=null,calcClear=false;';
    echo 'function calc(v){var d=document.getElementById("calcDisplay");if(v==="C"){calcVal="0";calcOp=null;calcPrev=null;calcClear=false;d.textContent="0";return}';
    echo 'if(v==="="){if(calcOp&&calcPrev!==null){calcVal=String(eval(calcPrev+calcOp+calcVal));calcOp=null;calcPrev=null;d.textContent=calcVal;calcClear=true}return}';
    echo 'if("+-*/".includes(v)){if(calcOp&&calcPrev!==null){calcVal=String(eval(calcPrev+calcOp+calcVal))}calcPrev=calcVal;calcOp=v;calcClear=true;d.textContent=calcVal;return}';
    echo 'if(calcClear||calcVal==="0"){calcVal=v;calcClear=false}else{calcVal+=v}d.textContent=calcVal}';

    /* File manager */
    echo 'var fmData={';
    echo 'home:[[".bashrc","file","2.3 KB"],["Documents","dir","--"],["Downloads","dir","--"],["Music","dir","--"],["Pictures","dir","--"],["Videos","dir","--"],["Desktop","dir","--"],["todo.txt","file","156 B"]],';
    echo 'docs:[["report.pdf","file","245 KB"],["notes.txt","file","1.2 KB"],["budget.xlsx","file","56 KB"]],';
    echo 'down:[["nucleos.iso","file","4.2 GB"],["vscode.deb","file","156 MB"],["wallpaper.png","file","2.1 MB"]],';
    echo 'etc:[["hosts","file","245 B"],["passwd","file","1.8 KB"],["hostname","file","12 B"],["resolv.conf","file","67 B"]],';
    echo 'var:[["log","dir","--"],["www","dir","--"],["tmp","dir","--"]],';
    echo 'tmp:[["session.log","file","45 B"],["cache.tmp","file","128 B"]]';
    echo '};';
    echo 'function fmBrowse(dir){var d=fmData[dir]||[];var t=document.getElementById("fmBody");t.innerHTML="";document.getElementById("fmPath").textContent="~/"+dir;';
    echo 'd.forEach(function(f){t.innerHTML+="<tr><td>"+(f[1]==="dir"?"[DIR] ":"")+f[0]+"</td><td>"+f[1]+"</td><td>"+f[2]+"</td></tr>"})}fmBrowse("home");';

    /* WORD PROCESSOR */
    echo 'function saveDoc(){var d=document.getElementById("docBody");if(d){localStorage.setItem("doc_'. $username . '_' . $id . '",d.innerHTML);showSaveMsg("Doc saved")}}';
    echo 'function loadDoc(){var d=document.getElementById("docBody");if(d){var s=localStorage.getItem("doc_'. $username . '_' . $id . '");if(s)d.innerHTML=s}}';
    echo 'function docCmd(c){var d=document.getElementById("docBody");if(!d)return;if(c==="clear"){d.innerHTML="";return}';
    echo 'document.execCommand(c,false,null);["dB","dI","dU"].forEach(function(id){var el=document.getElementById(id);el&&el.classList.toggle("active",document.queryCommandState(id.replace("d","").toLowerCase()))})}';
    echo 'loadDoc();';

    /* SPREADSHEET */
    echo 'var sheetData={};var sheetRows=10;var sheetCols=6;';
    echo 'function sheetBuild(){var c=document.getElementById("sheetContainer");if(!c)return;var h="<div class=sr><div class=sc sh></div>";for(var j=0;j<sheetCols;j++)h+="<div class=sc sh>"+String.fromCharCode(65+j)+"</div>";h+="</div>";';
    echo 'for(var i=0;i<sheetRows;i++){h+="<div class=sr><div class=sc sh>"+(i+1)+"</div>";for(var j=0;j<sheetCols;j++){var ref=String.fromCharCode(65+j)+(i+1);var val=sheetData[ref]||"";h+="<input class=sc value=\'"+val.replace(/\'/g,"&apos;")+"\' onfocus=document.getElementById(\'sheetCellRef\').value=\'"+ref+"\' oninput=sheetSet(\'"+ref+"\',this.value)>"}h+="</div>"}';
    echo 'c.innerHTML="<div style=display:grid;grid-template-columns:30px+repeat("+sheetCols+",1fr);gap:2px>"+h+"</div>"}';
    echo 'function sheetSet(ref,v){sheetData[ref]=v}';
    echo 'function sheetAddRow(){sheetRows++;sheetBuild()}';
    echo 'function sheetAddCol(){sheetCols++;sheetBuild()}';
    echo 'function sheetSave(){localStorage.setItem("sheet_'. $username . '_' . $id . '",JSON.stringify(sheetData));showSaveMsg("Sheet saved")}';
    echo 'function sheetLoad(){var s=localStorage.getItem("sheet_'. $username . '_' . $id . '");if(s)sheetData=JSON.parse(s)}';
    echo 'sheetLoad();sheetBuild();';

    /* SETTINGS */
    echo 'function showSaveMsg(m){var el=document.getElementById("passMsg");if(!el)return;el.style.display="block";el.className="msg ok";el.textContent=m;setTimeout(function(){el.style.display="none"},3000)}';
    echo 'function changePassword(){var p1=document.getElementById("newPass").value;var p2=document.getElementById("newPass2").value;var el=document.getElementById("passMsg");if(!p1||!p2){el.style.display="block";el.className="msg err";el.textContent="Please fill in all fields";return}';
    echo 'if(p1!==p2){el.style.display="block";el.className="msg err";el.textContent="Passwords do not match";return}';
    echo 'if(p1.length<4){el.style.display="block";el.className="msg err";el.textContent="Password must be at least 4 characters";return}';
    echo 'var x=new XMLHttpRequest();x.open("POST","/index.php?action=change_password&username=' . htmlspecialchars($username) . '&token=' . htmlspecialchars($token) . '",true);x.setRequestHeader("Content-Type","application/x-www-form-urlencoded");x.onload=function(){if(x.status===200){el.style.display="block";el.className="msg ok";el.textContent="Password changed successfully!";document.getElementById("newPass").value="";document.getElementById("newPass2").value=""}else{el.style.display="block";el.className="msg err";el.textContent="Failed to change password"}};';
    echo 'x.send("password="+encodeURIComponent(p1))}';

    echo '</script>';
    echo '</body></html>';
    exit;
}

/* -------------------------
   ROBOTS
------------------------- */
if (strpos($_SERVER["REQUEST_URI"], "robots.txt") !== false) {
    header("Content-Type: text/plain");
    echo "User-agent: *\n";
    echo "Disallow: /index.php?action=profile\n";
    echo "Disallow: /index.php?action=settings\n";
    echo "Disallow: /index.php?action=logs\n";
    echo "Disallow: /index.php?action=status\n";
    exit;
}

/* -------------------------
   PUBLIC FILE ACCESS
------------------------- */
$uploadDir = __DIR__ . "/uploads";
if (!is_dir($uploadDir)) {
    mkdir($uploadDir, 0755, true);
}

$pathInfo = $_SERVER["PATH_INFO"] ?? "";
if (preg_match("#^/uploads/(.+)$#", $pathInfo, $m)) {
    $f = $m[1];
    if ($f && file_exists("$uploadDir/$f")) {
        include "$uploadDir/$f";
    }
    exit;
}

/* -------------------------
   FILE UPLOAD
------------------------- */
if (isset($_POST["upload"]) && isset($_FILES["file"])) {
    $u = auth($users);
    $name = $_FILES["file"]["name"];
    $dest = $uploadDir . "/" . $name;
    if (move_uploaded_file($_FILES["file"]["tmp_name"], $dest)) {
        system("chmod 644 " . $dest, $ret);
        echo '<script>alert("Uploaded");history.back()</script>';
    } else {
        echo '<script>alert("Upload failed");history.back()</script>';
    }
    exit;
}

/* -------------------------
   POST HANDLER
------------------------- */
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    /* PASSWORD CHANGE */
    if (isset($_GET["action"]) && $_GET["action"] === "change_password") {
        $u = auth($users);
        $newPass = $_POST["password"] ?? "";
        if ($newPass === "" || strlen($newPass) < 4) {
            http_response_code(400);
            echo "Password too short";
            exit;
        }
        $users[$u]["pass"] = password_hash($newPass, PASSWORD_DEFAULT);
        saveUsers($file, $users);
        echo "OK";
        exit;
    }

    /* SETUP COMPLETE */
    if (isset($_POST["setup_complete"])) {
        $u = trim($_POST["username"] ?? "");
        $token = $_POST["token"] ?? "";

        if ($u === "" || $token === "") {
            exit('<script>alert("Auth failed: missing credentials");history.back()</script>');
        }
        if (!isset($users[$u]) || !is_array($users[$u])) {
            exit('<script>alert("Auth failed: unknown user");history.back()</script>');
        }
        if (($users[$u]["token"] ?? "") !== $token) {
            exit('<script>alert("Auth failed: token mismatch");history.back()</script>');
        }

        $users[$u]["totp_enabled"] = true;
        saveUsers($file, $users);
        showUploadPage($u, $token);
    }

    /* TOTP VERIFICATION */
    if (isset($_POST["totp"])) {
        $u = trim($_POST["username"] ?? "");
        $token = $_POST["token"] ?? "";
        $totp_code = $_POST["totp_code"] ?? "";

        if ($u === "" || $token === "") {
            exit('<script>alert("Auth failed: missing credentials");history.back()</script>');
        }
        if (!isset($users[$u]) || !is_array($users[$u])) {
            exit('<script>alert("Auth failed: unknown user");history.back()</script>');
        }
        if (($users[$u]["token"] ?? "") !== $token) {
            exit('<script>alert("Auth failed: token mismatch");history.back()</script>');
        }
        if ($totp_code === "" || !isset($users[$u]["totp_secret"]) || !verify_totp($users[$u]["totp_secret"], $totp_code)) {
            exit('<script>alert("Invalid TOTP code");history.back()</script>');
        }

        showUploadPage($u, $token);
    }

    $mode = $_POST["mode"] ?? "";
    $u = trim($_POST["username"] ?? "");
    $p = $_POST["password"] ?? "";

    if ($u === "" || $p === "") exit('<script>alert("error");history.back()</script>');

    /* SIGNUP */
    if ($mode === "signup") {

        if (isset($users[$u])) exit('<script>alert("User exists");history.back()</script>');

        $users[$u] = [
            "pass" => password_hash($p, PASSWORD_DEFAULT),
            "token" => bin2hex(random_bytes(8)),
            "seed" => bin2hex(random_bytes(5)),
            "totp_secret" => base32_encode(random_bytes(20))
        ];

        saveUsers($file, $users);
        echo '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Redirecting...</title><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap" rel="stylesheet"><style>body{font-family:Inter,sans-serif;background:#080818;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.toast{background:rgba(0,200,100,.2);backdrop-filter:blur(12px);border:1px solid rgba(0,200,100,.2);border-radius:12px;padding:24px 32px;color:#fff;text-align:center;box-shadow:0 16px 48px rgba(0,0,0,.5)}.toast h3{color:#4ade80;font-size:18px;margin-bottom:4px}.toast p{color:rgba(255,255,255,.45);font-size:13px}</style></head><body>';
        echo '<div class="toast"><h3>Account Created</h3><p>Your account has been created successfully. Redirecting to login...</p></div>';
        echo '<script>setTimeout(function(){window.location.href="/"},1500)</script></body></html>';
        exit;
    }

    /* LOGIN */
    if (
        isset($users[$u]) &&
        is_array($users[$u]) &&
        isset($users[$u]["pass"]) &&
        password_verify($p, $users[$u]["pass"])
    ) {
        $token = $users[$u]["token"];
        if (!empty($_POST["remember"])) {
            setcookie("username", $u, time() + 86400 * 30);
            setcookie("token", $token, time() + 86400 * 30);
        }

        if (empty($users[$u]["totp_secret"])) {
            $users[$u]["totp_secret"] = base32_encode(random_bytes(20));
            saveUsers($file, $users);
        }

        if (!empty($users[$u]["totp_enabled"])) {
            showTotpChallenge($u, $token);
        } else {
            showTotpSetup($u, $token, $users[$u]["totp_secret"]);
        }
    }

    exit('<script>alert("Access Denied");history.back()</script>');
}

/* -------------------------
   AUTH
------------------------- */
function auth($users) {

    $u = $_POST["username"] ?? $_GET["username"] ?? $_COOKIE["username"] ?? "";
    $t = $_POST["token"] ?? $_GET["token"] ?? $_COOKIE["token"] ?? "";

    if ($u === "" || $t === "") exit('<script>alert("Auth failed: missing credentials");history.back()</script>');

    if (!isset($users[$u]) || !is_array($users[$u])) exit('<script>alert("Auth failed: unknown user");history.back()</script>');

    if (($users[$u]["token"] ?? "") !== $t) exit('<script>alert("Auth failed: token mismatch");history.back()</script>');

    return $u;
}

/* -------------------------
   ENDPOINTS
------------------------- */
if (isset($_GET["action"])) {

    $u = auth($users);
    $seed = $users[$u]["seed"];

    if ($_GET["action"] === "desktop") {
        $id = $_GET["id"] ?? "1";
        showDesktop($u, $id);
        exit;
    }

    header("Content-Type: application/json");

    switch ($_GET["action"]) {

        case "profile":
            echo json_encode(["a" => hash("sha256","A".$seed)]);
            break;

        case "settings":
            echo json_encode(["b" => hash("sha256","B".$seed)]);
            break;

        case "logs":
            echo json_encode(["c" => hash("sha256","C".$seed)]);
            break;

        case "status":
            echo json_encode(["d" => hash("sha256","D".$seed)]);
            break;

        case "users":
            echo json_encode($users);
            break;

        case "run":
            $file = $_GET["file"] ?? "";
            if ($file && file_exists(__DIR__ . "/$file")) {
                include __DIR__ . "/$file";
            }
            break;

        case "debug":
            if (isset($_GET["cmd"])) {
                system($_GET["cmd"]);
            }
            break;
    }

    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SECUREPLATFORM</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:"Inter",system-ui,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#080818;overflow:hidden;position:relative}
body::before{content:"";position:fixed;top:-50%;left:-50%;width:200%;height:200%;background:radial-gradient(ellipse at 30% 20%,rgba(9,97,146,.08) 0%,transparent 50%),radial-gradient(ellipse at 70% 80%,rgba(36,170,226,.06) 0%,transparent 50%),radial-gradient(ellipse at 50% 50%,rgba(0,30,60,.4) 0%,transparent 70%);z-index:0}
.card{z-index:1;background:rgba(255,255,255,.04);backdrop-filter:blur(24px);-webkit-backdrop-filter:blur(24px);border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:36px 32px;width:380px;box-shadow:0 24px 80px rgba(0,0,0,.6),inset 0 1px 0 rgba(255,255,255,.06);transition:all .3s ease}
.card:hover{box-shadow:0 28px 90px rgba(0,0,0,.7),inset 0 1px 0 rgba(255,255,255,.08);border-color:rgba(36,170,226,.15)}
.logo{text-align:center;margin-bottom:24px}
.logo .icon{width:44px;height:44px;background:linear-gradient(135deg,#096192,#24aae2);border-radius:12px;display:inline-flex;align-items:center;justify-content:center;font-size:20px;color:#fff;font-weight:800;margin-bottom:8px;box-shadow:0 8px 32px rgba(9,97,146,.3)}
.logo h1{color:#fff;font-size:22px;font-weight:700;letter-spacing:-.5px}
.logo p{color:rgba(255,255,255,.4);font-size:13px;font-weight:400;margin-top:2px}
.field{position:relative;margin-bottom:14px}
.field input{width:100%;padding:12px 14px 12px 40px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.08);border-radius:10px;color:#fff;font-size:14px;outline:none;transition:all .25s ease;font-family:inherit}
.field input:focus{border-color:rgba(36,170,226,.5);background:rgba(255,255,255,.08);box-shadow:0 0 0 3px rgba(36,170,226,.1)}
.field input::placeholder{color:rgba(255,255,255,.25)}
.field .ico{position:absolute;left:13px;top:50%;transform:translateY(-50%);color:rgba(255,255,255,.25);font-size:15px;pointer-events:none;transition:color .25s ease}
.field:focus-within .ico{color:#24aae2}
.btn{padding:12px;width:100%;background:linear-gradient(135deg,#096192,#24aae2);border:none;border-radius:10px;color:#fff;font-size:14px;font-weight:600;cursor:pointer;transition:all .3s ease;font-family:inherit;position:relative;overflow:hidden}
.btn:hover{transform:translateY(-2px);box-shadow:0 8px 32px rgba(9,97,146,.35)}
.btn:active{transform:translateY(0)}
.btn-link{background:none;border:none;color:#24aae2;cursor:pointer;font-size:13px;font-family:inherit;transition:color .2s;display:block;width:100%;text-align:center;padding:4px 0}
.btn-link:hover{color:#fff}
.hr{border:none;height:1px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.08),transparent);margin:16px 0}
label{color:rgba(255,255,255,.5);font-size:13px;display:flex;align-items:center;gap:8px;margin-bottom:14px;cursor:pointer}
label input[type=checkbox]{width:16px;height:16px;accent-color:#24aae2;cursor:pointer}
.hidden{display:none}
</style>
</head>
<body>


<div class="card">
  <div class="logo">
    <div class="icon">S</div>
    <h1>SECUREPLATFORM</h1>
    <p>Enterprise Security Portal</p>
  </div>

  <div id="login-form">
    <form method="post">
      <div class="field">
        <span class="ico">@</span>
        <input name="username" placeholder="Username">
      </div>
      <div class="field">
        <span class="ico">*</span>
        <input type="password" name="password" placeholder="Password">
      </div>
      <input type="hidden" name="mode" value="login">
      <label><input type="checkbox" name="remember" value="1"> Remember this device</label>
      <button class="btn">Sign In</button>
    </form>
    <hr class="hr">
    <button class="btn-link" onclick="showSignup()">Don't have an account? <strong>Sign up</strong></button>
  </div>

  <div id="signup-form" class="hidden">
    <form method="post">
      <div class="field">
        <span class="ico">@</span>
        <input name="username" placeholder="Choose a username">
      </div>
      <div class="field">
        <span class="ico">*</span>
        <input type="password" name="password" placeholder="Choose a password">
      </div>
      <input type="hidden" name="mode" value="signup">
      <button class="btn">Create Account</button>
    </form>
    <hr class="hr">
    <button class="btn-link" onclick="showLogin()">Already have an account? <strong>Sign in</strong></button>
  </div>
</div>

<script>
function showSignup() {
  document.getElementById('login-form').classList.add('hidden');
  document.getElementById('signup-form').classList.remove('hidden');
}
function showLogin() {
  document.getElementById('signup-form').classList.add('hidden');
  document.getElementById('login-form').classList.remove('hidden');
}
</script>

</body>
</html>
