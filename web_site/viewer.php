<?php
/**
 * Браузерний клієнт віддаленого робочого столу LanDesk (UA / EN).
 * Працює поверх web_relay.php з E2E-шифруванням X25519 + HKDF-SHA256 + AES-256-GCM.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/auth.php';
require_once __DIR__ . '/lib/lang.php';

if (!ld_is_installed()) {
    header('Location: install.php');
    exit;
}

ld_security_headers();
ld_start_session();
if (empty($_SESSION['ld_user_id'])) {
    header('Location: account.php');
    exit;
}

$pdo = ld_pdo();
$uid = (int)$_SESSION['ld_user_id'];
$uStmt = $pdo->prepare('SELECT id, username, is_blocked, is_verified FROM users WHERE id = ? LIMIT 1');
$uStmt->execute([$uid]);
$curUser = $uStmt->fetch();
if ($curUser === false || (int)$curUser['is_blocked'] === 1 || (int)$curUser['is_verified'] !== 1) {
    unset($_SESSION['ld_user_id'], $_SESSION['ld_user_name'], $_SESSION['ld_user_csrf']);
    header('Location: account.php');
    exit;
}

if (empty($_SESSION['ld_user_csrf'])) {
    $_SESSION['ld_user_csrf'] = bin2hex(random_bytes(24));
}
$csrfToken = (string)$_SESSION['ld_user_csrf'];

header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');

$lang = ld_site_lang();
$uk = ($lang === 'uk');
$cfg = ld_config();

function vw_extract_id9(string $raw): string
{
    $stripped = preg_replace('/^relay:/i', '', trim($raw)) ?? trim($raw);
    $compact = preg_replace('/[\s-]+/', '', $stripped) ?? '';
    return preg_match('/^\d{9}$/', $compact) ? $compact : '';
}

$targetRoom = '';
$targetName = '';
$targetPw = '';
$loadErr = '';
$viewOnly = ((string)($_GET['view_only'] ?? '') === '1');
$contactParam = trim((string)($_GET['contact'] ?? ''));
$roomParam = trim((string)($_GET['room'] ?? ''));

if ($contactParam !== '') {
    if (strpos($contactParam, 'shared:') === 0) {
        $parts = explode(':', $contactParam, 3);
        if (count($parts) === 3) {
            $shareId = (int)$parts[1];
            $cid = $parts[2];
            $sStmt = $pdo->prepare('
                SELECT s.owner_user_id, u.username AS owner_username, g.name AS group_name
                FROM user_group_shares s
                INNER JOIN user_groups g ON g.id = s.group_id AND g.user_id = s.owner_user_id
                INNER JOIN users u ON u.id = s.owner_user_id
                WHERE s.id = ? AND s.target_user_id = ? AND s.is_blocked = 0 AND u.is_blocked = 0
                LIMIT 1
            ');
            $sStmt->execute([$shareId, $uid]);
            $sh = $sStmt->fetch();
            if ($sh === false) {
                $loadErr = $uk ? 'Спільний доступ до цієї групи скасовано або заблоковано.' : 'Shared group access is revoked or blocked.';
            } else {
                $cStmt = $pdo->prepare('SELECT name, host, password_enc FROM user_contacts WHERE id = ? AND user_id = ? AND group_name = ? LIMIT 1');
                $cStmt->execute([$cid, (int)$sh['owner_user_id'], (string)$sh['group_name']]);
                $c = $cStmt->fetch();
                if ($c === false) {
                    $loadErr = $uk ? 'Пристрій не знайдено у спільній групі.' : 'Device not found in shared group.';
                } else {
                    $targetRoom = vw_extract_id9((string)$c['host']);
                    $targetName = (string)$c['name'];
                    $targetPw = ld_decrypt_contact_pw((string)$c['password_enc'], $cfg);
                    if ($targetRoom === '') {
                        $loadErr = $uk ? 'Веб-підключення працює лише для 9-значних ID.' : 'Browser connect supports 9-digit IDs only.';
                    }
                }
            }
        }
    } else {
        $cStmt = $pdo->prepare('SELECT name, host, password_enc FROM user_contacts WHERE id = ? AND user_id = ? LIMIT 1');
        $cStmt->execute([$contactParam, $uid]);
        $c = $cStmt->fetch();
        if ($c === false) {
            $loadErr = $uk ? 'Пристрій не знайдено.' : 'Device not found.';
        } else {
            $targetRoom = vw_extract_id9((string)$c['host']);
            $targetName = (string)$c['name'];
            $targetPw = ld_decrypt_contact_pw((string)$c['password_enc'], $cfg);
            if ($targetRoom === '') {
                $loadErr = $uk ? 'Веб-підключення працює лише для 9-значних ID (LAN IP доступні у програмі LanDesk.exe).' : 'Browser connect supports 9-digit IDs only (LAN IPs require LanDesk.exe).';
            }
        }
    }
} elseif ($roomParam !== '') {
    $targetRoom = vw_extract_id9($roomParam);
    if ($targetRoom === '') {
        $loadErr = $uk ? 'Вкажіть коректний 9-значний ID.' : 'Enter a valid 9-digit ID.';
    }
}

$jsConfig = [
    'csrf' => $csrfToken,
    'username' => (string)$curUser['username'],
    'room' => $targetRoom,
    'name' => $targetName,
    'password' => $targetPw,
    'viewOnly' => $viewOnly,
    'autoConnect' => ($targetRoom !== '' && $targetPw !== '' && $loadErr === ''),
    'i18n' => [
        'status_offline' => $uk ? 'Відключено' : 'Disconnected',
        'status_connecting' => $uk ? 'Підключення...' : 'Connecting...',
        'status_handshake' => $uk ? 'Захист каналу (E2E)...' : 'Securing channel (E2E)...',
        'status_auth' => $uk ? 'Авторизація...' : 'Authorizing...',
        'status_waiting_confirm' => $uk ? '⏳ Очікування підтвердження від користувача...' : '⏳ Waiting for user confirmation...',
        'status_online' => $uk ? 'Онлайн' : 'Online',
        'view_only_on' => $uk ? 'Перегляд' : 'View only',
        'control_on' => $uk ? 'Керування' : 'Control',
        'kb_unicode' => $uk ? 'Авто (Unicode)' : 'Auto (Unicode)',
        'kb_vk' => $uk ? 'Клавіші ПК (VK)' : 'PC Keys (VK)',
        'monitor' => $uk ? 'Монітор' : 'Monitor',
        'clip_received' => $uk ? 'Буфер отримано з ПК' : 'Clipboard received',
        'clip_sent' => $uk ? 'Буфер надіслано на ПК' : 'Clipboard sent',
        'file_sending' => $uk ? 'Надсилання: ' : 'Sending: ',
        'file_sent' => $uk ? 'Файл надіслано: ' : 'File sent: ',
        'file_err' => $uk ? 'Помилка файлу: ' : 'File error: ',
        'err_closed' => $uk ? 'Сесію завершено віддаленою стороною.' : 'Session closed by remote host.',
        'err_net' => $uk ? 'Втрачено зв’язок із сервером.' : 'Connection lost.',
        'err_https' => $uk ? 'Для шифрування у браузері потрібен HTTPS.' : 'HTTPS is required for WebCrypto encryption.',
        'err_room' => $uk ? 'Вкажіть коректний 9-значний ID.' : 'Enter a valid 9-digit ID.',
        'err_auth' => $uk ? 'Помилка авторизації.' : 'Authorization failed.',
    ],
];
$jsConfigJson = json_encode($jsConfig, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
?>
<!DOCTYPE html>
<html lang="<?= ld_h($lang) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= ld_h($targetName !== '' ? $targetName : 'LanDesk Web') ?> — LanDesk</title>
    <link rel="icon" type="image/svg+xml" href="assets/favicon.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <style>
        * { box-sizing: border-box; }
        html, body {
            margin: 0;
            padding: 0;
            height: 100%;
            overflow: hidden;
            background: #0f172a;
            color: #e2e8f0;
            font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, Arial, sans-serif;
        }
        .vw-shell {
            display: flex;
            flex-direction: column;
            height: 100vh;
            width: 100vw;
        }
        .vw-bar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            padding: 6px 10px;
            background: #1e293b;
            border-bottom: 1px solid #334155;
            flex-wrap: wrap;
            min-height: 44px;
            z-index: 20;
        }
        .vw-group {
            display: flex;
            align-items: center;
            gap: 6px;
            flex-wrap: wrap;
            position: relative;
        }
        .vw-title {
            font-size: 13px;
            font-weight: 700;
            color: #f8fafc;
            max-width: 240px;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        .vw-pill {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 2px 9px;
            border-radius: 999px;
            font-size: 11px;
            font-weight: 700;
            white-space: nowrap;
        }
        .vw-pill.online { background: rgba(22, 163, 74, 0.22); color: #4ade80; }
        .vw-pill.connecting { background: rgba(217, 119, 6, 0.22); color: #fbbf24; }
        .vw-pill.offline { background: rgba(148, 163, 184, 0.2); color: #cbd5e1; }
        .vw-stats {
            font-family: Consolas, monospace;
            font-size: 11.5px;
            color: #94a3b8;
            min-width: 66px;
        }
        .vw-btn, .vw-select {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            height: 28px;
            padding: 0 9px;
            border-radius: 6px;
            border: 1px solid #475569;
            background: #334155;
            color: #f1f5f9;
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            white-space: nowrap;
        }
        .vw-btn:hover, .vw-select:hover { background: #475569; }
        .vw-btn.active {
            background: #0284c7;
            border-color: #38bdf8;
            color: #fff;
        }
        .vw-btn.danger {
            background: #b91c1c;
            border-color: #dc2626;
            color: #fff;
        }
        .vw-btn.danger:hover { background: #991b1b; }
        .vw-stage {
            flex: 1 1 auto;
            position: relative;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: auto;
            background: #020617;
        }
        #remoteCanvas {
            max-width: 100%;
            max-height: 100%;
            width: auto;
            height: auto;
            display: block;
            outline: none;
            background: #020617;
            touch-action: none;
        }
        .vw-menu {
            display: none;
            position: absolute;
            top: 34px;
            right: 0;
            min-width: 170px;
            background: #1e293b;
            border: 1px solid #475569;
            border-radius: 8px;
            padding: 5px;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.5);
            z-index: 40;
        }
        .vw-menu.show { display: block; }
        .vw-menu button {
            width: 100%;
            text-align: left;
            padding: 7px 10px;
            border: none;
            background: transparent;
            color: #f1f5f9;
            border-radius: 6px;
            font-size: 12.5px;
            cursor: pointer;
        }
        .vw-menu button:hover { background: #334155; }
        .vw-clip {
            display: none;
            position: absolute;
            top: 34px;
            right: 0;
            width: 300px;
            background: #1e293b;
            border: 1px solid #475569;
            border-radius: 10px;
            padding: 10px;
            box-shadow: 0 12px 30px rgba(0, 0, 0, 0.55);
            z-index: 40;
        }
        .vw-clip.show { display: block; }
        .vw-clip textarea {
            width: 100%;
            height: 92px;
            border-radius: 6px;
            border: 1px solid #475569;
            background: #0f172a;
            color: #f8fafc;
            padding: 7px;
            font-family: Consolas, monospace;
            font-size: 12px;
            resize: vertical;
            margin-bottom: 8px;
        }
        .vw-overlay {
            position: absolute;
            inset: 0;
            display: flex;
            align-items: center;
            justify-content: center;
            background: rgba(15, 23, 42, 0.88);
            backdrop-filter: blur(4px);
            z-index: 30;
            padding: 16px;
        }
        .vw-card {
            width: 100%;
            max-width: 380px;
            background: #ffffff;
            color: #0f172a;
            border-radius: 14px;
            padding: 22px;
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
        }
        .vw-card h2 {
            margin: 0 0 6px;
            font-size: 19px;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .vw-card p {
            margin: 0 0 14px;
            font-size: 13px;
            color: #475569;
        }
        .vw-field { margin-bottom: 12px; }
        .vw-field label {
            display: block;
            font-size: 12px;
            font-weight: 600;
            color: #475569;
            margin-bottom: 4px;
        }
        .vw-field input[type="text"],
        .vw-field input[type="password"] {
            width: 100%;
            padding: 9px 11px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            font-size: 14px;
            font-family: Consolas, monospace;
        }
        .vw-check {
            display: flex;
            align-items: center;
            gap: 7px;
            font-size: 13px;
            color: #334155;
            margin-bottom: 14px;
            cursor: pointer;
        }
        .vw-submit {
            width: 100%;
            padding: 10px 14px;
            border: none;
            border-radius: 9px;
            background: #e53935;
            color: #fff;
            font-size: 14px;
            font-weight: 700;
            cursor: pointer;
        }
        .vw-submit:hover { background: #c62828; }
        .vw-submit:disabled { opacity: 0.65; cursor: wait; }
        .vw-err {
            padding: 9px 11px;
            border-radius: 8px;
            background: #fee2e2;
            color: #991b1b;
            font-size: 12.5px;
            margin-bottom: 12px;
        }
        .vw-status-box {
            padding: 9px 11px;
            border-radius: 8px;
            background: #e0f2fe;
            color: #075985;
            font-size: 12.5px;
            margin-bottom: 12px;
        }
        .vw-toast {
            position: fixed;
            bottom: 16px;
            right: 16px;
            padding: 9px 14px;
            border-radius: 8px;
            background: #16a34a;
            color: #fff;
            font-size: 12.5px;
            font-weight: 600;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
            opacity: 0;
            pointer-events: none;
            transition: opacity 0.2s ease;
            z-index: 60;
        }
        .vw-toast.show { opacity: 1; }
        .vw-toast.err { background: #dc2626; }
    </style>
</head>
<body>
<div class="vw-shell">
    <header class="vw-bar">
        <div class="vw-group">
            <a class="vw-btn" href="account.php?tab=contacts">← <?= $uk ? 'Довідник' : 'Contacts' ?></a>
            <span class="vw-title" id="vwTitle">LanDesk Web</span>
            <span class="vw-pill offline" id="vwStatus"><?= $uk ? 'Відключено' : 'Disconnected' ?></span>
            <span class="vw-stats" id="vwStats"></span>
        </div>
        <div class="vw-group">
            <select class="vw-select" id="vwMonitor" title="<?= $uk ? 'Монітор' : 'Monitor' ?>">
                <option value="0"><?= $uk ? 'Монітор 1' : 'Monitor 1' ?></option>
            </select>
            <select class="vw-select" id="vwQuality" title="<?= $uk ? 'Якість' : 'Quality' ?>">
                <option value="fast"><?= $uk ? 'Швидка' : 'Fast' ?></option>
                <option value="balanced" selected><?= $uk ? 'Збалансована' : 'Balanced' ?></option>
                <option value="high"><?= $uk ? 'Висока' : 'High' ?></option>
            </select>
            <button type="button" class="vw-btn" id="vwViewOnly">🖱 <?= $uk ? 'Керування' : 'Control' ?></button>
            <button type="button" class="vw-btn" id="vwKbMode" title="<?= $uk ? 'Режим клавіатури: Авто (Unicode) або фізичні клавіші ПК (для 1С/консолі)' : 'Keyboard mode: Auto (Unicode) or physical PC keys' ?>">⌨ <?= $uk ? 'Авто (Unicode)' : 'Auto (Unicode)' ?></button>
            <div style="position:relative;">
                <button type="button" class="vw-btn" id="vwKeysBtn">⌨ <?= $uk ? 'Клавіші' : 'Keys' ?></button>
                <div class="vw-menu" id="vwKeysMenu">
                    <button type="button" data-combo="switch_lang">Alt + Shift (<?= $uk ? 'Мова' : 'Language' ?>)</button>
                    <button type="button" data-combo="win">Win</button>
                    <button type="button" data-combo="alt_tab">Alt + Tab</button>
                    <button type="button" data-combo="task_mgr">Ctrl + Shift + Esc</button>
                    <button type="button" data-combo="show_desktop">Win + D (<?= $uk ? 'Робочий стіл' : 'Desktop' ?>)</button>
                </div>
            </div>
            <div style="position:relative;">
                <button type="button" class="vw-btn" id="vwClipBtn">📋 <?= $uk ? 'Буфер' : 'Clipboard' ?></button>
                <div class="vw-clip" id="vwClipPop">
                    <textarea id="vwClipText" placeholder="<?= $uk ? 'Текст буфера обміну...' : 'Clipboard text...' ?>"></textarea>
                    <div style="display:flex;gap:6px;">
                        <button type="button" class="vw-btn" id="vwClipGet" style="flex:1;justify-content:center;"><?= $uk ? 'Отримати з ПК' : 'Get' ?></button>
                        <button type="button" class="vw-btn active" id="vwClipSet" style="flex:1;justify-content:center;"><?= $uk ? 'Надіслати' : 'Send' ?></button>
                    </div>
                </div>
            </div>
            <button type="button" class="vw-btn" id="vwUploadBtn" title="<?= $uk ? 'Надіслати файл на віддалений ПК' : 'Send file to remote PC' ?>">📤 <?= $uk ? 'Файл' : 'File' ?></button>
            <input type="file" id="vwFileInput" style="display:none;">
            <button type="button" class="vw-btn" id="vwFullBtn" title="<?= $uk ? 'На весь екран' : 'Fullscreen' ?>">⛶</button>
            <button type="button" class="vw-btn danger" id="vwDiscBtn">✕ <?= $uk ? 'Відкл.' : 'Disc.' ?></button>
        </div>
    </header>

    <main class="vw-stage">
        <canvas id="remoteCanvas" tabindex="0"></canvas>

        <div class="vw-overlay" id="connOverlay">
            <div class="vw-card">
                <h2>
                    <img src="assets/favicon.svg" alt="" width="24" height="24" style="border-radius:6px;">
                    <span><?= $uk ? 'Підключення в браузері' : 'Browser Remote Access' ?></span>
                </h2>
                <p><?= $uk ? 'Сквозне шифрування E2E прямо у вашому браузері.' : 'End-to-end encrypted connection directly in your browser.' ?></p>

                <div class="vw-err" id="ovError" style="<?= $loadErr !== '' ? '' : 'display:none;' ?>"><?= ld_h($loadErr) ?></div>
                <div class="vw-status-box" id="ovStatus" style="display:none;"></div>

                <form id="ovForm">
                    <div class="vw-field">
                        <label>ID (9 <?= $uk ? 'цифр' : 'digits' ?>)</label>
                        <input type="text" id="ovRoom" placeholder="482 910 345" required>
                    </div>
                    <div class="vw-field">
                        <label><?= $uk ? 'Пароль / PIN' : 'Password / PIN' ?></label>
                        <input type="password" id="ovPassword" placeholder="••••" required>
                    </div>
                    <label class="vw-check">
                        <input type="checkbox" id="ovViewOnly">
                        <span>👁 <?= $uk ? 'Тільки перегляд (без керування)' : 'View only (no input)' ?></span>
                    </label>
                    <button type="submit" class="vw-submit" id="ovConnectBtn">▶ <?= $uk ? 'Підключитися' : 'Connect' ?></button>
                </form>
            </div>
        </div>
    </main>
</div>

<div class="vw-toast" id="vwToast"></div>

<script id="viewerConfig" type="application/json"><?= $jsConfigJson ?></script>
<script src="assets/web_viewer.js?v=<?= (int)@filemtime(__DIR__ . '/assets/web_viewer.js') ?>"></script>
</body>
</html>
