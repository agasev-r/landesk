<?php
/**
 * Адмін-кабінет LanDesk v2.0 (вкладки: Пристрої, Історія 30 дн., Користувачі + їх записи, Адміністратори, Налаштування).
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/auth.php';

if (!ld_is_installed()) {
    header('Location: install.php');
    exit;
}

ld_security_headers();
ld_start_session();
$cfg = ld_config();
$siteTitle = (string)($cfg['site_title'] ?? 'desk.hostnet.space');
$storageDir = (string)($cfg['relay_storage'] ?? (LANDESK_STORAGE . '/relay_queue'));
$roomTtl = (int)($cfg['room_ttl_sec'] ?? 45);
$relaySecret = (string)($cfg['relay_secret'] ?? '');
$relayAdminSecret = ld_external_relay_admin_token($cfg);

if (empty($_SESSION['ld_csrf'])) {
    $_SESSION['ld_csrf'] = bin2hex(random_bytes(16));
}
$csrf = (string)$_SESSION['ld_csrf'];

if (isset($_GET['logout'])) {
    $_SESSION = [];
    session_destroy();
    header('Location: admin.php');
    exit;
}

$pdo = ld_pdo();
$loginError = '';
$isAdmin = !empty($_SESSION['ld_admin']);

if (!$isAdmin && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])) {
    $u = trim((string)($_POST['username'] ?? ''));
    $p = (string)($_POST['password'] ?? '');
    $adm = ld_verify_admin_login($pdo, $u, $p);
    if ($adm !== null) {
        session_regenerate_id(true);
        $_SESSION['ld_admin'] = true;
        $_SESSION['ld_admin_id'] = (int)$adm['id'];
        $_SESSION['ld_admin_user'] = (string)$adm['username'];
        $_SESSION['ld_admin_role'] = (string)$adm['role'];
        header('Location: admin.php');
        exit;
    }
    $loginError = 'Невірний логін або пароль (або акаунт вимкнено).';
}

if (!$isAdmin):
?>
<!DOCTYPE html>
<html lang="uk">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Вхід в адмін-кабінет — <?= ld_h($siteTitle) ?></title>
    <link rel="icon" type="image/svg+xml" href="assets/favicon.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <link rel="stylesheet" href="assets/style.css?v=<?= (int)@filemtime(__DIR__ . '/assets/style.css') ?>">
</head>
<body>
<header class="topbar">
    <div class="topbar-inner">
        <a class="brand" href="index.php">
            <img src="assets/favicon.svg" alt="LanDesk" width="34" height="34" style="border-radius:9px;">
            <span>LanDesk</span>
            <span class="badge-lan">Адмін v2.0</span>
        </a>
        <a class="btn btn-secondary btn-sm" href="index.php">На головну</a>
    </div>
</header>
<main class="container-narrow" style="max-width:420px;">
    <div class="card">
        <h2 style="margin:0 0 6px;">Вхід у панель керування</h2>
        <p style="margin:0 0 16px;color:var(--text-sec);font-size:13px;"><?= ld_h($siteTitle) ?></p>
        <?php if ($loginError): ?>
            <div class="alert alert-err"><?= ld_h($loginError) ?></div>
        <?php endif; ?>
        <form method="post">
            <div class="form-group">
                <label>Логін</label>
                <input type="text" name="username" required autofocus>
            </div>
            <div class="form-group">
                <label>Пароль</label>
                <input type="password" name="password" required>
            </div>
            <button type="submit" name="login" value="1" class="btn btn-primary" style="width:100%;">Увійти</button>
        </form>
    </div>
</main>
</body>
</html>
<?php
exit;
endif;

$curAdminId = (int)($_SESSION['ld_admin_id'] ?? 0);
$curAdminUser = (string)($_SESSION['ld_admin_user'] ?? 'admin');
$tab = (string)($_GET['tab'] ?? 'devices');
if (!in_array($tab, ['devices', 'monitor', 'lanrelay', 'history', 'users', 'admins', 'settings'], true)) {
    $tab = 'devices';
}

$extBase = ld_external_relay_base($cfg);
$adminRelayCall = static function (string $method, string $path, ?array $payload = null) use ($extBase, &$relayAdminSecret): array {
    if ($extBase === '' || $relayAdminSecret === '') {
        throw new RuntimeException('Зовнішній сервер Relay / LanRelay не налаштовано.');
    }
    $body = $payload !== null ? (string)json_encode($payload) : null;
    $resp = ld_external_relay_http($extBase, $relayAdminSecret, $method, $path, $body, 4.5, 'application/json');
    $data = json_decode((string)$resp['body'], true);
    if ($resp['status'] === 0 || !is_array($data)) {
        throw new RuntimeException('Немає зв\'язку з сервером Relay / LanRelay (' . $extBase . ').');
    }
    if ($resp['status'] >= 400 || empty($data['ok'])) {
        throw new RuntimeException((string)($data['error'] ?? ('HTTP ' . $resp['status'])));
    }
    return $data;
};

// JSON-ендпоінт онлайн-моніторингу (не розкриває X-Admin-Token браузеру)
if (isset($_GET['ajax']) && $_GET['ajax'] === 'live_monitor') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    if ($extBase === '' || $relayAdminSecret === '') {
        http_response_code(503);
        echo json_encode(['ok' => false, 'error' => 'Зовнішній сервер Relay / LanRelay не налаштовано.']);
        exit;
    }
    $t0 = microtime(true);
    $lResp = ld_external_relay_http($extBase, $relayAdminSecret, 'GET', '/admin/live', null, 3.5);
    $latencyMs = (int)round((microtime(true) - $t0) * 1000);
    $decoded = json_decode((string)$lResp['body'], true);
    if ($lResp['status'] !== 200 || !is_array($decoded) || empty($decoded['ok'])) {
        http_response_code(502);
        echo json_encode([
            'ok' => false,
            'error' => is_array($decoded) && !empty($decoded['error'])
                ? (string)$decoded['error']
                : ('Relay недоступний (HTTP ' . (int)$lResp['status'] . ')'),
            'latency_ms' => $latencyMs,
        ]);
        exit;
    }
    $decoded['latency_ms'] = $latencyMs;
    echo json_encode($decoded, JSON_UNESCAPED_UNICODE);
    exit;
}

// Періодично очищаємо історію старшу за 30 днів
ld_prune_old_connection_logs($pdo, 30);

$flash = '';
$flashType = 'ok';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = (string)($_POST['csrf'] ?? '');
    if (!hash_equals($csrf, $token)) {
        $flash = 'Помилка перевірки CSRF. Оновіть сторінку.';
        $flashType = 'err';
    } else {
        $act = (string)($_POST['act'] ?? '');
        try {
            // --- Пристрої ---
            if ($act === 'comment') {
                $id9 = (string)($_POST['id_9'] ?? '');
                $comment = mb_substr(trim((string)($_POST['comment'] ?? '')), 0, 500);
                $stmt = $pdo->prepare('UPDATE devices SET comment = ? WHERE id_9 = ?');
                $stmt->execute([$comment, $id9]);
                $flash = 'Коментар для ' . ld_format_id($id9) . ' збережено.';
            } elseif ($act === 'toggle_block') {
                $id9 = (string)($_POST['id_9'] ?? '');
                $newState = ((int)($_POST['block'] ?? 0)) === 1;
                ld_set_device_blocked($pdo, $storageDir, $id9, $newState);
                $flash = $newState
                    ? 'Пристрій ' . ld_format_id($id9) . ' заблоковано (активні сесії розірвано).'
                    : 'Пристрій ' . ld_format_id($id9) . ' розблоковано.';
            } elseif ($act === 'delete') {
                $id9 = (string)($_POST['id_9'] ?? '');
                ld_delete_devices_everywhere($pdo, $storageDir, [$id9], $cfg);
                $flash = 'Пристрій ' . ld_format_id($id9) . ' видалено (локально та на Relay).';
            } elseif ($act === 'bulk_devices' || $act === 'bulk_lr_devices') {
                $tab = ($act === 'bulk_lr_devices') ? 'lanrelay' : 'devices';
                $rawIds = isset($_POST['ids']) && is_array($_POST['ids']) ? $_POST['ids'] : [];
                $ids = [];
                foreach ($rawIds as $rid) {
                    $c = preg_replace('/\D+/', '', (string)$rid) ?? '';
                    if (strlen($c) === 9) {
                        $ids[$c] = $c;
                    }
                }
                $idList = array_values($ids);
                if (empty($idList)) {
                    throw new RuntimeException('Спочатку виберіть хоча б один пристрій галочкою.');
                }
                $op = (string)($_POST['bulk_op'] ?? '');
                if ($op === 'block') {
                    foreach ($idList as $id9) {
                        ld_set_device_blocked($pdo, $storageDir, $id9, true, $cfg);
                    }
                    $flash = 'Заблоковано пристроїв: ' . count($idList) . ' (активні сесії розірвано).';
                } elseif ($op === 'unblock') {
                    foreach ($idList as $id9) {
                        ld_set_device_blocked($pdo, $storageDir, $id9, false, $cfg);
                    }
                    $flash = 'Розблоковано пристроїв: ' . count($idList) . '.';
                } elseif ($op === 'delete') {
                    $delCnt = ld_delete_devices_everywhere($pdo, $storageDir, $idList, $cfg);
                    $flash = 'Видалено пристроїв (локально та на Relay): ' . $delCnt . '.';
                } elseif ($op === 'regen_ip') {
                    $okCnt = 0;
                    foreach ($idList as $id9) {
                        $adminRelayCall('POST', "/lanrelay/device/{$id9}/ip", ['virtual_ip' => 'auto']);
                        $okCnt++;
                    }
                    $flash = 'Призначено нові випадкові IP для пристроїв: ' . $okCnt . '.';
                } elseif ($op === 'join_lr') {
                    $joinCode = strtoupper(trim((string)($_POST['join_code'] ?? '')));
                    $role = ((string)($_POST['role'] ?? 'member')) === 'admin' ? 'admin' : 'member';
                    if ($joinCode === '') {
                        throw new RuntimeException('Виберіть мережу LanRelay для додавання.');
                    }
                    $okCnt = 0;
                    foreach ($idList as $id9) {
                        $adminRelayCall('POST', '/lanrelay/join', ['device_id' => $id9, 'join_code' => $joinCode, 'role' => $role]);
                        $okCnt++;
                    }
                    $flash = 'Додано пристроїв у мережу LanRelay: ' . $okCnt . '.';
                } else {
                    throw new RuntimeException('Невідома масова операція.');
                }
            } elseif ($act === 'bulk_lr_kick') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $rawIds = isset($_POST['ids']) && is_array($_POST['ids']) ? $_POST['ids'] : [];
                $okCnt = 0;
                foreach ($rawIds as $rid) {
                    $c = preg_replace('/\D+/', '', (string)$rid) ?? '';
                    if (strlen($c) !== 9) continue;
                    $adminRelayCall('POST', '/lanrelay/leave', ['group_id' => $gid, 'device_id' => $c]);
                    $okCnt++;
                }
                if ($okCnt === 0) {
                    throw new RuntimeException('Виберіть хоча б одного учасника галочкою.');
                }
                $flash = 'Прибрано учасників з мережі: ' . $okCnt . '.';
            } elseif ($act === 'bulk_users') {
                $tab = 'users';
                $rawIds = isset($_POST['ids']) && is_array($_POST['ids']) ? $_POST['ids'] : [];
                $uids = [];
                foreach ($rawIds as $rid) {
                    $uid = (int)$rid;
                    if ($uid > 0) $uids[$uid] = $uid;
                }
                if (empty($uids)) {
                    throw new RuntimeException('Виберіть хоча б одного користувача галочкою.');
                }
                $op = (string)($_POST['bulk_op'] ?? '');
                foreach ($uids as $uid) {
                    if ($op === 'verify') {
                        $pdo->prepare("UPDATE users SET is_verified = 1, verify_code = '', verify_token = '' WHERE id = ?")->execute([$uid]);
                    } elseif ($op === 'block') {
                        $pdo->prepare('UPDATE users SET is_blocked = 1 WHERE id = ?')->execute([$uid]);
                        ld_revoke_user_sessions($pdo, $uid);
                    } elseif ($op === 'unblock') {
                        $pdo->prepare('UPDATE users SET is_blocked = 0 WHERE id = ?')->execute([$uid]);
                    } elseif ($op === 'delete') {
                        ld_revoke_user_sessions($pdo, $uid);
                        $pdo->prepare('DELETE FROM user_group_shares WHERE owner_user_id = ? OR target_user_id = ?')->execute([$uid, $uid]);
                        $pdo->prepare('DELETE FROM user_contacts WHERE user_id = ?')->execute([$uid]);
                        $pdo->prepare('DELETE FROM user_groups WHERE user_id = ?')->execute([$uid]);
                        $pdo->prepare('DELETE FROM users WHERE id = ?')->execute([$uid]);
                    } else {
                        throw new RuntimeException('Невідома масова операція.');
                    }
                }
                $flash = 'Масова дія для користувачів виконана (' . count($uids) . ').';
            } elseif ($act === 'cleanup') {
                $days = max(1, (int)($_POST['days'] ?? 30));
                $deleted = ld_delete_inactive_devices($pdo, $days);
                $flash = "Видалено неактивних пристроїв (старше {$days} дн.): {$deleted}.";
            // --- Користувачі ---
            } elseif ($act === 'user_toggle_block') {
                $uid = (int)($_POST['user_id'] ?? 0);
                $blk = ((int)($_POST['block'] ?? 0)) === 1 ? 1 : 0;
                $stmt = $pdo->prepare('UPDATE users SET is_blocked = ? WHERE id = ?');
                $stmt->execute([$blk, $uid]);
                if ($blk === 1) {
                    ld_revoke_user_sessions($pdo, $uid);
                }
                $flash = $blk === 1 ? 'Користувача заблоковано (сесії завершено).' : 'Користувача розблоковано.';
            } elseif ($act === 'user_verify') {
                $uid = (int)($_POST['user_id'] ?? 0);
                $stmt = $pdo->prepare("UPDATE users SET is_verified = 1, verify_code = '', verify_token = '' WHERE id = ?");
                $stmt->execute([$uid]);
                $flash = 'Email користувача підтверджено вручну.';
            } elseif ($act === 'user_delete') {
                $uid = (int)($_POST['user_id'] ?? 0);
                ld_revoke_user_sessions($pdo, $uid);
                $pdo->prepare('DELETE FROM user_group_shares WHERE owner_user_id = ? OR target_user_id = ?')->execute([$uid, $uid]);
                $pdo->prepare('DELETE FROM user_contacts WHERE user_id = ?')->execute([$uid]);
                $pdo->prepare('DELETE FROM user_groups WHERE user_id = ?')->execute([$uid]);
                $pdo->prepare('DELETE FROM users WHERE id = ?')->execute([$uid]);
                $flash = 'Користувача та всі його записи видалено.';
            } elseif ($act === 'user_contact_delete') {
                $cid = (string)($_POST['contact_id'] ?? '');
                $uid = (int)($_POST['user_id'] ?? 0);
                $pdo->prepare('DELETE FROM user_contacts WHERE id = ? AND user_id = ?')->execute([$cid, $uid]);
                $flash = 'Запис із книги користувача видалено.';
            // --- Адміністратори ---
            } elseif ($act === 'admin_add') {
                $au = trim((string)($_POST['username'] ?? ''));
                $ap = (string)($_POST['password'] ?? '');
                $role = ((string)($_POST['role'] ?? 'admin')) === 'superadmin' ? 'superadmin' : 'admin';
                if (!preg_match('/^[A-Za-z0-9._-]{2,32}$/', $au)) {
                    throw new RuntimeException('Логін адміна: 2–32 символи (латиниця, цифри, . _ -).');
                }
                if (strlen($ap) < 6) {
                    throw new RuntimeException('Пароль адміна має бути мінімум 6 символів.');
                }
                $ins = $pdo->prepare('INSERT INTO admins (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, 1, ?)');
                $ins->execute([$au, password_hash($ap, PASSWORD_DEFAULT), $role, ld_now()]);
                $flash = "Адміністратора «{$au}» додано.";
            } elseif ($act === 'admin_pass') {
                $aid = (int)($_POST['admin_id'] ?? 0);
                $ap = (string)($_POST['new_password'] ?? '');
                if (strlen($ap) < 6) {
                    throw new RuntimeException('Новий пароль має бути мінімум 6 символів.');
                }
                $pdo->prepare('UPDATE admins SET password_hash = ? WHERE id = ?')->execute([password_hash($ap, PASSWORD_DEFAULT), $aid]);
                $flash = 'Пароль адміністратора оновлено.';
            } elseif ($act === 'admin_toggle') {
                $aid = (int)($_POST['admin_id'] ?? 0);
                $actv = ((int)($_POST['active'] ?? 0)) === 1 ? 1 : 0;
                if ($aid === $curAdminId && $actv === 0) {
                    throw new RuntimeException('Не можна вимкнути власний акаунт адміністратора.');
                }
                $pdo->prepare('UPDATE admins SET is_active = ? WHERE id = ?')->execute([$actv, $aid]);
                $flash = $actv === 1 ? 'Адміністратора активовано.' : 'Адміністратора вимкнено.';
            } elseif ($act === 'admin_delete') {
                $aid = (int)($_POST['admin_id'] ?? 0);
                if ($aid === $curAdminId) {
                    throw new RuntimeException('Не можна видалити власний акаунт адміністратора.');
                }
                $pdo->prepare('DELETE FROM admins WHERE id = ?')->execute([$aid]);
                $flash = 'Адміністратора видалено.';
            // --- Завантаження EXE / APK та версійність ---
            } elseif ($act === 'upload_exe' && isset($_FILES['exe_file'])) {
                $tab = 'settings';
                $f = $_FILES['exe_file'];
                if ($f['error'] !== UPLOAD_ERR_OK) {
                    throw new RuntimeException('Помилка завантаження файлу (код ' . $f['error'] . ').');
                }
                $pkgMap = [
                    'landesk' => ['file' => 'LanDesk.exe', 'ext' => 'exe'],
                    'landesk_client' => ['file' => 'LanDeskClient.exe', 'ext' => 'exe'],
                    'lanrelay' => ['file' => 'LanRelay.exe', 'ext' => 'exe'],
                    'landesk_apk' => ['file' => 'LanDesk.apk', 'ext' => 'apk'],
                    'lanrelay_apk' => ['file' => 'LanRelay.apk', 'ext' => 'apk'],
                ];
                $pkgKey = (string)($_POST['pkg_key'] ?? 'landesk');
                if (!isset($pkgMap[$pkgKey])) {
                    $pkgKey = 'landesk';
                }
                $targetFile = $pkgMap[$pkgKey]['file'];
                $wantExt = $pkgMap[$pkgKey]['ext'];
                if (strtolower(pathinfo((string)$f['name'], PATHINFO_EXTENSION)) !== $wantExt) {
                    throw new RuntimeException("Дозволено лише файл .{$wantExt} для {$targetFile}.");
                }
                $dlDir = __DIR__ . '/downloads';
                if (!is_dir($dlDir)) {
                    @mkdir($dlDir, 0755, true);
                }
                $destPath = $dlDir . '/' . $targetFile;
                if (!move_uploaded_file((string)$f['tmp_name'], $destPath)) {
                    throw new RuntimeException("Не вдалося зберегти downloads/{$targetFile}.");
                }
                $newVer = ltrim(trim((string)($_POST['pkg_version'] ?? '')), 'vV');
                $logUk = trim((string)($_POST['changelog_uk'] ?? ''));
                $logEn = trim((string)($_POST['changelog_en'] ?? ''));
                if ($newVer !== '') {
                    $verFile = $dlDir . '/versions.json';
                    $verData = is_file($verFile) ? (json_decode((string)@file_get_contents($verFile), true) ?: []) : [];
                    if (!is_array($verData)) $verData = [];
                    if (!isset($verData['apps']) || !is_array($verData['apps'])) $verData['apps'] = [];
                    $verData['latest_version'] = $newVer;
                    $verData['updated_at'] = gmdate('c');
                    $verData['apps'][$pkgKey] = [
                        'version' => $newVer,
                        'file' => $targetFile,
                        'url' => ld_base_url() . '/downloads/' . $targetFile,
                        'sha256' => (string)hash_file('sha256', $destPath),
                        'size' => (int)filesize($destPath),
                        'changelog_uk' => $logUk !== '' ? $logUk : (string)($verData['apps'][$pkgKey]['changelog_uk'] ?? ''),
                        'changelog_en' => $logEn !== '' ? $logEn : (string)($verData['apps'][$pkgKey]['changelog_en'] ?? ''),
                    ];
                    @file_put_contents($verFile, json_encode($verData, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
                }
                $flash = "Файл downloads/{$targetFile} оновлено" . ($newVer !== '' ? " (v{$newVer})." : '.');
            } elseif ($act === 'prune_logs') {
                $del = ld_prune_old_connection_logs($pdo, 30);
                $flash = "Очищено старих записів історії (> 30 дн.): {$del}.";
            // --- Налаштування SMTP ---
            } elseif ($act === 'save_smtp') {
                $cfg['smtp_host'] = trim((string)($_POST['smtp_host'] ?? ''));
                $cfg['smtp_port'] = max(1, min(65535, (int)($_POST['smtp_port'] ?? 465)));
                $sec = strtolower(trim((string)($_POST['smtp_secure'] ?? 'ssl')));
                $cfg['smtp_secure'] = in_array($sec, ['ssl', 'tls', 'none'], true) ? $sec : 'ssl';
                $cfg['smtp_user'] = trim((string)($_POST['smtp_user'] ?? ''));
                $newPass = (string)($_POST['smtp_pass'] ?? '');
                if ($newPass !== '') {
                    $cfg['smtp_pass'] = $newPass;
                }
                $cfg['smtp_from'] = trim((string)($_POST['smtp_from'] ?? '')) ?: $cfg['smtp_user'];
                $cfg['smtp_from_name'] = trim((string)($_POST['smtp_from_name'] ?? 'LanDesk')) ?: 'LanDesk';
                if (!ld_save_config($cfg)) {
                    throw new RuntimeException('Не вдалося зберегти storage/config.php.');
                }
                $flash = 'Налаштування SMTP збережено.';
            } elseif ($act === 'test_smtp') {
                $to = trim((string)($_POST['test_email'] ?? ''));
                if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
                    throw new RuntimeException('Вкажіть коректний Email для тесту.');
                }
                $smtp = ld_smtp_config($cfg);
                $smtpErr = null;
                $ok = ld_smtp_send(
                    $smtp,
                    $to,
                    'LanDesk SMTP Test',
                    "Це тестовий лист із панелі керування LanDesk ({$siteTitle}).\nSMTP працює коректно!",
                    $smtpErr
                );
                if (!$ok) {
                    throw new RuntimeException($smtpErr ?: 'Не вдалося надіслати лист.');
                }
                $flash = "Тестовий лист успішно надіслано на {$to}.";
            // --- Налаштування зовнішнього Relay / LanRelay ---
            } elseif ($act === 'save_relay_settings') {
                $retTab = (string)($_POST['return_tab'] ?? 'settings');
                $tab = in_array($retTab, ['monitor', 'lanrelay', 'settings'], true) ? $retTab : 'settings';
                $rawUrl = trim((string)($_POST['external_relay_url'] ?? ''));
                if ($rawUrl !== '') {
                    if (!preg_match('#^https?://#i', $rawUrl)) {
                        $rawUrl = 'https://' . $rawUrl;
                    }
                    $rawUrl = preg_replace('#/relay\.php$#i', '', rtrim($rawUrl, '/')) ?? rtrim($rawUrl, '/');
                    $rawUrl = rtrim($rawUrl, '/');
                }
                $cfg['external_relay_url'] = $rawUrl;
                $newAdminTok = trim((string)($_POST['relay_admin_secret'] ?? ''));
                if (!empty($_POST['clear_relay_admin_secret'])) {
                    $cfg['relay_admin_secret'] = '';
                } elseif ($newAdminTok !== '') {
                    $cfg['relay_admin_secret'] = $newAdminTok;
                }
                if (!ld_save_config($cfg)) {
                    throw new RuntimeException('Не вдалося зберегти storage/config.php.');
                }
                $extBase = ld_external_relay_base($cfg);
                $relayAdminSecret = ld_external_relay_admin_token($cfg);
                $tokMsg = trim((string)($cfg['relay_admin_secret'] ?? '')) !== ''
                    ? ' • окремий Admin-токен активний.'
                    : ' • використовується базовий X-Relay-Token.';
                $flash = ($rawUrl !== ''
                    ? "Адресу Relay / LanRelay оновлено: {$rawUrl}"
                    : 'Зовнішній Relay URL очищено (використовується автовизначення / локальний режим).') . $tokMsg;
            } elseif ($act === 'test_relay_conn') {
                $retTab = (string)($_POST['return_tab'] ?? 'monitor');
                $tab = in_array($retTab, ['monitor', 'lanrelay', 'settings'], true) ? $retTab : 'monitor';
                $t0 = microtime(true);
                $st = $adminRelayCall('GET', '/admin/stats');
                $ms = (int)round((microtime(true) - $t0) * 1000);
                $flash = sprintf(
                    'Зв\'язок з Relay ОК (%d мс) • v%s • онлайн: %d • мереж: %d • сесій: %d.',
                    $ms,
                    (string)($st['version'] ?? '?'),
                    (int)($st['online_devices'] ?? 0),
                    (int)($st['groups'] ?? 0),
                    (int)($st['active_sessions'] ?? 0)
                );
            } elseif ($act === 'admin_close_session') {
                $tab = 'monitor';
                $sid = strtolower(trim((string)($_POST['sid'] ?? '')));
                if (!preg_match('/^[a-f0-9]{16,64}$/', $sid)) {
                    throw new RuntimeException('Некоректний ідентифікатор сесії.');
                }
                $adminRelayCall('POST', '/admin/session/close', ['sid' => $sid]);
                $flash = 'Сесію ' . substr($sid, 0, 12) . '… примусово завершено.';
            // --- Керування LanRelay, IP-пулом та VRF ---
            } elseif ($act === 'admin_lr_set_ip') {
                $tab = 'lanrelay';
                $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                $vip = trim((string)($_POST['virtual_ip'] ?? 'auto'));
                if (strlen($devId) !== 9) {
                    throw new RuntimeException('Некоректний 9-значний ID пристрою.');
                }
                $res = $adminRelayCall('POST', "/lanrelay/device/{$devId}/ip", ['virtual_ip' => $vip !== '' ? $vip : 'auto']);
                $assigned = (string)($res['device']['virtual_ip'] ?? '');
                $flash = 'Для ' . ld_format_id($devId) . " призначено LanRelay IP: {$assigned}";
            } elseif ($act === 'admin_lr_create_group') {
                $tab = 'lanrelay';
                $gName = trim((string)($_POST['name'] ?? ''));
                $gOwner = trim((string)($_POST['owner'] ?? '')) ?: $curAdminUser;
                $gMode = ((string)($_POST['mode'] ?? 'mesh')) === 'admin_only' ? 'admin_only' : 'mesh';
                $gDist = (int)($_POST['distance'] ?? 10);
                $gDist = $gDist <= 0 ? 10 : min(255, $gDist);
                if ($gName === '') {
                    throw new RuntimeException('Вкажіть назву мережі.');
                }
                $adminRelayCall('POST', '/lanrelay/groups', ['name' => $gName, 'owner' => $gOwner, 'mode' => $gMode, 'distance' => $gDist]);
                $flash = "Мережу «{$gName}» створено (власник: {$gOwner}, дистанція: {$gDist}).";
            } elseif ($act === 'admin_lr_update_group') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $gName = trim((string)($_POST['name'] ?? ''));
                $gMode = ((string)($_POST['mode'] ?? 'mesh')) === 'admin_only' ? 'admin_only' : 'mesh';
                $gDist = (int)($_POST['distance'] ?? 10);
                $gDist = $gDist <= 0 ? 10 : min(255, $gDist);
                $adminRelayCall('PUT', "/lanrelay/groups/{$gid}", ['name' => $gName, 'mode' => $gMode, 'distance' => $gDist]);
                $flash = 'Налаштування мережі оновлено.';
            } elseif ($act === 'admin_lr_vpn_add') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $vName = trim((string)($_POST['vpn_name'] ?? ''));
                $vProto = strtolower(trim((string)($_POST['vpn_protocol'] ?? 'wireguard')));
                if (!in_array($vProto, ['wireguard', 'l2tp', 'pptp', 'both'], true)) {
                    $vProto = 'both';
                }
                $vUser = trim((string)($_POST['vpn_username'] ?? ''));
                $vPass = trim((string)($_POST['vpn_password'] ?? ''));
                $res = $adminRelayCall('POST', "/lanrelay/groups/{$gid}/vpn-clients", [
                    'name' => $vName,
                    'protocol' => $vProto,
                    'username' => $vProto === 'wireguard' ? '' : $vUser,
                    'password' => $vProto === 'wireguard' ? '' : $vPass,
                ]);
                $vip = (string)($res['vpn_client']['virtual_ip'] ?? '');
                $flash = "VPN-клієнт «{$vName}» створено" . ($vip !== '' ? " (IP: {$vip})." : '.');
            } elseif ($act === 'admin_lr_vpn_toggle') {
                $tab = 'lanrelay';
                $vid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['vpn_id'] ?? '')) ?? '';
                $enabled = ((int)($_POST['enabled'] ?? 0)) === 1;
                $adminRelayCall('POST', "/lanrelay/vpn-clients/{$vid}/toggle", ['enabled' => $enabled]);
                $flash = $enabled ? 'VPN-клієнт увімкнено.' : 'VPN-клієнт вимкнено.';
            } elseif ($act === 'admin_lr_vpn_delete') {
                $tab = 'lanrelay';
                $vid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['vpn_id'] ?? '')) ?? '';
                $adminRelayCall('DELETE', "/lanrelay/vpn-clients/{$vid}");
                $flash = 'VPN-клієнт видалено.';
            } elseif ($act === 'admin_lr_uplink_add') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $uName = trim((string)($_POST['uplink_name'] ?? ''));
                $uProto = strtolower(trim((string)($_POST['uplink_protocol'] ?? 'wireguard')));
                if (!in_array($uProto, ['wireguard', 'pptp', 'l2tp'], true)) {
                    $uProto = 'wireguard';
                }
                $res = $adminRelayCall('POST', "/lanrelay/groups/{$gid}/vpn-uplinks", [
                    'name' => $uName,
                    'protocol' => $uProto,
                    'wg_config' => trim((string)($_POST['wg_config'] ?? '')),
                    'wg_priv_key' => trim((string)($_POST['wg_priv_key'] ?? '')),
                    'wg_server_pub' => trim((string)($_POST['wg_server_pub'] ?? '')),
                    'wg_preshared' => trim((string)($_POST['wg_preshared'] ?? '')),
                    'wg_endpoint' => trim((string)($_POST['wg_endpoint'] ?? '')),
                    'wg_address' => trim((string)($_POST['wg_address'] ?? '')),
                    'server_host' => trim((string)($_POST['server_host'] ?? '')),
                    'username' => trim((string)($_POST['uplink_username'] ?? '')),
                    'password' => trim((string)($_POST['uplink_password'] ?? '')),
                    'ipsec_psk' => trim((string)($_POST['ipsec_psk'] ?? '')),
                    'require_mppe' => !empty($_POST['require_mppe']),
                ]);
                $uvip = (string)($res['vpn_uplink']['virtual_ip'] ?? '');
                $flash = "Зовнішній VPN-аплинк «{$uName}» додано" . ($uvip !== '' ? " (IP: {$uvip})." : '.');
            } elseif ($act === 'admin_lr_uplink_toggle') {
                $tab = 'lanrelay';
                $uid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['uplink_id'] ?? '')) ?? '';
                $enabled = ((int)($_POST['enabled'] ?? 0)) === 1;
                $adminRelayCall('POST', "/lanrelay/vpn-uplinks/{$uid}/toggle", ['enabled' => $enabled]);
                $flash = $enabled ? 'VPN-аплинк увімкнено.' : 'VPN-аплинк вимкнено.';
            } elseif ($act === 'admin_lr_uplink_delete') {
                $tab = 'lanrelay';
                $uid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['uplink_id'] ?? '')) ?? '';
                $adminRelayCall('DELETE', "/lanrelay/vpn-uplinks/{$uid}");
                $flash = 'VPN-аплинк видалено.';
            } elseif ($act === 'admin_lr_delete_group') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $adminRelayCall('DELETE', "/lanrelay/groups/{$gid}");
                $flash = 'Мережу видалено.';
            } elseif ($act === 'admin_lr_regen_code') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $res = $adminRelayCall('POST', "/lanrelay/groups/{$gid}/regenerate-code", []);
                $newCode = (string)($res['group']['join_code'] ?? '');
                $flash = "Новий код запрошення: {$newCode}";
            } elseif ($act === 'admin_lr_join_device') {
                $tab = 'lanrelay';
                $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                $joinCode = strtoupper(trim((string)($_POST['join_code'] ?? '')));
                $role = ((string)($_POST['role'] ?? 'member')) === 'admin' ? 'admin' : 'member';
                if (strlen($devId) !== 9 || $joinCode === '') {
                    throw new RuntimeException('Вкажіть 9-значний ID та код запрошення.');
                }
                $res = $adminRelayCall('POST', '/lanrelay/join', ['device_id' => $devId, 'join_code' => $joinCode, 'role' => $role]);
                $assigned = (string)($res['device']['virtual_ip'] ?? '');
                $flash = 'Пристрій ' . ld_format_id($devId) . ' додано до мережі' . ($assigned !== '' ? " (IP: {$assigned})." : '.');
            } elseif ($act === 'admin_lr_member_role') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                $role = ((string)($_POST['role'] ?? 'member')) === 'admin' ? 'admin' : 'member';
                $adminRelayCall('POST', "/lanrelay/groups/{$gid}/member-role", ['device_id' => $devId, 'role' => $role]);
                $flash = 'Роль учасника оновлено.';
            } elseif ($act === 'admin_lr_kick_member') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                $adminRelayCall('POST', '/lanrelay/leave', ['group_id' => $gid, 'device_id' => $devId]);
                $flash = 'Пристрій видалено з мережі.';
            } elseif ($act === 'admin_lr_save_routes') {
                $tab = 'lanrelay';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $rawJson = (string)($_POST['routes_json'] ?? '[]');
                $decoded = json_decode($rawJson, true);
                if (!is_array($decoded)) {
                    throw new RuntimeException('Некоректний формат маршрутів.');
                }
                $clean = [];
                foreach ($decoded as $rt) {
                    if (!is_array($rt)) continue;
                    $kind = strtolower(trim((string)($rt['kind'] ?? '')));
                    if (!in_array($kind, ['domain', 'subnet', 'exit'], true)) continue;
                    $target = trim((string)($rt['target'] ?? ''));
                    if ($kind === 'exit' && $target === '') $target = '0.0.0.0/0';
                    if ($target === '') continue;
                    $clean[] = [
                        'id' => (string)($rt['id'] ?? ''),
                        'kind' => $kind,
                        'target' => $target,
                        'primary_device_id' => preg_replace('/\D+/', '', (string)($rt['primary_device_id'] ?? '')) ?? '',
                        'backup_device_id' => preg_replace('/\D+/', '', (string)($rt['backup_device_id'] ?? '')) ?? '',
                        'enabled' => !isset($rt['enabled']) || (bool)$rt['enabled'],
                    ];
                }
                $op = (string)($_POST['route_op'] ?? '');
                if ($op === 'add') {
                    $newKind = strtolower(trim((string)($_POST['new_kind'] ?? 'domain')));
                    $newTarget = trim((string)($_POST['new_target'] ?? ''));
                    if ($newKind === 'exit' && $newTarget === '') $newTarget = '0.0.0.0/0';
                    $newPrimary = preg_replace('/\D+/', '', (string)($_POST['new_primary'] ?? '')) ?? '';
                    $newBackup = preg_replace('/\D+/', '', (string)($_POST['new_backup'] ?? '')) ?? '';
                    if ($newTarget !== '' && $newPrimary !== '') {
                        $clean[] = [
                            'id' => bin2hex(random_bytes(4)),
                            'kind' => in_array($newKind, ['domain', 'subnet', 'exit'], true) ? $newKind : 'domain',
                            'target' => $newTarget,
                            'primary_device_id' => $newPrimary,
                            'backup_device_id' => $newBackup,
                            'enabled' => true,
                        ];
                    }
                } elseif ($op === 'delete') {
                    $delId = (string)($_POST['route_id'] ?? '');
                    $clean = array_values(array_filter($clean, static fn(array $r): bool => (string)($r['id'] ?? '') !== $delId));
                }
                $adminRelayCall('PUT', "/lanrelay/groups/{$gid}/routes", ['routes' => $clean]);
                $flash = 'Маршрути VRF збережено.';
            }
        } catch (Throwable $e) {
            $flash = 'Помилка: ' . $e->getMessage();
            $flashType = 'err';
        }
    }
}

// Збір статистики (синхронізація із зовнішнім Go-релеєм, якщо увімкнений)
ld_sync_external_devices($pdo, $cfg);
$extDevicesList = [];
$virtualIpMap = [];
$relayStats = null;
$allLrGroups = [];
$adminVpnInfo = null;
$adminVpnClientsByGroup = [];
$adminVpnUplinksByGroup = [];
$lrAdminError = '';
if ($extBase !== '' && $relayAdminSecret !== '') {
    $dResp = ld_external_relay_http($extBase, $relayAdminSecret, 'GET', '/admin/devices', null, 3.0);
    if ($dResp['status'] === 200 && $dResp['body'] !== '') {
        $dJson = json_decode($dResp['body'], true);
        if (is_array($dJson) && !empty($dJson['ok']) && isset($dJson['devices']) && is_array($dJson['devices'])) {
            $extDevicesList = $dJson['devices'];
            foreach ($extDevicesList as $ed) {
                $eid = (string)($ed['device_id'] ?? '');
                $evip = (string)($ed['virtual_ip'] ?? '');
                if ($eid !== '' && $evip !== '') {
                    $virtualIpMap[$eid] = $evip;
                }
            }
        }
    }
    $gResp = ld_external_relay_http($extBase, $relayAdminSecret, 'GET', '/lanrelay/groups', null, 2.5);
    if ($gResp['status'] === 200 && $gResp['body'] !== '') {
        $gJson = json_decode($gResp['body'], true);
        if (is_array($gJson) && !empty($gJson['ok']) && isset($gJson['groups']) && is_array($gJson['groups'])) {
            $allLrGroups = $gJson['groups'];
        }
    }
    if ($tab === 'monitor' || $tab === 'lanrelay') {
        $sResp = ld_external_relay_http($extBase, $relayAdminSecret, 'GET', '/admin/stats', null, 3.0);
        if ($sResp['status'] === 200 && $sResp['body'] !== '') {
            $sJson = json_decode($sResp['body'], true);
            if (is_array($sJson) && !empty($sJson['ok'])) {
                $relayStats = $sJson;
            }
        }
        $viResp = ld_external_relay_http($extBase, $relayAdminSecret, 'GET', '/lanrelay/vpn-info', null, 2.5);
        if ($viResp['status'] === 200 && $viResp['body'] !== '') {
            $viJson = json_decode($viResp['body'], true);
            if (is_array($viJson) && !empty($viJson['ok'])) {
                $adminVpnInfo = $viJson;
            }
        }
        if ($tab === 'lanrelay') {
            foreach ($allLrGroups as $lgRow) {
                $lgRowId = (string)($lgRow['id'] ?? '');
                if ($lgRowId === '') continue;
                $vcResp = ld_external_relay_http($extBase, $relayAdminSecret, 'GET', "/lanrelay/groups/{$lgRowId}/vpn-clients", null, 2.5);
                if ($vcResp['status'] === 200 && $vcResp['body'] !== '') {
                    $vcJson = json_decode($vcResp['body'], true);
                    if (is_array($vcJson) && !empty($vcJson['ok']) && isset($vcJson['vpn_clients']) && is_array($vcJson['vpn_clients'])) {
                        $adminVpnClientsByGroup[$lgRowId] = $vcJson['vpn_clients'];
                    }
                }
                $ulResp = ld_external_relay_http($extBase, $relayAdminSecret, 'GET', "/lanrelay/groups/{$lgRowId}/vpn-uplinks", null, 2.5);
                if ($ulResp['status'] === 200 && $ulResp['body'] !== '') {
                    $ulJson = json_decode($ulResp['body'], true);
                    if (is_array($ulJson) && !empty($ulJson['ok']) && isset($ulJson['vpn_uplinks']) && is_array($ulJson['vpn_uplinks'])) {
                        $adminVpnUplinksByGroup[$lgRowId] = $ulJson['vpn_uplinks'];
                    }
                }
            }
        }
        if ($relayStats === null && empty($extDevicesList)) {
            $lrAdminError = 'Не вдалося підключитися до сервера Relay / LanRelay: ' . $extBase;
        }
    }
} elseif ($tab === 'monitor' || $tab === 'lanrelay') {
    $lrAdminError = 'Зовнішній сервер Relay / LanRelay ще не налаштований. Вкажіть адресу на вкладці «⚙ Клієнт / Сервер».';
}

$allDevices = $pdo->query('SELECT * FROM devices ORDER BY last_seen DESC')->fetchAll();
$allDeviceIds = array_map(static fn($row) => (string)$row['id_9'], $allDevices);
$onlineMap = ld_check_rooms_online_map($cfg, $allDeviceIds);
$nowTs = time();
$countTotal = count($allDevices);
$countOnline = 0;
$countBlocked = 0;
$countInactive30 = 0;

$q = trim((string)($_GET['q'] ?? ''));
$filter = (string)($_GET['filter'] ?? 'all');
$devices = [];
foreach ($allDevices as $d) {
    $id9 = (string)$d['id_9'];
    $blocked = ((int)$d['is_blocked']) === 1 || ld_is_block_marker_set($storageDir, $id9);
    $online = !$blocked && !empty($onlineMap[$id9]);
    $lastTs = strtotime((string)$d['last_seen']) ?: 0;
    $inactive30 = ($nowTs - $lastTs) > (30 * 86400);
    $vip = (string)($virtualIpMap[$id9] ?? '');

    if ($online) $countOnline++;
    if ($blocked) $countBlocked++;
    if ($inactive30) $countInactive30++;

    $d['_online'] = $online;
    $d['_blocked'] = $blocked;
    $d['_inactive30'] = $inactive30;
    $d['_virtual_ip'] = $vip;

    if ($filter === 'online' && !$online) continue;
    if ($filter === 'offline' && ($online || $blocked)) continue;
    if ($filter === 'blocked' && !$blocked) continue;
    if ($q !== '') {
        $qDigits = preg_replace('/\D+/', '', $q) ?? '';
        $hay = mb_strtolower($id9 . ' ' . $d['hostname'] . ' ' . $d['local_ip'] . ' ' . $d['public_ip'] . ' ' . $vip . ' ' . $d['comment']);
        if (mb_strpos($hay, mb_strtolower($q)) === false && ($qDigits === '' || strpos($id9, $qDigits) === false)) {
            continue;
        }
    }
    $devices[] = $d;
}

$countUsers = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
$countAdmins = (int)$pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn();
$countLogs = (int)$pdo->query('SELECT COUNT(*) FROM connection_logs')->fetchColumn();
$relayUrlDisplay = ld_base_url() . '/relay.php';
?>
<!DOCTYPE html>
<html lang="uk">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Адмін-кабінет LanDesk v2.0 — <?= ld_h($siteTitle) ?></title>
    <link rel="icon" type="image/svg+xml" href="assets/favicon.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <link rel="stylesheet" href="assets/style.css?v=<?= (int)@filemtime(__DIR__ . '/assets/style.css') ?>">
</head>
<body>
<header class="topbar">
    <div class="topbar-inner">
        <a class="brand" href="index.php">
            <img src="assets/favicon.svg" alt="LanDesk" width="34" height="34" style="border-radius:9px;">
            <span>LanDesk</span>
            <span class="badge-lan">Адмін v2.0 • <?= ld_h($curAdminUser) ?></span>
        </a>
        <div class="nav-links">
            <a class="btn btn-secondary btn-sm" href="index.php">На сайт</a>
            <a class="btn btn-secondary btn-sm" href="admin.php?tab=<?= ld_h($tab) ?>">Оновити</a>
            <a class="btn btn-danger btn-sm" href="admin.php?logout=1">Вийти</a>
        </div>
    </div>
</header>

<main class="container">
    <?php if ($flash): ?>
        <div class="alert <?= $flashType === 'err' ? 'alert-err' : 'alert-ok' ?>"><?= ld_h($flash) ?></div>
    <?php endif; ?>

    <!-- Статистика -->
    <div class="grid-4" style="margin-bottom:14px;">
        <div class="stat-card">
            <div class="stat-label">Всього пристроїв</div>
            <div class="stat-value"><?= $countTotal ?></div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Онлайн зараз</div>
            <div class="stat-value online"><?= $countOnline ?></div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Заблоковано</div>
            <div class="stat-value blocked"><?= $countBlocked ?></div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Користувачів</div>
            <div class="stat-value warn"><?= $countUsers ?></div>
        </div>
    </div>

    <!-- Вкладки адмін-панелі -->
    <nav class="admin-tabs">
        <a class="admin-tab <?= $tab === 'devices' ? 'active' : '' ?>" href="admin.php?tab=devices">💻 Пристрої <span class="tab-badge"><?= $countTotal ?></span></a>
        <a class="admin-tab <?= $tab === 'monitor' ? 'active' : '' ?>" href="admin.php?tab=monitor">📡 Моніторинг</a>
        <a class="admin-tab <?= $tab === 'lanrelay' ? 'active' : '' ?>" href="admin.php?tab=lanrelay">🌐 Мережі LanRelay <span class="tab-badge"><?= count($allLrGroups) ?></span></a>
        <a class="admin-tab <?= $tab === 'history' ? 'active' : '' ?>" href="admin.php?tab=history">🕒 Історія (30 дн.) <span class="tab-badge"><?= $countLogs ?></span></a>
        <a class="admin-tab <?= $tab === 'users' ? 'active' : '' ?>" href="admin.php?tab=users">👤 Користувачі <span class="tab-badge"><?= $countUsers ?></span></a>
        <a class="admin-tab <?= $tab === 'admins' ? 'active' : '' ?>" href="admin.php?tab=admins">🛡 Адміністратори <span class="tab-badge"><?= $countAdmins ?></span></a>
        <a class="admin-tab <?= $tab === 'settings' ? 'active' : '' ?>" href="admin.php?tab=settings">⚙ Клієнт / Сервер</a>
    </nav>

    <?php if ($tab === 'devices'): ?>
        <div class="card">
            <div class="toolbar">
                <form method="get" class="toolbar-group" style="flex:1;min-width:260px;">
                    <input type="hidden" name="tab" value="devices">
                    <input type="text" name="q" value="<?= ld_h($q) ?>" placeholder="Пошук за ID, іменем ПК, IP або коментарем..." style="max-width:340px;">
                    <input type="hidden" name="filter" value="<?= ld_h($filter) ?>">
                    <button type="submit" class="btn btn-secondary btn-sm">Знайти</button>
                    <a href="admin.php?tab=devices&filter=all" class="btn btn-sm <?= $filter === 'all' ? 'btn-primary' : 'btn-secondary' ?>">Усі</a>
                    <a href="admin.php?tab=devices&filter=online" class="btn btn-sm <?= $filter === 'online' ? 'btn-primary' : 'btn-secondary' ?>">Онлайн</a>
                    <a href="admin.php?tab=devices&filter=offline" class="btn btn-sm <?= $filter === 'offline' ? 'btn-primary' : 'btn-secondary' ?>">Офлайн</a>
                    <a href="admin.php?tab=devices&filter=blocked" class="btn btn-sm <?= $filter === 'blocked' ? 'btn-primary' : 'btn-secondary' ?>">Блок</a>
                </form>

                <form method="post" class="toolbar-group" onsubmit="return confirm('Видалити всі неактивні пристрої старше вказаного числа днів?');">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="cleanup">
                    <span style="font-size:12px;color:var(--text-sec);">Старше</span>
                    <input type="number" name="days" value="30" min="1" max="3650" style="width:72px;padding:6px 8px;font-size:12px;">
                    <span style="font-size:12px;color:var(--text-sec);">дн.</span>
                    <button type="submit" class="btn btn-danger btn-sm">Очистити старі</button>
                </form>
            </div>

            <form method="post" id="bulkDevicesForm" class="inline-panel" style="padding:8px 12px;margin:0 0 10px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                <input type="hidden" name="act" value="bulk_devices">
                <input type="hidden" name="bulk_op" value="">
                <span style="font-size:12px;font-weight:600;color:var(--text-sec);">Вибрано: <strong id="dev-chk-count">0</strong></span>
                <button type="button" class="btn btn-secondary btn-xs" onclick="ldSubmitBulk('bulkDevicesForm','dev-chk','block','Заблокувати вибрані пристрої?')">⛔ Блок.</button>
                <button type="button" class="btn btn-success btn-xs" onclick="ldSubmitBulk('bulkDevicesForm','dev-chk','unblock')">✓ Розбл.</button>
                <button type="button" class="btn btn-danger btn-xs" onclick="ldSubmitBulk('bulkDevicesForm','dev-chk','delete','Видалити вибрані пристрої з бази та Relay?')">🗑 Видалити</button>
                <?php if (!empty($allLrGroups)): ?>
                    <span style="color:var(--border);">|</span>
                    <select name="join_code" style="width:auto;padding:3px 7px;font-size:12px;">
                        <?php foreach ($allLrGroups as $gOpt): ?>
                            <option value="<?= ld_h((string)($gOpt['join_code'] ?? '')) ?>"><?= ld_h((string)($gOpt['name'] ?? '')) ?> (<?= ld_h((string)($gOpt['join_code'] ?? '')) ?>)</option>
                        <?php endforeach; ?>
                    </select>
                    <select name="role" style="width:auto;padding:3px 7px;font-size:12px;">
                        <option value="member">Member</option>
                        <option value="admin">★ Admin</option>
                    </select>
                    <button type="button" class="btn btn-primary btn-xs" onclick="ldSubmitBulk('bulkDevicesForm','dev-chk','join_lr')">🌐 У мережу</button>
                <?php endif; ?>
            </form>

            <div class="sheet-wrap">
                <table class="sheet-table">
                    <thead>
                    <tr>
                        <th style="width:30px;text-align:center;"><input type="checkbox" title="Вибрати всі" onclick="ldToggleAll('dev-chk', this.checked)"></th>
                        <th>Статус</th>
                        <th>ID</th>
                        <th>ПК</th>
                        <th>LAN IP</th>
                        <th>LanRelay IP</th>
                        <th>WAN IP</th>
                        <th>Коментар</th>
                        <th>Активність</th>
                        <th style="text-align:center;">Входів</th>
                        <th>Дії</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($devices)): ?>
                        <tr><td colspan="11" style="text-align:center;color:var(--text-muted);padding:26px;">Пристроїв за вибраним фільтром немає.</td></tr>
                    <?php else: ?>
                        <?php foreach ($devices as $d):
                            $id9 = (string)$d['id_9'];
                            $blocked = (bool)$d['_blocked'];
                            $online = (bool)$d['_online'];
                            $vip = (string)($d['_virtual_ip'] ?? '');
                            $lastTs = strtotime((string)$d['last_seen']) ?: 0;
                            $lastShort = $lastTs > 0 ? date('d.m H:i', $lastTs) : (string)$d['last_seen'];
                            $seenTitle = 'Рег: ' . (string)$d['first_seen'] . ' | Був: ' . (string)$d['last_seen'];
                        ?>
                            <tr>
                                <td style="text-align:center;"><input type="checkbox" class="dev-chk" value="<?= ld_h($id9) ?>" onchange="ldUpdateCount('dev-chk')"></td>
                                <td>
                                    <?php if ($blocked): ?>
                                        <span class="pill pill-blocked">⛔ Блок</span>
                                    <?php elseif ($online): ?>
                                        <span class="pill pill-online">● Онлайн</span>
                                    <?php else: ?>
                                        <span class="pill pill-offline">○ Офлайн</span>
                                    <?php endif; ?>
                                </td>
                                <td class="id-cell"><?= ld_h(ld_format_id($id9)) ?></td>
                                <td><span style="font-weight:600;"><?= ld_h((string)$d['hostname'] ?: '—') ?></span> <span class="ver-tag">v<?= ld_h((string)$d['app_version'] ?: '?') ?></span></td>
                                <td class="mono"><?= ld_h((string)$d['local_ip'] ?: '—') ?></td>
                                <td class="mono" style="font-weight:700;color:var(--accent);"><?= $vip !== '' ? ld_h($vip) : '—' ?></td>
                                <td class="mono" style="color:var(--text-sec);"><?= ld_h((string)$d['public_ip'] ?: '—') ?></td>
                                <td class="sheet-comment-cell">
                                    <form method="post" class="sheet-comment-form">
                                        <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                        <input type="hidden" name="act" value="comment">
                                        <input type="hidden" name="id_9" value="<?= ld_h($id9) ?>">
                                        <input type="text" name="comment" value="<?= ld_h((string)$d['comment']) ?>" placeholder="Додати нотатку...">
                                        <button type="submit" class="btn btn-secondary btn-xs" title="Зберегти">✓</button>
                                    </form>
                                </td>
                                <td class="mono" title="<?= ld_h($seenTitle) ?>" style="color:<?= $d['_inactive30'] ? 'var(--warn)' : 'var(--text-sec)' ?>;"><?= ld_h($lastShort) ?></td>
                                <td style="text-align:center;font-weight:700;"><?= (int)$d['total_connections'] ?></td>
                                <td>
                                    <div class="sheet-actions">
                                        <form method="post" style="margin:0;">
                                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                            <input type="hidden" name="act" value="toggle_block">
                                            <input type="hidden" name="id_9" value="<?= ld_h($id9) ?>">
                                            <input type="hidden" name="block" value="<?= $blocked ? '0' : '1' ?>">
                                            <button type="submit" class="btn btn-xs <?= $blocked ? 'btn-success' : 'btn-secondary' ?>"><?= $blocked ? 'Розбл.' : 'Блок.' ?></button>
                                        </form>
                                        <form method="post" style="margin:0;" onsubmit="return confirm('Видалити пристрій <?= ld_h(ld_format_id($id9)) ?>?');">
                                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                            <input type="hidden" name="act" value="delete">
                                            <input type="hidden" name="id_9" value="<?= ld_h($id9) ?>">
                                            <button type="submit" class="btn btn-danger btn-xs">Видал.</button>
                                        </form>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>

    <?php elseif ($tab === 'monitor'): ?>
        <?php if ($lrAdminError !== ''): ?>
            <div class="alert alert-err"><?= ld_h($lrAdminError) ?></div>
        <?php endif; ?>

        <!-- Статус Relay-сервера -->
        <div class="card">
            <div class="toolbar">
                <div>
                    <h3 style="margin:0 0 4px;">📡 Стан сервера Relay / LanRelay</h3>
                    <div style="font-size:12.5px;color:var(--text-sec);display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                        <span>Endpoint: <code class="mono"><?= ld_h($extBase !== '' ? $extBase : 'не задано') ?></code></span>
                        <span>•</span>
                        <span>UDP порт: <code class="mono">5981</code></span>
                        <span>•</span>
                        <span>Пул: <code class="mono">100.64.0.0/10</code></span>
                        <span class="pill pill-online">🛡 Прямий обхід: *.hostnet.space</span>
                        <?php if (is_array($adminVpnInfo)): ?>
                            <span class="pill <?= !empty($adminVpnInfo['vpn_bridge_active']) ? 'pill-online' : 'pill-offline' ?>">
                                <?= !empty($adminVpnInfo['vpn_bridge_active']) ? '● VPN Bridge UP' : '○ VPN Bridge OFF' ?>
                                (<?= (int)($adminVpnInfo['vpn_clients_count'] ?? 0) ?>)
                            </span>
                        <?php endif; ?>
                    </div>
                </div>
                <div class="toolbar-group">
                    <?php if ($relayStats !== null): ?>
                        <span class="pill pill-online">● Онлайн • v<?= ld_h((string)($relayStats['version'] ?? '?')) ?></span>
                    <?php else: ?>
                        <span class="pill pill-blocked">○ Недоступний</span>
                    <?php endif; ?>
                    <form method="post" style="display:inline;margin:0;">
                        <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                        <input type="hidden" name="act" value="test_relay_conn">
                        <input type="hidden" name="return_tab" value="monitor">
                        <button type="submit" class="btn btn-primary btn-sm">🔍 Перевірити зв'язок</button>
                    </form>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=monitor">↻ Оновити</a>
                </div>
            </div>
            <form method="post" class="inline-panel" style="padding:8px 12px;margin:10px 0 8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                <input type="hidden" name="act" value="save_relay_settings">
                <input type="hidden" name="return_tab" value="monitor">
                <span style="font-size:12px;font-weight:600;color:var(--text-sec);">URL Relay:</span>
                <input type="text" name="external_relay_url" class="mono" value="<?= ld_h((string)($cfg['external_relay_url'] ?? $extBase)) ?>" placeholder="https://relay.hostnet.space" style="flex:1;min-width:190px;padding:5px 9px;font-size:12.5px;">
                <span style="font-size:12px;font-weight:600;color:var(--text-sec);">Admin-токен:</span>
                <input type="password" name="relay_admin_secret" class="mono" value="" autocomplete="new-password" placeholder="<?= trim((string)($cfg['relay_admin_secret'] ?? '')) !== '' ? '•••••••• (налаштовано)' : 'не задано (вставте LANDESK_ADMIN_TOKEN)' ?>" style="flex:1;min-width:190px;padding:5px 9px;font-size:12.5px;">
                <?php if (trim((string)($cfg['relay_admin_secret'] ?? '')) !== ''): ?>
                    <span class="pill pill-online" style="font-size:11px;">🔒 Окремий</span>
                <?php else: ?>
                    <span class="pill pill-offline" style="font-size:11px;color:#b45309;background:#fef3c7;">⚠ Спільний</span>
                <?php endif; ?>
                <button type="submit" class="btn btn-secondary btn-xs" style="height:30px;">Зберегти</button>
            </form>
            <?php if ($relayStats !== null):
                $ldFmtBytes = static function (int $bytes): string {
                    if ($bytes >= 1099511627776) return number_format($bytes / 1099511627776, 2) . ' TB';
                    if ($bytes >= 1073741824) return number_format($bytes / 1073741824, 2) . ' GB';
                    if ($bytes >= 1048576) return number_format($bytes / 1048576, 2) . ' MB';
                    if ($bytes >= 1024) return number_format($bytes / 1024, 1) . ' KB';
                    return $bytes . ' B';
                };
                $ldFmtBps = static function (float $bps): string {
                    if ($bps >= 1048576) return number_format($bps / 1048576, 2) . ' MB/s';
                    if ($bps >= 1024) return number_format($bps / 1024, 1) . ' KB/s';
                    return (int)round($bps) . ' B/s';
                };
                $ldFmtUptime = static function (int $sec): string {
                    $d = intdiv($sec, 86400);
                    $h = intdiv($sec % 86400, 3600);
                    $m = intdiv($sec % 3600, 60);
                    if ($d > 0) return "{$d}d {$h}h {$m}m";
                    if ($h > 0) return "{$h}h {$m}m";
                    return "{$m}m " . ($sec % 60) . 's';
                };
                $barColor = static function (float $pct): string {
                    if ($pct >= 85) return '#dc2626';
                    if ($pct >= 65) return '#d97706';
                    return '#16a34a';
                };
                $sys = isset($relayStats['system']) && is_array($relayStats['system']) ? $relayStats['system'] : null;
                $trf = isset($relayStats['traffic']) && is_array($relayStats['traffic']) ? $relayStats['traffic'] : null;
                $topDevs = isset($relayStats['top_devices']) && is_array($relayStats['top_devices']) ? $relayStats['top_devices'] : [];
            ?>
                <div class="grid-4" style="margin-top:8px;">
                    <div class="stat-card">
                        <div class="stat-label">Онлайн на Relay</div>
                        <div class="stat-value online"><?= (int)($relayStats['online_devices'] ?? 0) ?></div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">Активні сесії</div>
                        <div class="stat-value"><?= (int)($relayStats['active_sessions'] ?? 0) ?></div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">Мереж LanRelay</div>
                        <div class="stat-value warn"><?= (int)($relayStats['groups'] ?? count($allLrGroups)) ?></div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">Заблоковано</div>
                        <div class="stat-value blocked"><?= (int)($relayStats['blocked'] ?? 0) ?></div>
                    </div>
                </div>

                <?php if ($sys !== null):
                    $cpuPct = min(100.0, max(0.0, (float)($sys['cpu_percent'] ?? 0)));
                    $memPct = min(100.0, max(0.0, (float)($sys['mem_percent'] ?? 0)));
                    $diskPct = min(100.0, max(0.0, (float)($sys['disk_percent'] ?? 0)));
                ?>
                    <div class="grid-3" style="margin-top:12px;">
                        <div class="stat-card" style="text-align:left;">
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                                <strong style="font-size:12.5px;">CPU (<?= (int)($sys['cpu_cores'] ?? 0) ?> vCPU)</strong>
                                <span class="mono" style="font-weight:700;font-size:13px;"><?= number_format($cpuPct, 1) ?>%</span>
                            </div>
                            <div style="height:8px;background:#e2e8f0;border-radius:999px;overflow:hidden;margin-bottom:6px;">
                                <div style="height:100%;width:<?= $cpuPct ?>%;background:<?= $barColor($cpuPct) ?>;"></div>
                            </div>
                            <div style="font-size:11.5px;color:var(--text-sec);" class="mono">
                                Load: <?= number_format((float)($sys['load_1m'] ?? 0), 2) ?> / <?= number_format((float)($sys['load_5m'] ?? 0), 2) ?> / <?= number_format((float)($sys['load_15m'] ?? 0), 2) ?>
                            </div>
                        </div>
                        <div class="stat-card" style="text-align:left;">
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                                <strong style="font-size:12.5px;">RAM / Swap</strong>
                                <span class="mono" style="font-weight:700;font-size:13px;"><?= (int)($sys['mem_used_mb'] ?? 0) ?> / <?= (int)($sys['mem_total_mb'] ?? 0) ?> MB (<?= number_format($memPct, 1) ?>%)</span>
                            </div>
                            <div style="height:8px;background:#e2e8f0;border-radius:999px;overflow:hidden;margin-bottom:6px;">
                                <div style="height:100%;width:<?= $memPct ?>%;background:<?= $barColor($memPct) ?>;"></div>
                            </div>
                            <div style="font-size:11.5px;color:var(--text-sec);" class="mono">
                                Swap: <?= (int)($sys['swap_used_mb'] ?? 0) ?>/<?= (int)($sys['swap_total_mb'] ?? 0) ?> MB • Go: <?= number_format((float)($sys['go_heap_mb'] ?? 0), 1) ?> MB (<?= (int)($sys['goroutines'] ?? 0) ?> gor.)
                            </div>
                        </div>
                        <div class="stat-card" style="text-align:left;">
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                                <strong style="font-size:12.5px;">Диск / Uptime</strong>
                                <span class="mono" style="font-weight:700;font-size:13px;"><?= number_format((float)($sys['disk_used_gb'] ?? 0), 1) ?> / <?= number_format((float)($sys['disk_total_gb'] ?? 0), 1) ?> GB (<?= number_format($diskPct, 1) ?>%)</span>
                            </div>
                            <div style="height:8px;background:#e2e8f0;border-radius:999px;overflow:hidden;margin-bottom:6px;">
                                <div style="height:100%;width:<?= $diskPct ?>%;background:<?= $barColor($diskPct) ?>;"></div>
                            </div>
                            <div style="font-size:11.5px;color:var(--text-sec);" class="mono">
                                Uptime: <?= ld_h($ldFmtUptime((int)($sys['uptime_sec'] ?? 0))) ?>
                            </div>
                        </div>
                    </div>
                <?php endif; ?>

                <?php if ($trf !== null): ?>
                    <div class="grid-4" style="margin-top:10px;">
                        <div class="stat-card" style="text-align:left;">
                            <div class="stat-label">Швидкість Relay</div>
                            <div class="mono" style="font-size:12.5px;font-weight:700;color:#16a34a;">↓ <?= ld_h($ldFmtBps((float)($trf['relay_rx_bps'] ?? 0))) ?></div>
                            <div class="mono" style="font-size:12.5px;font-weight:700;color:#2563eb;">↑ <?= ld_h($ldFmtBps((float)($trf['relay_tx_bps'] ?? 0))) ?></div>
                        </div>
                        <div class="stat-card" style="text-align:left;">
                            <div class="stat-label">Швидкість NIC (VPS)</div>
                            <div class="mono" style="font-size:12.5px;font-weight:700;color:#16a34a;">↓ <?= ld_h($ldFmtBps((float)($trf['nic_rx_bps'] ?? 0))) ?></div>
                            <div class="mono" style="font-size:12.5px;font-weight:700;color:#2563eb;">↑ <?= ld_h($ldFmtBps((float)($trf['nic_tx_bps'] ?? 0))) ?></div>
                            <div class="mono" style="font-size:10.5px;color:var(--text-muted);">Σ <?= ld_h($ldFmtBytes((int)($trf['nic_rx_bytes'] ?? 0))) ?> / <?= ld_h($ldFmtBytes((int)($trf['nic_tx_bytes'] ?? 0))) ?></div>
                        </div>
                        <div class="stat-card" style="text-align:left;">
                            <div class="stat-label">HTTP Relay (сесії)</div>
                            <div class="mono" style="font-size:12.5px;font-weight:700;">↓ <?= ld_h($ldFmtBytes((int)($trf['http_bytes_in'] ?? 0))) ?></div>
                            <div class="mono" style="font-size:12.5px;font-weight:700;">↑ <?= ld_h($ldFmtBytes((int)($trf['http_bytes_out'] ?? 0))) ?></div>
                        </div>
                        <div class="stat-card" style="text-align:left;">
                            <div class="stat-label">UDP LanRelay</div>
                            <div class="mono" style="font-size:12.5px;font-weight:700;">↓ <?= ld_h($ldFmtBytes((int)($trf['udp_bytes_in'] ?? 0))) ?> / ↑ <?= ld_h($ldFmtBytes((int)($trf['udp_bytes_out'] ?? 0))) ?></div>
                            <div class="mono" style="font-size:11px;color:var(--text-sec);">pkt: <?= (int)($trf['udp_packets_in'] ?? 0) ?>/<?= (int)($trf['udp_packets_out'] ?? 0) ?> • ACL drop: <?= (int)($trf['udp_dropped_acl'] ?? 0) ?></div>
                        </div>
                    </div>
                <?php endif; ?>

                <?php if (!empty($topDevs)): ?>
                    <div class="toolbar" style="margin:14px 0 6px;">
                        <h4 style="margin:0;font-size:13px;">📊 Топ трафіку пристроїв</h4>
                        <input type="search" id="monTopStaticSearch" placeholder="Пошук за ID, іменем, IP..." style="max-width:260px;padding:5px 9px;font-size:12px;" oninput="ldFilterTable('monTopStaticSearch','#monTopStaticTable tbody')">
                    </div>
                    <div class="sheet-wrap">
                        <table class="sheet-table" id="monTopStaticTable">
                            <thead>
                            <tr>
                                <th>ID</th>
                                <th>ПК</th>
                                <th>LanRelay IP</th>
                                <th>Отримано ↓</th>
                                <th>Надіслано ↑</th>
                                <th>Пакетів</th>
                            </tr>
                            </thead>
                            <tbody>
                            <?php foreach ($topDevs as $td): ?>
                                <tr>
                                    <td class="id-cell"><?= ld_h(ld_format_id((string)($td['device_id'] ?? ''))) ?></td>
                                    <td style="font-weight:600;"><?= ld_h((string)(($td['hostname'] ?? '') !== '' ? $td['hostname'] : '—')) ?></td>
                                    <td class="mono" style="color:var(--accent);font-weight:600;"><?= ld_h((string)(($td['virtual_ip'] ?? '') !== '' ? $td['virtual_ip'] : '—')) ?></td>
                                    <td class="mono"><?= ld_h($ldFmtBytes((int)($td['rx_bytes'] ?? 0))) ?></td>
                                    <td class="mono"><?= ld_h($ldFmtBytes((int)($td['tx_bytes'] ?? 0))) ?></td>
                                    <td class="mono"><?= (int)($td['packets'] ?? 0) ?></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            <?php endif; ?>
        </div>

        <!-- Онлайн-моніторинг портів, сесій, UDP-потоків і маршрутів -->
        <div class="card" id="lrLiveCard">
            <div class="toolbar" style="margin-bottom:10px;">
                <div>
                    <h3 style="margin:0 0 3px;">🔴 Онлайн-моніторинг сервера, портів, сесій і маршрутів</h3>
                    <div style="font-size:12px;color:var(--text-sec);display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
                        <span id="liveBadge" class="pill pill-online">● LIVE</span>
                        <span>Оновлено: <strong id="liveUpdatedAt" class="mono">—</strong></span>
                        <span>Ping: <strong id="liveLatency" class="mono">—</strong></span>
                        <span id="liveErrBox" style="color:#dc2626;font-weight:600;display:none;"></span>
                    </div>
                </div>
                <div class="toolbar-group">
                    <button type="button" id="liveToggleBtn" class="btn btn-secondary btn-sm" onclick="ldToggleLive()">⏸ Пауза</button>
                    <button type="button" class="btn btn-primary btn-sm" onclick="ldFetchLive()">↻ Оновити зараз</button>
                </div>
            </div>

            <!-- Живі ресурси сервера -->
            <div class="grid-4" style="margin-bottom:10px;">
                <div class="stat-card" style="text-align:left;">
                    <div class="stat-label">CPU</div>
                    <div class="mono" style="font-size:14px;font-weight:700;" id="liveCpu">—</div>
                    <div class="mono" style="font-size:11px;color:var(--text-sec);" id="liveLoad">Load: —</div>
                </div>
                <div class="stat-card" style="text-align:left;">
                    <div class="stat-label">RAM / Go Heap</div>
                    <div class="mono" style="font-size:14px;font-weight:700;" id="liveRam">—</div>
                    <div class="mono" style="font-size:11px;color:var(--text-sec);" id="liveGoInfo">Go: —</div>
                </div>
                <div class="stat-card" style="text-align:left;">
                    <div class="stat-label">Диск / Uptime</div>
                    <div class="mono" style="font-size:14px;font-weight:700;" id="liveDisk">—</div>
                    <div class="mono" style="font-size:11px;color:var(--text-sec);" id="liveUptime">Uptime: —</div>
                </div>
                <div class="stat-card" style="text-align:left;">
                    <div class="stat-label">Онлайн / UDP-піри / Сесії</div>
                    <div class="mono" style="font-size:14px;font-weight:700;color:#16a34a;" id="liveCounts">—</div>
                    <div class="mono" style="font-size:11px;color:var(--text-sec);" id="liveCountsSub">—</div>
                </div>
            </div>

            <!-- Трафік по портах (онлайн) -->
            <div class="grid-3" style="margin-bottom:12px;">
                <div class="stat-card" style="text-align:left;">
                    <div class="stat-label">UDP :5981 (LanRelay VPN)</div>
                    <div class="mono" style="font-size:13px;font-weight:700;color:#16a34a;" id="livePortUdpRate">↓ — / ↑ —</div>
                    <div class="mono" style="font-size:11px;color:var(--text-sec);" id="livePortUdpMeta">Всього: — • pkt/s: — • ACL drop: —</div>
                </div>
                <div class="stat-card" style="text-align:left;">
                    <div class="stat-label">HTTPS/HTTP Relay (сесії RDP)</div>
                    <div class="mono" style="font-size:13px;font-weight:700;color:#2563eb;" id="livePortHttpRate">↓ — / ↑ —</div>
                    <div class="mono" style="font-size:11px;color:var(--text-sec);" id="livePortHttpMeta">Всього: — • Сесій: —</div>
                </div>
                <div class="stat-card" style="text-align:left;">
                    <div class="stat-label">NIC VPS (загальний канал)</div>
                    <div class="mono" style="font-size:13px;font-weight:700;color:#0f766e;" id="livePortNicRate">↓ — / ↑ —</div>
                    <div class="mono" style="font-size:11px;color:var(--text-sec);" id="livePortNicMeta">Σ —</div>
                </div>
            </div>

            <div class="toolbar" style="margin:10px 0 6px;">
                <h4 style="margin:0;font-size:13px;">🖥 Активні релей-сесії (онлайн)</h4>
                <input type="search" id="liveSessionsSearch" placeholder="Пошук SID, ID, ПК, IP..." style="max-width:260px;padding:5px 9px;font-size:12px;" oninput="ldFilterTable('liveSessionsSearch','#liveSessionsBody')">
            </div>
            <div class="sheet-wrap" style="margin-bottom:12px;">
                <table class="sheet-table">
                    <thead>
                    <tr>
                        <th>SID</th>
                        <th>Хто → Цільовий ПК</th>
                        <th>Client IP</th>
                        <th>Тривалість / Idle</th>
                        <th>Трафік (C2S / S2C)</th>
                        <th>Черга</th>
                        <th>Дія</th>
                    </tr>
                    </thead>
                    <tbody id="liveSessionsBody">
                    <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:12px;">Завантаження онлайн-даних…</td></tr>
                    </tbody>
                </table>
            </div>

            <div class="toolbar" style="margin:10px 0 6px;">
                <h4 style="margin:0;font-size:13px;">⚡ Активні UDP :5981 потоки між пірами</h4>
                <input type="search" id="liveFlowsSearch" placeholder="Пошук джерела / призначення..." style="max-width:260px;padding:5px 9px;font-size:12px;" oninput="ldFilterTable('liveFlowsSearch','#liveFlowsBody')">
            </div>
            <div class="sheet-wrap" style="margin-bottom:12px;">
                <table class="sheet-table">
                    <thead>
                    <tr>
                        <th>Джерело</th>
                        <th>Призначення</th>
                        <th>Байт</th>
                        <th>Пакетів</th>
                        <th>Активність</th>
                    </tr>
                    </thead>
                    <tbody id="liveFlowsBody">
                    <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:12px;">Завантаження онлайн-даних…</td></tr>
                    </tbody>
                </table>
            </div>

            <div class="toolbar" style="margin:10px 0 6px;">
                <h4 style="margin:0;font-size:13px;">🧭 Стан усіх VRF-маршрутів (онлайн)</h4>
                <input type="search" id="liveRoutesSearch" placeholder="Пошук мережі, типу, цілі, шлюзу..." style="max-width:280px;padding:5px 9px;font-size:12px;" oninput="ldFilterTable('liveRoutesSearch','#liveRoutesBody')">
            </div>
            <div class="sheet-wrap" style="margin-bottom:12px;">
                <table class="sheet-table">
                    <thead>
                    <tr>
                        <th>Мережа</th>
                        <th>Дист.</th>
                        <th>Тип</th>
                        <th>Ціль</th>
                        <th>Основний шлюз</th>
                        <th>Резерв</th>
                        <th>Активний hop</th>
                        <th>Стан</th>
                    </tr>
                    </thead>
                    <tbody id="liveRoutesBody">
                    <tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:12px;">Завантаження онлайн-даних…</td></tr>
                    </tbody>
                </table>
            </div>

            <div class="toolbar" style="margin:10px 0 6px;">
                <h4 style="margin:0;font-size:13px;">📊 Топ трафіку пристроїв (онлайн)</h4>
                <input type="search" id="liveTopDevsSearch" placeholder="Пошук ID, ПК, IP, Endpoint..." style="max-width:260px;padding:5px 9px;font-size:12px;" oninput="ldFilterTable('liveTopDevsSearch','#liveTopDevsBody')">
            </div>
            <div class="sheet-wrap">
                <table class="sheet-table">
                    <thead>
                    <tr>
                        <th>Статус</th>
                        <th>ID</th>
                        <th>ПК / Шлюз</th>
                        <th>LanRelay IP</th>
                        <th>UDP Endpoint</th>
                        <th>Отримано ↓</th>
                        <th>Надіслано ↑</th>
                        <th>Пакетів</th>
                    </tr>
                    </thead>
                    <tbody id="liveTopDevsBody">
                    <tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:12px;">Завантаження онлайн-даних…</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

    <?php elseif ($tab === 'lanrelay'): ?>
        <?php if ($lrAdminError !== ''): ?>
            <div class="alert alert-err"><?= ld_h($lrAdminError) ?></div>
        <?php endif; ?>

        <?php if (is_array($adminVpnInfo)): ?>
            <div class="card" style="padding:14px 18px;">
                <div class="toolbar" style="margin-bottom:0;">
                    <div style="font-size:13px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
                        <strong>🔑 VPN-шлюз (WireGuard, L2TP/IPsec, PPTP):</strong>
                        <span>Сервер: <code class="mono" style="font-weight:700;"><?= ld_h((string)($adminVpnInfo['server_host'] ?? 'relay.hostnet.space')) ?></code></span>
                        <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h((string)($adminVpnInfo['server_host'] ?? 'relay.hostnet.space')) ?>" onclick="ldCopyBtn(this)">Копія</button>
                        <?php
                            $aWgEn = !empty($adminVpnInfo['wg_enabled']) && !empty($adminVpnInfo['wg_public_key']);
                            $aWgPort = (int)($adminVpnInfo['wg_port'] ?? 51820);
                            $aWgPub = (string)($adminVpnInfo['wg_public_key'] ?? '');
                        ?>
                        <?php if ($aWgEn): ?>
                            <span>· <strong>WireGuard:</strong> <code class="mono"><?= ld_h((string)($adminVpnInfo['server_host'] ?? 'relay.hostnet.space')) ?>:<?= $aWgPort ?></code></span>
                            <span>PubKey:</span>
                            <code class="mono" id="admVpnWgPub" data-val="<?= ld_h($aWgPub) ?>" data-shown="0"><?= ld_h(substr($aWgPub, 0, 10) . '…') ?></code>
                            <button type="button" class="btn btn-secondary btn-xs" onclick="ldToggleSecret('admVpnWgPub', this)">Показати</button>
                            <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($aWgPub) ?>" onclick="ldCopyBtn(this)">Копія</button>
                        <?php endif; ?>
                        <?php $aPsk = (string)($adminVpnInfo['l2tp_psk'] ?? ''); ?>
                        <?php if ($aPsk !== ''): ?>
                            <span>· IPsec PSK:</span>
                            <code class="mono" id="admVpnPsk" data-val="<?= ld_h($aPsk) ?>" data-shown="0">••••••••••••</code>
                            <button type="button" class="btn btn-secondary btn-xs" onclick="ldToggleSecret('admVpnPsk', this)">Показати</button>
                            <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($aPsk) ?>" onclick="ldCopyBtn(this)">Копія</button>
                        <?php endif; ?>
                    </div>
                    <div class="toolbar-group">
                        <span class="pill <?= !empty($adminVpnInfo['vpn_bridge_active']) ? 'pill-online' : 'pill-offline' ?>">
                            <?= !empty($adminVpnInfo['vpn_bridge_active']) ? '● Міст активний' : '○ Міст неактивний' ?>
                        </span>
                        <a class="btn btn-secondary btn-sm" href="admin.php?tab=monitor">📡 До моніторингу</a>
                    </div>
                </div>
            </div>
        <?php endif; ?>

        <!-- Керування IP-адресами 100.64.0.0/10 -->
        <div class="card">
            <div class="toolbar">
                <div>
                    <h3 style="margin:0 0 4px;">🔢 Керування пулом IP-адрес (100.64.0.0/10)</h3>
                    <p style="margin:0;font-size:12.5px;color:var(--text-sec);">
                        Кожному пристрою присвоюється постійний IP. Можна змінити вручну (крім <code>100.64.0.0</code>, <code>100.64.0.1</code>, <code>.0</code> та <code>.255</code>) або згенерувати «↻ Авто».
                    </p>
                </div>
                <input type="search" id="lrPoolSearch" placeholder="Пошук ID, ПК, LAN/WAN/LanRelay IP..." style="max-width:290px;padding:6px 10px;font-size:12.5px;" oninput="ldFilterTable('lrPoolSearch','#lrPoolTable tbody')">
            </div>
            <form method="post" id="bulkLrDevicesForm" class="inline-panel" style="padding:8px 12px;margin:0 0 10px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                <input type="hidden" name="act" value="bulk_lr_devices">
                <input type="hidden" name="bulk_op" value="">
                <span style="font-size:12px;font-weight:600;color:var(--text-sec);">Вибрано: <strong id="lrdev-chk-count">0</strong></span>
                <button type="button" class="btn btn-secondary btn-xs" onclick="ldSubmitBulk('bulkLrDevicesForm','lrdev-chk','regen_ip','Згенерувати нові випадкові IP для вибраних пристроїв?')">↻ Новий IP</button>
                <button type="button" class="btn btn-secondary btn-xs" onclick="ldSubmitBulk('bulkLrDevicesForm','lrdev-chk','block','Заблокувати вибрані пристрої?')">⛔ Блок.</button>
                <button type="button" class="btn btn-success btn-xs" onclick="ldSubmitBulk('bulkLrDevicesForm','lrdev-chk','unblock')">✓ Розбл.</button>
                <button type="button" class="btn btn-danger btn-xs" onclick="ldSubmitBulk('bulkLrDevicesForm','lrdev-chk','delete','Видалити вибрані пристрої з бази та Relay?')">🗑 Видалити</button>
                <?php if (!empty($allLrGroups)): ?>
                    <span style="color:var(--border);">|</span>
                    <select name="join_code" style="width:auto;padding:3px 7px;font-size:12px;">
                        <?php foreach ($allLrGroups as $gOpt): ?>
                            <option value="<?= ld_h((string)($gOpt['join_code'] ?? '')) ?>"><?= ld_h((string)($gOpt['name'] ?? '')) ?> (<?= ld_h((string)($gOpt['join_code'] ?? '')) ?>)</option>
                        <?php endforeach; ?>
                    </select>
                    <select name="role" style="width:auto;padding:3px 7px;font-size:12px;">
                        <option value="member">Member</option>
                        <option value="admin">★ Admin</option>
                    </select>
                    <button type="button" class="btn btn-primary btn-xs" onclick="ldSubmitBulk('bulkLrDevicesForm','lrdev-chk','join_lr')">🌐 У мережу</button>
                <?php endif; ?>
            </form>
            <div class="sheet-wrap">
                <table class="sheet-table" id="lrPoolTable">
                    <thead>
                    <tr>
                        <th style="width:30px;text-align:center;"><input type="checkbox" title="Вибрати всі" onclick="ldToggleAll('lrdev-chk', this.checked)"></th>
                        <th>Статус</th>
                        <th>ID</th>
                        <th>ПК / Шлюз</th>
                        <th>LAN / WAN IP</th>
                        <th>UDP Endpoint</th>
                        <th style="min-width:290px;">LanRelay IP (100.64.0.0/10)</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($extDevicesList)): ?>
                        <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:20px;">Немає зареєстрованих пристроїв на Relay-сервері.</td></tr>
                    <?php else: ?>
                        <?php foreach ($extDevicesList as $ed):
                            $edId = (string)($ed['device_id'] ?? '');
                            $edVip = (string)($ed['virtual_ip'] ?? '');
                            $edHost = (string)($ed['hostname'] ?? '');
                            $edOnline = !empty($ed['online']);
                            $edBlocked = !empty($ed['blocked']);
                            $edGw = !empty($ed['is_gateway']);
                            $edLan = (string)($ed['local_ip'] ?? '—');
                            $edWan = (string)($ed['client_ip'] ?? '—');
                            $edUdp = (string)($ed['udp_endpoint'] ?? '—');
                        ?>
                            <tr>
                                <td style="text-align:center;"><input type="checkbox" class="lrdev-chk" value="<?= ld_h($edId) ?>" onchange="ldUpdateCount('lrdev-chk')"></td>
                                <td>
                                    <?php if ($edBlocked): ?>
                                        <span class="pill pill-blocked">⛔ Блок</span>
                                    <?php elseif ($edOnline): ?>
                                        <span class="pill pill-online">● Онлайн</span>
                                    <?php else: ?>
                                        <span class="pill pill-offline">○ Офлайн</span>
                                    <?php endif; ?>
                                </td>
                                <td class="id-cell"><?= ld_h(ld_format_id($edId)) ?></td>
                                <td>
                                    <strong><?= ld_h($edHost !== '' ? $edHost : '—') ?></strong>
                                    <?php if ($edGw): ?><span class="pill pill-shared" style="margin-left:4px;">GW</span><?php endif; ?>
                                </td>
                                <td class="mono" style="font-size:12px;color:var(--text-sec);"><?= ld_h($edLan) ?> / <?= ld_h($edWan) ?></td>
                                <td class="mono" style="font-size:11.5px;color:var(--text-muted);"><?= ld_h($edUdp !== '' ? $edUdp : '—') ?></td>
                                <td>
                                    <div style="display:flex;gap:5px;align-items:center;flex-wrap:nowrap;">
                                        <form method="post" style="display:flex;gap:4px;align-items:center;margin:0;">
                                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                            <input type="hidden" name="act" value="admin_lr_set_ip">
                                            <input type="hidden" name="device_id" value="<?= ld_h($edId) ?>">
                                            <input type="text" name="virtual_ip" class="mono" value="<?= ld_h($edVip) ?>" style="width:138px;padding:4px 7px;font-size:12px;font-weight:700;color:var(--accent);" required>
                                            <button type="submit" class="btn btn-primary btn-xs" title="Зберегти IP">✓</button>
                                        </form>
                                        <form method="post" style="margin:0;">
                                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                            <input type="hidden" name="act" value="admin_lr_set_ip">
                                            <input type="hidden" name="device_id" value="<?= ld_h($edId) ?>">
                                            <input type="hidden" name="virtual_ip" value="auto">
                                            <button type="submit" class="btn btn-secondary btn-xs" title="Призначити новий випадковий IP">↻ Авто</button>
                                        </form>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>

        <!-- Мережі LanRelay та маршрутизація VRF (усі користувачі) -->
        <div class="card">
            <div class="toolbar">
                <h3 style="margin:0;">🌐 Мережі LanRelay та маршрутизація VRF (усі власники)</h3>
                <input type="search" id="lrGroupsSearch" placeholder="Пошук мережі за назвою, власником, кодом..." style="max-width:300px;padding:6px 10px;font-size:12.5px;" oninput="ldFilterGroups('lrGroupsSearch')">
            </div>
            <form method="post" class="inline-panel" style="padding:12px 14px;display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap;margin-bottom:0;">
                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                <input type="hidden" name="act" value="admin_lr_create_group">
                <div class="form-group" style="margin:0;flex:1;min-width:180px;">
                    <label>Назва нової мережі</label>
                    <input type="text" name="name" placeholder="Напр. Головний офіс" required>
                </div>
                <div class="form-group" style="margin:0;min-width:150px;">
                    <label>Власник</label>
                    <input type="text" name="owner" value="<?= ld_h($curAdminUser) ?>" placeholder="логін">
                </div>
                <div class="form-group" style="margin:0;min-width:170px;">
                    <label>Режим</label>
                    <select name="mode">
                        <option value="mesh">Mesh (усі бачать усіх)</option>
                        <option value="admin_only">Тільки через адмінів</option>
                    </select>
                </div>
                <div class="form-group" style="margin:0;width:118px;">
                    <label>Дистанція (1–255)</label>
                    <input type="number" name="distance" value="10" min="1" max="255" title="Менше = вищий пріоритет при перетині маршрутів">
                </div>
                <button type="submit" class="btn btn-primary btn-sm" style="height:38px;">+ Створити мережу</button>
            </form>
        </div>

        <?php if (empty($allLrGroups)): ?>
            <div class="card" style="text-align:center;color:var(--text-muted);padding:24px;">
                Мереж LanRelay поки немає.
            </div>
        <?php else: ?>
            <?php foreach ($allLrGroups as $lg):
                $lgId = (string)($lg['id'] ?? '');
                $lgName = (string)($lg['name'] ?? '');
                $lgOwner = (string)($lg['owner'] ?? '');
                $lgMode = (string)($lg['mode'] ?? 'mesh');
                $lgDist = (int)($lg['distance'] ?? 10);
                if ($lgDist <= 0) $lgDist = 10;
                $lgCode = (string)($lg['join_code'] ?? '');
                $lgMembers = isset($lg['members_info']) && is_array($lg['members_info']) ? $lg['members_info'] : [];
                $lgRoutes = isset($lg['routes']) && is_array($lg['routes']) ? $lg['routes'] : [];
                $lgVpnClients = $adminVpnClientsByGroup[$lgId] ?? [];
                $lgVpnUplinks = $adminVpnUplinksByGroup[$lgId] ?? [];
                $memberLabelMap = [];
                foreach ($lgMembers as $mv) {
                    $mid = (string)($mv['device_id'] ?? '');
                    $mhost = trim((string)($mv['hostname'] ?? ''));
                    $mvip = trim((string)($mv['virtual_ip'] ?? ''));
                    $memberLabelMap[$mid] = ($mhost !== '' ? $mhost : ld_format_id($mid)) . ($mvip !== '' ? " ({$mvip})" : '');
                }
                $groupSearchHay = mb_strtolower($lgName . ' ' . $lgOwner . ' ' . $lgCode . ' ' . implode(' ', array_values($memberLabelMap)));
            ?>
                <div class="card lr-group-card" data-search="<?= ld_h($groupSearchHay) ?>">
                    <div class="toolbar" style="align-items:flex-start;">
                        <div style="display:flex;flex-direction:column;gap:8px;flex:1;min-width:250px;">
                            <form method="post" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:0;">
                                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                <input type="hidden" name="act" value="admin_lr_update_group">
                                <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                <input type="text" name="name" value="<?= ld_h($lgName) ?>" style="font-weight:700;padding:5px 10px;width:200px;" required>
                                <select name="mode" style="width:auto;padding:5px 10px;font-size:12.5px;">
                                    <option value="mesh" <?= $lgMode === 'mesh' ? 'selected' : '' ?>>Mesh</option>
                                    <option value="admin_only" <?= $lgMode === 'admin_only' ? 'selected' : '' ?>>Тільки адміни</option>
                                </select>
                                <span style="font-size:12px;color:var(--text-sec);">Дист.:</span>
                                <input type="number" name="distance" value="<?= $lgDist ?>" min="1" max="255" class="mono" style="width:70px;padding:5px 7px;font-size:12.5px;">
                                <button type="submit" class="btn btn-secondary btn-xs">Зберегти</button>
                                <span class="ver-tag mono">D:<?= $lgDist ?></span>
                                <span class="ver-tag">Власник: <?= ld_h($lgOwner !== '' ? $lgOwner : '—') ?></span>
                            </form>
                            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12.5px;">
                                <span style="color:var(--text-sec);">Join-код:</span>
                                <code class="mono" style="background:var(--accent-soft);color:var(--accent);padding:3px 9px;border-radius:6px;font-weight:700;"><?= ld_h($lgCode) ?></code>
                                <button type="button" class="btn btn-secondary btn-xs" onclick="navigator.clipboard&&navigator.clipboard.writeText('<?= ld_h($lgCode) ?>')">Копія</button>
                                <form method="post" style="display:inline;margin:0;">
                                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                    <input type="hidden" name="act" value="admin_lr_regen_code">
                                    <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                    <button type="submit" class="btn btn-secondary btn-xs">↻ Новий код</button>
                                </form>
                            </div>
                        </div>
                        <form method="post" style="margin:0;" onsubmit="return confirm('Видалити мережу <?= ld_h($lgName) ?>?');">
                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                            <input type="hidden" name="act" value="admin_lr_delete_group">
                            <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                            <button type="submit" class="btn btn-danger btn-xs">Видалити</button>
                        </form>
                    </div>

                    <!-- Швидке додавання пристрою за ID -->
                    <form method="post" class="inline-panel" style="padding:8px 12px;margin:10px 0;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                        <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                        <input type="hidden" name="act" value="admin_lr_join_device">
                        <input type="hidden" name="join_code" value="<?= ld_h($lgCode) ?>">
                        <span style="font-size:12px;font-weight:600;color:var(--text-sec);">+ Додати ПК у мережу:</span>
                        <input type="text" name="device_id" class="mono" placeholder="ID (9 цифр)" style="width:150px;padding:4px 8px;font-size:12px;" required>
                        <select name="role" style="width:auto;padding:4px 8px;font-size:12px;">
                            <option value="member">Member</option>
                            <option value="admin">★ Admin</option>
                        </select>
                        <button type="submit" class="btn btn-success btn-xs">Додати</button>
                    </form>

                    <!-- Учасники -->
                    <div class="toolbar" style="margin:4px 0 6px;">
                        <span style="font-size:12.5px;font-weight:600;color:var(--text-sec);">Учасники (<?= count($lgMembers) ?>)</span>
                        <input type="search" id="lrMemSearch_<?= ld_h($lgId) ?>" placeholder="Пошук учасника (ID, ім'я, IP)..." style="max-width:260px;padding:4px 9px;font-size:12px;" oninput="ldFilterTable('lrMemSearch_<?= ld_h($lgId) ?>','#lrMemTable_<?= ld_h($lgId) ?> tbody')">
                    </div>
                    <?php if (!empty($lgMembers)): ?>
                        <form method="post" id="bulkLrKick_<?= ld_h($lgId) ?>" style="display:flex;gap:8px;align-items:center;margin:0 0 6px;">
                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                            <input type="hidden" name="act" value="bulk_lr_kick">
                            <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                            <input type="hidden" name="bulk_op" value="kick">
                            <span style="font-size:12px;color:var(--text-sec);">Учасників вибрано: <strong id="lrmem-<?= ld_h($lgId) ?>-count">0</strong></span>
                            <button type="button" class="btn btn-danger btn-xs" onclick="ldSubmitBulk('bulkLrKick_<?= ld_h($lgId) ?>','lrmem-<?= ld_h($lgId) ?>','kick','Прибрати вибраних учасників з мережі?')">🗑 Прибрати вибраних</button>
                        </form>
                    <?php endif; ?>
                    <div class="sheet-wrap" style="margin-bottom:12px;">
                        <table class="sheet-table" id="lrMemTable_<?= ld_h($lgId) ?>">
                            <thead>
                            <tr>
                                <th style="width:30px;text-align:center;"><input type="checkbox" title="Вибрати всі" onclick="ldToggleAll('lrmem-<?= ld_h($lgId) ?>', this.checked)"></th>
                                <th>Статус</th>
                                <th>Пристрій</th>
                                <th>ID</th>
                                <th>LanRelay IP</th>
                                <th>Роль</th>
                                <th>Дії</th>
                            </tr>
                            </thead>
                            <tbody>
                            <?php if (empty($lgMembers)): ?>
                                <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:12px;">Учасників ще немає.</td></tr>
                            <?php else: ?>
                                <?php foreach ($lgMembers as $mv):
                                    $mId = (string)($mv['device_id'] ?? '');
                                    $mOnline = !empty($mv['online']);
                                    $mRole = (string)($mv['role'] ?? 'member');
                                    $mGw = !empty($mv['is_gateway']);
                                ?>
                                    <tr>
                                        <td style="text-align:center;"><input type="checkbox" class="lrmem-<?= ld_h($lgId) ?>" value="<?= ld_h($mId) ?>" onchange="ldUpdateCount('lrmem-<?= ld_h($lgId) ?>')"></td>
                                        <td><span class="pill <?= $mOnline ? 'pill-online' : 'pill-offline' ?>"><?= $mOnline ? '● Онлайн' : '○ Офлайн' ?></span></td>
                                        <td style="font-weight:600;">
                                            <?= ld_h((string)($mv['hostname'] ?: $mId)) ?>
                                            <?php if ($mGw): ?><span class="pill pill-shared" style="margin-left:4px;">GW</span><?php endif; ?>
                                        </td>
                                        <td class="id-cell"><?= ld_h(ld_format_id($mId)) ?></td>
                                        <td class="mono" style="font-weight:700;color:var(--accent);"><?= ld_h((string)($mv['virtual_ip'] ?? '')) ?></td>
                                        <td>
                                            <form method="post" style="display:inline;margin:0;">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                <input type="hidden" name="act" value="admin_lr_member_role">
                                                <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                                <input type="hidden" name="device_id" value="<?= ld_h($mId) ?>">
                                                <input type="hidden" name="role" value="<?= $mRole === 'admin' ? 'member' : 'admin' ?>">
                                                <button type="submit" class="btn btn-secondary btn-xs"><?= $mRole === 'admin' ? '★ Admin' : 'Member' ?></button>
                                            </form>
                                        </td>
                                        <td>
                                            <form method="post" style="display:inline;margin:0;" onsubmit="return confirm('Прибрати пристрій з мережі?');">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                <input type="hidden" name="act" value="admin_lr_kick_member">
                                                <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                                <input type="hidden" name="device_id" value="<?= ld_h($mId) ?>">
                                                <button type="submit" class="btn btn-danger btn-xs">Прибрати</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                            </tbody>
                        </table>
                    </div>

                    <!-- VRF-маршрути -->
                    <h4 style="margin:6px 0 8px;font-size:13px;">🧭 VRF-маршрути (FQDN, підмережі, Exit Node)</h4>
                    <div class="sheet-wrap" style="margin-bottom:8px;">
                        <table class="sheet-table">
                            <thead>
                            <tr>
                                <th>Тип</th>
                                <th>Ціль</th>
                                <th>Основний шлюз</th>
                                <th>Резерв (Failover)</th>
                                <th>Дія</th>
                            </tr>
                            </thead>
                            <tbody>
                            <?php if (empty($lgRoutes)): ?>
                                <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:10px;">Маршрути не задані.</td></tr>
                            <?php else: ?>
                                <?php foreach ($lgRoutes as $rt):
                                    $rtId = (string)($rt['id'] ?? '');
                                    $rtKind = (string)($rt['kind'] ?? 'domain');
                                    $rtPrimary = (string)($rt['primary_device_id'] ?? '');
                                    $rtBackup = (string)($rt['backup_device_id'] ?? '');
                                ?>
                                    <tr>
                                        <td><span class="pill pill-shared"><?= ld_h(strtoupper($rtKind)) ?></span></td>
                                        <td class="mono" style="font-weight:600;"><?= ld_h((string)($rt['target'] ?? '')) ?></td>
                                        <td class="mono"><?= ld_h($memberLabelMap[$rtPrimary] ?? ld_format_id($rtPrimary)) ?></td>
                                        <td class="mono"><?= $rtBackup !== '' ? ld_h($memberLabelMap[$rtBackup] ?? ld_format_id($rtBackup)) : '—' ?></td>
                                        <td>
                                            <form method="post" style="display:inline;margin:0;">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                <input type="hidden" name="act" value="admin_lr_save_routes">
                                                <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                                <input type="hidden" name="route_op" value="delete">
                                                <input type="hidden" name="route_id" value="<?= ld_h($rtId) ?>">
                                                <input type="hidden" name="routes_json" value="<?= ld_h((string)json_encode($lgRoutes)) ?>">
                                                <button type="submit" class="btn btn-danger btn-xs">✕</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                            </tbody>
                        </table>
                    </div>

                    <?php if (!empty($lgMembers)): ?>
                        <form method="post" class="inline-panel" style="padding:10px 12px;display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                            <input type="hidden" name="act" value="admin_lr_save_routes">
                            <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                            <input type="hidden" name="route_op" value="add">
                            <input type="hidden" name="routes_json" value="<?= ld_h((string)json_encode($lgRoutes)) ?>">
                            <div class="form-group" style="margin:0;min-width:130px;">
                                <label>Тип</label>
                                <select name="new_kind" style="padding:5px 8px;font-size:12.5px;">
                                    <option value="domain">FQDN (domain)</option>
                                    <option value="subnet">Subnet (CIDR)</option>
                                    <option value="exit">Exit Node (0.0.0.0/0)</option>
                                </select>
                            </div>
                            <div class="form-group" style="margin:0;flex:1;min-width:170px;">
                                <label>Домен / підмережа</label>
                                <input type="text" name="new_target" class="mono" placeholder="erp.company.ua / 192.168.10.0/24" style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <div class="form-group" style="margin:0;min-width:165px;">
                                <label>Основний шлюз</label>
                                <select name="new_primary" style="padding:5px 8px;font-size:12.5px;" required>
                                    <?php foreach ($lgMembers as $mv): $mid = (string)($mv['device_id'] ?? ''); ?>
                                        <option value="<?= ld_h($mid) ?>"><?= ld_h($memberLabelMap[$mid] ?? $mid) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="form-group" style="margin:0;min-width:165px;">
                                <label>Резерв</label>
                                <select name="new_backup" style="padding:5px 8px;font-size:12.5px;">
                                    <option value="">—</option>
                                    <?php foreach ($lgMembers as $mv): $mid = (string)($mv['device_id'] ?? ''); ?>
                                        <option value="<?= ld_h($mid) ?>"><?= ld_h($memberLabelMap[$mid] ?? $mid) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <button type="submit" class="btn btn-primary btn-sm" style="height:34px;">+ Додати маршрут</button>
                        </form>
                    <?php endif; ?>

                    <!-- VPN-клієнти (WireGuard, L2TP/IPsec, PPTP) -->
                    <h4 style="margin:14px 0 8px;font-size:13px;">🔑 VPN-клієнти (WireGuard, L2TP/IPsec, PPTP) (<?= count($lgVpnClients) ?>)</h4>
                    <div class="sheet-wrap" style="margin-bottom:8px;">
                        <table class="sheet-table">
                            <thead>
                            <tr>
                                <th>Статус</th>
                                <th>Назва</th>
                                <th>Протокол</th>
                                <th>Virtual IP</th>
                                <th>Логін / Ключ</th>
                                <th>Пароль / Конфіг</th>
                                <th>Дії</th>
                            </tr>
                            </thead>
                            <tbody>
                            <?php if (empty($lgVpnClients)): ?>
                                <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:10px;">VPN-клієнтів ще немає.</td></tr>
                            <?php else: ?>
                                <?php foreach ($lgVpnClients as $vc):
                                    $vcId = (string)($vc['id'] ?? '');
                                    $vcName = (string)($vc['name'] ?? '');
                                    $vcVip = (string)($vc['virtual_ip'] ?? '');
                                    $vcEn = !empty($vc['enabled']);
                                    $vcOn = !empty($vc['online']);
                                    $vcProto = strtoupper((string)($vc['protocol'] ?? 'both'));
                                    $vcUser = (string)($vc['username'] ?? '');
                                    $vcPass = (string)($vc['password'] ?? '');
                                    $vcWgPriv = (string)($vc['wg_private_key'] ?? '');
                                    $vcWgPub = (string)($vc['wg_public_key'] ?? '');
                                    $vcPwId = 'avpw_' . preg_replace('/[^A-Za-z0-9_]/', '', $vcId);
                                    $wgHost = (string)($adminVpnInfo['server_host'] ?? 'relay.hostnet.space');
                                    $wgPort = (int)($adminVpnInfo['wg_port'] ?? 51820);
                                    $wgSrvPub = (string)($adminVpnInfo['wg_public_key'] ?? '');
                                    $safeFile = preg_replace('/[^A-Za-z0-9_-]+/', '_', $vcName ?: 'lanrelay') . '.conf';
                                    $wgConfText = "[Interface]\nPrivateKey = {$vcWgPriv}\nAddress = {$vcVip}/32\nMTU = 1380\n\n[Peer]\nPublicKey = {$wgSrvPub}\nEndpoint = {$wgHost}:{$wgPort}\nAllowedIPs = 100.64.0.0/10\nPersistentKeepalive = 25\n";
                                    $mtCmd = "/interface wireguard add name=wg-lanrelay mtu=1380 private-key=\"{$vcWgPriv}\"\n"
                                        . "/interface wireguard peers add interface=wg-lanrelay public-key=\"{$wgSrvPub}\" endpoint-address={$wgHost} endpoint-port={$wgPort} allowed-address=100.64.0.0/10 persistent-keepalive=25s\n"
                                        . "/ip address add address={$vcVip}/32 interface=wg-lanrelay network=100.64.0.2\n"
                                        . "/ip route add dst-address=100.64.0.0/10 gateway=wg-lanrelay";
                                ?>
                                    <tr>
                                        <td>
                                            <?php if (!$vcEn): ?>
                                                <span class="pill pill-blocked">⛔ Вимк.</span>
                                            <?php elseif ($vcOn): ?>
                                                <span class="pill pill-online">● Онлайн</span>
                                            <?php else: ?>
                                                <span class="pill pill-offline">○ Офлайн</span>
                                            <?php endif; ?>
                                        </td>
                                        <td style="font-weight:600;"><?= ld_h($vcName) ?></td>
                                        <td><span class="pill pill-shared"><?= ld_h($vcProto === 'BOTH' ? 'L2TP+PPTP' : ($vcProto === 'WIREGUARD' ? 'WireGuard' : $vcProto)) ?></span></td>
                                        <td class="mono" style="font-weight:700;color:var(--accent);"><?= ld_h($vcVip) ?></td>
                                        <?php if ($vcProto === 'WIREGUARD'): ?>
                                            <td class="mono" style="white-space:nowrap;">
                                                WG: <?= ld_h(substr($vcWgPub, 0, 10) . '…') ?>
                                                <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($vcWgPub) ?>" onclick="ldCopyBtn(this)">📋</button>
                                            </td>
                                            <td style="white-space:nowrap;">
                                                <button type="button" class="btn btn-secondary btn-xs" data-fname="<?= ld_h($safeFile) ?>" data-conf="<?= ld_h($wgConfText) ?>" onclick="ldDownloadConf(this)">⬇ .conf</button>
                                                <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($mtCmd) ?>" onclick="ldCopyBtn(this)" title="Скопіювати команди RouterOS v7">MikroTik</button>
                                            </td>
                                        <?php else: ?>
                                            <td class="mono">
                                                <?= ld_h($vcUser) ?>
                                                <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($vcUser) ?>" onclick="ldCopyBtn(this)">📋</button>
                                            </td>
                                            <td class="mono" style="white-space:nowrap;">
                                                <span id="<?= ld_h($vcPwId) ?>" data-val="<?= ld_h($vcPass) ?>" data-shown="0">••••••••</span>
                                                <button type="button" class="btn btn-secondary btn-xs" onclick="ldToggleSecret('<?= ld_h($vcPwId) ?>', this)">👁</button>
                                                <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($vcPass) ?>" onclick="ldCopyBtn(this)">📋</button>
                                            </td>
                                        <?php endif; ?>
                                        <td>
                                            <div class="sheet-actions">
                                                <form method="post" style="display:inline;margin:0;">
                                                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                    <input type="hidden" name="act" value="admin_lr_vpn_toggle">
                                                    <input type="hidden" name="vpn_id" value="<?= ld_h($vcId) ?>">
                                                    <input type="hidden" name="enabled" value="<?= $vcEn ? '0' : '1' ?>">
                                                    <button type="submit" class="btn btn-xs <?= $vcEn ? 'btn-secondary' : 'btn-success' ?>"><?= $vcEn ? 'Вимк.' : 'Увімк.' ?></button>
                                                </form>
                                                <form method="post" style="display:inline;margin:0;" onsubmit="return confirm('Видалити VPN-клієнт?');">
                                                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                    <input type="hidden" name="act" value="admin_lr_vpn_delete">
                                                    <input type="hidden" name="vpn_id" value="<?= ld_h($vcId) ?>">
                                                    <button type="submit" class="btn btn-danger btn-xs">✕</button>
                                                </form>
                                            </div>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                    <form method="post" class="inline-panel" style="padding:10px 12px;display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
                        <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                        <input type="hidden" name="act" value="admin_lr_vpn_add">
                        <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                        <div class="form-group" style="margin:0;min-width:140px;flex:1;">
                            <label>Назва клієнта</label>
                            <input type="text" name="vpn_name" placeholder="MikroTik / iPhone" required style="padding:5px 8px;font-size:12.5px;">
                        </div>
                        <div class="form-group" style="margin:0;min-width:165px;">
                            <label>Протокол</label>
                            <select name="vpn_protocol" onchange="ldVpnProtoChanged(this)" style="padding:5px 8px;font-size:12.5px;">
                                <option value="wireguard">WireGuard (MikroTik / PC / Phone)</option>
                                <option value="both">L2TP/IPsec + PPTP</option>
                                <option value="l2tp">L2TP/IPsec</option>
                                <option value="pptp">PPTP</option>
                            </select>
                        </div>
                        <div class="form-group ld-chap-field" style="margin:0;min-width:135px;display:none;">
                            <label>Логін (3–32)</label>
                            <input type="text" name="vpn_username" class="mono" placeholder="vpn_user1" minlength="3" maxlength="32" style="padding:5px 8px;font-size:12.5px;">
                        </div>
                        <div class="form-group ld-chap-field" style="margin:0;min-width:145px;display:none;">
                            <label>Пароль (або авто)</label>
                            <input type="text" name="vpn_password" class="mono" placeholder="автогенерація" style="padding:5px 8px;font-size:12.5px;">
                        </div>
                        <div class="ld-wg-hint" style="font-size:11.5px;color:var(--text-sec);padding-bottom:6px;">
                            Ключі WireGuard створяться автоматично.
                        </div>
                        <button type="submit" class="btn btn-primary btn-sm" style="height:34px;">+ Додати VPN</button>
                    </form>

                    <!-- Підключення сервера до зовнішнього VPN (Uplink) -->
                    <h4 style="margin:16px 0 8px;font-size:13px;">🌐 Підключення сервера до зовнішнього VPN (Uplink) (<?= count($lgVpnUplinks) ?>)</h4>
                    <div class="sheet-wrap" style="margin-bottom:8px;">
                        <table class="sheet-table">
                            <thead>
                            <tr>
                                <th>Статус</th>
                                <th>Назва</th>
                                <th>Протокол</th>
                                <th>Virtual IP</th>
                                <th>Сервер / Endpoint</th>
                                <th>IP тунелю</th>
                                <th>Дії</th>
                            </tr>
                            </thead>
                            <tbody>
                            <?php if (empty($lgVpnUplinks)): ?>
                                <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:10px;">Зовнішніх VPN-підключень ще немає.</td></tr>
                            <?php else: ?>
                                <?php foreach ($lgVpnUplinks as $ul):
                                    $ulId = (string)($ul['id'] ?? '');
                                    $ulEn = !empty($ul['enabled']);
                                    $ulOn = !empty($ul['online']);
                                    $ulProto = strtoupper((string)($ul['protocol'] ?? 'wireguard'));
                                    $ulErr = (string)($ul['last_error'] ?? '');
                                ?>
                                    <tr>
                                        <td>
                                            <?php if (!$ulEn): ?>
                                                <span class="pill pill-blocked">⛔ Вимк.</span>
                                            <?php elseif ($ulOn): ?>
                                                <span class="pill pill-online">● Онлайн</span>
                                            <?php else: ?>
                                                <span class="pill pill-offline" title="<?= ld_h($ulErr) ?>">○ Офлайн</span>
                                            <?php endif; ?>
                                        </td>
                                        <td style="font-weight:600;"><?= ld_h((string)($ul['name'] ?? '')) ?></td>
                                        <td><span class="pill pill-shared"><?= ld_h($ulProto === 'WIREGUARD' ? 'WireGuard' : $ulProto) ?></span></td>
                                        <td class="mono" style="font-weight:700;color:var(--accent);"><?= ld_h((string)($ul['virtual_ip'] ?? '')) ?></td>
                                        <td class="mono"><?= ld_h((string)($ul['target'] ?? '')) ?></td>
                                        <td class="mono"><?= ld_h((string)($ul['ext_ip'] ?? $ul['wg_address'] ?? '—')) ?></td>
                                        <td>
                                            <div class="sheet-actions">
                                                <form method="post" style="display:inline;margin:0;">
                                                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                    <input type="hidden" name="act" value="admin_lr_uplink_toggle">
                                                    <input type="hidden" name="uplink_id" value="<?= ld_h($ulId) ?>">
                                                    <input type="hidden" name="enabled" value="<?= $ulEn ? '0' : '1' ?>">
                                                    <button type="submit" class="btn btn-xs <?= $ulEn ? 'btn-secondary' : 'btn-success' ?>"><?= $ulEn ? 'Вимк.' : 'Увімк.' ?></button>
                                                </form>
                                                <form method="post" style="display:inline;margin:0;" onsubmit="return confirm('Видалити зовнішній VPN-аплинк?');">
                                                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                    <input type="hidden" name="act" value="admin_lr_uplink_delete">
                                                    <input type="hidden" name="uplink_id" value="<?= ld_h($ulId) ?>">
                                                    <button type="submit" class="btn btn-danger btn-xs">✕</button>
                                                </form>
                                            </div>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                    <form method="post" class="inline-panel" style="padding:10px 12px;display:flex;flex-direction:column;gap:8px;">
                        <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                        <input type="hidden" name="act" value="admin_lr_uplink_add">
                        <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                        <div style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
                            <div class="form-group" style="margin:0;min-width:150px;flex:1;">
                                <label>Назва шлюзу</label>
                                <input type="text" name="uplink_name" placeholder="Офіс-WG / Київ-L2TP" required style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <div class="form-group" style="margin:0;min-width:170px;">
                                <label>Протокол</label>
                                <select name="uplink_protocol" onchange="ldUplinkProtoChanged(this)" style="padding:5px 8px;font-size:12.5px;">
                                    <option value="wireguard">WireGuard (.conf)</option>
                                    <option value="l2tp">L2TP / L2TP+IPsec</option>
                                    <option value="pptp">PPTP</option>
                                </select>
                            </div>
                        </div>
                        <div class="ld-upl-wg" style="display:flex;flex-direction:column;gap:6px;">
                            <textarea name="wg_config" rows="3" class="mono" placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = 10.66.66.2/32&#10;&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = vpn.example.com:51820" style="padding:6px 8px;font-size:11.5px;width:100%;"></textarea>
                            <div style="display:flex;gap:8px;flex-wrap:wrap;">
                                <input type="text" name="wg_priv_key" class="mono" placeholder="PrivateKey (opt.)" style="padding:5px 8px;font-size:12px;flex:1;min-width:140px;">
                                <input type="text" name="wg_address" class="mono" placeholder="Address (10.x.x.2/32)" style="padding:5px 8px;font-size:12px;min-width:140px;">
                                <input type="text" name="wg_server_pub" class="mono" placeholder="Server PublicKey (opt.)" style="padding:5px 8px;font-size:12px;flex:1;min-width:140px;">
                                <input type="text" name="wg_endpoint" class="mono" placeholder="Endpoint (host:51820)" style="padding:5px 8px;font-size:12px;min-width:160px;">
                                <input type="text" name="wg_preshared" class="mono" placeholder="PresharedKey (opt.)" style="padding:5px 8px;font-size:12px;min-width:140px;">
                            </div>
                        </div>
                        <div class="ld-upl-ppp" style="display:none;gap:8px;flex-wrap:wrap;align-items:flex-end;">
                            <div class="form-group" style="margin:0;min-width:160px;flex:1;">
                                <label>Сервер (IP або домен)</label>
                                <input type="text" name="server_host" class="mono" placeholder="vpn.example.com" style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <div class="form-group ld-upl-psk" style="margin:0;min-width:140px;">
                                <label>IPsec PSK (opt.)</label>
                                <input type="text" name="ipsec_psk" class="mono" placeholder="порожньо = без IPsec" style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <div class="form-group" style="margin:0;min-width:125px;">
                                <label>Логін</label>
                                <input type="text" name="uplink_username" class="mono" style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <div class="form-group" style="margin:0;min-width:125px;">
                                <label>Пароль</label>
                                <input type="password" name="uplink_password" class="mono" style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <label class="ld-upl-mppe" style="display:none;align-items:center;gap:5px;font-size:12px;padding-bottom:6px;">
                                <input type="checkbox" name="require_mppe" value="1" checked> MPPE-128
                            </label>
                        </div>
                        <div style="display:flex;justify-content:flex-end;">
                            <button type="submit" class="btn btn-primary btn-sm" style="height:34px;">+ Підключити VPN</button>
                        </div>
                    </form>
                </div>
            <?php endforeach; ?>
        <?php endif; ?>

    <?php elseif ($tab === 'history'):
        $hq = trim((string)($_GET['q'] ?? ''));
        $cutoff30 = date('Y-m-d H:i:s', time() - 30 * 86400);
        if ($hq !== '') {
            $hd = preg_replace('/\D+/', '', $hq) ?? '';
            $like = '%' . $hq . '%';
            $likeD = '%' . ($hd !== '' ? $hd : $hq) . '%';
            $stmt = $pdo->prepare('SELECT * FROM connection_logs WHERE created_at >= ? AND (target_id LIKE ? OR caller_id LIKE ? OR client_ip LIKE ?) ORDER BY id DESC LIMIT 500');
            $stmt->execute([$cutoff30, $likeD, $likeD, $like]);
            $logs = $stmt->fetchAll();
        } else {
            $stmt = $pdo->prepare('SELECT * FROM connection_logs WHERE created_at >= ? ORDER BY id DESC LIMIT 500');
            $stmt->execute([$cutoff30]);
            $logs = $stmt->fetchAll();
        }
    ?>
        <div class="card">
            <div class="toolbar">
                <form method="get" class="toolbar-group" style="flex:1;">
                    <input type="hidden" name="tab" value="history">
                    <input type="text" name="q" value="<?= ld_h($hq) ?>" placeholder="Фільтр за ID або IP..." style="max-width:300px;">
                    <button type="submit" class="btn btn-secondary btn-sm">Знайти</button>
                    <a href="admin.php?tab=history" class="btn btn-secondary btn-sm">Скинути</a>
                </form>
                <form method="post" class="toolbar-group">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="prune_logs">
                    <button type="submit" class="btn btn-secondary btn-sm">Очистити старше 30 дн.</button>
                </form>
            </div>
            <div class="sheet-wrap">
                <table class="sheet-table">
                    <thead>
                    <tr>
                        <th>Час</th>
                        <th>Хто підключався (ID)</th>
                        <th>Цільовий ПК (ID)</th>
                        <th>IP адреса</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($logs)): ?>
                        <tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:24px;">За останні 30 днів підключень немає.</td></tr>
                    <?php else: ?>
                        <?php foreach ($logs as $lg): ?>
                            <tr>
                                <td class="mono"><?= ld_h((string)$lg['created_at']) ?></td>
                                <td class="id-cell"><?= !empty($lg['caller_id']) ? ld_h(ld_format_id((string)$lg['caller_id'])) : '<span style="color:var(--text-muted);">—</span>' ?></td>
                                <td class="id-cell"><?= ld_h(ld_format_id((string)$lg['target_id'])) ?></td>
                                <td class="mono"><?= ld_h((string)$lg['client_ip']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>

    <?php elseif ($tab === 'users'):
        $viewUid = (int)($_GET['view_user'] ?? 0);
        if ($viewUid > 0):
            $uStmt = $pdo->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
            $uStmt->execute([$viewUid]);
            $vUser = $uStmt->fetch();
            $vContacts = [];
            if ($vUser) {
                $vc = $pdo->prepare('SELECT * FROM user_contacts WHERE user_id = ? ORDER BY group_name, LOWER(name)');
                $vc->execute([$viewUid]);
                $vContacts = $vc->fetchAll();
            }
    ?>
        <div class="card">
            <div class="toolbar">
                <div>
                    <h3 style="margin:0;">Записи користувача: <?= ld_h((string)($vUser['username'] ?? '?')) ?></h3>
                    <div style="font-size:12px;color:var(--text-sec);"><?= ld_h((string)($vUser['email'] ?? '')) ?></div>
                </div>
                <a class="btn btn-secondary btn-sm" href="admin.php?tab=users">← До списку користувачів</a>
            </div>
            <div class="sheet-wrap">
                <table class="sheet-table">
                    <thead>
                    <tr>
                        <th>Назва</th>
                        <th>ID / IP</th>
                        <th>Порт</th>
                        <th>Група</th>
                        <th>Нотатка</th>
                        <th>Останній вхід</th>
                        <th>Дії</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($vContacts)): ?>
                        <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:24px;">У цього користувача ще немає записів.</td></tr>
                    <?php else: ?>
                        <?php foreach ($vContacts as $vcRow): ?>
                            <tr>
                                <td style="font-weight:600;"><?= ld_h((string)$vcRow['name']) ?></td>
                                <td class="id-cell"><?= ld_h(ld_format_id((string)$vcRow['host'])) ?></td>
                                <td class="mono"><?= (int)$vcRow['port'] ?></td>
                                <td><span class="ver-tag"><?= ld_h((string)$vcRow['group_name']) ?></span></td>
                                <td style="color:var(--text-sec);"><?= ld_h((string)$vcRow['notes']) ?></td>
                                <td class="mono" style="color:var(--text-muted);"><?= ld_h((string)$vcRow['last_connected'] ?: '—') ?></td>
                                <td>
                                    <form method="post" style="margin:0;" onsubmit="return confirm('Видалити цей запис?');">
                                        <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                        <input type="hidden" name="act" value="user_contact_delete">
                                        <input type="hidden" name="user_id" value="<?= $viewUid ?>">
                                        <input type="hidden" name="contact_id" value="<?= ld_h((string)$vcRow['id']) ?>">
                                        <button type="submit" class="btn btn-danger btn-xs">Видал.</button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php else:
        $usersList = $pdo->query('
            SELECT u.*, (SELECT COUNT(*) FROM user_contacts c WHERE c.user_id = u.id) AS rec_count
            FROM users u
            ORDER BY u.id DESC
        ')->fetchAll();
    ?>
        <div class="card">
            <div class="toolbar">
                <h3 style="margin:0;">Зареєстровані користувачі (хмарні довідники)</h3>
                <input type="search" id="usersSearch" placeholder="Пошук за логіном, Email, статусом..." style="max-width:270px;padding:6px 10px;font-size:12.5px;" oninput="ldFilterTable('usersSearch','#usersTable tbody')">
            </div>
            <form method="post" id="bulkUsersForm" class="inline-panel" style="padding:8px 12px;margin:0 0 10px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                <input type="hidden" name="act" value="bulk_users">
                <input type="hidden" name="bulk_op" value="">
                <span style="font-size:12px;font-weight:600;color:var(--text-sec);">Вибрано: <strong id="usr-chk-count">0</strong></span>
                <button type="button" class="btn btn-secondary btn-xs" onclick="ldSubmitBulk('bulkUsersForm','usr-chk','verify')">✓ Підтвердити Email</button>
                <button type="button" class="btn btn-secondary btn-xs" onclick="ldSubmitBulk('bulkUsersForm','usr-chk','block','Заблокувати вибраних користувачів?')">⛔ Блок.</button>
                <button type="button" class="btn btn-success btn-xs" onclick="ldSubmitBulk('bulkUsersForm','usr-chk','unblock')">✓ Розбл.</button>
                <button type="button" class="btn btn-danger btn-xs" onclick="ldSubmitBulk('bulkUsersForm','usr-chk','delete','Видалити вибраних користувачів та всі їх записи?')">🗑 Видалити</button>
            </form>
            <div class="sheet-wrap">
                <table class="sheet-table" id="usersTable">
                    <thead>
                    <tr>
                        <th style="width:30px;text-align:center;"><input type="checkbox" title="Вибрати всі" onclick="ldToggleAll('usr-chk', this.checked)"></th>
                        <th>Статус</th>
                        <th>Логін</th>
                        <th>Email</th>
                        <th>Email ок?</th>
                        <th style="text-align:center;">Записів</th>
                        <th>Останній вхід</th>
                        <th>Дії</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($usersList)): ?>
                        <tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:24px;">Поки немає зареєстрованих користувачів.</td></tr>
                    <?php else: ?>
                        <?php foreach ($usersList as $u):
                            $uid = (int)$u['id'];
                            $uBlocked = (int)$u['is_blocked'] === 1;
                            $uVer = (int)$u['is_verified'] === 1;
                        ?>
                            <tr>
                                <td style="text-align:center;"><input type="checkbox" class="usr-chk" value="<?= $uid ?>" onchange="ldUpdateCount('usr-chk')"></td>
                                <td>
                                    <?php if ($uBlocked): ?>
                                        <span class="pill pill-blocked">⛔ Блок</span>
                                    <?php else: ?>
                                        <span class="pill pill-online">● Актив.</span>
                                    <?php endif; ?>
                                </td>
                                <td style="font-weight:700;"><?= ld_h((string)$u['username']) ?></td>
                                <td class="mono"><?= ld_h((string)$u['email']) ?></td>
                                <td>
                                    <?php if ($uVer): ?>
                                        <span class="pill pill-online">✓ Так</span>
                                    <?php else: ?>
                                        <span class="pill pill-offline">Очікує</span>
                                    <?php endif; ?>
                                </td>
                                <td style="text-align:center;font-weight:700;"><?= (int)$u['rec_count'] ?></td>
                                <td class="mono" style="color:var(--text-sec);"><?= ld_h((string)$u['last_login'] ?: (string)$u['created_at']) ?></td>
                                <td>
                                    <div class="sheet-actions">
                                        <a class="btn btn-secondary btn-xs" href="admin.php?tab=users&view_user=<?= $uid ?>">Записи</a>
                                        <?php if (!$uVer): ?>
                                            <form method="post" style="margin:0;">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                <input type="hidden" name="act" value="user_verify">
                                                <input type="hidden" name="user_id" value="<?= $uid ?>">
                                                <button type="submit" class="btn btn-success btn-xs">Підтв.</button>
                                            </form>
                                        <?php endif; ?>
                                        <form method="post" style="margin:0;">
                                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                            <input type="hidden" name="act" value="user_toggle_block">
                                            <input type="hidden" name="user_id" value="<?= $uid ?>">
                                            <input type="hidden" name="block" value="<?= $uBlocked ? '0' : '1' ?>">
                                            <button type="submit" class="btn btn-xs <?= $uBlocked ? 'btn-success' : 'btn-secondary' ?>"><?= $uBlocked ? 'Розбл.' : 'Блок.' ?></button>
                                        </form>
                                        <form method="post" style="margin:0;" onsubmit="return confirm('Видалити користувача <?= ld_h((string)$u['username']) ?> та всі його записи?');">
                                            <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                            <input type="hidden" name="act" value="user_delete">
                                            <input type="hidden" name="user_id" value="<?= $uid ?>">
                                            <button type="submit" class="btn btn-danger btn-xs">Видал.</button>
                                        </form>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>

    <?php elseif ($tab === 'admins'):
        $adminsList = $pdo->query('SELECT id, username, role, is_active, created_at, last_login FROM admins ORDER BY id ASC')->fetchAll();
    ?>
        <div class="grid-3">
            <div class="card" style="grid-column: span 2;">
                <div class="toolbar">
                    <h3 style="margin:0;">Адміністратори системи</h3>
                    <input type="search" id="adminsSearch" placeholder="Пошук за логіном, роллю..." style="max-width:240px;padding:6px 10px;font-size:12.5px;" oninput="ldFilterTable('adminsSearch','#adminsTable tbody')">
                </div>
                <div class="sheet-wrap">
                    <table class="sheet-table" id="adminsTable">
                        <thead>
                        <tr>
                            <th>Статус</th>
                            <th>Логін</th>
                            <th>Роль</th>
                            <th>Останній вхід</th>
                            <th>Новий пароль</th>
                            <th>Дії</th>
                        </tr>
                        </thead>
                        <tbody>
                        <?php foreach ($adminsList as $a):
                            $aid = (int)$a['id'];
                            $active = (int)$a['is_active'] === 1;
                        ?>
                            <tr>
                                <td><span class="pill <?= $active ? 'pill-online' : 'pill-blocked' ?>"><?= $active ? '● Актив.' : '⛔ Вимк.' ?></span></td>
                                <td style="font-weight:700;"><?= ld_h((string)$a['username']) ?></td>
                                <td><span class="ver-tag"><?= ld_h((string)$a['role']) ?></span></td>
                                <td class="mono" style="color:var(--text-sec);"><?= ld_h((string)$a['last_login'] ?: '—') ?></td>
                                <td class="sheet-comment-cell">
                                    <form method="post" class="sheet-comment-form">
                                        <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                        <input type="hidden" name="act" value="admin_pass">
                                        <input type="hidden" name="admin_id" value="<?= $aid ?>">
                                        <input type="password" name="new_password" placeholder="Мін. 6 симв." minlength="6" required>
                                        <button type="submit" class="btn btn-secondary btn-xs" title="Змінити пароль">✓</button>
                                    </form>
                                </td>
                                <td>
                                    <div class="sheet-actions">
                                        <?php if ($aid !== $curAdminId): ?>
                                            <form method="post" style="margin:0;">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                <input type="hidden" name="act" value="admin_toggle">
                                                <input type="hidden" name="admin_id" value="<?= $aid ?>">
                                                <input type="hidden" name="active" value="<?= $active ? '0' : '1' ?>">
                                                <button type="submit" class="btn btn-xs <?= $active ? 'btn-secondary' : 'btn-success' ?>"><?= $active ? 'Вимк.' : 'Увімк.' ?></button>
                                            </form>
                                            <form method="post" style="margin:0;" onsubmit="return confirm('Видалити адміністратора <?= ld_h((string)$a['username']) ?>?');">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                                                <input type="hidden" name="act" value="admin_delete">
                                                <input type="hidden" name="admin_id" value="<?= $aid ?>">
                                                <button type="submit" class="btn btn-danger btn-xs">Видал.</button>
                                            </form>
                                        <?php else: ?>
                                            <span style="font-size:11px;color:var(--text-muted);">Це ви</span>
                                        <?php endif; ?>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <h3 style="margin-top:0;">Додати адміністратора</h3>
                <form method="post">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="admin_add">
                    <div class="form-group">
                        <label>Логін</label>
                        <input type="text" name="username" required minlength="2" maxlength="32">
                    </div>
                    <div class="form-group">
                        <label>Пароль</label>
                        <input type="password" name="password" required minlength="6">
                    </div>
                    <div class="form-group">
                        <label>Роль</label>
                        <select name="role">
                            <option value="admin">admin</option>
                            <option value="superadmin">superadmin</option>
                        </select>
                    </div>
                    <button type="submit" class="btn btn-primary" style="width:100%;">+ Додати адміна</button>
                </form>
            </div>
        </div>

    <?php elseif ($tab === 'settings'):
        $smtpCfg = ld_smtp_config($cfg);
    ?>
        <div class="grid-3">
            <div class="card" style="grid-column: span 2;">
                <h3 style="margin-top:0;">Дані для клієнтів LanDesk v2.0</h3>
                <div class="form-group">
                    <label>URL Relay</label>
                    <div class="code-box"><?= ld_h($relayUrlDisplay) ?></div>
                </div>
                <div class="form-group">
                    <label>URL Cloud API</label>
                    <div class="code-box"><?= ld_h(ld_base_url() . '/api.php') ?></div>
                </div>
                <div class="form-group">
                    <label>Секретний ключ (X-Relay-Token)</label>
                    <div class="code-box" id="tok_box" data-val="<?= ld_h($relaySecret) ?>">••••••••••••••••••••••••••••••••</div>
                    <button type="button" class="btn btn-secondary btn-sm" style="margin-top:6px;" onclick="toggleTok()">Показати / приховати ключ</button>
                </div>
            </div>
            <div class="card">
                <h3 style="margin-top:0;">Оновлення клієнтів та версії</h3>
                <?php
                    $vfPath = __DIR__ . '/downloads/versions.json';
                    $vfData = is_file($vfPath) ? (json_decode((string)@file_get_contents($vfPath), true) ?: []) : [];
                    $vfApps = isset($vfData['apps']) && is_array($vfData['apps']) ? $vfData['apps'] : [];
                ?>
                <?php if (!empty($vfApps)): ?>
                    <div style="font-size:11.5px;color:var(--text-sec);margin-bottom:8px;" class="mono">
                        <?php foreach ($vfApps as $vk => $vv): ?>
                            <div><strong><?= ld_h((string)($vv['file'] ?? $vk)) ?></strong>: v<?= ld_h((string)($vv['version'] ?? '?')) ?></div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
                <form method="post" enctype="multipart/form-data">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="upload_exe">
                    <div class="form-group" style="margin-bottom:6px;">
                        <select name="pkg_key" style="padding:5px 8px;font-size:12.5px;">
                            <option value="landesk">LanDesk.exe</option>
                            <option value="landesk_client">LanDeskClient.exe</option>
                            <option value="lanrelay">LanRelay.exe</option>
                            <option value="landesk_apk">LanDesk.apk</option>
                            <option value="lanrelay_apk">LanRelay.apk</option>
                        </select>
                    </div>
                    <div class="form-group" style="margin-bottom:6px;">
                        <input type="text" name="pkg_version" value="<?= ld_h((string)($vfData['latest_version'] ?? '2.2.0')) ?>" placeholder="Версія (напр. 2.2.1)" style="padding:5px 8px;font-size:12.5px;">
                    </div>
                    <div class="form-group" style="margin-bottom:6px;">
                        <input type="text" name="changelog_uk" placeholder="Опис змін (UA)" style="padding:5px 8px;font-size:12px;">
                    </div>
                    <div class="form-group" style="margin-bottom:6px;">
                        <input type="text" name="changelog_en" placeholder="Changelog (EN)" style="padding:5px 8px;font-size:12px;">
                    </div>
                    <div class="form-group" style="margin-bottom:8px;"><input type="file" name="exe_file" accept=".exe,.apk" required></div>
                    <button type="submit" class="btn btn-primary btn-sm">Завантажити та оновити версію</button>
                </form>
            </div>
        </div>

        <div class="card">
            <h3 style="margin-top:0;">Зовнішній Relay / LanRelay сервер</h3>
            <p style="font-size:12.5px;color:var(--text-sec);margin-top:0;">
                Адреса виділеного Go-сервера (наприклад <code>https://relay.hostnet.space</code>), який обслуговує релей-з'єднання, пул <code>100.64.0.0/10</code> та VRF-мережі LanRelay.
            </p>
            <form method="post" style="display:grid;gap:10px;">
                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                <input type="hidden" name="act" value="save_relay_settings">
                <div class="form-row-2">
                    <div class="form-group" style="margin:0;">
                        <label>URL сервера Relay / LanRelay</label>
                        <input type="text" name="external_relay_url" class="mono" value="<?= ld_h((string)($cfg['external_relay_url'] ?? $extBase)) ?>" placeholder="https://relay.hostnet.space">
                    </div>
                    <div class="form-group" style="margin:0;">
                        <label>
                            Admin-токен Relay (<code>LANDESK_ADMIN_TOKEN</code> / <code>X-Admin-Token</code>)
                            <?php if (trim((string)($cfg['relay_admin_secret'] ?? '')) !== ''): ?>
                                <span class="pill pill-online" style="font-size:10px;margin-left:6px;">🔒 Налаштовано</span>
                            <?php else: ?>
                                <span class="pill pill-offline" style="font-size:10px;margin-left:6px;color:#b45309;background:#fef3c7;">⚠ Не задано</span>
                            <?php endif; ?>
                        </label>
                        <input type="password" name="relay_admin_secret" class="mono" value="" autocomplete="new-password" placeholder="<?= trim((string)($cfg['relay_admin_secret'] ?? '')) !== '' ? 'Залиште порожнім, щоб не змінювати' : 'Вставте окремий секретний LANDESK_ADMIN_TOKEN' ?>">
                    </div>
                </div>
                <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
                    <label style="font-size:12px;color:var(--text-sec);display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;">
                        <input type="checkbox" name="clear_relay_admin_secret" value="1">
                        Очистити окремий Admin-токен (повернутися до базового <code>X-Relay-Token</code>)
                    </label>
                    <button type="submit" class="btn btn-primary btn-sm" style="height:36px;">Зберегти налаштування Relay</button>
                </div>
            </form>
        </div>

        <div class="grid-3">
            <div class="card" style="grid-column: span 2;">
                <h3 style="margin-top:0;">Пошта / SMTP (підтвердження реєстрації)</h3>
                <form method="post">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="save_smtp">
                    <div class="form-row-2">
                        <div class="form-group">
                            <label>SMTP сервер</label>
                            <input type="text" name="smtp_host" value="<?= ld_h($smtpCfg['host']) ?>" placeholder="mail.hostnet.space">
                        </div>
                        <div class="form-group">
                            <label>Порт / Шифрування</label>
                            <div style="display:flex;gap:8px;">
                                <input type="number" name="smtp_port" value="<?= (int)$smtpCfg['port'] ?>" min="1" max="65535" style="max-width:110px;">
                                <select name="smtp_secure">
                                    <option value="ssl" <?= $smtpCfg['secure'] === 'ssl' ? 'selected' : '' ?>>SSL/TLS (465)</option>
                                    <option value="tls" <?= $smtpCfg['secure'] === 'tls' ? 'selected' : '' ?>>STARTTLS (587)</option>
                                    <option value="none" <?= $smtpCfg['secure'] === 'none' ? 'selected' : '' ?>>Без шифр. (25)</option>
                                </select>
                            </div>
                        </div>
                    </div>
                    <div class="form-row-2">
                        <div class="form-group">
                            <label>Логін (поштова скринька)</label>
                            <input type="text" name="smtp_user" value="<?= ld_h($smtpCfg['user']) ?>" placeholder="desk@hostnet.space">
                        </div>
                        <div class="form-group">
                            <label>Пароль (залиште порожнім, щоб не змінювати)</label>
                            <input type="password" name="smtp_pass" placeholder="••••••••">
                        </div>
                    </div>
                    <div class="form-row-2">
                        <div class="form-group">
                            <label>Від кого (Email)</label>
                            <input type="text" name="smtp_from" value="<?= ld_h($smtpCfg['from']) ?>" placeholder="desk@hostnet.space">
                        </div>
                        <div class="form-group">
                            <label>Ім'я відправника</label>
                            <input type="text" name="smtp_from_name" value="<?= ld_h($smtpCfg['from_name']) ?>" placeholder="LanDesk">
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm">Зберегти SMTP</button>
                </form>
            </div>
            <div class="card">
                <h3 style="margin-top:0;">Тест відправки</h3>
                <p style="font-size:12px;color:var(--text-sec);margin-top:0;">Перевірте, що листи підтвердження доходять через <code><?= ld_h($smtpCfg['host']) ?></code>.</p>
                <form method="post">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="test_smtp">
                    <div class="form-group">
                        <label>Email для перевірки</label>
                        <input type="text" name="test_email" placeholder="roman@hostnet.space" required>
                    </div>
                    <button type="submit" class="btn btn-secondary btn-sm">Надіслати тест</button>
                </form>
            </div>
        </div>
    <?php endif; ?>
</main>

<script>
var tokShown = false;
function toggleTok() {
    tokShown = !tokShown;
    var el = document.getElementById('tok_box');
    if (el) el.textContent = tokShown ? el.getAttribute('data-val') : '••••••••••••••••••••••••••••••••';
}
function ldUpdateCount(cls) {
    var boxes = document.querySelectorAll('.' + cls + ':checked');
    var lbl = document.getElementById(cls + '-count');
    if (lbl) lbl.textContent = String(boxes.length);
}
function ldToggleAll(cls, checked) {
    document.querySelectorAll('.' + cls).forEach(function (cb) { cb.checked = checked; });
    ldUpdateCount(cls);
}
function ldSubmitBulk(formId, cls, op, confirmMsg) {
    var checked = document.querySelectorAll('.' + cls + ':checked');
    if (!checked.length) {
        alert('Спочатку виберіть елементи галочками.');
        return;
    }
    if (confirmMsg && !confirm(confirmMsg + ' (' + checked.length + ')')) {
        return;
    }
    var form = document.getElementById(formId);
    if (!form) return;
    form.querySelectorAll('input[name="ids[]"]').forEach(function (n) { n.remove(); });
    checked.forEach(function (cb) {
        var inp = document.createElement('input');
        inp.type = 'hidden';
        inp.name = 'ids[]';
        inp.value = cb.value;
        form.appendChild(inp);
    });
    var opEl = form.querySelector('input[name="bulk_op"]');
    if (opEl) opEl.value = op;
    form.submit();
}

// --- Онлайн-монітор LanRelay (опитування admin.php?ajax=live_monitor кожні 3 с) ---
var ldLiveTimer = null;
var ldLivePaused = false;
var ldAdminCsrf = <?= json_encode($csrf) ?>;

function ldEsc(v) {
    return String(v == null ? '' : v)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}
function ldFmtB(b) {
    b = Number(b || 0);
    if (b >= 1099511627776) return (b / 1099511627776).toFixed(2) + ' TB';
    if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
    if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return Math.round(b) + ' B';
}
function ldFmtRate(bps) {
    bps = Number(bps || 0);
    if (bps >= 1048576) return (bps / 1048576).toFixed(2) + ' MB/s';
    if (bps >= 1024) return (bps / 1024).toFixed(1) + ' KB/s';
    return Math.round(bps) + ' B/s';
}
function ldFmtDur(sec) {
    sec = Math.max(0, Math.round(Number(sec || 0)));
    var d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    if (d > 0) return d + 'd ' + h + 'h ' + m + 'm';
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm ' + s + 's';
    return s + 's';
}
function ldToggleLive() {
    ldLivePaused = !ldLivePaused;
    var btn = document.getElementById('liveToggleBtn');
    var badge = document.getElementById('liveBadge');
    if (btn) btn.textContent = ldLivePaused ? '▶ Відновити' : '⏸ Пауза';
    if (badge) {
        badge.className = ldLivePaused ? 'pill pill-offline' : 'pill pill-online';
        badge.textContent = ldLivePaused ? '⏸ ПАУЗА' : '● LIVE';
    }
    if (!ldLivePaused) ldFetchLive();
}
function ldRenderLive(data) {
    var setT = function(id, txt) { var el = document.getElementById(id); if (el) el.textContent = txt; };
    var sys = data.system || {};
    var trf = data.traffic || {};
    var cnt = data.counts || {};
    var nowStr = new Date().toLocaleTimeString('uk-UA');
    setT('liveUpdatedAt', nowStr);
    setT('liveLatency', (data.latency_ms != null ? data.latency_ms : '?') + ' мс');
    var errEl = document.getElementById('liveErrBox');
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }

    setT('liveCpu', Number(sys.cpu_percent || 0).toFixed(1) + '% (' + (sys.cpu_cores || 0) + ' vCPU)');
    setT('liveLoad', 'Load: ' + Number(sys.load_1m || 0).toFixed(2) + ' / ' + Number(sys.load_5m || 0).toFixed(2) + ' / ' + Number(sys.load_15m || 0).toFixed(2));
    setT('liveRam', (sys.mem_used_mb || 0) + ' / ' + (sys.mem_total_mb || 0) + ' MB (' + Number(sys.mem_percent || 0).toFixed(1) + '%)');
    setT('liveGoInfo', 'Swap: ' + (sys.swap_used_mb || 0) + '/' + (sys.swap_total_mb || 0) + ' MB • Go: ' + Number(sys.go_heap_mb || 0).toFixed(1) + ' MB (' + (sys.goroutines || 0) + ' gor.)');
    setT('liveDisk', Number(sys.disk_used_gb || 0).toFixed(1) + ' / ' + Number(sys.disk_total_gb || 0).toFixed(1) + ' GB (' + Number(sys.disk_percent || 0).toFixed(1) + '%)');
    setT('liveUptime', 'Uptime: ' + ldFmtDur(sys.uptime_sec || 0));
    setT('liveCounts', (cnt.online_devices || 0) + ' / ' + (cnt.active_udp_peers || 0) + ' / ' + (cnt.active_sessions || 0));
    setT('liveCountsSub', 'Всього пристроїв: ' + (cnt.total_devices || 0) + ' • Маршрутів: ' + (cnt.active_routes || 0) + ' • VPN: ' + (cnt.vpn_clients_count || 0));

    setT('livePortUdpRate', '↓ ' + ldFmtRate(trf.udp_rx_bps) + ' / ↑ ' + ldFmtRate(trf.udp_tx_bps));
    setT('livePortUdpMeta', 'Σ ' + ldFmtB(trf.udp_bytes_in) + '/' + ldFmtB(trf.udp_bytes_out) + ' • pkt/s: ' + Number(trf.udp_pps_in || 0).toFixed(0) + '/' + Number(trf.udp_pps_out || 0).toFixed(0) + ' • ACL drop: ' + (trf.udp_dropped_acl || 0));
    setT('livePortHttpRate', '↓ ' + ldFmtRate(trf.http_rx_bps) + ' / ↑ ' + ldFmtRate(trf.http_tx_bps));
    setT('livePortHttpMeta', 'Σ ' + ldFmtB(trf.http_bytes_in) + '/' + ldFmtB(trf.http_bytes_out) + ' • Сесій: ' + (cnt.active_sessions || 0));
    setT('livePortNicRate', '↓ ' + ldFmtRate(trf.nic_rx_bps) + ' / ↑ ' + ldFmtRate(trf.nic_tx_bps));
    setT('livePortNicMeta', 'Σ ' + ldFmtB(trf.nic_rx_bytes) + ' / ' + ldFmtB(trf.nic_tx_bytes));

    var sBody = document.getElementById('liveSessionsBody');
    var sessions = data.sessions || [];
    if (sBody) {
        if (!sessions.length) {
            sBody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:12px;">Активних релей-сесій зараз немає.</td></tr>';
        } else {
            sBody.innerHTML = sessions.map(function(s) {
                var caller = s.caller_id ? ((s.caller_host ? ldEsc(s.caller_host) + ' ' : '') + '(' + ldEsc(s.caller_id) + ')') : '—';
                var room = (s.room_host ? ldEsc(s.room_host) + ' ' : '') + '(' + ldEsc(s.room_id) + ')';
                return '<tr>'
                    + '<td class="mono">' + ldEsc((s.sid || '').slice(0, 12)) + '…</td>'
                    + '<td>' + caller + ' → <strong>' + room + '</strong></td>'
                    + '<td class="mono">' + ldEsc(s.client_ip || '—') + '</td>'
                    + '<td class="mono">' + ldFmtDur(s.age_sec) + ' / ' + ldFmtDur(s.idle_sec) + '</td>'
                    + '<td class="mono">' + ldFmtB(s.bytes_c2s) + ' / ' + ldFmtB(s.bytes_s2c) + '</td>'
                    + '<td class="mono">' + (s.queue_c2s || 0) + ' / ' + (s.queue_s2c || 0) + '</td>'
                    + '<td><form method="post" style="margin:0;" onsubmit="return confirm(\'Завершити цю сесію?\');">'
                    + '<input type="hidden" name="csrf" value="' + ldEsc(ldAdminCsrf) + '">'
                    + '<input type="hidden" name="act" value="admin_close_session">'
                    + '<input type="hidden" name="sid" value="' + ldEsc(s.sid) + '">'
                    + '<button type="submit" class="btn btn-danger btn-xs">Завершити</button></form></td>'
                    + '</tr>';
            }).join('');
        }
    }

    var fBody = document.getElementById('liveFlowsBody');
    var flows = data.udp_flows || [];
    if (fBody) {
        if (!flows.length) {
            fBody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:12px;">Активних UDP-потоків за останні 2 хв немає.</td></tr>';
        } else {
            fBody.innerHTML = flows.map(function(f) {
                var src = (f.src_host ? '<strong>' + ldEsc(f.src_host) + '</strong> ' : '') + '<span class="mono">' + ldEsc(f.src_ip) + '</span>';
                var dst = (f.dst_host ? '<strong>' + ldEsc(f.dst_host) + '</strong> ' : '') + '<span class="mono">' + ldEsc(f.dst_ip) + '</span>';
                return '<tr>'
                    + '<td>' + src + '</td>'
                    + '<td>' + dst + '</td>'
                    + '<td class="mono">' + ldFmtB(f.bytes) + '</td>'
                    + '<td class="mono">' + (f.packets || 0) + '</td>'
                    + '<td class="mono">' + ldFmtDur(f.idle_sec) + ' тому</td>'
                    + '</tr>';
            }).join('');
        }
    }

    var rBody = document.getElementById('liveRoutesBody');
    var routes = data.routes || [];
    if (rBody) {
        if (!routes.length) {
            rBody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:12px;">VRF-маршрути не задані.</td></tr>';
        } else {
            rBody.innerHTML = routes.map(function(rt) {
                var pDot = rt.primary_online ? '<span style="color:#16a34a;">●</span> ' : '<span style="color:#94a3b8;">○</span> ';
                var bDot = rt.backup_id ? (rt.backup_online ? '<span style="color:#16a34a;">●</span> ' : '<span style="color:#94a3b8;">○</span> ') : '';
                var stPill = '<span class="pill pill-offline">○ Вимк.</span>';
                if (rt.status === 'primary') stPill = '<span class="pill pill-online">● Primary</span>';
                else if (rt.status === 'failover') stPill = '<span class="pill pill-offline" style="color:#b45309;background:#fef3c7;">⚠ Failover</span>';
                else if (rt.status === 'offline') stPill = '<span class="pill pill-blocked">⛔ Offline</span>';
                return '<tr>'
                    + '<td><strong>' + ldEsc(rt.group_name) + '</strong></td>'
                    + '<td class="mono"><span class="ver-tag">D:' + ldEsc(rt.group_distance || 10) + '</span></td>'
                    + '<td><span class="pill pill-shared">' + ldEsc(String(rt.kind || '').toUpperCase()) + '</span></td>'
                    + '<td class="mono" style="font-weight:600;">' + ldEsc(rt.target) + '</td>'
                    + '<td class="mono">' + pDot + ldEsc(rt.primary_host || rt.primary_id) + (rt.primary_ip ? ' (' + ldEsc(rt.primary_ip) + ')' : '') + '</td>'
                    + '<td class="mono">' + (rt.backup_id ? (bDot + ldEsc(rt.backup_host || rt.backup_id) + (rt.backup_ip ? ' (' + ldEsc(rt.backup_ip) + ')' : '')) : '—') + '</td>'
                    + '<td class="mono" style="font-weight:700;color:var(--accent);">' + ldEsc(rt.active_hop || '—') + '</td>'
                    + '<td>' + stPill + '</td>'
                    + '</tr>';
            }).join('');
        }
    }

    var dBody = document.getElementById('liveTopDevsBody');
    var devs = data.top_devices || [];
    if (dBody) {
        if (!devs.length) {
            dBody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:12px;">Трафік по пристроях ще не зафіксовано.</td></tr>';
        } else {
            dBody.innerHTML = devs.map(function(td) {
                var st = td.online ? '<span class="pill pill-online">● Онлайн</span>' : '<span class="pill pill-offline">○ Офлайн</span>';
                var gw = td.is_gateway ? ' <span class="pill pill-shared">GW</span>' : '';
                var seen = (td.udp_seen_ago_sec != null && td.udp_seen_ago_sec >= 0) ? ' (' + ldFmtDur(td.udp_seen_ago_sec) + ')' : '';
                return '<tr>'
                    + '<td>' + st + '</td>'
                    + '<td class="id-cell">' + ldEsc(td.device_id) + '</td>'
                    + '<td><strong>' + ldEsc(td.hostname || '—') + '</strong>' + gw + '</td>'
                    + '<td class="mono" style="color:var(--accent);font-weight:600;">' + ldEsc(td.virtual_ip || '—') + '</td>'
                    + '<td class="mono" style="font-size:11.5px;color:var(--text-sec);">' + ldEsc(td.udp_endpoint || '—') + ldEsc(seen) + '</td>'
                    + '<td class="mono">' + ldFmtB(td.rx_bytes) + '</td>'
                    + '<td class="mono">' + ldFmtB(td.tx_bytes) + '</td>'
                    + '<td class="mono">' + (td.packets || 0) + '</td>'
                    + '</tr>';
            }).join('');
        }
    }
    ldApplyLiveFilters();
}
function ldFilterTable(inputId, tbodySelector) {
    var inp = document.getElementById(inputId);
    var tbody = document.querySelector(tbodySelector);
    if (!tbody) return;
    var q = inp ? String(inp.value || '').trim().toLowerCase() : '';
    var qCompact = q.replace(/[\s-]+/g, '');
    var rows = tbody.querySelectorAll('tr');
    for (var i = 0; i < rows.length; i++) {
        var r = rows[i];
        if (r.cells.length === 1 && r.cells[0].hasAttribute('colspan')) {
            r.style.display = '';
            continue;
        }
        if (q === '') {
            r.style.display = '';
            continue;
        }
        var txt = (r.textContent || '').toLowerCase();
        var txtCompact = txt.replace(/[\s-]+/g, '');
        var ok = txt.indexOf(q) !== -1 || (qCompact.length >= 3 && txtCompact.indexOf(qCompact) !== -1);
        r.style.display = ok ? '' : 'none';
    }
}
function ldFilterGroups(inputId) {
    var inp = document.getElementById(inputId);
    var q = inp ? String(inp.value || '').trim().toLowerCase() : '';
    var cards = document.querySelectorAll('.lr-group-card');
    for (var i = 0; i < cards.length; i++) {
        var hay = (cards[i].getAttribute('data-search') || cards[i].textContent || '').toLowerCase();
        cards[i].style.display = (q === '' || hay.indexOf(q) !== -1) ? '' : 'none';
    }
}
function ldApplyLiveFilters() {
    ldFilterTable('liveSessionsSearch', '#liveSessionsBody');
    ldFilterTable('liveFlowsSearch', '#liveFlowsBody');
    ldFilterTable('liveRoutesSearch', '#liveRoutesBody');
    ldFilterTable('liveTopDevsSearch', '#liveTopDevsBody');
}
function ldCopyBtn(btn) {
    var val = btn.getAttribute('data-copy') || '';
    if (navigator.clipboard && val) navigator.clipboard.writeText(val);
    var old = btn.textContent;
    btn.textContent = '✓';
    setTimeout(function() { btn.textContent = old; }, 1000);
}
function ldToggleSecret(id, btn) {
    var el = document.getElementById(id);
    if (!el) return;
    var shown = el.getAttribute('data-shown') === '1';
    el.textContent = shown ? '••••••••••••' : (el.getAttribute('data-val') || '');
    el.setAttribute('data-shown', shown ? '0' : '1');
}
function ldDownloadConf(btn) {
    var conf = btn.getAttribute('data-conf') || '';
    var fname = btn.getAttribute('data-fname') || 'lanrelay.conf';
    var blob = new Blob([conf], {type: 'text/plain;charset=utf-8'});
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = fname;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
}
function ldVpnProtoChanged(sel) {
    var form = sel.closest('form');
    if (!form) return;
    var isWg = sel.value === 'wireguard';
    form.querySelectorAll('.ld-chap-field').forEach(function(el) {
        el.style.display = isWg ? 'none' : '';
        var inp = el.querySelector('input[name="vpn_username"]');
        if (inp) inp.required = !isWg;
    });
    form.querySelectorAll('.ld-wg-hint').forEach(function(el) {
        el.style.display = isWg ? '' : 'none';
    });
}
function ldUplinkProtoChanged(sel) {
    var form = sel.closest('form');
    if (!form) return;
    var p = sel.value;
    var wg = form.querySelector('.ld-upl-wg');
    var ppp = form.querySelector('.ld-upl-ppp');
    var psk = form.querySelector('.ld-upl-psk');
    var mppe = form.querySelector('.ld-upl-mppe');
    if (wg) wg.style.display = (p === 'wireguard') ? 'flex' : 'none';
    if (ppp) ppp.style.display = (p === 'wireguard') ? 'none' : 'flex';
    if (psk) psk.style.display = (p === 'l2tp') ? '' : 'none';
    if (mppe) mppe.style.display = (p === 'pptp') ? 'flex' : 'none';
}
function ldFetchLive() {
    if (!document.getElementById('lrLiveCard')) return;
    fetch('admin.php?ajax=live_monitor', { credentials: 'same-origin', cache: 'no-store' })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            if (!data || !data.ok) {
                var errEl = document.getElementById('liveErrBox');
                if (errEl) { errEl.style.display = 'inline'; errEl.textContent = (data && data.error) ? data.error : 'Помилка зв\'язку'; }
                return;
            }
            ldRenderLive(data);
        })
        .catch(function() {
            var errEl = document.getElementById('liveErrBox');
            if (errEl) { errEl.style.display = 'inline'; errEl.textContent = 'Немає відповіді від сервера'; }
        });
}
if (document.getElementById('lrLiveCard')) {
    ldFetchLive();
    ldLiveTimer = setInterval(function() {
        if (!ldLivePaused && !document.hidden) ldFetchLive();
    }, 3000);
}
</script>
</body>
</html>
