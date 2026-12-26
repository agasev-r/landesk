<?php
/**
 * Адмін-панель LanRelay (lan.hostnet.space) у стилі Ubilling:
 * вкладки monitor | pools | networks (alias: lanrelay) | users | settings.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/auth.php';

if (!ld_is_installed()) {
    header('Location: index.php');
    exit;
}

ld_security_headers();
ld_start_session();
$cfg = ld_config();
$siteTitle = (string)($cfg['site_title'] ?? 'lan.hostnet.space');
$relayAdminSecret = ld_external_relay_admin_token($cfg);

if (empty($_SESSION['lr_adm_csrf'])) {
    $_SESSION['lr_adm_csrf'] = bin2hex(random_bytes(16));
}
$csrf = (string)$_SESSION['lr_adm_csrf'];

if (isset($_GET['logout'])) {
    $_SESSION = [];
    session_destroy();
    header('Location: admin.php');
    exit;
}

$pdo = ld_pdo();
$loginError = '';
$isAdmin = !empty($_SESSION['lr_admin']);

if (!$isAdmin && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])) {
    $u = trim((string)($_POST['username'] ?? ''));
    $p = (string)($_POST['password'] ?? '');
    $adm = ld_verify_admin_login($pdo, $u, $p);
    if ($adm !== null) {
        session_regenerate_id(true);
        $_SESSION['lr_admin'] = true;
        $_SESSION['lr_admin_id'] = (int)$adm['id'];
        $_SESSION['lr_admin_user'] = (string)$adm['username'];
        $_SESSION['lr_admin_role'] = (string)$adm['role'];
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
    <title>Вхід в адмін-панель LanRelay — <?= ld_h($siteTitle) ?></title>
    <link rel="icon" type="image/svg+xml" href="assets/lanrelay.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <link rel="stylesheet" href="assets/style.css?v=<?= (int)@filemtime(__DIR__ . '/assets/style.css') ?>">
</head>
<body>
<header class="topbar">
    <div class="topbar-inner">
        <a class="brand" href="index.php">
            <img src="assets/lanrelay.svg" alt="LanRelay" width="34" height="34" style="border-radius:9px;">
            <span>LanRelay</span>
            <span class="badge-lan">Адмін</span>
        </a>
        <a class="btn btn-secondary btn-sm" href="index.php">На головну</a>
    </div>
</header>
<main class="container-narrow" style="max-width:420px;">
    <div class="card">
        <h2 style="margin:0 0 6px;">Вхід у панель LanRelay</h2>
        <p style="margin:0 0 16px;color:var(--text-sec);font-size:13px;"><?= ld_h($siteTitle) ?></p>
        <?php if ($loginError): ?>
            <div class="alert alert-err"><?= ld_h($loginError) ?></div>
        <?php endif; ?>
        <form method="post">
            <div class="form-group"><label>Логін</label><input type="text" name="username" required autofocus></div>
            <div class="form-group"><label>Пароль</label><input type="password" name="password" required></div>
            <button type="submit" name="login" value="1" class="btn btn-primary" style="width:100%;">Увійти</button>
        </form>
    </div>
</main>
</body>
</html>
<?php
exit;
endif;

$curAdminUser = (string)($_SESSION['lr_admin_user'] ?? 'admin');
$tab = (string)($_GET['tab'] ?? 'monitor');
if ($tab === 'lanrelay') {
    $tab = 'networks';
}
if (!in_array($tab, ['monitor', 'pools', 'networks', 'users', 'settings'], true)) {
    $tab = 'monitor';
}

$extBase = ld_external_relay_base($cfg);
$adminRelayCall = static function (string $method, string $path, ?array $payload = null) use ($extBase, &$relayAdminSecret): array {
    if ($extBase === '' || $relayAdminSecret === '') {
        throw new RuntimeException('Сервер Relay / LanRelay не налаштовано.');
    }
    $body = $payload !== null ? (string)json_encode($payload) : null;
    $resp = ld_external_relay_http($extBase, $relayAdminSecret, $method, $path, $body, 4.5, 'application/json');
    $data = json_decode((string)$resp['body'], true);
    if ($resp['status'] === 0 || !is_array($data)) {
        throw new RuntimeException('Немає зв\'язку з сервером Relay (' . $extBase . ').');
    }
    if ($resp['status'] >= 400 || empty($data['ok'])) {
        throw new RuntimeException((string)($data['error'] ?? ('HTTP ' . $resp['status'])));
    }
    return $data;
};

if (isset($_GET['ajax']) && $_GET['ajax'] === 'live_monitor') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    if ($extBase === '' || $relayAdminSecret === '') {
        http_response_code(503);
        echo json_encode(['ok' => false, 'error' => 'Сервер Relay / LanRelay не налаштовано.']);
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
            'error' => is_array($decoded) && !empty($decoded['error']) ? (string)$decoded['error'] : ('Relay недоступний (HTTP ' . (int)$lResp['status'] . ')'),
            'latency_ms' => $latencyMs,
        ]);
        exit;
    }
    $decoded['latency_ms'] = $latencyMs;
    echo json_encode($decoded, JSON_UNESCAPED_UNICODE);
    exit;
}

$flash = '';
$flashType = 'ok';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $postedCsrf = (string)($_POST['csrf'] ?? '');
    if (!hash_equals($csrf, $postedCsrf)) {
        $flash = 'Невірний CSRF-токен.';
        $flashType = 'err';
    } else {
        $act = (string)($_POST['act'] ?? '');
        try {
            if ($act === 'bulk_lr_devices') {
                $tab = 'pools';
                $op = (string)($_POST['bulk_op'] ?? '');
                $rawIds = isset($_POST['ids']) && is_array($_POST['ids']) ? $_POST['ids'] : [];
                $ids = [];
                foreach ($rawIds as $rid) {
                    $d = preg_replace('/\D+/', '', (string)$rid) ?? '';
                    if (strlen($d) === 9) $ids[$d] = true;
                }
                $idList = array_keys($ids);
                if (empty($idList)) throw new RuntimeException('Спочатку виберіть пристрої галочками.');
                if ($op === 'regen_ip') {
                    foreach ($idList as $id9) {
                        $adminRelayCall('POST', "/lanrelay/device/{$id9}/ip", ['virtual_ip' => 'auto']);
                    }
                    $flash = 'Оновлено IP для ' . count($idList) . ' пристроїв.';
                } elseif ($op === 'block' || $op === 'unblock') {
                    $blk = ($op === 'block');
                    foreach ($idList as $id9) {
                        $adminRelayCall('POST', '/admin/block', ['device_id' => $id9, 'blocked' => $blk]);
                    }
                    $flash = ($blk ? 'Заблоковано ' : 'Розблоковано ') . count($idList) . ' пристроїв.';
                } elseif ($op === 'delete') {
                    $adminRelayCall('POST', '/admin/delete', ['ids' => $idList]);
                    $flash = 'Видалено ' . count($idList) . ' пристроїв з Relay.';
                } elseif ($op === 'join_lr') {
                    $joinCode = strtoupper(trim((string)($_POST['join_code'] ?? '')));
                    $role = ((string)($_POST['role'] ?? 'member')) === 'admin' ? 'admin' : 'member';
                    foreach ($idList as $id9) {
                        $adminRelayCall('POST', '/lanrelay/join', ['device_id' => $id9, 'join_code' => $joinCode, 'role' => $role]);
                    }
                    $flash = 'Додано ' . count($idList) . ' пристроїв у мережу.';
                }
            } elseif ($act === 'bulk_lr_kick') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $rawIds = isset($_POST['ids']) && is_array($_POST['ids']) ? $_POST['ids'] : [];
                $cnt = 0;
                foreach ($rawIds as $rid) {
                    $d = preg_replace('/\D+/', '', (string)$rid) ?? '';
                    if (strlen($d) === 9) {
                        $adminRelayCall('POST', '/lanrelay/leave', ['group_id' => $gid, 'device_id' => $d]);
                        $cnt++;
                    }
                }
                $flash = "Прибрано {$cnt} учасників з мережі.";
            } elseif ($act === 'save_relay_settings') {
                $retTab = (string)($_POST['return_tab'] ?? 'settings');
                $tab = in_array($retTab, ['monitor', 'pools', 'networks', 'settings'], true) ? $retTab : 'settings';
                $newUrl = rtrim(trim((string)($_POST['external_relay_url'] ?? '')), '/');
                $newAdmTok = trim((string)($_POST['relay_admin_secret'] ?? ''));
                if ($newUrl !== '' && !preg_match('#^https?://#i', $newUrl)) {
                    throw new RuntimeException('URL Relay має починатися з http:// або https://');
                }
                $cfg['external_relay_url'] = $newUrl;
                if ($newAdmTok !== '') {
                    $cfg['relay_admin_secret'] = $newAdmTok;
                    $relayAdminSecret = $newAdmTok;
                }
                ld_save_config($cfg);
                $extBase = ld_external_relay_base($cfg);
                $flash = 'Налаштування Relay збережено.';
            } elseif ($act === 'test_relay_conn') {
                $retTab = (string)($_POST['return_tab'] ?? 'settings');
                $tab = in_array($retTab, ['monitor', 'pools', 'networks', 'settings'], true) ? $retTab : 'settings';
                $st = $adminRelayCall('GET', '/admin/stats');
                $flash = 'Зв\'язок OK! Версія: ' . ($st['version'] ?? '?') . ', онлайн: ' . (int)($st['online_devices'] ?? 0) . '.';
            } elseif ($act === 'admin_close_session') {
                $tab = 'monitor';
                $sid = strtolower(trim((string)($_POST['sid'] ?? '')));
                if (!preg_match('/^[a-f0-9]{16,64}$/', $sid)) throw new RuntimeException('Некоректний SID.');
                $adminRelayCall('POST', '/admin/session/close', ['sid' => $sid]);
                $flash = 'Сесію завершено.';
            } elseif ($act === 'admin_lr_set_ip') {
                $tab = 'pools';
                $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                $vip = trim((string)($_POST['virtual_ip'] ?? 'auto'));
                $res = $adminRelayCall('POST', "/lanrelay/device/{$devId}/ip", ['virtual_ip' => $vip !== '' ? $vip : 'auto']);
                $flash = 'Для ' . ld_format_id($devId) . ' призначено IP: ' . ($res['device']['virtual_ip'] ?? '');
            } elseif ($act === 'admin_lr_create_group') {
                $tab = 'networks';
                $gName = trim((string)($_POST['name'] ?? ''));
                $gOwner = trim((string)($_POST['owner'] ?? '')) ?: $curAdminUser;
                $gMode = ((string)($_POST['mode'] ?? 'mesh')) === 'admin_only' ? 'admin_only' : 'mesh';
                $gDist = (int)($_POST['distance'] ?? 10);
                $gDist = $gDist <= 0 ? 10 : min(255, $gDist);
                $adminRelayCall('POST', '/lanrelay/groups', ['name' => $gName, 'owner' => $gOwner, 'mode' => $gMode, 'distance' => $gDist]);
                $flash = "Мережу «{$gName}» створено (дистанція: {$gDist}).";
            } elseif ($act === 'admin_lr_update_group') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $gName = trim((string)($_POST['name'] ?? ''));
                $gMode = ((string)($_POST['mode'] ?? 'mesh')) === 'admin_only' ? 'admin_only' : 'mesh';
                $gDist = (int)($_POST['distance'] ?? 10);
                $gDist = $gDist <= 0 ? 10 : min(255, $gDist);
                $adminRelayCall('PUT', "/lanrelay/groups/{$gid}", ['name' => $gName, 'mode' => $gMode, 'distance' => $gDist]);
                $flash = 'Налаштування мережі оновлено.';
            } elseif ($act === 'admin_lr_vpn_add') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $vName = trim((string)($_POST['vpn_name'] ?? ''));
                $vProto = strtolower(trim((string)($_POST['vpn_protocol'] ?? 'wireguard')));
                if (!in_array($vProto, ['wireguard', 'l2tp', 'pptp', 'both'], true)) $vProto = 'both';
                $res = $adminRelayCall('POST', "/lanrelay/groups/{$gid}/vpn-clients", [
                    'name' => $vName,
                    'protocol' => $vProto,
                    'username' => $vProto === 'wireguard' ? '' : trim((string)($_POST['vpn_username'] ?? '')),
                    'password' => $vProto === 'wireguard' ? '' : trim((string)($_POST['vpn_password'] ?? '')),
                ]);
                $flash = "VPN-клієнт «{$vName}» створено (IP: " . ($res['vpn_client']['virtual_ip'] ?? '') . ').';
            } elseif ($act === 'admin_lr_vpn_toggle') {
                $tab = 'networks';
                $vid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['vpn_id'] ?? '')) ?? '';
                $en = ((int)($_POST['enabled'] ?? 0)) === 1;
                $adminRelayCall('POST', "/lanrelay/vpn-clients/{$vid}/toggle", ['enabled' => $en]);
                $flash = $en ? 'VPN-клієнт увімкнено.' : 'VPN-клієнт вимкнено.';
            } elseif ($act === 'admin_lr_vpn_delete') {
                $tab = 'networks';
                $vid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['vpn_id'] ?? '')) ?? '';
                $adminRelayCall('DELETE', "/lanrelay/vpn-clients/{$vid}");
                $flash = 'VPN-клієнт видалено.';
            } elseif ($act === 'admin_lr_uplink_add') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $uName = trim((string)($_POST['uplink_name'] ?? ''));
                $uProto = strtolower(trim((string)($_POST['uplink_protocol'] ?? 'wireguard')));
                if (!in_array($uProto, ['wireguard', 'pptp', 'l2tp'], true)) $uProto = 'wireguard';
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
                $flash = "Зовнішній VPN-аплинк «{$uName}» додано (IP: " . ($res['vpn_uplink']['virtual_ip'] ?? '') . ').';
            } elseif ($act === 'admin_lr_uplink_toggle') {
                $tab = 'networks';
                $uid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['uplink_id'] ?? '')) ?? '';
                $en = ((int)($_POST['enabled'] ?? 0)) === 1;
                $adminRelayCall('POST', "/lanrelay/vpn-uplinks/{$uid}/toggle", ['enabled' => $en]);
                $flash = $en ? 'VPN-аплинк увімкнено.' : 'VPN-аплинк вимкнено.';
            } elseif ($act === 'admin_lr_uplink_delete') {
                $tab = 'networks';
                $uid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['uplink_id'] ?? '')) ?? '';
                $adminRelayCall('DELETE', "/lanrelay/vpn-uplinks/{$uid}");
                $flash = 'VPN-аплинк видалено.';
            } elseif ($act === 'admin_lr_delete_group') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $adminRelayCall('DELETE', "/lanrelay/groups/{$gid}");
                $flash = 'Мережу видалено.';
            } elseif ($act === 'admin_lr_regen_code') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $res = $adminRelayCall('POST', "/lanrelay/groups/{$gid}/regenerate-code", []);
                $flash = 'Новий код запрошення: ' . ($res['group']['join_code'] ?? '');
            } elseif ($act === 'admin_lr_join_device') {
                $tab = 'networks';
                $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                $joinCode = strtoupper(trim((string)($_POST['join_code'] ?? '')));
                $role = ((string)($_POST['role'] ?? 'member')) === 'admin' ? 'admin' : 'member';
                $res = $adminRelayCall('POST', '/lanrelay/join', ['device_id' => $devId, 'join_code' => $joinCode, 'role' => $role]);
                $flash = 'Пристрій додано до мережі (IP: ' . ($res['device']['virtual_ip'] ?? '') . ').';
            } elseif ($act === 'admin_lr_member_role') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                $role = ((string)($_POST['role'] ?? 'member')) === 'admin' ? 'admin' : 'member';
                $adminRelayCall('POST', "/lanrelay/groups/{$gid}/member-role", ['device_id' => $devId, 'role' => $role]);
                $flash = 'Роль учасника оновлено.';
            } elseif ($act === 'admin_lr_kick_member') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                $adminRelayCall('POST', '/lanrelay/leave', ['group_id' => $gid, 'device_id' => $devId]);
                $flash = 'Пристрій видалено з мережі.';
            } elseif ($act === 'admin_lr_save_routes') {
                $tab = 'networks';
                $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                $decoded = json_decode((string)($_POST['routes_json'] ?? '[]'), true);
                if (!is_array($decoded)) throw new RuntimeException('Некоректний формат маршрутів.');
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
                    $clean = array_values(array_filter($clean, static function (array $r) use ($delId): bool {
                        return (string)($r['id'] ?? '') !== $delId;
                    }));
                }
                $adminRelayCall('PUT', "/lanrelay/groups/{$gid}/routes", ['routes' => $clean]);
                $flash = 'Маршрути VRF збережено.';
            } elseif ($act === 'user_op') {
                $tab = 'users';
                $uid = (int)($_POST['user_id'] ?? 0);
                $uop = (string)($_POST['uop'] ?? '');
                if ($uid > 0) {
                    if ($uop === 'verify') $pdo->prepare("UPDATE users SET is_verified = 1, verify_code = '', verify_token = '' WHERE id = ?")->execute([$uid]);
                    elseif ($uop === 'block') $pdo->prepare('UPDATE users SET is_blocked = 1 WHERE id = ?')->execute([$uid]);
                    elseif ($uop === 'unblock') $pdo->prepare('UPDATE users SET is_blocked = 0 WHERE id = ?')->execute([$uid]);
                    elseif ($uop === 'delete') {
                        ld_revoke_user_sessions($pdo, $uid);
                        $pdo->prepare('DELETE FROM users WHERE id = ?')->execute([$uid]);
                    }
                    $flash = 'Користувача оновлено.';
                }
            } elseif ($act === 'save_site_settings') {
                $tab = 'settings';
                $cfg['site_title'] = trim((string)($_POST['site_title'] ?? 'lan.hostnet.space')) ?: 'lan.hostnet.space';
                $cfg['smtp_host'] = trim((string)($_POST['smtp_host'] ?? 'mail.hostnet.space'));
                $cfg['smtp_port'] = max(1, min(65535, (int)($_POST['smtp_port'] ?? 465)));
                $cfg['smtp_secure'] = (string)($_POST['smtp_secure'] ?? 'ssl');
                $cfg['smtp_user'] = trim((string)($_POST['smtp_user'] ?? ''));
                $cfg['smtp_from'] = trim((string)($_POST['smtp_from'] ?? ''));
                $cfg['smtp_from_name'] = trim((string)($_POST['smtp_from_name'] ?? 'LanRelay')) ?: 'LanRelay';
                $sp = (string)($_POST['smtp_pass'] ?? '');
                if ($sp !== '') $cfg['smtp_pass'] = $sp;
                ld_save_config($cfg);
                $siteTitle = (string)$cfg['site_title'];
                $flash = 'Налаштування сайту та SMTP збережено.';
            } elseif ($act === 'upload_exe' && isset($_FILES['exe_file'])) {
                $tab = 'settings';
                $f = $_FILES['exe_file'];
                if ($f['error'] !== UPLOAD_ERR_OK) throw new RuntimeException('Помилка завантаження файлу (код ' . $f['error'] . ').');
                $targetKey = (string)($_POST['target_app'] ?? 'lanrelay');
                $map = [
                    'lanrelay' => ['file' => 'LanRelay.exe', 'ext' => 'exe'],
                    'lanrelay_apk' => ['file' => 'LanRelay.apk', 'ext' => 'apk'],
                ];
                if (!isset($map[$targetKey])) throw new RuntimeException('Невідомий тип файлу.');
                $info = $map[$targetKey];
                $dlDir = __DIR__ . '/downloads';
                if (!is_dir($dlDir)) @mkdir($dlDir, 0755, true);
                $destPath = $dlDir . '/' . $info['file'];
                if (!move_uploaded_file((string)$f['tmp_name'], $destPath)) throw new RuntimeException('Не вдалося зберегти файл.');
                $newVer = ltrim(trim((string)($_POST['app_version'] ?? '')), 'vV');
                if ($newVer === '') $newVer = '2.3.0';
                $verFile = $dlDir . '/versions.json';
                $vData = is_file($verFile) ? (json_decode((string)file_get_contents($verFile), true) ?: []) : [];
                $vData['latest_version'] = $newVer;
                $vData['updated_at'] = gmdate('Y-m-d\TH:i:s\Z');
                $vData['apps'][$targetKey] = [
                    'version' => $newVer,
                    'file' => $info['file'],
                    'url' => 'https://lan.hostnet.space/downloads/' . $info['file'],
                    'sha256' => hash_file('sha256', $destPath) ?: '',
                    'size' => (int)filesize($destPath),
                    'changelog_uk' => trim((string)($_POST['changelog_uk'] ?? '')),
                    'changelog_en' => trim((string)($_POST['changelog_en'] ?? '')),
                ];
                file_put_contents($verFile, json_encode($vData, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
                $flash = "Завантажено {$info['file']} (v{$newVer}) та оновлено versions.json.";
            }
        } catch (Throwable $e) {
            $flash = $e->getMessage();
            $flashType = 'err';
        }
    }
}

$lrAdminError = '';
$relayStats = null;
$adminVpnInfo = null;
$extDevicesList = [];
$allLrGroups = [];
$adminVpnClientsByGroup = [];
$adminVpnUplinksByGroup = [];

if ($extBase !== '' && $relayAdminSecret !== '') {
    try {
        $gRes = $adminRelayCall('GET', '/lanrelay/groups');
        $allLrGroups = is_array($gRes['groups'] ?? null) ? $gRes['groups'] : [];
    } catch (Throwable $e) {
        $lrAdminError = $e->getMessage();
    }
    try {
        $relayStats = $adminRelayCall('GET', '/admin/stats');
    } catch (Throwable $e) {
        if ($lrAdminError === '') $lrAdminError = $e->getMessage();
    }
    try {
        $adminVpnInfo = $adminRelayCall('GET', '/lanrelay/vpn-info');
    } catch (Throwable $e) {
        // ignore
    }
    try {
        $dRes = $adminRelayCall('GET', '/admin/devices');
        $extDevicesList = is_array($dRes['devices'] ?? null) ? $dRes['devices'] : [];
    } catch (Throwable $e) {
        // ignore
    }
    if ($tab === 'networks') {
        foreach ($allLrGroups as $lgRow) {
            $gid = (string)($lgRow['id'] ?? '');
            if ($gid === '') continue;
            try {
                $vc = $adminRelayCall('GET', "/lanrelay/groups/{$gid}/vpn-clients");
                $adminVpnClientsByGroup[$gid] = is_array($vc['vpn_clients'] ?? null) ? $vc['vpn_clients'] : [];
            } catch (Throwable $e) {
                $adminVpnClientsByGroup[$gid] = [];
            }
            try {
                $ul = $adminRelayCall('GET', "/lanrelay/groups/{$gid}/vpn-uplinks");
                $adminVpnUplinksByGroup[$gid] = is_array($ul['vpn_uplinks'] ?? null) ? $ul['vpn_uplinks'] : [];
            } catch (Throwable $e) {
                $adminVpnUplinksByGroup[$gid] = [];
            }
        }
    }
}

$poolTotal = count($extDevicesList);
$poolOnline = 0;
$poolGw = 0;
$poolBlocked = 0;
foreach ($extDevicesList as $edRow) {
    if (!empty($edRow['blocked'])) {
        $poolBlocked++;
    } elseif (!empty($edRow['online'])) {
        $poolOnline++;
    }
    if (!empty($edRow['is_gateway'])) {
        $poolGw++;
    }
}
$relayOnlineBadge = $relayStats !== null ? (int)($relayStats['online_devices'] ?? $poolOnline) : $poolOnline;

$countUsers = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
$smtpCfg = ld_smtp_config($cfg);

$tabMeta = [
    'monitor' => [
        'title' => '📡 Стан сервера Relay / LanRelay',
        'sub' => 'Навантаження CPU/RAM/Disk, швидкість портів, активні сесії, UDP-потоки та живий статус маршрутів VRF.',
    ],
    'pools' => [
        'title' => '🔢 Пул IP-адрес (100.64.0.0/10)',
        'sub' => 'Облік віртуальних адрес, масове блокування/видалення, призначення статичних IP та додавання пристроїв у мережі.',
    ],
    'networks' => [
        'title' => '🌐 Мережі LanRelay та маршрутизація VRF (усі власники)',
        'sub' => 'Ізольовані віртуальні мережі, метрики (дистанція), маршрути FQDN/CIDR/Exit Node, WireGuard/L2TP/PPTP-клієнти та зовнішні аплинки.',
    ],
    'users' => [
        'title' => '👤 Користувачі LanRelay',
        'sub' => 'Зареєстровані облікові записи порталу lan.hostnet.space, підтвердження пошти та блокування доступу.',
    ],
    'settings' => [
        'title' => '⚙ Клієнт / Сервер',
        'sub' => 'Підключення до Go Relay-сервера, роздільний Admin-токен, завантаження клієнтів (versions.json) та SMTP.',
    ],
];
$curMeta = $tabMeta[$tab];
?>
<!DOCTYPE html>
<html lang="uk">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= ld_h($curMeta['title']) ?> — <?= ld_h($siteTitle) ?></title>
    <link rel="icon" type="image/svg+xml" href="assets/lanrelay.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <link rel="stylesheet" href="assets/style.css?v=<?= (int)@filemtime(__DIR__ . '/assets/style.css') ?>">
</head>
<body class="ub-body">
<header class="ub-topbar">
    <a class="ub-brand" href="admin.php">
        <img src="assets/lanrelay.svg" alt="LanRelay" width="28" height="28" style="border-radius:7px;">
        <span>LanRelay</span>
        <span class="ub-brand-tag">Billing</span>
    </a>
    <div class="ub-topbar-right">
        <?php if ($relayStats !== null): ?>
            <span class="ub-status-pill ub-status-ok">● Relay v<?= ld_h((string)($relayStats['version'] ?? '?')) ?> • <?= $relayOnlineBadge ?> онл.</span>
        <?php else: ?>
            <span class="ub-status-pill ub-status-err">○ Relay офлайн</span>
        <?php endif; ?>
        <span class="ub-user-chip">👤 <?= ld_h($curAdminUser) ?></span>
        <a class="ub-top-btn" href="index.php">Сайт</a>
        <a class="ub-top-btn" href="https://desk.hostnet.space/admin.php" target="_blank" rel="noopener">LanDesk ↗</a>
        <a class="ub-top-btn" href="admin.php?logout=1">Вийти</a>
    </div>
</header>

<div class="ub-shell">
    <aside class="ub-sidebar">
        <div class="ub-nav-group">Моніторинг</div>
        <a class="ub-nav-item <?= $tab === 'monitor' ? 'active' : '' ?>" href="admin.php?tab=monitor">
            <span class="ub-nav-label">📡 Стан сервера</span>
            <span class="ub-badge ub-badge-ok"><?= $relayOnlineBadge ?></span>
        </a>

        <div class="ub-nav-group">Мережа та IP</div>
        <a class="ub-nav-item <?= $tab === 'pools' ? 'active' : '' ?>" href="admin.php?tab=pools">
            <span class="ub-nav-label">🔢 Пул IP (100.64/10)</span>
            <span class="ub-badge"><?= $poolTotal ?></span>
        </a>
        <a class="ub-nav-item <?= $tab === 'networks' ? 'active' : '' ?>" href="admin.php?tab=networks">
            <span class="ub-nav-label">🌐 Мережі та VRF</span>
            <span class="ub-badge"><?= count($allLrGroups) ?></span>
        </a>

        <div class="ub-nav-group">Абоненти</div>
        <a class="ub-nav-item <?= $tab === 'users' ? 'active' : '' ?>" href="admin.php?tab=users">
            <span class="ub-nav-label">👤 Користувачі</span>
            <span class="ub-badge"><?= $countUsers ?></span>
        </a>

        <div class="ub-nav-group">Система</div>
        <a class="ub-nav-item <?= $tab === 'settings' ? 'active' : '' ?>" href="admin.php?tab=settings">
            <span class="ub-nav-label">⚙ Клієнт / Сервер</span>
        </a>

        <div class="ub-sidebar-foot">
            <div>Relay API:</div>
            <div class="mono"><?= ld_h($extBase !== '' ? $extBase : 'не задано') ?></div>
            <div style="margin-top:6px;">Пул: <span class="mono">100.64.0.0/10</span> • UDP <span class="mono">5981</span></div>
        </div>
    </aside>

    <main class="ub-main">
        <div class="ub-pagehead">
            <div>
                <h2><?= ld_h($curMeta['title']) ?></h2>
                <p class="ub-pagehead-sub"><?= ld_h($curMeta['sub']) ?></p>
            </div>
            <div class="toolbar-group">
                <?php if ($tab === 'monitor'): ?>
                    <form method="post" style="display:inline;margin:0;">
                        <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                        <input type="hidden" name="act" value="test_relay_conn">
                        <input type="hidden" name="return_tab" value="monitor">
                        <button type="submit" class="btn btn-primary btn-sm">🔍 Перевірити зв'язок</button>
                    </form>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=settings">⚙ Налаштувати Relay</a>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=monitor">↻ Оновити</a>
                <?php elseif ($tab === 'pools'): ?>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=networks">🌐 Мережі та VRF</a>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=pools">↻ Оновити</a>
                <?php elseif ($tab === 'networks'): ?>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=pools">🔢 Пул IP (<?= $poolTotal ?>)</a>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=monitor">📡 Стан сервера</a>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=networks">↻ Оновити</a>
                <?php else: ?>
                    <a class="btn btn-secondary btn-sm" href="admin.php?tab=<?= ld_h($tab) ?>">↻ Оновити</a>
                <?php endif; ?>
            </div>
        </div>

        <?php if ($flash !== ''): ?>
            <div class="alert <?= $flashType === 'err' ? 'alert-err' : 'alert-ok' ?>"><?= ld_h($flash) ?></div>
        <?php endif; ?>

    <?php if ($tab === 'monitor'): ?>
        <?php if ($lrAdminError !== ''): ?>
            <div class="alert alert-err"><?= ld_h($lrAdminError) ?></div>
        <?php endif; ?>

        <!-- Статус Relay-сервера -->
        <div class="card">
            <div class="toolbar">
                <div>
                    <h3 style="margin:0 0 4px;">Зведення сервера</h3>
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
                    <?php if (trim((string)($cfg['relay_admin_secret'] ?? '')) !== ''): ?>
                        <span class="pill pill-online" style="font-size:11px;">🔒 Окремий Admin-токен</span>
                    <?php else: ?>
                        <span class="pill pill-offline" style="font-size:11px;color:#b45309;background:#fef3c7;">⚠ Спільний токен</span>
                    <?php endif; ?>
                    <?php if ($relayStats !== null): ?>
                        <span class="pill pill-online">● Онлайн • v<?= ld_h((string)($relayStats['version'] ?? '?')) ?></span>
                    <?php else: ?>
                        <span class="pill pill-blocked">○ Недоступний</span>
                    <?php endif; ?>
                </div>
            </div>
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

    <?php elseif ($tab === 'pools'): ?>
        <?php if ($lrAdminError !== ''): ?>
            <div class="alert alert-err"><?= ld_h($lrAdminError) ?></div>
        <?php endif; ?>

        <div class="grid-4" style="margin-bottom:14px;">
            <div class="stat-card">
                <div class="stat-label">Всього пристроїв у пулі</div>
                <div class="stat-value"><?= $poolTotal ?></div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Онлайн</div>
                <div class="stat-value online"><?= $poolOnline ?></div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Шлюзи (GW)</div>
                <div class="stat-value warn"><?= $poolGw ?></div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Заблоковано</div>
                <div class="stat-value blocked"><?= $poolBlocked ?></div>
            </div>
        </div>

        <!-- Керування IP-адресами 100.64.0.0/10 -->
        <div class="card">
            <div class="toolbar">
                <div>
                    <h3 style="margin:0 0 4px;">Реєстр пристроїв та IP-адрес</h3>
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

    <?php elseif ($tab === 'networks'): ?>
        <?php if ($lrAdminError !== ''): ?>
            <div class="alert alert-err"><?= ld_h($lrAdminError) ?></div>
        <?php endif; ?>

        <?php if (is_array($adminVpnInfo)): ?>
            <div class="card" style="padding:12px 16px;">
                <div class="toolbar" style="margin-bottom:0;">
                    <div style="font-size:12.5px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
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
                    </div>
                </div>
            </div>
        <?php endif; ?>

        <!-- Мережі LanRelay та маршрутизація VRF (усі користувачі) -->
        <div class="card">
            <div class="toolbar">
                <h3 style="margin:0;">Список мереж (<?= count($allLrGroups) ?>)</h3>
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

    <?php elseif ($tab === 'users'):
        $uq = trim((string)($_GET['q'] ?? ''));
        if ($uq !== '') {
            $st = $pdo->prepare('SELECT * FROM users WHERE username LIKE ? OR email LIKE ? ORDER BY id DESC LIMIT 200');
            $st->execute(['%' . $uq . '%', '%' . $uq . '%']);
            $usersRows = $st->fetchAll();
        } else {
            $usersRows = $pdo->query('SELECT * FROM users ORDER BY id DESC LIMIT 200')->fetchAll();
        }
    ?>
        <div class="card">
            <div class="toolbar">
                <h3 style="margin:0;">👤 Користувачі LanRelay (<?= count($usersRows) ?>)</h3>
                <form method="get" style="display:flex;gap:6px;">
                    <input type="hidden" name="tab" value="users">
                    <input type="search" name="q" value="<?= ld_h($uq) ?>" placeholder="Логін або Email..." style="padding:5px 9px;font-size:12.5px;">
                    <button type="submit" class="btn btn-secondary btn-sm">Пошук</button>
                </form>
            </div>
            <div class="sheet-wrap">
                <table class="sheet-table">
                    <thead><tr><th>ID</th><th>Логін</th><th>Email</th><th>Статус</th><th>Створено</th><th>Останній вхід</th><th>Дії</th></tr></thead>
                    <tbody>
                    <?php if (empty($usersRows)): ?>
                        <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:16px;">Користувачів поки немає.</td></tr>
                    <?php else: foreach ($usersRows as $ur): ?>
                        <tr>
                            <td class="mono"><?= (int)$ur['id'] ?></td>
                            <td><strong><?= ld_h((string)$ur['username']) ?></strong></td>
                            <td class="mono"><?= ld_h((string)$ur['email']) ?></td>
                            <td>
                                <?php if ((int)$ur['is_blocked'] === 1): ?><span class="pill pill-blocked">Блок</span>
                                <?php elseif ((int)$ur['is_verified'] === 1): ?><span class="pill pill-online">Підтв.</span>
                                <?php else: ?><span class="pill pill-offline">Очікує Email</span><?php endif; ?>
                            </td>
                            <td class="mono" style="font-size:12px;"><?= ld_h((string)$ur['created_at']) ?></td>
                            <td class="mono" style="font-size:12px;"><?= ld_h((string)$ur['last_login'] ?: '—') ?></td>
                            <td>
                                <div class="sheet-actions">
                                    <?php if ((int)$ur['is_verified'] !== 1): ?>
                                        <form method="post" style="display:inline;margin:0;"><input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>"><input type="hidden" name="act" value="user_op"><input type="hidden" name="user_id" value="<?= (int)$ur['id'] ?>"><input type="hidden" name="uop" value="verify"><button type="submit" class="btn btn-success btn-xs">Підтв.</button></form>
                                    <?php endif; ?>
                                    <form method="post" style="display:inline;margin:0;"><input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>"><input type="hidden" name="act" value="user_op"><input type="hidden" name="user_id" value="<?= (int)$ur['id'] ?>"><input type="hidden" name="uop" value="<?= (int)$ur['is_blocked'] === 1 ? 'unblock' : 'block' ?>"><button type="submit" class="btn btn-secondary btn-xs"><?= (int)$ur['is_blocked'] === 1 ? 'Розбл.' : 'Блок.' ?></button></form>
                                    <form method="post" style="display:inline;margin:0;" onsubmit="return confirm('Видалити користувача?');"><input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>"><input type="hidden" name="act" value="user_op"><input type="hidden" name="user_id" value="<?= (int)$ur['id'] ?>"><input type="hidden" name="uop" value="delete"><button type="submit" class="btn btn-danger btn-xs">✕</button></form>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php elseif ($tab === 'settings'): ?>
        <div class="card">
            <div class="toolbar">
                <div>
                    <h3 style="margin:0 0 3px;">📡 Підключення до сервера Relay / LanRelay</h3>
                    <p style="margin:0;font-size:12.5px;color:var(--text-sec);">
                        Окремий <code>LANDESK_ADMIN_TOKEN</code> зберігається лише на сервері сайту та не потрапляє у клієнтські програми.
                    </p>
                </div>
                <div class="toolbar-group">
                    <?php if (trim((string)($cfg['relay_admin_secret'] ?? '')) !== ''): ?>
                        <span class="pill pill-online">🔒 Окремий Admin-токен</span>
                    <?php else: ?>
                        <span class="pill pill-offline" style="color:#b45309;background:#fef3c7;">⚠ Спільний токен</span>
                    <?php endif; ?>
                    <?php if ($relayStats !== null): ?>
                        <span class="pill pill-online">● Онлайн • v<?= ld_h((string)($relayStats['version'] ?? '?')) ?></span>
                    <?php else: ?>
                        <span class="pill pill-blocked">○ Недоступний</span>
                    <?php endif; ?>
                </div>
            </div>
            <form method="post" style="display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap;margin:0;">
                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                <input type="hidden" name="act" value="save_relay_settings">
                <input type="hidden" name="return_tab" value="settings">
                <div class="form-group" style="margin:0;flex:1;min-width:220px;">
                    <label>URL Relay</label>
                    <input type="text" name="external_relay_url" class="mono" value="<?= ld_h((string)($cfg['external_relay_url'] ?? $extBase)) ?>" placeholder="https://relay.hostnet.space">
                </div>
                <div class="form-group" style="margin:0;flex:1;min-width:240px;">
                    <label>Admin-токен (LANDESK_ADMIN_TOKEN)</label>
                    <input type="password" name="relay_admin_secret" class="mono" value="" autocomplete="new-password" placeholder="<?= trim((string)($cfg['relay_admin_secret'] ?? '')) !== '' ? '•••••••• (налаштовано, залиште порожнім)' : 'вставте LANDESK_ADMIN_TOKEN' ?>">
                </div>
                <button type="submit" class="btn btn-primary btn-sm" style="height:38px;">Зберегти Relay</button>
            </form>
            <form method="post" style="margin:10px 0 0;">
                <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                <input type="hidden" name="act" value="test_relay_conn">
                <input type="hidden" name="return_tab" value="settings">
                <button type="submit" class="btn btn-secondary btn-sm">🔍 Перевірити зв'язок з Relay</button>
            </form>
        </div>

        <div class="form-row-2" style="align-items:start;">
            <div class="card">
                <h3 style="margin-top:0;">📦 Завантаження клієнтів (versions.json)</h3>
                <form method="post" enctype="multipart/form-data">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="upload_exe">
                    <div class="form-group">
                        <label>Цільовий файл</label>
                        <select name="target_app">
                            <option value="lanrelay">LanRelay.exe (Windows)</option>
                            <option value="lanrelay_apk">LanRelay.apk (Android)</option>
                        </select>
                    </div>
                    <div class="form-group"><label>Версія</label><input type="text" name="app_version" value="2.3.0" required></div>
                    <div class="form-group"><label>Файл</label><input type="file" name="exe_file" accept=".exe,.apk" required></div>
                    <div class="form-group"><label>Зміни (UK)</label><input type="text" name="changelog_uk" placeholder="Короткий опис змін"></div>
                    <div class="form-group"><label>Changelog (EN)</label><input type="text" name="changelog_en" placeholder="Short summary"></div>
                    <button type="submit" class="btn btn-primary btn-sm">Завантажити і оновити versions.json</button>
                </form>
            </div>
            <div class="card">
                <h3 style="margin-top:0;">⚙ Сайт та SMTP</h3>
                <form method="post">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="save_site_settings">
                    <div class="form-group"><label>Заголовок сайту</label><input type="text" name="site_title" value="<?= ld_h($siteTitle) ?>"></div>
                    <div class="form-row-2">
                        <div class="form-group"><label>SMTP Host</label><input type="text" name="smtp_host" value="<?= ld_h($smtpCfg['host']) ?>"></div>
                        <div class="form-group"><label>SMTP Port</label><input type="number" name="smtp_port" value="<?= (int)$smtpCfg['port'] ?>"></div>
                    </div>
                    <div class="form-row-2">
                        <div class="form-group"><label>Шифрування</label><select name="smtp_secure"><option value="ssl" <?= $smtpCfg['secure'] === 'ssl' ? 'selected' : '' ?>>SSL/TLS</option><option value="tls" <?= $smtpCfg['secure'] === 'tls' ? 'selected' : '' ?>>STARTTLS</option><option value="none" <?= $smtpCfg['secure'] === 'none' ? 'selected' : '' ?>>None</option></select></div>
                        <div class="form-group"><label>Логін</label><input type="text" name="smtp_user" value="<?= ld_h($smtpCfg['user']) ?>"></div>
                    </div>
                    <div class="form-row-2">
                        <div class="form-group"><label>Пароль SMTP</label><input type="password" name="smtp_pass" placeholder="залиште порожнім"></div>
                        <div class="form-group"><label>From Email</label><input type="text" name="smtp_from" value="<?= ld_h($smtpCfg['from']) ?>"></div>
                    </div>
                    <div class="form-group"><label>From Name</label><input type="text" name="smtp_from_name" value="<?= ld_h($smtpCfg['from_name']) ?>"></div>
                    <button type="submit" class="btn btn-primary btn-sm">Зберегти налаштування</button>
                </form>
            </div>
        </div>
    <?php endif; ?>
    </main>
</div>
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
