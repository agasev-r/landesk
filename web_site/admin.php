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
if (!in_array($tab, ['devices', 'history', 'users', 'admins', 'settings'], true)) {
    $tab = 'devices';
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
                ld_set_device_blocked($pdo, $storageDir, $id9, false);
                $stmt = $pdo->prepare('DELETE FROM devices WHERE id_9 = ?');
                $stmt->execute([$id9]);
                $flash = 'Пристрій ' . ld_format_id($id9) . ' видалено з бази.';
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
            // --- Завантаження EXE ---
            } elseif ($act === 'upload_exe' && isset($_FILES['exe_file'])) {
                $f = $_FILES['exe_file'];
                if ($f['error'] !== UPLOAD_ERR_OK) {
                    throw new RuntimeException('Помилка завантаження файлу (код ' . $f['error'] . ').');
                }
                if (strtolower(pathinfo((string)$f['name'], PATHINFO_EXTENSION)) !== 'exe') {
                    throw new RuntimeException('Дозволено лише файл .exe.');
                }
                $dlDir = __DIR__ . '/downloads';
                if (!is_dir($dlDir)) {
                    @mkdir($dlDir, 0755, true);
                }
                if (!move_uploaded_file((string)$f['tmp_name'], $dlDir . '/LanDesk.exe')) {
                    throw new RuntimeException('Не вдалося зберегти downloads/LanDesk.exe.');
                }
                $flash = 'Файл downloads/LanDesk.exe оновлено.';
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
            }
        } catch (Throwable $e) {
            $flash = 'Помилка: ' . $e->getMessage();
            $flashType = 'err';
        }
    }
}

// Збір статистики (синхронізація із зовнішнім Go-релеєм, якщо увімкнений)
ld_sync_external_devices($pdo, $cfg);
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

    if ($online) $countOnline++;
    if ($blocked) $countBlocked++;
    if ($inactive30) $countInactive30++;

    $d['_online'] = $online;
    $d['_blocked'] = $blocked;
    $d['_inactive30'] = $inactive30;

    if ($filter === 'online' && !$online) continue;
    if ($filter === 'offline' && ($online || $blocked)) continue;
    if ($filter === 'blocked' && !$blocked) continue;
    if ($q !== '') {
        $qDigits = preg_replace('/\D+/', '', $q) ?? '';
        $hay = mb_strtolower($id9 . ' ' . $d['hostname'] . ' ' . $d['local_ip'] . ' ' . $d['public_ip'] . ' ' . $d['comment']);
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

            <div class="sheet-wrap">
                <table class="sheet-table">
                    <thead>
                    <tr>
                        <th>Статус</th>
                        <th>ID</th>
                        <th>ПК</th>
                        <th>LAN IP</th>
                        <th>WAN IP</th>
                        <th>Коментар</th>
                        <th>Активність</th>
                        <th style="text-align:center;">Входів</th>
                        <th>Дії</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($devices)): ?>
                        <tr><td colspan="9" style="text-align:center;color:var(--text-muted);padding:26px;">Пристроїв за вибраним фільтром немає.</td></tr>
                    <?php else: ?>
                        <?php foreach ($devices as $d):
                            $id9 = (string)$d['id_9'];
                            $blocked = (bool)$d['_blocked'];
                            $online = (bool)$d['_online'];
                            $lastTs = strtotime((string)$d['last_seen']) ?: 0;
                            $lastShort = $lastTs > 0 ? date('d.m H:i', $lastTs) : (string)$d['last_seen'];
                            $seenTitle = 'Рег: ' . (string)$d['first_seen'] . ' | Був: ' . (string)$d['last_seen'];
                        ?>
                            <tr>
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
            <h3 style="margin-top:0;">Зареєстровані користувачі (хмарні довідники)</h3>
            <div class="sheet-wrap">
                <table class="sheet-table">
                    <thead>
                    <tr>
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
                        <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:24px;">Поки немає зареєстрованих користувачів.</td></tr>
                    <?php else: ?>
                        <?php foreach ($usersList as $u):
                            $uid = (int)$u['id'];
                            $uBlocked = (int)$u['is_blocked'] === 1;
                            $uVer = (int)$u['is_verified'] === 1;
                        ?>
                            <tr>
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
                <h3 style="margin-top:0;">Адміністратори системи</h3>
                <div class="sheet-wrap">
                    <table class="sheet-table">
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
                <h3 style="margin-top:0;">Клієнт LanDesk.exe</h3>
                <p style="font-size:12px;color:var(--text-sec);margin-top:0;">Завантажте зібраний <code>dist\LanDesk.exe</code> — він з’явиться на головній сторінці.</p>
                <form method="post" enctype="multipart/form-data">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrf) ?>">
                    <input type="hidden" name="act" value="upload_exe">
                    <div class="form-group"><input type="file" name="exe_file" accept=".exe" required></div>
                    <button type="submit" class="btn btn-primary btn-sm">Завантажити .exe</button>
                </form>
            </div>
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
</script>
</body>
</html>
