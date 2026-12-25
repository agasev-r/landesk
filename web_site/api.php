<?php
/**
 * LanDesk v2.0 Cloud API: реєстрація (з мат. капчею і Email), вхід та хмарна книга контактів.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/auth.php';

@ini_set('display_errors', '0');
header('Cache-Control: no-store, no-cache, must-revalidate');

function api_json(int $status, array $data): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function api_header(string $name): string
{
    $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
    if (!empty($_SERVER[$key])) {
        return trim((string)$_SERVER[$key]);
    }
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            if (strtolower((string)$k) === strtolower($name)) {
                return trim((string)$v);
            }
        }
    }
    return '';
}

function api_body(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || trim($raw) === '') {
        return $_POST;
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : $_POST;
}

if (!ld_is_installed()) {
    api_json(503, ['ok' => false, 'error' => 'Сервер ще не налаштований.']);
}

$cfg = ld_config();
$secret = (string)($cfg['relay_secret'] ?? '');
$provided = api_header('X-Relay-Token');
if ($secret === '' || $provided === '' || !hash_equals($secret, $provided)) {
    api_json(403, ['ok' => false, 'error' => 'Невірний ключ доступу.']);
}

$pdo = ld_pdo();
$action = (string)($_GET['action'] ?? '');
$body = api_body();

function api_require_user(PDO $pdo): array
{
    $tok = api_header('X-User-Token');
    if ($tok === '') {
        $auth = api_header('Authorization');
        if (stripos($auth, 'Bearer ') === 0) {
            $tok = trim(substr($auth, 7));
        }
    }
    $user = ld_auth_user_from_token($pdo, $tok);
    if ($user === null) {
        api_json(401, ['ok' => false, 'error' => 'Потрібна авторизація або акаунт заблоковано.']);
    }
    return $user;
}

function api_fetch_user_book(PDO $pdo, int $userId, array $cfg): array
{
    ld_ensure_user_default_group($pdo, $userId);
    $gStmt = $pdo->prepare('SELECT id, name FROM user_groups WHERE user_id = ? ORDER BY id ASC');
    $gStmt->execute([$userId]);
    $groups = [];
    foreach ($gStmt->fetchAll() as $g) {
        $groups[] = ['id' => (int)$g['id'], 'name' => (string)$g['name']];
    }

    $cStmt = $pdo->prepare('SELECT * FROM user_contacts WHERE user_id = ? ORDER BY LOWER(name), LOWER(host)');
    $cStmt->execute([$userId]);
    $contacts = [];
    foreach ($cStmt->fetchAll() as $c) {
        $contacts[] = [
            'id' => (string)$c['id'],
            'name' => (string)$c['name'],
            'host' => (string)$c['host'],
            'port' => (int)$c['port'],
            'password' => ld_decrypt_contact_pw((string)$c['password_enc'], $cfg),
            'group' => (string)($c['group_name'] ?: 'Загальні'),
            'notes' => (string)$c['notes'],
            'last_connected' => (string)$c['last_connected'],
        ];
    }

    $shares = ld_get_incoming_group_shares($pdo, $userId);
    if (!empty($shares)) {
        $scStmt = $pdo->prepare('SELECT * FROM user_contacts WHERE user_id = ? AND group_name = ? ORDER BY LOWER(name), LOWER(host)');
        foreach ($shares as $s) {
            $shareId = (int)$s['share_id'];
            $ownerId = (int)$s['owner_user_id'];
            $ownerName = (string)$s['owner_username'];
            $origGroup = (string)$s['group_name'];
            $sharedGroupLabel = '🤝 ' . $ownerName . ': ' . $origGroup;
            $groups[] = [
                'id' => -$shareId,
                'name' => $sharedGroupLabel,
                'shared' => true,
                'owner' => $ownerName,
            ];
            $scStmt->execute([$ownerId, $origGroup]);
            foreach ($scStmt->fetchAll() as $c) {
                $contacts[] = [
                    'id' => 'shared:' . $shareId . ':' . (string)$c['id'],
                    'name' => (string)$c['name'],
                    'host' => (string)$c['host'],
                    'port' => (int)$c['port'],
                    'password' => ld_decrypt_contact_pw((string)$c['password_enc'], $cfg),
                    'group' => $sharedGroupLabel,
                    'notes' => (string)$c['notes'],
                    'last_connected' => (string)$c['last_connected'],
                    'shared' => true,
                    'owner' => $ownerName,
                ];
            }
        }
    }

    return ['groups' => $groups, 'contacts' => $contacts];
}

function api_ensure_group(PDO $pdo, int $userId, string $name): string
{
    return ld_ensure_user_group($pdo, $userId, $name);
}

try {
    switch ($action) {
        case 'captcha':
            $cap = ld_captcha_create($cfg);
            api_json(200, ['ok' => true, 'question' => $cap['question'], 'token' => $cap['token']]);

        case 'register':
            $username = trim((string)($body['username'] ?? ''));
            $email = strtolower(trim((string)($body['email'] ?? '')));
            $password = (string)($body['password'] ?? '');
            $capToken = (string)($body['captcha_token'] ?? '');
            $capAns = (string)($body['captcha_answer'] ?? '');

            if (!ld_captcha_verify($cfg, $capToken, $capAns)) {
                api_json(400, ['ok' => false, 'error' => 'Невірна відповідь на капчу. Спробуйте ще раз.']);
            }
            if (!preg_match('/^[A-Za-z0-9._-]{3,32}$/', $username)) {
                api_json(400, ['ok' => false, 'error' => 'Логін: 3–32 символи (латиниця, цифри, . _ -).']);
            }
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                api_json(400, ['ok' => false, 'error' => 'Некоректний Email.']);
            }
            if (strlen($password) < 6) {
                api_json(400, ['ok' => false, 'error' => 'Пароль має бути мінімум 6 символів.']);
            }

            $chk = $pdo->prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1');
            $chk->execute([$username, $email]);
            if ($chk->fetch() !== false) {
                api_json(409, ['ok' => false, 'error' => 'Користувач з таким логіном або Email вже існує.']);
            }

            $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
            $vToken = bin2hex(random_bytes(24));
            $exp = date('Y-m-d H:i:s', time() + 86400);
            $ins = $pdo->prepare('
                INSERT INTO users (username, email, password_hash, is_verified, verify_code, verify_token, verify_expires, is_blocked, created_at)
                VALUES (?, ?, ?, 0, ?, ?, ?, 0, ?)
            ');
            $ins->execute([
                $username,
                $email,
                password_hash($password, PASSWORD_DEFAULT),
                $code,
                $vToken,
                $exp,
                ld_now(),
            ]);
            $uid = (int)$pdo->lastInsertId();
            ld_ensure_user_default_group($pdo, $uid);
            $mailSent = ld_send_verification_email($email, $username, $code, $vToken, $cfg);
            api_json(200, [
                'ok' => true,
                'mail_sent' => $mailSent,
                'message' => $mailSent
                    ? 'Код підтвердження надіслано на ваш Email.'
                    : 'Акаунт створено. Якщо лист не прийшов — зверніться до адміністратора для підтвердження.',
            ]);

        case 'verify':
            $login = trim((string)($body['login'] ?? $body['email'] ?? $body['username'] ?? ''));
            $code = trim((string)($body['code'] ?? ''));
            if ($login === '' || $code === '') {
                api_json(400, ['ok' => false, 'error' => 'Вкажіть логін/Email і код підтвердження.']);
            }
            $stmt = $pdo->prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1');
            $stmt->execute([$login, $login]);
            $user = $stmt->fetch();
            if ($user === false) {
                api_json(404, ['ok' => false, 'error' => 'Користувача не знайдено.']);
            }
            if ((int)$user['is_blocked'] === 1) {
                api_json(403, ['ok' => false, 'error' => 'Акаунт заблоковано адміністратором.']);
            }
            if ((int)$user['is_verified'] === 1) {
                api_json(200, ['ok' => true, 'message' => 'Email вже підтверджено. Можна увійти.']);
            }
            if ($user['verify_code'] === '' || !hash_equals((string)$user['verify_code'], $code)) {
                api_json(400, ['ok' => false, 'error' => 'Невірний код підтвердження.']);
            }
            if ((string)$user['verify_expires'] !== '' && (string)$user['verify_expires'] < ld_now()) {
                api_json(400, ['ok' => false, 'error' => 'Термін дії коду закінчився. Запросіть новий код.']);
            }
            $upd = $pdo->prepare("UPDATE users SET is_verified = 1, verify_code = '', verify_token = '' WHERE id = ?");
            $upd->execute([(int)$user['id']]);
            api_json(200, ['ok' => true, 'message' => 'Email підтверджено! Тепер можна увійти.']);

        case 'resend_code':
            $login = trim((string)($body['login'] ?? $body['email'] ?? ''));
            $capToken = (string)($body['captcha_token'] ?? '');
            $capAns = (string)($body['captcha_answer'] ?? '');
            if (!ld_captcha_verify($cfg, $capToken, $capAns)) {
                api_json(400, ['ok' => false, 'error' => 'Невірна капча.']);
            }
            $stmt = $pdo->prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1');
            $stmt->execute([$login, $login]);
            $user = $stmt->fetch();
            if ($user === false || (int)$user['is_verified'] === 1) {
                api_json(200, ['ok' => true, 'message' => 'Якщо акаунт потребує підтвердження, код надіслано.']);
            }
            $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
            $vToken = bin2hex(random_bytes(24));
            $exp = date('Y-m-d H:i:s', time() + 86400);
            $upd = $pdo->prepare('UPDATE users SET verify_code = ?, verify_token = ?, verify_expires = ? WHERE id = ?');
            $upd->execute([$code, $vToken, $exp, (int)$user['id']]);
            ld_send_verification_email((string)$user['email'], (string)$user['username'], $code, $vToken, $cfg);
            api_json(200, ['ok' => true, 'message' => 'Новий код надіслано на ваш Email.']);

        case 'login':
            $login = trim((string)($body['login'] ?? $body['username'] ?? ''));
            $password = (string)($body['password'] ?? '');
            $stmt = $pdo->prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1');
            $stmt->execute([$login, $login]);
            $user = $stmt->fetch();
            if ($user === false || !password_verify($password, (string)$user['password_hash'])) {
                api_json(401, ['ok' => false, 'error' => 'Невірний логін або пароль.']);
            }
            if ((int)$user['is_blocked'] === 1) {
                api_json(403, ['ok' => false, 'error' => 'Акаунт заблоковано адміністратором.']);
            }
            if ((int)$user['is_verified'] !== 1) {
                api_json(403, ['ok' => false, 'need_verify' => true, 'error' => 'Email ще не підтверджено. Введіть код із листа.']);
            }
            $tok = ld_create_user_session($pdo, (int)$user['id']);
            $book = api_fetch_user_book($pdo, (int)$user['id'], $cfg);
            api_json(200, array_merge([
                'ok' => true,
                'token' => $tok,
                'user' => [
                    'id' => (int)$user['id'],
                    'username' => (string)$user['username'],
                    'email' => (string)$user['email'],
                ],
            ], $book));

        case 'logout':
            $tok = api_header('X-User-Token');
            if ($tok !== '') {
                ld_revoke_session_token($pdo, $tok);
            }
            api_json(200, ['ok' => true]);

        case 'me':
            $user = api_require_user($pdo);
            api_json(200, [
                'ok' => true,
                'user' => [
                    'id' => (int)$user['id'],
                    'username' => (string)$user['username'],
                    'email' => (string)$user['email'],
                ],
            ]);

        case 'contacts_list':
            $user = api_require_user($pdo);
            $book = api_fetch_user_book($pdo, (int)$user['id'], $cfg);
            api_json(200, array_merge(['ok' => true], $book));

        case 'contact_save':
            $user = api_require_user($pdo);
            $uid = (int)$user['id'];
            $cid = trim((string)($body['id'] ?? '')) ?: bin2hex(random_bytes(16));
            if (strpos($cid, 'shared:') === 0) {
                api_json(403, ['ok' => false, 'error' => 'Це спільний контакт (лише перегляд та підключення).']);
            }
            $host = trim((string)($body['host'] ?? ''));
            if ($host === '') {
                api_json(400, ['ok' => false, 'error' => 'Не вказано ID або IP.']);
            }
            $name = trim((string)($body['name'] ?? '')) ?: $host;
            $port = max(1, min(65535, (int)($body['port'] ?? 5980)));
            $pwEnc = ld_encrypt_contact_pw((string)($body['password'] ?? ''), $cfg);
            $group = api_ensure_group($pdo, $uid, (string)($body['group'] ?? 'Загальні'));
            $notes = mb_substr((string)($body['notes'] ?? ''), 0, 1000);
            $lastConn = mb_substr((string)($body['last_connected'] ?? ''), 0, 32);
            $now = ld_now();

            $chk = $pdo->prepare('SELECT id FROM user_contacts WHERE id = ? AND user_id = ? LIMIT 1');
            $chk->execute([$cid, $uid]);
            if ($chk->fetch() !== false) {
                $upd = $pdo->prepare('
                    UPDATE user_contacts
                    SET name = ?, host = ?, port = ?, password_enc = ?, group_name = ?, notes = ?, last_connected = ?, updated_at = ?
                    WHERE id = ? AND user_id = ?
                ');
                $upd->execute([$name, $host, $port, $pwEnc, $group, $notes, $lastConn, $now, $cid, $uid]);
            } else {
                $ins = $pdo->prepare('
                    INSERT INTO user_contacts (id, user_id, name, host, port, password_enc, group_name, notes, last_connected, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ');
                $ins->execute([$cid, $uid, $name, $host, $port, $pwEnc, $group, $notes, $lastConn, $now, $now]);
            }
            api_json(200, ['ok' => true, 'id' => $cid, 'group' => $group]);

        case 'contact_delete':
            $user = api_require_user($pdo);
            $cid = trim((string)($body['id'] ?? ''));
            if (strpos($cid, 'shared:') === 0) {
                api_json(403, ['ok' => false, 'error' => 'Це спільний контакт (лише перегляд та підключення).']);
            }
            $del = $pdo->prepare('DELETE FROM user_contacts WHERE id = ? AND user_id = ?');
            $del->execute([$cid, (int)$user['id']]);
            api_json(200, ['ok' => true, 'deleted' => $del->rowCount()]);

        case 'contact_mark_connected':
            $user = api_require_user($pdo);
            $cid = trim((string)($body['id'] ?? ''));
            $now = date('Y-m-d H:i');
            if (strpos($cid, 'shared:') === 0) {
                api_json(200, ['ok' => true, 'last_connected' => $now]);
            }
            $upd = $pdo->prepare('UPDATE user_contacts SET last_connected = ?, updated_at = ? WHERE id = ? AND user_id = ?');
            $upd->execute([$now, ld_now(), $cid, (int)$user['id']]);
            api_json(200, ['ok' => true, 'last_connected' => $now]);

        case 'contacts_bulk_upload':
            $user = api_require_user($pdo);
            $uid = (int)$user['id'];
            $items = is_array($body['contacts'] ?? null) ? $body['contacts'] : [];
            $existingStmt = $pdo->prepare('SELECT LOWER(host) AS h, port, LOWER(name) AS n FROM user_contacts WHERE user_id = ?');
            $existingStmt->execute([$uid]);
            $keys = [];
            foreach ($existingStmt->fetchAll() as $r) {
                $keys[$r['h'] . '|' . $r['port'] . '|' . $r['n']] = true;
            }
            $added = 0;
            $now = ld_now();
            foreach ($items as $it) {
                if (!is_array($it)) {
                    continue;
                }
                $host = trim((string)($it['host'] ?? ''));
                if ($host === '') {
                    continue;
                }
                $port = max(1, min(65535, (int)($it['port'] ?? 5980)));
                $name = trim((string)($it['name'] ?? '')) ?: $host;
                $key = mb_strtolower($host) . '|' . $port . '|' . mb_strtolower($name);
                if (isset($keys[$key])) {
                    continue;
                }
                $group = api_ensure_group($pdo, $uid, (string)($it['group'] ?? 'Загальні'));
                $pwEnc = ld_encrypt_contact_pw((string)($it['password'] ?? ''), $cfg);
                $cid = bin2hex(random_bytes(16));
                $ins = $pdo->prepare('
                    INSERT INTO user_contacts (id, user_id, name, host, port, password_enc, group_name, notes, last_connected, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ');
                $ins->execute([
                    $cid,
                    $uid,
                    $name,
                    $host,
                    $port,
                    $pwEnc,
                    $group,
                    mb_substr((string)($it['notes'] ?? ''), 0, 1000),
                    mb_substr((string)($it['last_connected'] ?? ''), 0, 32),
                    $now,
                    $now,
                ]);
                $keys[$key] = true;
                $added++;
            }
            $book = api_fetch_user_book($pdo, $uid, $cfg);
            api_json(200, array_merge(['ok' => true, 'added' => $added], $book));

        case 'group_create':
            $user = api_require_user($pdo);
            $uid = (int)$user['id'];
            $name = trim((string)($body['name'] ?? ''));
            if ($name === '' || in_array(mb_strtolower($name), ['усі', 'все', 'all'], true)) {
                api_json(400, ['ok' => false, 'error' => 'Некоректна назва групи.']);
            }
            $chk = $pdo->prepare('SELECT name FROM user_groups WHERE user_id = ?');
            $chk->execute([$uid]);
            foreach ($chk->fetchAll() as $r) {
                if (mb_strtolower((string)$r['name']) === mb_strtolower($name)) {
                    api_json(409, ['ok' => false, 'error' => 'Така група вже існує.']);
                }
            }
            $ins = $pdo->prepare('INSERT INTO user_groups (user_id, name, created_at) VALUES (?, ?, ?)');
            $ins->execute([$uid, mb_substr($name, 0, 120), ld_now()]);
            api_json(200, ['ok' => true, 'id' => (int)$pdo->lastInsertId(), 'name' => mb_substr($name, 0, 120)]);

        case 'group_rename':
            $user = api_require_user($pdo);
            $uid = (int)$user['id'];
            $gid = (int)($body['id'] ?? 0);
            if ($gid < 0) {
                api_json(403, ['ok' => false, 'error' => 'Не можна змінювати спільну групу іншого користувача.']);
            }
            $newName = trim((string)($body['name'] ?? ''));
            if ($newName === '' || in_array(mb_strtolower($newName), ['усі', 'все', 'all'], true)) {
                api_json(400, ['ok' => false, 'error' => 'Некоректна назва групи.']);
            }
            $gStmt = $pdo->prepare('SELECT id, name FROM user_groups WHERE id = ? AND user_id = ? LIMIT 1');
            $gStmt->execute([$gid, $uid]);
            $row = $gStmt->fetch();
            if ($row === false) {
                api_json(404, ['ok' => false, 'error' => 'Групу не знайдено.']);
            }
            $oldName = (string)$row['name'];
            $upd = $pdo->prepare('UPDATE user_groups SET name = ? WHERE id = ? AND user_id = ?');
            $upd->execute([mb_substr($newName, 0, 120), $gid, $uid]);
            $updC = $pdo->prepare('UPDATE user_contacts SET group_name = ? WHERE user_id = ? AND group_name = ?');
            $updC->execute([mb_substr($newName, 0, 120), $uid, $oldName]);
            api_json(200, ['ok' => true, 'id' => $gid, 'name' => mb_substr($newName, 0, 120)]);

        case 'group_delete':
            $user = api_require_user($pdo);
            $uid = (int)$user['id'];
            $gid = (int)($body['id'] ?? 0);
            if ($gid < 0) {
                api_json(403, ['ok' => false, 'error' => 'Не можна змінювати спільну групу іншого користувача.']);
            }
            $all = $pdo->prepare('SELECT id, name FROM user_groups WHERE user_id = ? ORDER BY id ASC');
            $all->execute([$uid]);
            $rows = $all->fetchAll();
            if (count($rows) <= 1) {
                api_json(400, ['ok' => false, 'error' => 'Не можна видалити останню групу.']);
            }
            $target = null;
            $fallback = null;
            foreach ($rows as $r) {
                if ((int)$r['id'] === $gid) {
                    $target = $r;
                } elseif ($fallback === null || mb_strtolower((string)$r['name']) === 'загальні') {
                    $fallback = $r;
                }
            }
            if ($target === null) {
                api_json(404, ['ok' => false, 'error' => 'Групу не знайдено.']);
            }
            $updC = $pdo->prepare('UPDATE user_contacts SET group_name = ? WHERE user_id = ? AND group_name = ?');
            $updC->execute([(string)$fallback['name'], $uid, (string)$target['name']]);
            $pdo->prepare('DELETE FROM user_group_shares WHERE group_id = ? AND owner_user_id = ?')->execute([$gid, $uid]);
            $del = $pdo->prepare('DELETE FROM user_groups WHERE id = ? AND user_id = ?');
            $del->execute([$gid, $uid]);
            api_json(200, ['ok' => true]);

        default:
            api_json(400, ['ok' => false, 'error' => 'Невідома дія API.']);
    }
} catch (Throwable $e) {
    api_json(500, ['ok' => false, 'error' => $e->getMessage()]);
}
