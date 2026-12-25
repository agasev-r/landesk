<?php
/**
 * Особистий кабінет і хмарний довідник LanDesk v2.0 (UA / EN):
 * реєстрація, підтвердження Email, контакти (CRUD + онлайн + паролі),
 * групи (CRUD + спільний доступ із блокуванням/видаленням),
 * зміна пароля та Email із підтвердженням.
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
$lang = ld_site_lang();
$uk = ($lang === 'uk');
$cfg = ld_config();
$siteTitle = (string)($cfg['site_title'] ?? 'desk.hostnet.space');
$pdo = ld_pdo();

$flash = '';
$flashType = 'ok';
$mode = (string)($_GET['mode'] ?? 'login'); // login | register | verify
$tab = (string)($_GET['tab'] ?? 'contacts');
if (!in_array($tab, ['contacts', 'groups', 'lanrelay', 'settings'], true)) {
    $tab = 'contacts';
}
$groupFilterInit = trim((string)($_GET['group'] ?? ''));

if (isset($_GET['logout'])) {
    unset($_SESSION['ld_user_id'], $_SESSION['ld_user_name'], $_SESSION['ld_user_csrf']);
    header('Location: account.php');
    exit;
}

// Підтвердження Email при реєстрації за посиланням (?verify=TOKEN)
if (!empty($_GET['verify'])) {
    $vtok = trim((string)$_GET['verify']);
    $stmt = $pdo->prepare('SELECT id, username, is_verified, verify_expires FROM users WHERE verify_token = ? LIMIT 1');
    $stmt->execute([$vtok]);
    $u = $stmt->fetch();
    if ($u === false) {
        $flash = $uk ? 'Посилання підтвердження недійсне або вже використане.' : 'Verification link is invalid or already used.';
        $flashType = 'err';
    } elseif ((string)$u['verify_expires'] !== '' && (string)$u['verify_expires'] < ld_now()) {
        $flash = $uk ? 'Термін дії посилання минув.' : 'Verification link has expired.';
        $flashType = 'err';
    } else {
        $upd = $pdo->prepare("UPDATE users SET is_verified = 1, verify_code = '', verify_token = '' WHERE id = ?");
        $upd->execute([(int)$u['id']]);
        $flash = $uk ? 'Email успішно підтверджено! Тепер можна увійти.' : 'Email verified! You can now sign in.';
        $mode = 'login';
    }
}

// Підтвердження зміни Email за посиланням (?confirm_email=TOKEN)
if (!empty($_GET['confirm_email'])) {
    $ctok = trim((string)$_GET['confirm_email']);
    $stmt = $pdo->prepare("SELECT id, pending_email, email_change_expires FROM users WHERE email_change_token = ? AND pending_email <> '' LIMIT 1");
    $stmt->execute([$ctok]);
    $u = $stmt->fetch();
    if ($u === false) {
        $flash = $uk ? 'Посилання зміни Email недійсне або вже використане.' : 'Email change link is invalid or already used.';
        $flashType = 'err';
    } elseif ((string)$u['email_change_expires'] !== '' && (string)$u['email_change_expires'] < ld_now()) {
        $flash = $uk ? 'Термін дії посилання зміни Email минув.' : 'Email change link has expired.';
        $flashType = 'err';
    } else {
        $newEmail = strtolower(trim((string)$u['pending_email']));
        $dup = $pdo->prepare('SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND id <> ? LIMIT 1');
        $dup->execute([$newEmail, (int)$u['id']]);
        if ($dup->fetch() !== false) {
            $flash = $uk ? 'Цей Email уже зайнятий іншим користувачем.' : 'This Email is already used by another account.';
            $flashType = 'err';
        } else {
            $upd = $pdo->prepare("UPDATE users SET email = ?, pending_email = '', email_change_code = '', email_change_token = '', email_change_expires = '' WHERE id = ?");
            $upd->execute([$newEmail, (int)$u['id']]);
            $flash = $uk ? 'Email успішно змінено!' : 'Email updated successfully!';
            if (!empty($_SESSION['ld_user_id'])) {
                $tab = 'settings';
            }
        }
    }
}

// Завантаження поточного авторизованого користувача
function ld_load_session_user(PDO $pdo): ?array
{
    if (empty($_SESSION['ld_user_id'])) {
        return null;
    }
    $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([(int)$_SESSION['ld_user_id']]);
    $u = $stmt->fetch();
    if ($u === false || (int)$u['is_blocked'] === 1) {
        unset($_SESSION['ld_user_id'], $_SESSION['ld_user_name'], $_SESSION['ld_user_csrf']);
        return null;
    }
    return $u;
}

$curUser = ld_load_session_user($pdo);
if ($curUser !== null && empty($_SESSION['ld_user_csrf'])) {
    $_SESSION['ld_user_csrf'] = bin2hex(random_bytes(24));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $act = (string)($_POST['act'] ?? '');

    // Публічні дії (вхід, реєстрація, підтвердження)
    if ($act === 'register') {
        $mode = 'register';
        $username = trim((string)($_POST['username'] ?? ''));
        $email = strtolower(trim((string)($_POST['email'] ?? '')));
        $pw = (string)($_POST['password'] ?? '');
        $pw2 = (string)($_POST['password2'] ?? '');
        $capTok = (string)($_POST['captcha_token'] ?? '');
        $capAns = (string)($_POST['captcha_answer'] ?? '');

        if (!ld_captcha_verify($cfg, $capTok, $capAns)) {
            $flash = $uk ? 'Невірна відповідь на капчу.' : 'Incorrect CAPTCHA answer.';
            $flashType = 'err';
        } elseif (!preg_match('/^[A-Za-z0-9._-]{3,32}$/', $username)) {
            $flash = $uk ? 'Логін: 3–32 символи (латиниця, цифри, . _ -).' : 'Username: 3-32 chars (letters, digits, . _ -).';
            $flashType = 'err';
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $flash = $uk ? 'Вкажіть коректний Email.' : 'Please enter a valid Email.';
            $flashType = 'err';
        } elseif (strlen($pw) < 6) {
            $flash = $uk ? 'Пароль має містити мінімум 6 символів.' : 'Password must be at least 6 characters.';
            $flashType = 'err';
        } elseif ($pw !== $pw2) {
            $flash = $uk ? 'Паролі не співпадають.' : 'Passwords do not match.';
            $flashType = 'err';
        } else {
            $chk = $pdo->prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1');
            $chk->execute([$username, $email]);
            if ($chk->fetch() !== false) {
                $flash = $uk ? 'Користувач із таким логіном або Email вже існує.' : 'Username or Email already exists.';
                $flashType = 'err';
            } else {
                $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
                $vTok = bin2hex(random_bytes(24));
                $exp = date('Y-m-d H:i:s', time() + 86400);
                $ins = $pdo->prepare('
                    INSERT INTO users (username, email, password_hash, is_verified, verify_code, verify_token, verify_expires, is_blocked, created_at)
                    VALUES (?, ?, ?, 0, ?, ?, ?, 0, ?)
                ');
                $ins->execute([$username, $email, password_hash($pw, PASSWORD_DEFAULT), $code, $vTok, $exp, ld_now()]);
                ld_ensure_user_default_group($pdo, (int)$pdo->lastInsertId());
                $sent = ld_send_verification_email($email, $username, $code, $vTok, $cfg);
                $flash = $sent
                    ? ($uk ? 'Реєстрація успішна! Код підтвердження надіслано на ваш Email.' : 'Registered! Verification code sent to your Email.')
                    : ($uk ? 'Акаунт створено. Якщо лист не надійшов, адміністратор може підтвердити його вручну.' : 'Account created. If email did not arrive, an admin can verify it manually.');
                $mode = 'verify';
            }
        }
    } elseif ($act === 'verify') {
        $mode = 'verify';
        $login = trim((string)($_POST['login'] ?? ''));
        $code = trim((string)($_POST['code'] ?? ''));
        $stmt = $pdo->prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1');
        $stmt->execute([$login, $login]);
        $u = $stmt->fetch();
        if ($u === false || (string)$u['verify_code'] === '' || !hash_equals((string)$u['verify_code'], $code)) {
            $flash = $uk ? 'Невірний логін/Email або код підтвердження.' : 'Invalid username/email or verification code.';
            $flashType = 'err';
        } elseif ((int)$u['is_blocked'] === 1) {
            $flash = $uk ? 'Акаунт заблоковано адміністратором.' : 'Account is blocked by administrator.';
            $flashType = 'err';
        } else {
            $upd = $pdo->prepare("UPDATE users SET is_verified = 1, verify_code = '', verify_token = '' WHERE id = ?");
            $upd->execute([(int)$u['id']]);
            $flash = $uk ? 'Email підтверджено! Можете увійти.' : 'Email verified! You can now sign in.';
            $mode = 'login';
        }
    } elseif ($act === 'login') {
        $mode = 'login';
        $login = trim((string)($_POST['login'] ?? ''));
        $pw = (string)($_POST['password'] ?? '');
        $stmt = $pdo->prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1');
        $stmt->execute([$login, $login]);
        $u = $stmt->fetch();
        if ($u === false || !password_verify($pw, (string)$u['password_hash'])) {
            $flash = $uk ? 'Невірний логін або пароль.' : 'Invalid login or password.';
            $flashType = 'err';
        } elseif ((int)$u['is_blocked'] === 1) {
            $flash = $uk ? 'Акаунт заблоковано адміністратором.' : 'Account is blocked.';
            $flashType = 'err';
        } elseif ((int)$u['is_verified'] !== 1) {
            $flash = $uk ? 'Спочатку підтвердьте Email.' : 'Please verify your Email first.';
            $flashType = 'err';
            $mode = 'verify';
        } else {
            session_regenerate_id(true);
            $_SESSION['ld_user_id'] = (int)$u['id'];
            $_SESSION['ld_user_name'] = (string)$u['username'];
            $_SESSION['ld_user_csrf'] = bin2hex(random_bytes(24));
            $upd = $pdo->prepare('UPDATE users SET last_login = ? WHERE id = ?');
            $upd->execute([ld_now(), (int)$u['id']]);
            header('Location: account.php');
            exit;
        }
    } elseif ($curUser !== null) {
        // Авторизовані дії з перевіркою CSRF
        $postedCsrf = (string)($_POST['csrf'] ?? '');
        $sessionCsrf = (string)($_SESSION['ld_user_csrf'] ?? '');
        if ($sessionCsrf === '' || $postedCsrf === '' || !hash_equals($sessionCsrf, $postedCsrf)) {
            $flash = $uk ? 'Помилка безпеки (CSRF). Оновіть сторінку та спробуйте ще раз.' : 'Security token mismatch (CSRF). Please refresh and try again.';
            $flashType = 'err';
        } else {
            $uid = (int)$curUser['id'];
            try {
                if ($act === 'contact_save') {
                    $tab = 'contacts';
                    $cid = trim((string)($_POST['contact_id'] ?? ''));
                    if (strpos($cid, 'shared:') === 0) {
                        throw new RuntimeException($uk ? 'Не можна змінювати спільний пристрій.' : 'Cannot edit a shared device.');
                    }
                    $host = trim((string)($_POST['host'] ?? ''));
                    if ($host === '') {
                        throw new RuntimeException($uk ? 'Вкажіть ID або IP пристрою.' : 'Please enter device ID or IP.');
                    }
                    $name = trim((string)($_POST['name'] ?? '')) ?: $host;
                    $port = max(1, min(65535, (int)($_POST['port'] ?? 5980)));
                    $pwEnc = ld_encrypt_contact_pw((string)($_POST['password'] ?? ''), $cfg);
                    $group = ld_ensure_user_group($pdo, $uid, (string)($_POST['group_name'] ?? 'Загальні'));
                    $notes = ld_substr(trim((string)($_POST['notes'] ?? '')), 0, 1000);
                    $now = ld_now();

                    if ($cid !== '') {
                        $chk = $pdo->prepare('SELECT id FROM user_contacts WHERE id = ? AND user_id = ? LIMIT 1');
                        $chk->execute([$cid, $uid]);
                        if ($chk->fetch() === false) {
                            throw new RuntimeException($uk ? 'Пристрій не знайдено.' : 'Device not found.');
                        }
                        $upd = $pdo->prepare('
                            UPDATE user_contacts
                            SET name = ?, host = ?, port = ?, password_enc = ?, group_name = ?, notes = ?, updated_at = ?
                            WHERE id = ? AND user_id = ?
                        ');
                        $upd->execute([$name, $host, $port, $pwEnc, $group, $notes, $now, $cid, $uid]);
                        $flash = $uk ? "Пристрій «{$name}» оновлено." : "Device \"{$name}\" updated.";
                    } else {
                        $newId = bin2hex(random_bytes(16));
                        $ins = $pdo->prepare('
                            INSERT INTO user_contacts (id, user_id, name, host, port, password_enc, group_name, notes, last_connected, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, \'\', ?, ?)
                        ');
                        $ins->execute([$newId, $uid, $name, $host, $port, $pwEnc, $group, $notes, $now, $now]);
                        $flash = $uk ? "Пристрій «{$name}» додано." : "Device \"{$name}\" added.";
                    }
                } elseif ($act === 'contact_delete') {
                    $tab = 'contacts';
                    $cid = trim((string)($_POST['contact_id'] ?? ''));
                    $del = $pdo->prepare('DELETE FROM user_contacts WHERE id = ? AND user_id = ?');
                    $del->execute([$cid, $uid]);
                    $flash = $uk ? 'Пристрій видалено.' : 'Device deleted.';
                } elseif ($act === 'group_create') {
                    $tab = 'groups';
                    $gName = ld_substr(trim((string)($_POST['name'] ?? '')), 0, 120);
                    if ($gName === '' || in_array(ld_lower($gName), ['усі', 'все', 'all'], true)) {
                        throw new RuntimeException($uk ? 'Некоректна назва групи.' : 'Invalid group name.');
                    }
                    $chk = $pdo->prepare('SELECT name FROM user_groups WHERE user_id = ?');
                    $chk->execute([$uid]);
                    foreach ($chk->fetchAll() as $r) {
                        if (ld_lower((string)$r['name']) === ld_lower($gName)) {
                            throw new RuntimeException($uk ? 'Така група вже існує.' : 'Group already exists.');
                        }
                    }
                    $ins = $pdo->prepare('INSERT INTO user_groups (user_id, name, created_at) VALUES (?, ?, ?)');
                    $ins->execute([$uid, $gName, ld_now()]);
                    $flash = $uk ? "Групу «{$gName}» створено." : "Group \"{$gName}\" created.";
                } elseif ($act === 'group_rename') {
                    $tab = 'groups';
                    $gid = (int)($_POST['group_id'] ?? 0);
                    $newName = ld_substr(trim((string)($_POST['new_name'] ?? '')), 0, 120);
                    if ($newName === '' || in_array(ld_lower($newName), ['усі', 'все', 'all'], true)) {
                        throw new RuntimeException($uk ? 'Некоректна назва групи.' : 'Invalid group name.');
                    }
                    $gStmt = $pdo->prepare('SELECT id, name FROM user_groups WHERE id = ? AND user_id = ? LIMIT 1');
                    $gStmt->execute([$gid, $uid]);
                    $row = $gStmt->fetch();
                    if ($row === false) {
                        throw new RuntimeException($uk ? 'Групу не знайдено.' : 'Group not found.');
                    }
                    $allG = $pdo->prepare('SELECT id, name FROM user_groups WHERE user_id = ?');
                    $allG->execute([$uid]);
                    foreach ($allG->fetchAll() as $other) {
                        if ((int)$other['id'] !== $gid && ld_lower((string)$other['name']) === ld_lower($newName)) {
                            throw new RuntimeException($uk ? 'Група з такою назвою вже існує.' : 'Another group already has this name.');
                        }
                    }
                    $oldName = (string)$row['name'];
                    $pdo->prepare('UPDATE user_groups SET name = ? WHERE id = ? AND user_id = ?')->execute([$newName, $gid, $uid]);
                    $pdo->prepare('UPDATE user_contacts SET group_name = ? WHERE user_id = ? AND group_name = ?')->execute([$newName, $uid, $oldName]);
                    $flash = $uk ? "Групу перейменовано на «{$newName}»." : "Group renamed to \"{$newName}\".";
                } elseif ($act === 'group_delete') {
                    $tab = 'groups';
                    $gid = (int)($_POST['group_id'] ?? 0);
                    $allStmt = $pdo->prepare('SELECT id, name FROM user_groups WHERE user_id = ? ORDER BY id ASC');
                    $allStmt->execute([$uid]);
                    $rows = $allStmt->fetchAll();
                    if (count($rows) <= 1) {
                        throw new RuntimeException($uk ? 'Не можна видалити останню групу.' : 'Cannot delete the last group.');
                    }
                    $target = null;
                    $fallback = null;
                    foreach ($rows as $r) {
                        if ((int)$r['id'] === $gid) {
                            $target = $r;
                        } elseif ($fallback === null || ld_lower((string)$r['name']) === 'загальні') {
                            $fallback = $r;
                        }
                    }
                    if ($target === null) {
                        throw new RuntimeException($uk ? 'Групу не знайдено.' : 'Group not found.');
                    }
                    $pdo->prepare('UPDATE user_contacts SET group_name = ? WHERE user_id = ? AND group_name = ?')
                        ->execute([(string)$fallback['name'], $uid, (string)$target['name']]);
                    $pdo->prepare('DELETE FROM user_group_shares WHERE group_id = ? AND owner_user_id = ?')->execute([$gid, $uid]);
                    $pdo->prepare('DELETE FROM user_groups WHERE id = ? AND user_id = ?')->execute([$gid, $uid]);
                    $flash = $uk
                        ? "Групу «{$target['name']}» видалено. Пристрої перенесено до «{$fallback['name']}»."
                        : "Group \"{$target['name']}\" deleted. Devices moved to \"{$fallback['name']}\".";
                } elseif ($act === 'share_create') {
                    $tab = 'groups';
                    $gid = (int)($_POST['group_id'] ?? 0);
                    $targetLogin = trim((string)($_POST['target_login'] ?? ''));
                    if ($targetLogin === '') {
                        throw new RuntimeException($uk ? 'Вкажіть логін або Email користувача.' : 'Enter username or Email.');
                    }
                    $gStmt = $pdo->prepare('SELECT id, name FROM user_groups WHERE id = ? AND user_id = ? LIMIT 1');
                    $gStmt->execute([$gid, $uid]);
                    $grp = $gStmt->fetch();
                    if ($grp === false) {
                        throw new RuntimeException($uk ? 'Групу не знайдено.' : 'Group not found.');
                    }
                    $tStmt = $pdo->prepare('SELECT id, username, is_verified, is_blocked FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1');
                    $tStmt->execute([$targetLogin, $targetLogin]);
                    $target = $tStmt->fetch();
                    if ($target === false) {
                        throw new RuntimeException($uk ? 'Користувача не знайдено.' : 'User not found.');
                    }
                    if ((int)$target['id'] === $uid) {
                        throw new RuntimeException($uk ? 'Не можна поділитися групою із самим собою.' : 'Cannot share a group with yourself.');
                    }
                    if ((int)$target['is_verified'] !== 1 || (int)$target['is_blocked'] === 1) {
                        throw new RuntimeException($uk ? 'Цей користувач ще не підтвердив Email або заблокований.' : 'Target user is unverified or blocked.');
                    }
                    $ex = $pdo->prepare('SELECT id, is_blocked FROM user_group_shares WHERE group_id = ? AND target_user_id = ? LIMIT 1');
                    $ex->execute([$gid, (int)$target['id']]);
                    $exRow = $ex->fetch();
                    if ($exRow !== false) {
                        if ((int)$exRow['is_blocked'] === 1) {
                            $pdo->prepare('UPDATE user_group_shares SET is_blocked = 0 WHERE id = ? AND owner_user_id = ?')->execute([(int)$exRow['id'], $uid]);
                            $flash = $uk ? "Доступ до групи «{$grp['name']}» для {$target['username']} знову дозволено." : "Access to \"{$grp['name']}\" for {$target['username']} restored.";
                        } else {
                            $flash = $uk ? "Група «{$grp['name']}» вже доступна для {$target['username']}." : "Group \"{$grp['name']}\" is already shared with {$target['username']}.";
                        }
                    } else {
                        $ins = $pdo->prepare('INSERT INTO user_group_shares (owner_user_id, group_id, target_user_id, is_blocked, created_at) VALUES (?, ?, ?, 0, ?)');
                        $ins->execute([$uid, $gid, (int)$target['id'], ld_now()]);
                        $flash = $uk ? "Групою «{$grp['name']}» поділилися з {$target['username']}." : "Shared \"{$grp['name']}\" with {$target['username']}.";
                    }
                } elseif ($act === 'share_toggle') {
                    $tab = 'groups';
                    $sid = (int)($_POST['share_id'] ?? 0);
                    $blk = ((int)($_POST['block'] ?? 0)) === 1 ? 1 : 0;
                    $pdo->prepare('UPDATE user_group_shares SET is_blocked = ? WHERE id = ? AND owner_user_id = ?')->execute([$blk, $sid, $uid]);
                    $flash = $blk === 1
                        ? ($uk ? 'Доступ до групи заборонено.' : 'Group share blocked.')
                        : ($uk ? 'Доступ до групи дозволено.' : 'Group share allowed.');
                } elseif ($act === 'share_delete') {
                    $tab = 'groups';
                    $sid = (int)($_POST['share_id'] ?? 0);
                    $pdo->prepare('DELETE FROM user_group_shares WHERE id = ? AND owner_user_id = ?')->execute([$sid, $uid]);
                    $flash = $uk ? 'Спільний доступ видалено.' : 'Share removed.';
                } elseif ($act === 'share_leave') {
                    $tab = 'groups';
                    $sid = (int)($_POST['share_id'] ?? 0);
                    $pdo->prepare('DELETE FROM user_group_shares WHERE id = ? AND target_user_id = ?')->execute([$sid, $uid]);
                    $flash = $uk ? 'Ви відписалися від спільної групи.' : 'Left shared group.';
                } elseif ($act === 'change_password') {
                    $tab = 'settings';
                    $curPw = (string)($_POST['current_password'] ?? '');
                    $newPw = (string)($_POST['new_password'] ?? '');
                    $newPw2 = (string)($_POST['new_password2'] ?? '');
                    if (!password_verify($curPw, (string)$curUser['password_hash'])) {
                        throw new RuntimeException($uk ? 'Невірний поточний пароль.' : 'Incorrect current password.');
                    }
                    if (strlen($newPw) < 6) {
                        throw new RuntimeException($uk ? 'Новий пароль має містити мінімум 6 символів.' : 'New password must be at least 6 characters.');
                    }
                    if ($newPw !== $newPw2) {
                        throw new RuntimeException($uk ? 'Нові паролі не співпадають.' : 'New passwords do not match.');
                    }
                    $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?')->execute([password_hash($newPw, PASSWORD_DEFAULT), $uid]);
                    $curUser = ld_load_session_user($pdo);
                    $flash = $uk ? 'Пароль успішно змінено.' : 'Password changed successfully.';
                } elseif ($act === 'request_email_change') {
                    $tab = 'settings';
                    $newEmail = strtolower(trim((string)($_POST['new_email'] ?? '')));
                    $curPw = (string)($_POST['current_password'] ?? '');
                    if (!password_verify($curPw, (string)$curUser['password_hash'])) {
                        throw new RuntimeException($uk ? 'Невірний поточний пароль.' : 'Incorrect current password.');
                    }
                    if (!filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
                        throw new RuntimeException($uk ? 'Вкажіть коректний новий Email.' : 'Please enter a valid new Email.');
                    }
                    if ($newEmail === strtolower((string)$curUser['email'])) {
                        throw new RuntimeException($uk ? 'Новий Email збігається з поточним.' : 'New Email is the same as current.');
                    }
                    $dup = $pdo->prepare('SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND id <> ? LIMIT 1');
                    $dup->execute([$newEmail, $uid]);
                    if ($dup->fetch() !== false) {
                        throw new RuntimeException($uk ? 'Цей Email уже використовується іншим акаунтом.' : 'This Email is already in use.');
                    }
                    $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
                    $tok = bin2hex(random_bytes(24));
                    $exp = date('Y-m-d H:i:s', time() + 86400);
                    $pdo->prepare('UPDATE users SET pending_email = ?, email_change_code = ?, email_change_token = ?, email_change_expires = ? WHERE id = ?')
                        ->execute([$newEmail, $code, $tok, $exp, $uid]);
                    $sent = ld_send_email_change_verification($newEmail, (string)$curUser['username'], $code, $tok, $cfg);
                    $curUser = ld_load_session_user($pdo);
                    $flash = $sent
                        ? ($uk ? "Код підтвердження надіслано на {$newEmail}." : "Confirmation code sent to {$newEmail}.")
                        : ($uk ? "Запит створено для {$newEmail}. Перевірте налаштування SMTP, якщо лист не надійшов." : "Request created for {$newEmail}. Check SMTP if the email did not arrive.");
                } elseif ($act === 'confirm_email_change') {
                    $tab = 'settings';
                    $code = trim((string)($_POST['code'] ?? ''));
                    $pending = strtolower(trim((string)($curUser['pending_email'] ?? '')));
                    $expected = (string)($curUser['email_change_code'] ?? '');
                    $expires = (string)($curUser['email_change_expires'] ?? '');
                    if ($pending === '' || $expected === '') {
                        throw new RuntimeException($uk ? 'Немає активного запиту на зміну Email.' : 'No pending Email change request.');
                    }
                    if ($expires !== '' && $expires < ld_now()) {
                        throw new RuntimeException($uk ? 'Термін дії коду минув. Створіть запит ще раз.' : 'Code has expired. Please request again.');
                    }
                    if (!hash_equals($expected, $code)) {
                        throw new RuntimeException($uk ? 'Невірний код підтвердження.' : 'Invalid confirmation code.');
                    }
                    $dup = $pdo->prepare('SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND id <> ? LIMIT 1');
                    $dup->execute([$pending, $uid]);
                    if ($dup->fetch() !== false) {
                        throw new RuntimeException($uk ? 'Цей Email уже зайнятий.' : 'This Email is already in use.');
                    }
                    $pdo->prepare("UPDATE users SET email = ?, pending_email = '', email_change_code = '', email_change_token = '', email_change_expires = '' WHERE id = ?")
                        ->execute([$pending, $uid]);
                    $curUser = ld_load_session_user($pdo);
                    $flash = $uk ? "Email успішно змінено на {$pending}." : "Email updated to {$pending}.";
                } elseif ($act === 'cancel_email_change') {
                    $tab = 'settings';
                    $pdo->prepare("UPDATE users SET pending_email = '', email_change_code = '', email_change_token = '', email_change_expires = '' WHERE id = ?")
                        ->execute([$uid]);
                    $curUser = ld_load_session_user($pdo);
                    $flash = $uk ? 'Запит на зміну Email скасовано.' : 'Email change request cancelled.';
                } elseif (strpos($act, 'lr_') === 0) {
                    $tab = 'lanrelay';
                    $extBase = ld_external_relay_base($cfg);
                    $extTok = ld_external_relay_admin_token($cfg);
                    if ($extBase === '' || $extTok === '') {
                        throw new RuntimeException($uk ? 'Сервіс віртуальних мереж тимчасово недоступний.' : 'Virtual network service is temporarily unavailable.');
                    }
                    $ownerName = (string)$curUser['username'];
                    $ownerQs = 'owner=' . rawurlencode($ownerName);
                    $lrCall = static function (string $method, string $path, ?array $payload = null) use ($extBase, $extTok, $uk): array {
                        $body = $payload !== null ? (string)json_encode($payload) : null;
                        $resp = ld_external_relay_http($extBase, $extTok, $method, $path, $body, 4.0, 'application/json');
                        $data = json_decode((string)$resp['body'], true);
                        if ($resp['status'] === 0 || !is_array($data)) {
                            throw new RuntimeException($uk ? 'Немає зв\'язку з сервісом LanRelay.' : 'Cannot reach LanRelay service.');
                        }
                        if ($resp['status'] >= 400 || empty($data['ok'])) {
                            throw new RuntimeException((string)($data['error'] ?? ('HTTP ' . $resp['status'])));
                        }
                        return $data;
                    };

                    if ($act === 'lr_create_group') {
                        $gName = trim((string)($_POST['name'] ?? ''));
                        $gMode = ((string)($_POST['mode'] ?? 'mesh')) === 'admin_only' ? 'admin_only' : 'mesh';
                        $gDist = (int)($_POST['distance'] ?? 10);
                        $gDist = $gDist <= 0 ? 10 : min(255, $gDist);
                        if ($gName === '') {
                            throw new RuntimeException($uk ? 'Вкажіть назву мережі.' : 'Please enter a network name.');
                        }
                        $lrCall('POST', '/lanrelay/groups', ['name' => $gName, 'owner' => $ownerName, 'mode' => $gMode, 'distance' => $gDist]);
                        $flash = $uk ? "Мережу «{$gName}» створено (дистанція: {$gDist})." : "Network \"{$gName}\" created (distance: {$gDist}).";
                    } elseif ($act === 'lr_update_group') {
                        $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                        $gName = trim((string)($_POST['name'] ?? ''));
                        $gMode = ((string)($_POST['mode'] ?? 'mesh')) === 'admin_only' ? 'admin_only' : 'mesh';
                        $gDist = (int)($_POST['distance'] ?? 10);
                        $gDist = $gDist <= 0 ? 10 : min(255, $gDist);
                        $lrCall('PUT', "/lanrelay/groups/{$gid}?{$ownerQs}", ['name' => $gName, 'mode' => $gMode, 'distance' => $gDist]);
                        $flash = $uk ? 'Налаштування мережі оновлено.' : 'Network updated.';
                    } elseif ($act === 'lr_vpn_add') {
                        $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                        $vName = trim((string)($_POST['vpn_name'] ?? ''));
                        $vProto = strtolower(trim((string)($_POST['vpn_protocol'] ?? 'wireguard')));
                        if (!in_array($vProto, ['wireguard', 'l2tp', 'pptp', 'both'], true)) {
                            $vProto = 'both';
                        }
                        $vUser = trim((string)($_POST['vpn_username'] ?? ''));
                        $vPass = trim((string)($_POST['vpn_password'] ?? ''));
                        $res = $lrCall('POST', "/lanrelay/groups/{$gid}/vpn-clients?{$ownerQs}", [
                            'name' => $vName,
                            'protocol' => $vProto,
                            'username' => $vProto === 'wireguard' ? '' : $vUser,
                            'password' => $vProto === 'wireguard' ? '' : $vPass,
                        ]);
                        $vip = (string)($res['vpn_client']['virtual_ip'] ?? '');
                        $flash = $uk
                            ? "VPN-клієнт «{$vName}» створено" . ($vip !== '' ? " (IP: {$vip})." : '.')
                            : "VPN client \"{$vName}\" created" . ($vip !== '' ? " (IP: {$vip})." : '.');
                    } elseif ($act === 'lr_vpn_toggle') {
                        $vid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['vpn_id'] ?? '')) ?? '';
                        $enabled = ((int)($_POST['enabled'] ?? 0)) === 1;
                        $lrCall('POST', "/lanrelay/vpn-clients/{$vid}/toggle?{$ownerQs}", ['enabled' => $enabled]);
                        $flash = $enabled
                            ? ($uk ? 'VPN-клієнт увімкнено.' : 'VPN client enabled.')
                            : ($uk ? 'VPN-клієнт вимкнено.' : 'VPN client disabled.');
                    } elseif ($act === 'lr_vpn_delete') {
                        $vid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['vpn_id'] ?? '')) ?? '';
                        $lrCall('DELETE', "/lanrelay/vpn-clients/{$vid}?{$ownerQs}");
                        $flash = $uk ? 'VPN-клієнт видалено.' : 'VPN client deleted.';
                    } elseif ($act === 'lr_uplink_add') {
                        $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                        $uName = trim((string)($_POST['uplink_name'] ?? ''));
                        $uProto = strtolower(trim((string)($_POST['uplink_protocol'] ?? 'wireguard')));
                        if (!in_array($uProto, ['wireguard', 'pptp', 'l2tp'], true)) {
                            $uProto = 'wireguard';
                        }
                        $payload = [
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
                        ];
                        $res = $lrCall('POST', "/lanrelay/groups/{$gid}/vpn-uplinks?{$ownerQs}", $payload);
                        $uvip = (string)($res['vpn_uplink']['virtual_ip'] ?? '');
                        $flash = $uk
                            ? "Зовнішній VPN-аплинк «{$uName}» додано" . ($uvip !== '' ? " (IP: {$uvip})." : '.')
                            : "Outbound VPN uplink \"{$uName}\" added" . ($uvip !== '' ? " (IP: {$uvip})." : '.');
                    } elseif ($act === 'lr_uplink_toggle') {
                        $uid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['uplink_id'] ?? '')) ?? '';
                        $enabled = ((int)($_POST['enabled'] ?? 0)) === 1;
                        $lrCall('POST', "/lanrelay/vpn-uplinks/{$uid}/toggle?{$ownerQs}", ['enabled' => $enabled]);
                        $flash = $enabled
                            ? ($uk ? 'VPN-аплинк увімкнено.' : 'VPN uplink enabled.')
                            : ($uk ? 'VPN-аплинк вимкнено.' : 'VPN uplink disabled.');
                    } elseif ($act === 'lr_uplink_delete') {
                        $uid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['uplink_id'] ?? '')) ?? '';
                        $lrCall('DELETE', "/lanrelay/vpn-uplinks/{$uid}?{$ownerQs}");
                        $flash = $uk ? 'VPN-аплинк видалено.' : 'VPN uplink deleted.';
                    } elseif ($act === 'lr_delete_group') {
                        $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                        $lrCall('DELETE', "/lanrelay/groups/{$gid}?{$ownerQs}");
                        $flash = $uk ? 'Мережу видалено.' : 'Network deleted.';
                    } elseif ($act === 'lr_regen_code') {
                        $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                        $res = $lrCall('POST', "/lanrelay/groups/{$gid}/regenerate-code?{$ownerQs}", []);
                        $newCode = (string)($res['group']['join_code'] ?? '');
                        $flash = $uk ? "Новий код запрошення: {$newCode}" : "New invite code: {$newCode}";
                    } elseif ($act === 'lr_member_role') {
                        $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                        $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                        $role = ((string)($_POST['role'] ?? 'member')) === 'admin' ? 'admin' : 'member';
                        $lrCall('POST', "/lanrelay/groups/{$gid}/member-role?{$ownerQs}", ['device_id' => $devId, 'role' => $role]);
                        $flash = $uk ? 'Роль учасника оновлено.' : 'Member role updated.';
                    } elseif ($act === 'lr_kick_member') {
                        $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                        $devId = preg_replace('/\D+/', '', (string)($_POST['device_id'] ?? '')) ?? '';
                        $lrCall('POST', "/lanrelay/leave?{$ownerQs}", ['group_id' => $gid, 'device_id' => $devId]);
                        $flash = $uk ? 'Пристрій видалено з мережі.' : 'Device removed from network.';
                    } elseif ($act === 'lr_save_routes') {
                        $gid = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_POST['group_id'] ?? '')) ?? '';
                        $rawJson = (string)($_POST['routes_json'] ?? '[]');
                        $decoded = json_decode($rawJson, true);
                        if (!is_array($decoded)) {
                            throw new RuntimeException($uk ? 'Некоректний формат маршрутів.' : 'Invalid routes format.');
                        }
                        $clean = [];
                        foreach ($decoded as $rt) {
                            if (!is_array($rt)) {
                                continue;
                            }
                            $kind = strtolower(trim((string)($rt['kind'] ?? '')));
                            if (!in_array($kind, ['domain', 'subnet', 'exit'], true)) {
                                continue;
                            }
                            $target = trim((string)($rt['target'] ?? ''));
                            if ($kind === 'exit' && $target === '') {
                                $target = '0.0.0.0/0';
                            }
                            if ($target === '') {
                                continue;
                            }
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
                            if ($newKind === 'exit' && $newTarget === '') {
                                $newTarget = '0.0.0.0/0';
                            }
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
                        $lrCall('PUT', "/lanrelay/groups/{$gid}/routes?{$ownerQs}", ['routes' => $clean]);
                        $flash = $uk ? 'Маршрути VRF збережено та застосовано.' : 'VRF routes saved and applied.';
                    }
                }
            } catch (Throwable $e) {
                $flash = $e->getMessage();
                $flashType = 'err';
            }
        }
    }
}

$userContacts = [];
$ownGroups = [];
$outgoingShares = [];
$incomingShares = [];
$onlineCount = 0;
$lanRelayGroups = [];
$lanRelayError = '';
$vpnInfo = null;
$vpnClientsByGroup = [];
$vpnUplinksByGroup = [];
$csrfToken = (string)($_SESSION['ld_user_csrf'] ?? '');

if ($curUser !== null && $tab === 'lanrelay') {
    $extBase = ld_external_relay_base($cfg);
    $extTok = ld_external_relay_admin_token($cfg);
    if ($extBase !== '' && $extTok !== '') {
        $ownerQsGet = 'owner=' . rawurlencode((string)$curUser['username']);
        $resp = ld_external_relay_http(
            $extBase,
            $extTok,
            'GET',
            '/lanrelay/groups?' . $ownerQsGet,
            null,
            3.5
        );
        if ($resp['status'] === 200 && $resp['body'] !== '') {
            $decoded = json_decode($resp['body'], true);
            if (is_array($decoded) && !empty($decoded['ok']) && isset($decoded['groups']) && is_array($decoded['groups'])) {
                $lanRelayGroups = $decoded['groups'];
            } else {
                $lanRelayError = $uk ? 'Не вдалося завантажити мережі LanRelay.' : 'Could not load LanRelay networks.';
            }
        } else {
            $lanRelayError = $uk ? 'Сервіс LanRelay тимчасово недоступний.' : 'LanRelay service is temporarily unavailable.';
        }
        $viResp = ld_external_relay_http($extBase, $extTok, 'GET', '/lanrelay/vpn-info', null, 3.0);
        if ($viResp['status'] === 200 && $viResp['body'] !== '') {
            $viJson = json_decode($viResp['body'], true);
            if (is_array($viJson) && !empty($viJson['ok'])) {
                $vpnInfo = $viJson;
            }
        }
        foreach ($lanRelayGroups as $lgRow) {
            $lgRowId = (string)($lgRow['id'] ?? '');
            if ($lgRowId === '') {
                continue;
            }
            $vcResp = ld_external_relay_http($extBase, $extTok, 'GET', "/lanrelay/groups/{$lgRowId}/vpn-clients?{$ownerQsGet}", null, 2.5);
            if ($vcResp['status'] === 200 && $vcResp['body'] !== '') {
                $vcJson = json_decode($vcResp['body'], true);
                if (is_array($vcJson) && !empty($vcJson['ok']) && isset($vcJson['vpn_clients']) && is_array($vcJson['vpn_clients'])) {
                    $vpnClientsByGroup[$lgRowId] = $vcJson['vpn_clients'];
                }
            }
            $ulResp = ld_external_relay_http($extBase, $extTok, 'GET', "/lanrelay/groups/{$lgRowId}/vpn-uplinks?{$ownerQsGet}", null, 2.5);
            if ($ulResp['status'] === 200 && $ulResp['body'] !== '') {
                $ulJson = json_decode($ulResp['body'], true);
                if (is_array($ulJson) && !empty($ulJson['ok']) && isset($ulJson['vpn_uplinks']) && is_array($ulJson['vpn_uplinks'])) {
                    $vpnUplinksByGroup[$lgRowId] = $ulJson['vpn_uplinks'];
                }
            }
        }
    } else {
        $lanRelayError = $uk ? 'Сервіс LanRelay ще не налаштований.' : 'LanRelay service is not configured yet.';
    }
}

if ($curUser !== null) {
    header('Cache-Control: no-store, no-cache, must-revalidate');
    header('Pragma: no-cache');

    $uid = (int)$curUser['id'];
    ld_ensure_user_default_group($pdo, $uid);
    $storageDir = (string)($cfg['relay_storage'] ?? (LANDESK_STORAGE . '/relay_queue'));
    $roomTtl = (int)($cfg['room_ttl_sec'] ?? 45);

    // Власні контакти та вхідні спільні групи — спочатку збираємо всі ID для пакетної перевірки онлайн
    $cStmt = $pdo->prepare('SELECT id, name, host, port, password_enc, group_name, notes, last_connected FROM user_contacts WHERE user_id = ? ORDER BY LOWER(name), LOWER(host)');
    $cStmt->execute([$uid]);
    $ownContactRows = $cStmt->fetchAll();

    $rawIncoming = ld_get_incoming_group_shares($pdo, $uid);
    $sharedRowsByShare = [];
    $allIdsForCheck = [];
    $extractId9 = static function (string $hostRaw): string {
        $stripped = preg_replace('/^relay:/i', '', trim($hostRaw)) ?? trim($hostRaw);
        $cleaned = preg_replace('/[\s-]+/', '', $stripped) ?? '';
        return preg_match('/^\d{9}$/', $cleaned) ? $cleaned : '';
    };
    foreach ($ownContactRows as $c) {
        $id9 = $extractId9((string)($c['host'] ?? ''));
        if ($id9 !== '') {
            $allIdsForCheck[] = $id9;
        }
    }
    if (!empty($rawIncoming)) {
        $scStmt = $pdo->prepare('SELECT id, name, host, port, password_enc, group_name, notes, last_connected FROM user_contacts WHERE user_id = ? AND group_name = ? ORDER BY LOWER(name), LOWER(host)');
        foreach ($rawIncoming as $s) {
            $sid = (int)$s['share_id'];
            $scStmt->execute([(int)$s['owner_user_id'], (string)$s['group_name']]);
            $rows = $scStmt->fetchAll();
            $sharedRowsByShare[$sid] = $rows;
            foreach ($rows as $c) {
                $id9 = $extractId9((string)($c['host'] ?? ''));
                if ($id9 !== '') {
                    $allIdsForCheck[] = $id9;
                }
            }
        }
    }
    $onlineMap = ld_check_rooms_online_map($cfg, $allIdsForCheck);

    // Допоміжна функція збагачення контакту статусом онлайн та розшифрованим паролем
    $enrichContact = function (array $c, bool $shared, string $ownerName, string $groupKey, string $groupLabel, int $shareId = 0) use ($pdo, $storageDir, $onlineMap, $cfg, &$onlineCount): array {
        $hostRaw = trim((string)($c['host'] ?? ''));
        $stripped = preg_replace('/^relay:/i', '', $hostRaw) ?? $hostRaw;
        $cleaned = preg_replace('/[\s-]+/', '', $stripped) ?? '';
        $id9 = preg_match('/^\d{9}$/', $cleaned) ? $cleaned : '';
        if ($id9 !== '') {
            $isOnline = !ld_is_blocked_fast($pdo, $storageDir, $id9) && !empty($onlineMap[$id9]);
            $status = $isOnline ? 'online' : 'offline';
            if ($isOnline) {
                $onlineCount++;
            }
            $displayHost = ld_format_id($id9);
            $copyHost = $id9;
        } else {
            $status = 'lan';
            $displayHost = $hostRaw;
            $copyHost = $hostRaw;
        }
        $pwPlain = ld_decrypt_contact_pw((string)($c['password_enc'] ?? ''), $cfg);
        $notes = (string)($c['notes'] ?? '');
        $name = (string)($c['name'] ?? '');
        $cid = (string)($c['id'] ?? '');
        $searchText = ld_lower(implode(' ', [$name, $hostRaw, $id9, $groupLabel, $notes, $ownerName]));
        return [
            'id' => $cid,
            'contact_param' => $shared ? ('shared:' . $shareId . ':' . $cid) : $cid,
            'name' => $name,
            'host' => $hostRaw,
            'port' => (int)($c['port'] ?? 5980),
            'display_host' => $displayHost,
            'copy_host' => $copyHost,
            'status' => $status,
            'password' => $pwPlain,
            'group_name' => (string)($c['group_name'] ?? 'Загальні'),
            'group_key' => $groupKey,
            'group_label' => $groupLabel,
            'notes' => $notes,
            'last_connected' => (string)($c['last_connected'] ?? ''),
            'shared' => $shared,
            'owner' => $ownerName,
            'search' => $searchText,
        ];
    };

    // Власні групи
    $gStmt = $pdo->prepare('SELECT id, name, created_at FROM user_groups WHERE user_id = ? ORDER BY id ASC');
    $gStmt->execute([$uid]);
    $ownGroupCounts = [];
    $ownShareCounts = [];
    foreach ($gStmt->fetchAll() as $g) {
        $ownGroups[] = [
            'id' => (int)$g['id'],
            'name' => (string)$g['name'],
            'created_at' => (string)$g['created_at'],
        ];
    }

    // Власні контакти
    foreach ($ownContactRows as $c) {
        $gn = (string)($c['group_name'] ?: 'Загальні');
        $gk = 'own:' . ld_lower($gn);
        $ownGroupCounts[ld_lower($gn)] = ($ownGroupCounts[ld_lower($gn)] ?? 0) + 1;
        $userContacts[] = $enrichContact($c, false, '', $gk, $gn);
    }

    // Вихідні спільні доступи
    $outgoingShares = ld_get_outgoing_group_shares($pdo, $uid);
    foreach ($outgoingShares as $sh) {
        if ((int)$sh['is_blocked'] === 0) {
            $sgid = (int)$sh['group_id'];
            $ownShareCounts[$sgid] = ($ownShareCounts[$sgid] ?? 0) + 1;
        }
    }

    // Вхідні спільні групи та їх пристрої
    if (!empty($rawIncoming)) {
        foreach ($rawIncoming as $s) {
            $sid = (int)$s['share_id'];
            $ownerName = (string)$s['owner_username'];
            $origGroup = (string)$s['group_name'];
            $gKey = 'shared:' . $sid;
            $gLabel = '🤝 ' . $ownerName . ': ' . $origGroup;
            $rows = $sharedRowsByShare[$sid] ?? [];
            $shOnline = 0;
            foreach ($rows as $c) {
                $enriched = $enrichContact($c, true, $ownerName, $gKey, $gLabel, $sid);
                if ($enriched['status'] === 'online') {
                    $shOnline++;
                }
                $userContacts[] = $enriched;
            }
            $incomingShares[] = [
                'share_id' => $sid,
                'owner_username' => $ownerName,
                'group_name' => $origGroup,
                'group_key' => $gKey,
                'group_label' => $gLabel,
                'device_count' => count($rows),
                'online_count' => $shOnline,
            ];
        }
    }
}

$captcha = ld_captcha_create($cfg);
?>
<!DOCTYPE html>
<html lang="<?= ld_h($lang) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $uk ? 'Особистий кабінет' : 'Account' ?> — LanDesk</title>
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
            <span class="badge-lan"><?= ld_h($siteTitle) ?></span>
        </a>
        <div class="nav-links">
            <a class="btn btn-secondary btn-sm" href="index.php"><?= $uk ? 'На головну' : 'Home' ?></a>
            <a class="btn btn-secondary btn-sm" href="<?= ld_h(ld_lang_url($uk ? 'en' : 'uk')) ?>"><?= $uk ? 'EN' : 'UA' ?></a>
            <?php if ($curUser): ?>
                <a class="btn btn-danger btn-sm" href="account.php?logout=1"><?= $uk ? 'Вийти' : 'Sign out' ?></a>
            <?php endif; ?>
        </div>
    </div>
</header>

<main class="container" style="max-width:<?= $curUser ? '1180px' : '500px' ?>;">
    <?php if ($flash): ?>
        <div class="alert <?= $flashType === 'err' ? 'alert-err' : 'alert-ok' ?>"><?= ld_h($flash) ?></div>
    <?php endif; ?>

    <?php if ($curUser): ?>
        <nav class="admin-tabs">
            <a class="admin-tab <?= $tab === 'contacts' ? 'active' : '' ?>" href="account.php?tab=contacts">
                📒 <?= $uk ? 'Контакти' : 'Contacts' ?>
                <span class="tab-badge"><?= count($userContacts) ?></span>
            </a>
            <a class="admin-tab <?= $tab === 'groups' ? 'active' : '' ?>" href="account.php?tab=groups">
                📁 <?= $uk ? 'Групи та доступ' : 'Groups &amp; Sharing' ?>
                <span class="tab-badge"><?= count($ownGroups) + count($incomingShares) ?></span>
            </a>
            <a class="admin-tab <?= $tab === 'lanrelay' ? 'active' : '' ?>" href="account.php?tab=lanrelay">
                🌐 LanRelay
                <?php if ($tab === 'lanrelay'): ?><span class="tab-badge"><?= count($lanRelayGroups) ?></span><?php endif; ?>
            </a>
            <a class="admin-tab <?= $tab === 'settings' ? 'active' : '' ?>" href="account.php?tab=settings">
                ⚙ <?= $uk ? 'Акаунт' : 'Account' ?>
            </a>
        </nav>

        <?php if ($tab === 'contacts'): ?>
            <div class="card">
                <div class="toolbar">
                    <div>
                        <h2 style="margin:0 0 4px;"><?= $uk ? 'Хмарний довідник' : 'Cloud Address Book' ?> — <?= ld_h((string)$curUser['username']) ?></h2>
                        <div style="color:var(--text-sec);font-size:13px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                            <span>Email: <strong><?= ld_h((string)$curUser['email']) ?></strong></span>
                            <span>•</span>
                            <span><?= $uk ? 'Записів' : 'Entries' ?>: <strong><?= count($userContacts) ?></strong></span>
                            <span class="pill pill-online">● <?= $uk ? 'Онлайн' : 'Online' ?>: <?= $onlineCount ?></span>
                        </div>
                    </div>
                    <div class="toolbar-group">
                        <select id="groupFilter" onchange="ldFilterContacts()" style="width:auto;min-width:150px;padding:6px 10px;font-size:13px;">
                            <option value=""><?= $uk ? 'Усі групи' : 'All groups' ?></option>
                            <?php foreach ($ownGroups as $g): ?>
                                <?php $optKey = 'own:' . ld_lower($g['name']); ?>
                                <option value="<?= ld_h($optKey) ?>" <?= $groupFilterInit === $optKey ? 'selected' : '' ?>><?= ld_h($g['name']) ?></option>
                            <?php endforeach; ?>
                            <?php foreach ($incomingShares as $sh): ?>
                                <option value="<?= ld_h($sh['group_key']) ?>" <?= $groupFilterInit === $sh['group_key'] ? 'selected' : '' ?>><?= ld_h($sh['group_label']) ?></option>
                            <?php endforeach; ?>
                        </select>
                        <input type="text" id="contactSearch" oninput="ldFilterContacts()" placeholder="<?= $uk ? 'Пошук...' : 'Search...' ?>" style="width:170px;padding:6px 10px;font-size:13px;">
                        <button type="button" class="btn btn-primary btn-sm" onclick="ldOpenAddContact()">+ <?= $uk ? 'Додати пристрій' : 'Add device' ?></button>
                        <a class="btn btn-secondary btn-sm" href="account.php?tab=contacts">↻ <?= $uk ? 'Оновити' : 'Refresh' ?></a>
                    </div>
                </div>

                <form method="get" action="viewer.php" target="_blank" class="inline-panel" style="padding:10px 14px;display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                    <span style="font-size:12.5px;font-weight:700;color:var(--text-sec);">🌐 <?= $uk ? 'Швидке підключення в браузері:' : 'Quick browser connect:' ?></span>
                    <input type="text" name="room" class="mono" placeholder="<?= $uk ? 'ID (9 цифр, напр. 482 910 345)' : 'ID (9 digits, e.g. 482 910 345)' ?>" required style="width:230px;padding:5px 10px;font-size:13px;">
                    <label style="display:inline-flex;align-items:center;gap:5px;font-size:12.5px;color:var(--text-sec);cursor:pointer;">
                        <input type="checkbox" name="view_only" value="1">
                        <span>👁 <?= $uk ? 'Тільки перегляд' : 'View only' ?></span>
                    </label>
                    <button type="submit" class="btn btn-success btn-sm">▶ <?= $uk ? 'Підкл.' : 'Connect' ?></button>
                </form>

                <div id="contactFormCard" class="inline-panel" style="display:none;">
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
                        <strong id="contactFormTitle"><?= $uk ? 'Додати пристрій' : 'Add device' ?></strong>
                        <button type="button" class="btn btn-secondary btn-xs" onclick="ldCloseContactForm()">✕</button>
                    </div>
                    <form method="post">
                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                        <input type="hidden" name="act" value="contact_save">
                        <input type="hidden" name="contact_id" id="cf_id" value="">
                        <div class="form-row-3">
                            <div class="form-group">
                                <label><?= $uk ? 'Назва' : 'Name' ?></label>
                                <input type="text" name="name" id="cf_name" placeholder="<?= $uk ? 'Напр. Бухгалтер' : 'e.g. Office PC' ?>" required>
                            </div>
                            <div class="form-group">
                                <label>ID (9 <?= $uk ? 'цифр' : 'digits' ?>) / IP</label>
                                <input type="text" name="host" id="cf_host" class="mono" placeholder="482 910 345" required>
                            </div>
                            <div class="form-group">
                                <label><?= $uk ? 'Пароль' : 'Password' ?></label>
                                <input type="text" name="password" id="cf_password" class="mono" placeholder="<?= $uk ? 'Необов\'язково' : 'Optional' ?>">
                            </div>
                        </div>
                        <div class="form-row-3">
                            <div class="form-group">
                                <label><?= $uk ? 'Група' : 'Group' ?></label>
                                <select name="group_name" id="cf_group">
                                    <?php foreach ($ownGroups as $g): ?>
                                        <option value="<?= ld_h($g['name']) ?>"><?= ld_h($g['name']) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="form-group">
                                <label><?= $uk ? 'Нотатка' : 'Notes' ?></label>
                                <input type="text" name="notes" id="cf_notes" placeholder="<?= $uk ? 'Коментар...' : 'Comment...' ?>">
                            </div>
                            <div class="form-group">
                                <label><?= $uk ? 'Порт (LAN)' : 'Port (LAN)' ?></label>
                                <input type="number" name="port" id="cf_port" value="5980" min="1" max="65535">
                            </div>
                        </div>
                        <div class="toolbar-group">
                            <button type="submit" class="btn btn-primary btn-sm"><?= $uk ? 'Зберегти' : 'Save' ?></button>
                            <button type="button" class="btn btn-secondary btn-sm" onclick="ldCloseContactForm()"><?= $uk ? 'Скасувати' : 'Cancel' ?></button>
                        </div>
                    </form>
                </div>

                <div class="sheet-wrap">
                    <table class="sheet-table" id="contactsTable">
                        <thead>
                        <tr>
                            <th><?= $uk ? 'Статус' : 'Status' ?></th>
                            <th><?= $uk ? 'Назва' : 'Name' ?></th>
                            <th>ID / IP</th>
                            <th><?= $uk ? 'Пароль' : 'Password' ?></th>
                            <th><?= $uk ? 'Група' : 'Group' ?></th>
                            <th><?= $uk ? 'Нотатка' : 'Notes' ?></th>
                            <th><?= $uk ? 'Останній вхід' : 'Last seen' ?></th>
                            <th><?= $uk ? 'Дії' : 'Actions' ?></th>
                        </tr>
                        </thead>
                        <tbody>
                        <?php if (empty($userContacts)): ?>
                            <tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:22px;">
                                <?= $uk ? 'Довідник порожній. Натисніть «+ Додати пристрій» або увійдіть у LanDesk v2.0 під цим акаунтом.' : 'Empty. Click "+ Add device" or sign in inside LanDesk v2.0 app.' ?>
                            </td></tr>
                        <?php else: ?>
                            <?php foreach ($userContacts as $c): ?>
                                <tr data-search="<?= ld_h($c['search']) ?>" data-group="<?= ld_h($c['group_key']) ?>">
                                    <td>
                                        <?php if ($c['status'] === 'online'): ?>
                                            <span class="pill pill-online">● <?= $uk ? 'Онлайн' : 'Online' ?></span>
                                        <?php elseif ($c['status'] === 'offline'): ?>
                                            <span class="pill pill-offline">○ <?= $uk ? 'Офлайн' : 'Offline' ?></span>
                                        <?php else: ?>
                                            <span class="pill pill-lan">LAN</span>
                                        <?php endif; ?>
                                    </td>
                                    <td style="font-weight:600;"><?= ld_h($c['name']) ?></td>
                                    <td>
                                        <span class="id-copy-cell">
                                            <span class="mono"><?= ld_h($c['display_host']) ?></span>
                                            <button type="button" class="btn-icon" data-copy="<?= ld_h($c['copy_host']) ?>" onclick="ldCopy(this)" title="<?= $uk ? 'Копіювати' : 'Copy' ?>">📋</button>
                                        </span>
                                    </td>
                                    <td>
                                        <?php if ($c['password'] !== ''): ?>
                                            <span class="pw-cell">
                                                <span class="mono pw-val" data-pw="<?= ld_h($c['password']) ?>" data-shown="0">••••••••</span>
                                                <button type="button" class="btn-icon" onclick="ldTogglePw(this)" title="<?= $uk ? 'Показати / сховати' : 'Show / hide' ?>">👁</button>
                                                <button type="button" class="btn-icon" data-copy="<?= ld_h($c['password']) ?>" onclick="ldCopy(this)" title="<?= $uk ? 'Копіювати пароль' : 'Copy password' ?>">📋</button>
                                            </span>
                                        <?php else: ?>
                                            <span style="color:var(--text-muted);">—</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if ($c['shared']): ?>
                                            <span class="pill pill-shared"><?= ld_h($c['group_label']) ?></span>
                                        <?php else: ?>
                                            <span class="ver-tag" style="margin-left:0;"><?= ld_h($c['group_name']) ?></span>
                                        <?php endif; ?>
                                    </td>
                                    <td style="color:var(--text-sec);"><?= ld_h($c['notes']) ?></td>
                                    <td class="mono" style="color:var(--text-muted);"><?= ld_h($c['last_connected'] !== '' ? $c['last_connected'] : '—') ?></td>
                                    <td>
                                        <span class="sheet-actions">
                                            <?php if ($c['status'] !== 'lan'): ?>
                                                <a class="btn <?= $c['status'] === 'online' ? 'btn-success' : 'btn-secondary' ?> btn-xs"
                                                    href="viewer.php?contact=<?= urlencode($c['contact_param']) ?>"
                                                    target="_blank"
                                                    title="<?= $uk ? 'Підключитися в браузері' : 'Connect in browser' ?>">▶</a>
                                                <a class="btn btn-secondary btn-xs"
                                                    href="viewer.php?contact=<?= urlencode($c['contact_param']) ?>&amp;view_only=1"
                                                    target="_blank"
                                                    title="<?= $uk ? 'Тільки перегляд у браузері' : 'View only in browser' ?>">👁</a>
                                            <?php endif; ?>
                                            <?php if ($c['shared']): ?>
                                                <span style="font-size:11px;color:var(--text-muted);margin-left:4px;"><?= $uk ? 'Спільний' : 'Shared' ?></span>
                                            <?php else: ?>
                                                <button type="button" class="btn-icon"
                                                    data-id="<?= ld_h($c['id']) ?>"
                                                    data-name="<?= ld_h($c['name']) ?>"
                                                    data-host="<?= ld_h($c['host']) ?>"
                                                    data-port="<?= (int)$c['port'] ?>"
                                                    data-password="<?= ld_h($c['password']) ?>"
                                                    data-group="<?= ld_h($c['group_name']) ?>"
                                                    data-notes="<?= ld_h($c['notes']) ?>"
                                                    onclick="ldEditContact(this)"
                                                    title="<?= $uk ? 'Редагувати' : 'Edit' ?>">✎</button>
                                                <form method="post" style="display:inline;" onsubmit="return confirm('<?= $uk ? 'Видалити цей пристрій?' : 'Delete this device?' ?>');">
                                                    <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                    <input type="hidden" name="act" value="contact_delete">
                                                    <input type="hidden" name="contact_id" value="<?= ld_h($c['id']) ?>">
                                                    <button type="submit" class="btn-icon" title="<?= $uk ? 'Видалити' : 'Delete' ?>">🗑</button>
                                                </form>
                                            <?php endif; ?>
                                        </span>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
            <script>
            function ldOpenAddContact() {
                document.getElementById('contactFormTitle').textContent = '<?= $uk ? 'Додати пристрій' : 'Add device' ?>';
                document.getElementById('cf_id').value = '';
                document.getElementById('cf_name').value = '';
                document.getElementById('cf_host').value = '';
                document.getElementById('cf_password').value = '';
                document.getElementById('cf_notes').value = '';
                document.getElementById('cf_port').value = '5980';
                document.getElementById('contactFormCard').style.display = 'block';
                document.getElementById('cf_name').focus();
            }
            function ldEditContact(btn) {
                document.getElementById('contactFormTitle').textContent = '<?= $uk ? 'Редагувати пристрій' : 'Edit device' ?>';
                document.getElementById('cf_id').value = btn.getAttribute('data-id') || '';
                document.getElementById('cf_name').value = btn.getAttribute('data-name') || '';
                document.getElementById('cf_host').value = btn.getAttribute('data-host') || '';
                document.getElementById('cf_password').value = btn.getAttribute('data-password') || '';
                document.getElementById('cf_notes').value = btn.getAttribute('data-notes') || '';
                document.getElementById('cf_port').value = btn.getAttribute('data-port') || '5980';
                var grpSel = document.getElementById('cf_group');
                var gVal = btn.getAttribute('data-group') || '';
                if (grpSel) {
                    for (var i = 0; i < grpSel.options.length; i++) {
                        if (grpSel.options[i].value === gVal) {
                            grpSel.selectedIndex = i;
                            break;
                        }
                    }
                }
                document.getElementById('contactFormCard').style.display = 'block';
                document.getElementById('cf_name').focus();
            }
            function ldCloseContactForm() {
                document.getElementById('contactFormCard').style.display = 'none';
            }
            function ldTogglePw(btn) {
                var wrap = btn.parentElement;
                if (!wrap) return;
                var span = wrap.querySelector('.pw-val');
                if (!span) return;
                if (span.getAttribute('data-shown') === '1') {
                    span.textContent = '••••••••';
                    span.setAttribute('data-shown', '0');
                    btn.textContent = '👁';
                } else {
                    span.textContent = span.getAttribute('data-pw') || '';
                    span.setAttribute('data-shown', '1');
                    btn.textContent = '🙈';
                }
            }
            function ldCopy(btn) {
                var val = btn.getAttribute('data-copy') || '';
                if (!val) return;
                var prev = btn.textContent;
                var done = function() {
                    btn.textContent = '✓';
                    setTimeout(function() { btn.textContent = prev; }, 1100);
                };
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(val).then(done).catch(function() { ldCopyFallback(val, done); });
                } else {
                    ldCopyFallback(val, done);
                }
            }
            function ldCopyFallback(val, cb) {
                var ta = document.createElement('textarea');
                ta.value = val;
                ta.style.position = 'fixed';
                ta.style.left = '-9999px';
                document.body.appendChild(ta);
                ta.select();
                try { document.execCommand('copy'); } catch (e) {}
                document.body.removeChild(ta);
                cb();
            }
            function ldFilterContacts() {
                var inp = document.getElementById('contactSearch');
                var grp = document.getElementById('groupFilter');
                var q = inp ? inp.value.trim().toLowerCase() : '';
                var g = grp ? grp.value : '';
                var rows = document.querySelectorAll('#contactsTable tbody tr[data-search]');
                for (var i = 0; i < rows.length; i++) {
                    var hay = rows[i].getAttribute('data-search') || '';
                    var rg = rows[i].getAttribute('data-group') || '';
                    var okQ = (q === '' || hay.indexOf(q) !== -1);
                    var okG = (g === '' || rg === g);
                    rows[i].style.display = (okQ && okG) ? '' : 'none';
                }
            }
            document.addEventListener('DOMContentLoaded', ldFilterContacts);
            </script>

        <?php elseif ($tab === 'groups'): ?>
            <div class="card">
                <div class="toolbar">
                    <h2 style="margin:0;"><?= $uk ? 'Мої групи' : 'My Groups' ?></h2>
                    <form method="post" class="toolbar-group">
                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                        <input type="hidden" name="act" value="group_create">
                        <input type="text" name="name" placeholder="<?= $uk ? 'Назва нової групи...' : 'New group name...' ?>" required maxlength="120" style="width:220px;padding:6px 10px;font-size:13px;">
                        <button type="submit" class="btn btn-primary btn-sm">+ <?= $uk ? 'Створити' : 'Create' ?></button>
                    </form>
                </div>
                <div class="sheet-wrap">
                    <table class="sheet-table">
                        <thead>
                        <tr>
                            <th><?= $uk ? 'Назва групи' : 'Group name' ?></th>
                            <th><?= $uk ? 'Пристроїв' : 'Devices' ?></th>
                            <th><?= $uk ? 'Спільний доступ' : 'Active shares' ?></th>
                            <th><?= $uk ? 'Дії' : 'Actions' ?></th>
                        </tr>
                        </thead>
                        <tbody>
                        <?php foreach ($ownGroups as $g): ?>
                            <?php
                            $gc = (int)($ownGroupCounts[ld_lower($g['name'])] ?? 0);
                            $sc = (int)($ownShareCounts[(int)$g['id']] ?? 0);
                            ?>
                            <tr>
                                <td class="sheet-comment-cell">
                                    <form method="post" class="sheet-comment-form">
                                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                        <input type="hidden" name="act" value="group_rename">
                                        <input type="hidden" name="group_id" value="<?= (int)$g['id'] ?>">
                                        <input type="text" name="new_name" value="<?= ld_h($g['name']) ?>" required maxlength="120">
                                        <button type="submit" class="btn btn-secondary btn-xs" title="<?= $uk ? 'Перейменувати' : 'Rename' ?>">✓</button>
                                    </form>
                                </td>
                                <td class="mono"><?= $gc ?></td>
                                <td class="mono"><?= $sc ?></td>
                                <td>
                                    <span class="sheet-actions">
                                        <a class="btn btn-secondary btn-xs" href="account.php?tab=contacts&amp;group=<?= urlencode('own:' . ld_lower($g['name'])) ?>"><?= $uk ? 'Відкрити' : 'Open' ?></a>
                                        <form method="post" style="display:inline;" onsubmit="return confirm('<?= $uk ? 'Видалити групу? Пристрої перенесуться до іншої групи.' : 'Delete group? Devices will move to another group.' ?>');">
                                            <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                            <input type="hidden" name="act" value="group_delete">
                                            <input type="hidden" name="group_id" value="<?= (int)$g['id'] ?>">
                                            <button type="submit" class="btn btn-danger btn-xs" <?= count($ownGroups) <= 1 ? 'disabled' : '' ?>><?= $uk ? 'Видалити' : 'Delete' ?></button>
                                        </form>
                                    </span>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <div class="toolbar">
                    <div>
                        <h2 style="margin:0 0 2px;"><?= $uk ? 'Поділитися групою' : 'Share a Group' ?></h2>
                        <span style="font-size:12.5px;color:var(--text-sec);">
                            <?= $uk ? 'Вкажіть логін або Email іншого користувача — він бачитиме пристрої групи у своєму довіднику та в програмі.' : 'Enter another user login or Email to grant read/connect access to the group.' ?>
                        </span>
                    </div>
                </div>
                <form method="post" class="inline-panel">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                    <input type="hidden" name="act" value="share_create">
                    <div class="toolbar-group">
                        <select name="group_id" style="width:auto;min-width:190px;padding:7px 10px;font-size:13px;" required>
                            <?php foreach ($ownGroups as $g): ?>
                                <option value="<?= (int)$g['id'] ?>"><?= ld_h($g['name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                        <input type="text" name="target_login" placeholder="<?= $uk ? 'Логін або Email користувача...' : 'User login or Email...' ?>" required style="width:260px;padding:7px 10px;font-size:13px;">
                        <button type="submit" class="btn btn-primary btn-sm">🤝 <?= $uk ? 'Поділитися' : 'Share' ?></button>
                    </div>
                </form>

                <div class="sheet-wrap">
                    <table class="sheet-table">
                        <thead>
                        <tr>
                            <th><?= $uk ? 'Група' : 'Group' ?></th>
                            <th><?= $uk ? 'Користувач' : 'User' ?></th>
                            <th><?= $uk ? 'Статус' : 'Status' ?></th>
                            <th><?= $uk ? 'Дата' : 'Created' ?></th>
                            <th><?= $uk ? 'Дії' : 'Actions' ?></th>
                        </tr>
                        </thead>
                        <tbody>
                        <?php if (empty($outgoingShares)): ?>
                            <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:18px;">
                                <?= $uk ? 'Ви ще ні з ким не ділилися групами.' : 'No outgoing group shares yet.' ?>
                            </td></tr>
                        <?php else: ?>
                            <?php foreach ($outgoingShares as $sh): ?>
                                <?php $isBlk = ((int)$sh['is_blocked'] === 1); ?>
                                <tr>
                                    <td style="font-weight:600;"><?= ld_h((string)$sh['group_name']) ?></td>
                                    <td>
                                        <strong><?= ld_h((string)$sh['target_username']) ?></strong>
                                        <span style="color:var(--text-muted);font-size:11.5px;">(<?= ld_h((string)$sh['target_email']) ?>)</span>
                                    </td>
                                    <td>
                                        <?php if ($isBlk): ?>
                                            <span class="pill pill-blocked">⊘ <?= $uk ? 'Заборонено' : 'Blocked' ?></span>
                                        <?php else: ?>
                                            <span class="pill pill-online">● <?= $uk ? 'Дозволено' : 'Allowed' ?></span>
                                        <?php endif; ?>
                                    </td>
                                    <td class="mono" style="color:var(--text-muted);"><?= ld_h((string)$sh['created_at']) ?></td>
                                    <td>
                                        <span class="sheet-actions">
                                            <form method="post" style="display:inline;">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                <input type="hidden" name="act" value="share_toggle">
                                                <input type="hidden" name="share_id" value="<?= (int)$sh['share_id'] ?>">
                                                <input type="hidden" name="block" value="<?= $isBlk ? '0' : '1' ?>">
                                                <button type="submit" class="btn <?= $isBlk ? 'btn-success' : 'btn-secondary' ?> btn-xs">
                                                    <?= $isBlk ? ($uk ? 'Дозволити' : 'Allow') : ($uk ? 'Заборонити' : 'Block') ?>
                                                </button>
                                            </form>
                                            <form method="post" style="display:inline;" onsubmit="return confirm('<?= $uk ? 'Видалити спільний доступ?' : 'Remove this share?' ?>');">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                <input type="hidden" name="act" value="share_delete">
                                                <input type="hidden" name="share_id" value="<?= (int)$sh['share_id'] ?>">
                                                <button type="submit" class="btn btn-danger btn-xs"><?= $uk ? 'Видалити' : 'Delete' ?></button>
                                            </form>
                                        </span>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <h2 style="margin:0 0 12px;"><?= $uk ? 'Доступні мені групи' : 'Shared with Me' ?></h2>
                <div class="sheet-wrap">
                    <table class="sheet-table">
                        <thead>
                        <tr>
                            <th><?= $uk ? 'Власник' : 'Owner' ?></th>
                            <th><?= $uk ? 'Група' : 'Group' ?></th>
                            <th><?= $uk ? 'Пристроїв' : 'Devices' ?></th>
                            <th><?= $uk ? 'Онлайн' : 'Online' ?></th>
                            <th><?= $uk ? 'Дії' : 'Actions' ?></th>
                        </tr>
                        </thead>
                        <tbody>
                        <?php if (empty($incomingShares)): ?>
                            <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:18px;">
                                <?= $uk ? 'З вами поки що ніхто не поділився групами.' : 'No groups shared with you yet.' ?>
                            </td></tr>
                        <?php else: ?>
                            <?php foreach ($incomingShares as $sh): ?>
                                <tr>
                                    <td style="font-weight:600;"><?= ld_h($sh['owner_username']) ?></td>
                                    <td><span class="pill pill-shared">🤝 <?= ld_h($sh['group_name']) ?></span></td>
                                    <td class="mono"><?= (int)$sh['device_count'] ?></td>
                                    <td><span class="pill pill-online">● <?= (int)$sh['online_count'] ?></span></td>
                                    <td>
                                        <span class="sheet-actions">
                                            <a class="btn btn-secondary btn-xs" href="account.php?tab=contacts&amp;group=<?= urlencode($sh['group_key']) ?>"><?= $uk ? 'Відкрити' : 'Open' ?></a>
                                            <form method="post" style="display:inline;" onsubmit="return confirm('<?= $uk ? 'Відписатися від цієї групи?' : 'Leave this shared group?' ?>');">
                                                <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                <input type="hidden" name="act" value="share_leave">
                                                <input type="hidden" name="share_id" value="<?= (int)$sh['share_id'] ?>">
                                                <button type="submit" class="btn btn-danger btn-xs"><?= $uk ? 'Відписатися' : 'Leave' ?></button>
                                            </form>
                                        </span>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

        <?php elseif ($tab === 'lanrelay'): ?>
            <div class="card">
                <div class="toolbar">
                    <div>
                        <h2 style="margin:0 0 4px;">🌐 <?= $uk ? 'Віртуальні мережі LanRelay' : 'LanRelay Virtual Networks' ?></h2>
                        <div style="color:var(--text-sec);font-size:13px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                            <span><?= $uk ? 'Приватна підмережа 100.64.0.0/10 • За замовчуванням усі пристрої ізольовані' : 'Private 100.64.0.0/10 mesh • Devices are isolated by default' ?></span>
                            <span class="pill pill-online">🛡 <?= $uk ? 'Прямий обхід' : 'Direct bypass' ?>: *.hostnet.space</span>
                        </div>
                    </div>
                    <a class="btn btn-secondary btn-sm" href="account.php?tab=lanrelay">↻ <?= $uk ? 'Оновити' : 'Refresh' ?></a>
                </div>

                <?php if ($lanRelayError !== ''): ?>
                    <div class="alert alert-err"><?= ld_h($lanRelayError) ?></div>
                <?php endif; ?>

                <form method="post" class="inline-panel" style="padding:12px 14px;display:flex;align-items:flex-end;gap:10px;flex-wrap:wrap;">
                    <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                    <input type="hidden" name="act" value="lr_create_group">
                    <div class="form-group" style="margin:0;flex:1;min-width:190px;">
                        <label><?= $uk ? 'Назва нової мережі' : 'New network name' ?></label>
                        <input type="text" name="name" placeholder="<?= $uk ? 'Напр. Офіс Київ' : 'e.g. Kyiv Office' ?>" required>
                    </div>
                    <div class="form-group" style="margin:0;min-width:170px;">
                        <label><?= $uk ? 'Режим доступу' : 'Access mode' ?></label>
                        <select name="mode">
                            <option value="mesh"><?= $uk ? 'Mesh (усі бачать усіх)' : 'Mesh (peer-to-peer)' ?></option>
                            <option value="admin_only"><?= $uk ? 'Тільки через адмінів' : 'Admin-only hub' ?></option>
                        </select>
                    </div>
                    <div class="form-group" style="margin:0;width:118px;">
                        <label><?= $uk ? 'Дистанція (1–255)' : 'Distance (1–255)' ?></label>
                        <input type="number" name="distance" value="10" min="1" max="255" title="<?= $uk ? 'Менше значення = вищий пріоритет при перетині маршрутів' : 'Lower value = higher priority on overlapping routes' ?>">
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm" style="height:38px;">+ <?= $uk ? 'Створити мережу' : 'Create network' ?></button>
                </form>
            </div>

            <?php if (is_array($vpnInfo)): ?>
                <div class="card" style="padding:14px 18px;">
                    <div class="toolbar" style="margin-bottom:0;">
                        <div style="font-size:13px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
                            <strong>🔑 <?= $uk ? 'VPN-шлюз (WireGuard, L2TP/IPsec, PPTP):' : 'VPN Gateway (WireGuard, L2TP/IPsec, PPTP):' ?></strong>
                            <span><?= $uk ? 'Сервер:' : 'Server:' ?> <code class="mono" style="font-weight:700;"><?= ld_h((string)($vpnInfo['server_host'] ?? 'relay.hostnet.space')) ?></code></span>
                            <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h((string)($vpnInfo['server_host'] ?? 'relay.hostnet.space')) ?>" onclick="ldCopyBtn(this)"><?= $uk ? 'Копія' : 'Copy' ?></button>
                            <?php
                                $wgEnabledInfo = !empty($vpnInfo['wg_enabled']) && !empty($vpnInfo['wg_public_key']);
                                $wgPortInfo = (int)($vpnInfo['wg_port'] ?? 51820);
                                $wgPubInfo = (string)($vpnInfo['wg_public_key'] ?? '');
                            ?>
                            <?php if ($wgEnabledInfo): ?>
                                <span>· <strong>WireGuard:</strong> <code class="mono"><?= ld_h((string)($vpnInfo['server_host'] ?? 'relay.hostnet.space')) ?>:<?= $wgPortInfo ?></code></span>
                                <span>PubKey:</span>
                                <code class="mono" id="vpnWgMask" data-val="<?= ld_h($wgPubInfo) ?>" data-shown="0"><?= ld_h(substr($wgPubInfo, 0, 10) . '…') ?></code>
                                <button type="button" class="btn btn-secondary btn-xs" onclick="ldToggleSecret('vpnWgMask', this)"><?= $uk ? 'Показати' : 'Show' ?></button>
                                <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($wgPubInfo) ?>" onclick="ldCopyBtn(this)"><?= $uk ? 'Копія' : 'Copy' ?></button>
                            <?php endif; ?>
                            <?php $pskVal = (string)($vpnInfo['l2tp_psk'] ?? ''); ?>
                            <?php if ($pskVal !== ''): ?>
                                <span>· IPsec PSK:</span>
                                <code class="mono" id="vpnPskMask" data-val="<?= ld_h($pskVal) ?>" data-shown="0">••••••••••••</code>
                                <button type="button" class="btn btn-secondary btn-xs" onclick="ldToggleSecret('vpnPskMask', this)"><?= $uk ? 'Показати' : 'Show' ?></button>
                                <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($pskVal) ?>" onclick="ldCopyBtn(this)"><?= $uk ? 'Копія' : 'Copy' ?></button>
                            <?php endif; ?>
                        </div>
                        <?php if (!empty($vpnInfo['vpn_bridge_active'])): ?>
                            <span class="pill pill-online">● <?= $uk ? 'Міст активний' : 'Bridge Active' ?></span>
                        <?php else: ?>
                            <span class="pill pill-offline">○ <?= $uk ? 'Міст неактивний' : 'Bridge Offline' ?></span>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endif; ?>

            <?php if (empty($lanRelayGroups)): ?>
                <div class="card" style="text-align:center;color:var(--text-muted);padding:26px;">
                    <?= $uk
                        ? 'У вас ще немає мереж LanRelay. Створіть першу мережу вище, щоб отримати код запрошення LD-XXXX-XXXX.'
                        : 'No LanRelay networks yet. Create your first network above to get an LD-XXXX-XXXX invite code.' ?>
                </div>
            <?php else: ?>
                <?php foreach ($lanRelayGroups as $lg): ?>
                    <?php
                        $lgId = (string)($lg['id'] ?? '');
                        $lgName = (string)($lg['name'] ?? '');
                        $lgMode = (string)($lg['mode'] ?? 'mesh');
                        $lgDist = (int)($lg['distance'] ?? 10);
                        if ($lgDist <= 0) $lgDist = 10;
                        $lgCode = (string)($lg['join_code'] ?? '');
                        $lgMembers = isset($lg['members_info']) && is_array($lg['members_info']) ? $lg['members_info'] : [];
                        $lgRoutes = isset($lg['routes']) && is_array($lg['routes']) ? $lg['routes'] : [];
                        $lgVpnClients = $vpnClientsByGroup[$lgId] ?? [];
                        $lgVpnUplinks = $vpnUplinksByGroup[$lgId] ?? [];
                        $memberLabelMap = [];
                        foreach ($lgMembers as $mv) {
                            $mid = (string)($mv['device_id'] ?? '');
                            $mhost = trim((string)($mv['hostname'] ?? ''));
                            $mvip = trim((string)($mv['virtual_ip'] ?? ''));
                            $memberLabelMap[$mid] = ($mhost !== '' ? $mhost : ld_format_id($mid)) . ($mvip !== '' ? " ({$mvip})" : '');
                        }
                    ?>
                    <div class="card">
                        <div class="toolbar" style="align-items:flex-start;">
                            <div style="display:flex;flex-direction:column;gap:8px;flex:1;min-width:250px;">
                                <form method="post" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                                    <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                    <input type="hidden" name="act" value="lr_update_group">
                                    <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                    <input type="text" name="name" value="<?= ld_h($lgName) ?>" style="font-weight:700;padding:5px 10px;width:210px;" required>
                                    <select name="mode" style="width:auto;padding:5px 10px;font-size:12.5px;">
                                        <option value="mesh" <?= $lgMode === 'mesh' ? 'selected' : '' ?>>Mesh</option>
                                        <option value="admin_only" <?= $lgMode === 'admin_only' ? 'selected' : '' ?>><?= $uk ? 'Тільки адміни' : 'Admin-only' ?></option>
                                    </select>
                                    <span style="font-size:12px;color:var(--text-sec);"><?= $uk ? 'Дистанція:' : 'Dist:' ?></span>
                                    <input type="number" name="distance" value="<?= $lgDist ?>" min="1" max="255" style="width:72px;padding:5px 7px;font-size:12.5px;" class="mono">
                                    <button type="submit" class="btn btn-secondary btn-xs"><?= $uk ? 'Зберегти' : 'Save' ?></button>
                                    <span class="ver-tag mono">D:<?= $lgDist ?></span>
                                </form>
                                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12.5px;">
                                    <span style="color:var(--text-sec);"><?= $uk ? 'Код запрошення:' : 'Invite code:' ?></span>
                                    <code class="mono" style="background:var(--accent-soft);color:var(--accent);padding:3px 9px;border-radius:6px;font-weight:700;letter-spacing:.5px;"><?= ld_h($lgCode) ?></code>
                                    <button type="button" class="btn btn-secondary btn-xs" onclick="navigator.clipboard&&navigator.clipboard.writeText('<?= ld_h($lgCode) ?>')"><?= $uk ? 'Копія' : 'Copy' ?></button>
                                    <form method="post" style="display:inline;">
                                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                        <input type="hidden" name="act" value="lr_regen_code">
                                        <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                        <button type="submit" class="btn btn-secondary btn-xs">↻ <?= $uk ? 'Новий код' : 'Regenerate' ?></button>
                                    </form>
                                </div>
                            </div>
                            <form method="post" onsubmit="return confirm('<?= $uk ? 'Видалити мережу LanRelay?' : 'Delete this LanRelay network?' ?>');">
                                <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                <input type="hidden" name="act" value="lr_delete_group">
                                <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                <button type="submit" class="btn btn-danger btn-xs"><?= $uk ? 'Видалити' : 'Delete' ?></button>
                            </form>
                        </div>

                        <h3 style="margin:12px 0 8px;font-size:13.5px;"><?= $uk ? 'Учасники мережі' : 'Members' ?> (<?= count($lgMembers) ?>)</h3>
                        <div class="sheet-wrap" style="margin-bottom:14px;">
                            <table class="sheet-table">
                                <thead>
                                <tr>
                                    <th><?= $uk ? 'Статус' : 'Status' ?></th>
                                    <th><?= $uk ? 'Пристрій' : 'Device' ?></th>
                                    <th>ID</th>
                                    <th>IP (LanRelay)</th>
                                    <th><?= $uk ? 'Роль' : 'Role' ?></th>
                                    <th><?= $uk ? 'Дії' : 'Actions' ?></th>
                                </tr>
                                </thead>
                                <tbody>
                                <?php if (empty($lgMembers)): ?>
                                    <tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:14px;">
                                        <?= $uk ? 'Введіть код запрошення у програмі LanDesk (кнопка 🌐), щоб додати ПК.' : 'Enter the invite code in LanDesk (🌐 button) to join a PC.' ?>
                                    </td></tr>
                                <?php else: ?>
                                    <?php foreach ($lgMembers as $mv): ?>
                                        <?php
                                            $mId = (string)($mv['device_id'] ?? '');
                                            $mOnline = !empty($mv['online']);
                                            $mRole = (string)($mv['role'] ?? 'member');
                                            $mGw = !empty($mv['is_gateway']);
                                        ?>
                                        <tr>
                                            <td>
                                                <?php if ($mOnline): ?>
                                                    <span class="pill pill-online">● <?= $uk ? 'Онлайн' : 'Online' ?></span>
                                                <?php else: ?>
                                                    <span class="pill pill-offline">○ <?= $uk ? 'Офлайн' : 'Offline' ?></span>
                                                <?php endif; ?>
                                            </td>
                                            <td style="font-weight:600;">
                                                <?= ld_h((string)($mv['hostname'] ?: $mId)) ?>
                                                <?php if ($mGw): ?><span class="pill pill-shared" style="margin-left:4px;">GW</span><?php endif; ?>
                                            </td>
                                            <td class="mono"><?= ld_h(ld_format_id($mId)) ?></td>
                                            <td class="mono" style="font-weight:700;color:var(--accent);"><?= ld_h((string)($mv['virtual_ip'] ?? '')) ?></td>
                                            <td>
                                                <form method="post" style="display:inline;">
                                                    <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                    <input type="hidden" name="act" value="lr_member_role">
                                                    <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                                    <input type="hidden" name="device_id" value="<?= ld_h($mId) ?>">
                                                    <input type="hidden" name="role" value="<?= $mRole === 'admin' ? 'member' : 'admin' ?>">
                                                    <button type="submit" class="btn btn-secondary btn-xs"><?= $mRole === 'admin' ? '★ Admin' : 'Member' ?></button>
                                                </form>
                                            </td>
                                            <td>
                                                <form method="post" style="display:inline;" onsubmit="return confirm('<?= $uk ? 'Видалити пристрій з мережі?' : 'Remove device from network?' ?>');">
                                                    <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                    <input type="hidden" name="act" value="lr_kick_member">
                                                    <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                                    <input type="hidden" name="device_id" value="<?= ld_h($mId) ?>">
                                                    <button type="submit" class="btn btn-danger btn-xs"><?= $uk ? 'Прибрати' : 'Kick' ?></button>
                                                </form>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                                </tbody>
                            </table>
                        </div>

                        <h3 style="margin:8px 0 8px;font-size:13.5px;">🧭 <?= $uk ? 'Маршрутизація VRF (домени, підмережі, Exit Node)' : 'VRF Routing (FQDN, subnets, Exit Node)' ?></h3>
                        <div class="sheet-wrap" style="margin-bottom:10px;">
                            <table class="sheet-table">
                                <thead>
                                <tr>
                                    <th><?= $uk ? 'Тип' : 'Type' ?></th>
                                    <th><?= $uk ? 'Ціль' : 'Target' ?></th>
                                    <th><?= $uk ? 'Основний шлюз' : 'Primary Gateway' ?></th>
                                    <th><?= $uk ? 'Резерв (Failover)' : 'Backup (Failover)' ?></th>
                                    <th><?= $uk ? 'Дія' : 'Action' ?></th>
                                </tr>
                                </thead>
                                <tbody>
                                <?php if (empty($lgRoutes)): ?>
                                    <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:12px;">
                                        <?= $uk ? 'Особливі маршрути не задані — діє прямий зв\'язок у мережі.' : 'No custom routes configured.' ?>
                                    </td></tr>
                                <?php else: ?>
                                    <?php foreach ($lgRoutes as $rt): ?>
                                        <?php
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
                                                <form method="post" style="display:inline;">
                                                    <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                    <input type="hidden" name="act" value="lr_save_routes">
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
                                <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                <input type="hidden" name="act" value="lr_save_routes">
                                <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                                <input type="hidden" name="route_op" value="add">
                                <input type="hidden" name="routes_json" value="<?= ld_h((string)json_encode($lgRoutes)) ?>">
                                <div class="form-group" style="margin:0;min-width:130px;">
                                    <label><?= $uk ? 'Тип' : 'Type' ?></label>
                                    <select name="new_kind" style="padding:5px 8px;font-size:12.5px;">
                                        <option value="domain">FQDN (domain)</option>
                                        <option value="subnet">Subnet (CIDR)</option>
                                        <option value="exit">Exit Node (0.0.0.0/0)</option>
                                    </select>
                                </div>
                                <div class="form-group" style="margin:0;flex:1;min-width:170px;">
                                    <label><?= $uk ? 'Домен / підмережа' : 'Domain / CIDR' ?></label>
                                    <input type="text" name="new_target" class="mono" placeholder="erp.company.ua / 192.168.10.0/24" style="padding:5px 8px;font-size:12.5px;">
                                </div>
                                <div class="form-group" style="margin:0;min-width:165px;">
                                    <label><?= $uk ? 'Основний шлюз' : 'Primary GW' ?></label>
                                    <select name="new_primary" style="padding:5px 8px;font-size:12.5px;" required>
                                        <?php foreach ($lgMembers as $mv): ?>
                                            <?php $mid = (string)($mv['device_id'] ?? ''); ?>
                                            <option value="<?= ld_h($mid) ?>"><?= ld_h($memberLabelMap[$mid] ?? $mid) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>
                                <div class="form-group" style="margin:0;min-width:165px;">
                                    <label><?= $uk ? 'Резерв' : 'Backup' ?></label>
                                    <select name="new_backup" style="padding:5px 8px;font-size:12.5px;">
                                        <option value="">—</option>
                                        <?php foreach ($lgMembers as $mv): ?>
                                            <?php $mid = (string)($mv['device_id'] ?? ''); ?>
                                            <option value="<?= ld_h($mid) ?>"><?= ld_h($memberLabelMap[$mid] ?? $mid) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>
                                <button type="submit" class="btn btn-primary btn-sm" style="height:34px;">+ <?= $uk ? 'Додати маршрут' : 'Add route' ?></button>
                            </form>
                        <?php endif; ?>

                        <h3 style="margin:16px 0 8px;font-size:13.5px;">🔑 <?= $uk ? 'Підключення VPN-клієнтів (WireGuard, L2TP/IPsec, PPTP)' : 'VPN Clients (WireGuard, L2TP/IPsec, PPTP)' ?> (<?= count($lgVpnClients) ?>)</h3>
                        <p style="margin:0 0 8px;font-size:12px;color:var(--text-sec);">
                            <?= $uk
                                ? 'Дозволяє підключати MikroTik, Windows, Android, iOS або Linux до цієї мережі без встановлення агента LanRelay. Підмережа: 100.64.0.0/10 (рекомендовано WireGuard).'
                                : 'Connect MikroTik, Windows, Android, iOS, or Linux devices to this network without installing the LanRelay agent. Subnet: 100.64.0.0/10 (WireGuard recommended).' ?>
                        </p>
                        <div class="sheet-wrap" style="margin-bottom:8px;">
                            <table class="sheet-table">
                                <thead>
                                <tr>
                                    <th><?= $uk ? 'Статус' : 'Status' ?></th>
                                    <th><?= $uk ? 'Назва' : 'Name' ?></th>
                                    <th><?= $uk ? 'Протокол' : 'Protocol' ?></th>
                                    <th>Virtual IP</th>
                                    <th><?= $uk ? 'Логін / Ключ' : 'User / Key' ?></th>
                                    <th><?= $uk ? 'Пароль / Конфіг' : 'Password / Config' ?></th>
                                    <th><?= $uk ? 'Дії' : 'Actions' ?></th>
                                </tr>
                                </thead>
                                <tbody>
                                <?php if (empty($lgVpnClients)): ?>
                                    <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:12px;">
                                        <?= $uk ? 'VPN-клієнтів ще немає.' : 'No VPN clients yet.' ?>
                                    </td></tr>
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
                                        $vcPwId = 'vpw_' . preg_replace('/[^A-Za-z0-9_]/', '', $vcId);
                                        $wgHost = (string)($vpnInfo['server_host'] ?? 'relay.hostnet.space');
                                        $wgPort = (int)($vpnInfo['wg_port'] ?? 51820);
                                        $wgSrvPub = (string)($vpnInfo['wg_public_key'] ?? '');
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
                                                    <span class="pill pill-blocked">⛔ <?= $uk ? 'Вимк.' : 'Disabled' ?></span>
                                                <?php elseif ($vcOn): ?>
                                                    <span class="pill pill-online">● <?= $uk ? 'Онлайн' : 'Online' ?></span>
                                                <?php else: ?>
                                                    <span class="pill pill-offline">○ <?= $uk ? 'Офлайн' : 'Offline' ?></span>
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
                                                    <button type="button" class="btn btn-secondary btn-xs" data-copy="<?= ld_h($mtCmd) ?>" onclick="ldCopyBtn(this)" title="<?= ld_h($uk ? 'Скопіювати команди RouterOS v7' : 'Copy RouterOS v7 commands') ?>">MikroTik</button>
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
                                                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                        <input type="hidden" name="act" value="lr_vpn_toggle">
                                                        <input type="hidden" name="vpn_id" value="<?= ld_h($vcId) ?>">
                                                        <input type="hidden" name="enabled" value="<?= $vcEn ? '0' : '1' ?>">
                                                        <button type="submit" class="btn btn-xs <?= $vcEn ? 'btn-secondary' : 'btn-success' ?>"><?= $vcEn ? ($uk ? 'Вимк.' : 'Disable') : ($uk ? 'Увімк.' : 'Enable') ?></button>
                                                    </form>
                                                    <form method="post" style="display:inline;margin:0;" onsubmit="return confirm('<?= $uk ? 'Видалити VPN-клієнт?' : 'Delete VPN client?' ?>');">
                                                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                        <input type="hidden" name="act" value="lr_vpn_delete">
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
                            <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                            <input type="hidden" name="act" value="lr_vpn_add">
                            <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                            <div class="form-group" style="margin:0;min-width:140px;flex:1;">
                                <label><?= $uk ? 'Назва клієнта' : 'Client name' ?></label>
                                <input type="text" name="vpn_name" placeholder="<?= $uk ? 'Напр. MikroTik / Телефон' : 'e.g. MikroTik / Phone' ?>" required style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <div class="form-group" style="margin:0;min-width:165px;">
                                <label><?= $uk ? 'Протокол' : 'Protocol' ?></label>
                                <select name="vpn_protocol" onchange="ldVpnProtoChanged(this)" style="padding:5px 8px;font-size:12.5px;">
                                    <option value="wireguard">WireGuard (MikroTik / PC / Phone)</option>
                                    <option value="both">L2TP/IPsec + PPTP</option>
                                    <option value="l2tp">L2TP/IPsec</option>
                                    <option value="pptp">PPTP</option>
                                </select>
                            </div>
                            <div class="form-group ld-chap-field" style="margin:0;min-width:135px;display:none;">
                                <label><?= $uk ? 'Логін (3–32)' : 'Username (3–32)' ?></label>
                                <input type="text" name="vpn_username" class="mono" placeholder="vpn_user1" minlength="3" maxlength="32" style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <div class="form-group ld-chap-field" style="margin:0;min-width:145px;display:none;">
                                <label><?= $uk ? 'Пароль (або авто)' : 'Password (or auto)' ?></label>
                                <input type="text" name="vpn_password" class="mono" placeholder="<?= $uk ? 'автогенерація' : 'auto-generate' ?>" style="padding:5px 8px;font-size:12.5px;">
                            </div>
                            <div class="ld-wg-hint" style="font-size:11.5px;color:var(--text-sec);padding-bottom:6px;">
                                <?= $uk ? 'Ключі WireGuard створяться автоматично.' : 'WireGuard keys will be generated automatically.' ?>
                            </div>
                            <button type="submit" class="btn btn-primary btn-sm" style="height:34px;">+ <?= $uk ? 'Додати VPN' : 'Add VPN' ?></button>
                        </form>

                        <h3 style="margin:18px 0 8px;font-size:13.5px;">🌐 <?= $uk ? 'Підключення сервера до зовнішнього VPN (Uplink)' : 'Server Outbound VPN Uplinks' ?> (<?= count($lgVpnUplinks) ?>)</h3>
                        <p style="margin:0 0 8px;font-size:12px;color:var(--text-sec);">
                            <?= $uk
                                ? 'Сервер підключається як клієнт до вашого зовнішнього WireGuard / PPTP / L2TP+IPsec сервера і додає його у цю групу як шлюз (UPLINK:назва). Весь трафік ізольований всередині VRF групи.'
                                : 'Connects the server as a client to your external WireGuard / PPTP / L2TP+IPsec server and exposes it as a gateway (UPLINK:name) inside this group. All traffic stays strictly isolated inside this group VRF.' ?>
                        </p>
                        <div class="sheet-wrap" style="margin-bottom:8px;">
                            <table class="sheet-table">
                                <thead>
                                <tr>
                                    <th><?= $uk ? 'Статус' : 'Status' ?></th>
                                    <th><?= $uk ? 'Назва' : 'Name' ?></th>
                                    <th><?= $uk ? 'Протокол' : 'Protocol' ?></th>
                                    <th>Virtual IP</th>
                                    <th><?= $uk ? 'Сервер / Endpoint' : 'Server / Endpoint' ?></th>
                                    <th><?= $uk ? 'IP тунелю' : 'Tunnel IP' ?></th>
                                    <th><?= $uk ? 'Дії' : 'Actions' ?></th>
                                </tr>
                                </thead>
                                <tbody>
                                <?php if (empty($lgVpnUplinks)): ?>
                                    <tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:12px;">
                                        <?= $uk ? 'Зовнішніх VPN-підключень ще немає.' : 'No outbound VPN uplinks yet.' ?>
                                    </td></tr>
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
                                                    <span class="pill pill-blocked">⛔ <?= $uk ? 'Вимк.' : 'Disabled' ?></span>
                                                <?php elseif ($ulOn): ?>
                                                    <span class="pill pill-online">● <?= $uk ? 'Онлайн' : 'Online' ?></span>
                                                <?php else: ?>
                                                    <span class="pill pill-offline" title="<?= ld_h($ulErr) ?>">○ <?= $uk ? 'Офлайн' : 'Offline' ?></span>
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
                                                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                        <input type="hidden" name="act" value="lr_uplink_toggle">
                                                        <input type="hidden" name="uplink_id" value="<?= ld_h($ulId) ?>">
                                                        <input type="hidden" name="enabled" value="<?= $ulEn ? '0' : '1' ?>">
                                                        <button type="submit" class="btn btn-xs <?= $ulEn ? 'btn-secondary' : 'btn-success' ?>"><?= $ulEn ? ($uk ? 'Вимк.' : 'Disable') : ($uk ? 'Увімк.' : 'Enable') ?></button>
                                                    </form>
                                                    <form method="post" style="display:inline;margin:0;" onsubmit="return confirm('<?= $uk ? 'Видалити зовнішній VPN-аплинк?' : 'Delete outbound VPN uplink?' ?>');">
                                                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                                                        <input type="hidden" name="act" value="lr_uplink_delete">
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
                            <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                            <input type="hidden" name="act" value="lr_uplink_add">
                            <input type="hidden" name="group_id" value="<?= ld_h($lgId) ?>">
                            <div style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
                                <div class="form-group" style="margin:0;min-width:150px;flex:1;">
                                    <label><?= $uk ? 'Назва шлюзу' : 'Gateway name' ?></label>
                                    <input type="text" name="uplink_name" placeholder="<?= $uk ? 'Напр. Офіс-WG / Київ-L2TP' : 'e.g. Office-WG / Branch-L2TP' ?>" required style="padding:5px 8px;font-size:12.5px;">
                                </div>
                                <div class="form-group" style="margin:0;min-width:170px;">
                                    <label><?= $uk ? 'Протокол' : 'Protocol' ?></label>
                                    <select name="uplink_protocol" onchange="ldUplinkProtoChanged(this)" style="padding:5px 8px;font-size:12.5px;">
                                        <option value="wireguard">WireGuard (.conf)</option>
                                        <option value="l2tp">L2TP / L2TP+IPsec</option>
                                        <option value="pptp">PPTP</option>
                                    </select>
                                </div>
                            </div>
                            <div class="ld-upl-wg" style="display:flex;flex-direction:column;gap:6px;">
                                <div class="form-group" style="margin:0;">
                                    <label><?= $uk ? 'Вставте вміст WireGuard .conf (або заповніть поля нижче)' : 'Paste WireGuard .conf (or fill fields below)' ?></label>
                                    <textarea name="wg_config" rows="4" class="mono" placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = 10.66.66.2/32&#10;&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = vpn.example.com:51820" style="padding:6px 8px;font-size:11.5px;width:100%;"></textarea>
                                </div>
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
                                    <label><?= $uk ? 'Сервер (IP або домен)' : 'Server (IP or domain)' ?></label>
                                    <input type="text" name="server_host" class="mono" placeholder="vpn.example.com" style="padding:5px 8px;font-size:12.5px;">
                                </div>
                                <div class="form-group ld-upl-psk" style="margin:0;min-width:140px;">
                                    <label>IPsec PSK (opt.)</label>
                                    <input type="text" name="ipsec_psk" class="mono" placeholder="<?= $uk ? 'порожньо = без IPsec' : 'empty = no IPsec' ?>" style="padding:5px 8px;font-size:12.5px;">
                                </div>
                                <div class="form-group" style="margin:0;min-width:125px;">
                                    <label><?= $uk ? 'Логін' : 'Username' ?></label>
                                    <input type="text" name="uplink_username" class="mono" style="padding:5px 8px;font-size:12.5px;">
                                </div>
                                <div class="form-group" style="margin:0;min-width:125px;">
                                    <label><?= $uk ? 'Пароль' : 'Password' ?></label>
                                    <input type="password" name="uplink_password" class="mono" style="padding:5px 8px;font-size:12.5px;">
                                </div>
                                <label class="ld-upl-mppe" style="display:none;align-items:center;gap:5px;font-size:12px;padding-bottom:6px;">
                                    <input type="checkbox" name="require_mppe" value="1" checked> MPPE-128
                                </label>
                            </div>
                            <div style="display:flex;justify-content:flex-end;">
                                <button type="submit" class="btn btn-primary btn-sm" style="height:34px;">+ <?= $uk ? 'Підключити VPN' : 'Connect VPN' ?></button>
                            </div>
                        </form>
                    </div>
                <?php endforeach; ?>
                <script>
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
                function ldCopyBtn(btn) {
                    var val = btn.getAttribute('data-copy') || '';
                    if (navigator.clipboard && val) navigator.clipboard.writeText(val);
                    var old = btn.textContent;
                    btn.textContent = '✓';
                    setTimeout(function(){ btn.textContent = old; }, 1000);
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
                    setTimeout(function(){ URL.revokeObjectURL(url); }, 1000);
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
                function ldToggleSecret(id, btn) {
                    var el = document.getElementById(id);
                    if (!el) return;
                    var shown = el.getAttribute('data-shown') === '1';
                    el.textContent = shown ? '••••••••' : (el.getAttribute('data-val') || '');
                    el.setAttribute('data-shown', shown ? '0' : '1');
                }
                </script>
            <?php endif; ?>

        <?php else: ?>
            <div class="form-row-2" style="align-items:start;">
                <div class="card">
                    <h2 style="margin:0 0 6px;"><?= $uk ? 'Зміна пароля' : 'Change Password' ?></h2>
                    <p style="margin:0 0 14px;font-size:13px;color:var(--text-sec);">
                        <?= $uk ? 'Акаунт' : 'Account' ?>: <strong><?= ld_h((string)$curUser['username']) ?></strong>
                    </p>
                    <form method="post">
                        <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                        <input type="hidden" name="act" value="change_password">
                        <div class="form-group">
                            <label><?= $uk ? 'Поточний пароль' : 'Current password' ?></label>
                            <input type="password" name="current_password" required>
                        </div>
                        <div class="form-group">
                            <label><?= $uk ? 'Новий пароль (мін. 6 символів)' : 'New password (min 6 chars)' ?></label>
                            <input type="password" name="new_password" required minlength="6">
                        </div>
                        <div class="form-group">
                            <label><?= $uk ? 'Повторіть новий пароль' : 'Confirm new password' ?></label>
                            <input type="password" name="new_password2" required minlength="6">
                        </div>
                        <button type="submit" class="btn btn-primary" style="width:100%;"><?= $uk ? 'Оновити пароль' : 'Update password' ?></button>
                    </form>
                </div>

                <div class="card">
                    <h2 style="margin:0 0 6px;"><?= $uk ? 'Зміна Email' : 'Change Email' ?></h2>
                    <p style="margin:0 0 14px;font-size:13px;color:var(--text-sec);">
                        <?= $uk ? 'Поточний Email' : 'Current Email' ?>: <strong><?= ld_h((string)$curUser['email']) ?></strong>
                    </p>

                    <?php $pendingEmail = trim((string)($curUser['pending_email'] ?? '')); ?>
                    <?php if ($pendingEmail !== ''): ?>
                        <div class="alert alert-info">
                            <?= $uk
                                ? 'Очікується підтвердження нового Email: <strong>' . ld_h($pendingEmail) . '</strong>. Введіть 6-значний код із листа.'
                                : 'Pending Email confirmation: <strong>' . ld_h($pendingEmail) . '</strong>. Enter the 6-digit code from email.' ?>
                        </div>
                        <form method="post" style="margin-bottom:12px;">
                            <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                            <input type="hidden" name="act" value="confirm_email_change">
                            <div class="form-group">
                                <label><?= $uk ? '6-значний код підтвердження' : '6-digit confirmation code' ?></label>
                                <input type="text" name="code" class="mono" maxlength="6" required>
                            </div>
                            <button type="submit" class="btn btn-primary" style="width:100%;"><?= $uk ? 'Підтвердити новий Email' : 'Confirm new Email' ?></button>
                        </form>
                        <form method="post">
                            <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                            <input type="hidden" name="act" value="cancel_email_change">
                            <button type="submit" class="btn btn-secondary btn-sm" style="width:100%;"><?= $uk ? 'Скасувати зміну' : 'Cancel change' ?></button>
                        </form>
                    <?php else: ?>
                        <form method="post">
                            <input type="hidden" name="csrf" value="<?= ld_h($csrfToken) ?>">
                            <input type="hidden" name="act" value="request_email_change">
                            <div class="form-group">
                                <label><?= $uk ? 'Новий Email' : 'New Email' ?></label>
                                <input type="text" name="new_email" placeholder="new@example.com" required>
                            </div>
                            <div class="form-group">
                                <label><?= $uk ? 'Поточний пароль (для підтвердження)' : 'Current password (to confirm)' ?></label>
                                <input type="password" name="current_password" required>
                            </div>
                            <button type="submit" class="btn btn-primary" style="width:100%;"><?= $uk ? 'Надіслати код на новий Email' : 'Send confirmation code' ?></button>
                        </form>
                    <?php endif; ?>
                </div>
            </div>
        <?php endif; ?>

    <?php else: ?>
        <div class="admin-tabs" style="justify-content:center;">
            <a class="admin-tab <?= $mode === 'login' ? 'active' : '' ?>" href="account.php?mode=login"><?= $uk ? 'Вхід' : 'Sign in' ?></a>
            <a class="admin-tab <?= $mode === 'register' ? 'active' : '' ?>" href="account.php?mode=register"><?= $uk ? 'Реєстрація' : 'Register' ?></a>
            <a class="admin-tab <?= $mode === 'verify' ? 'active' : '' ?>" href="account.php?mode=verify"><?= $uk ? 'Код Email' : 'Verify' ?></a>
        </div>

        <div class="card">
            <?php if ($mode === 'register'): ?>
                <h2 style="margin:0 0 6px;"><?= $uk ? 'Реєстрація акаунту' : 'Create account' ?></h2>
                <p style="margin:0 0 14px;font-size:13px;color:var(--text-sec);">
                    <?= $uk ? 'Потрібна для збереження вашої книги контактів на сервері (як у Supremo).' : 'Stores your address book securely on the server.' ?>
                </p>
                <form method="post">
                    <input type="hidden" name="act" value="register">
                    <input type="hidden" name="captcha_token" value="<?= ld_h($captcha['token']) ?>">
                    <div class="form-group">
                        <label><?= $uk ? 'Логін' : 'Username' ?></label>
                        <input type="text" name="username" required minlength="3" maxlength="32">
                    </div>
                    <div class="form-group">
                        <label>Email</label>
                        <input type="text" name="email" required>
                    </div>
                    <div class="form-row-2">
                        <div class="form-group">
                            <label><?= $uk ? 'Пароль' : 'Password' ?></label>
                            <input type="password" name="password" required minlength="6">
                        </div>
                        <div class="form-group">
                            <label><?= $uk ? 'Повторіть пароль' : 'Confirm' ?></label>
                            <input type="password" name="password2" required minlength="6">
                        </div>
                    </div>
                    <div class="form-group">
                        <label><?= $uk ? 'Перевірка (капча)' : 'CAPTCHA check' ?></label>
                        <div class="captcha-row">
                            <span class="captcha-box"><?= ld_h($captcha['question']) ?></span>
                            <input type="number" name="captcha_answer" placeholder="?" required style="max-width:110px;">
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary" style="width:100%;"><?= $uk ? 'Зареєструватися' : 'Register' ?></button>
                </form>
            <?php elseif ($mode === 'verify'): ?>
                <h2 style="margin:0 0 6px;"><?= $uk ? 'Підтвердження Email' : 'Verify Email' ?></h2>
                <p style="margin:0 0 14px;font-size:13px;color:var(--text-sec);">
                    <?= $uk ? 'Введіть ваш логін або Email та 6-значний код із листа.' : 'Enter your username/email and the 6-digit code from the email.' ?>
                </p>
                <form method="post">
                    <input type="hidden" name="act" value="verify">
                    <div class="form-group">
                        <label><?= $uk ? 'Логін або Email' : 'Username or Email' ?></label>
                        <input type="text" name="login" required>
                    </div>
                    <div class="form-group">
                        <label><?= $uk ? '6-значний код' : '6-digit code' ?></label>
                        <input type="text" name="code" class="mono" maxlength="6" required>
                    </div>
                    <button type="submit" class="btn btn-primary" style="width:100%;"><?= $uk ? 'Підтвердити' : 'Verify' ?></button>
                </form>
            <?php else: ?>
                <h2 style="margin:0 0 6px;"><?= $uk ? 'Вхід в акаунт' : 'Sign in' ?></h2>
                <p style="margin:0 0 14px;font-size:13px;color:var(--text-sec);">
                    <?= $uk ? 'Перегляд і керування вашою хмарною книгою контактів.' : 'View and manage your cloud address book.' ?>
                </p>
                <form method="post">
                    <input type="hidden" name="act" value="login">
                    <div class="form-group">
                        <label><?= $uk ? 'Логін або Email' : 'Username or Email' ?></label>
                        <input type="text" name="login" required autofocus>
                    </div>
                    <div class="form-group">
                        <label><?= $uk ? 'Пароль' : 'Password' ?></label>
                        <input type="password" name="password" required>
                    </div>
                    <button type="submit" class="btn btn-primary" style="width:100%;"><?= $uk ? 'Увійти' : 'Sign in' ?></button>
                </form>
            <?php endif; ?>
        </div>
    <?php endif; ?>
</main>
</body>
</html>
