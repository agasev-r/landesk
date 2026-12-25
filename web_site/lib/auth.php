<?php
/**
 * Авторизация, математическая капча, подтверждение Email (PHP mail()) и шифрование облачных контактов.
 */

declare(strict_types=1);

if (!defined('LANDESK_APP')) {
    http_response_code(403);
    exit('Forbidden');
}

function ld_b64url_encode(string $raw): string
{
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}

function ld_b64url_decode(string $b64): string
{
    $pad = strlen($b64) % 4;
    if ($pad > 0) {
        $b64 .= str_repeat('=', 4 - $pad);
    }
    $decoded = base64_decode(strtr($b64, '-_', '+/'), true);
    return $decoded === false ? '' : $decoded;
}

function ld_app_secret_key(array $cfg): string
{
    $raw = (string)($cfg['relay_secret'] ?? 'landesk-default-secret');
    return hash('sha256', 'LanDesk-Cloud-Key-v2|' . $raw, true);
}

// ---------------------------------------------------------------------------
// Математическая капча (HMAC-подписанная, одноразовый nonce, TTL 10 минут)
// ---------------------------------------------------------------------------

function ld_captcha_create(array $cfg): array
{
    $op = random_int(0, 1) === 0 ? '+' : '-';
    if ($op === '+') {
        $a = random_int(2, 18);
        $b = random_int(1, 15);
        $ans = $a + $b;
    } else {
        $a = random_int(6, 20);
        $b = random_int(1, $a - 1);
        $ans = $a - $b;
    }
    $payload = json_encode([
        'n' => bin2hex(random_bytes(8)),
        'e' => time() + 600,
        'a' => $ans,
    ], JSON_UNESCAPED_SLASHES);
    $p64 = ld_b64url_encode((string)$payload);
    $sig = hash_hmac('sha256', $p64, ld_app_secret_key($cfg));
    return [
        'question' => "{$a} {$op} {$b} = ?",
        'token' => $p64 . '.' . $sig,
    ];
}

function ld_captcha_verify(array $cfg, string $token, string $answer): bool
{
    $token = trim($token);
    $answer = trim($answer);
    if ($token === '' || !preg_match('/^-?\d+$/', $answer)) {
        return false;
    }
    $parts = explode('.', $token, 2);
    if (count($parts) !== 2) {
        return false;
    }
    [$p64, $sig] = $parts;
    $expected = hash_hmac('sha256', $p64, ld_app_secret_key($cfg));
    if (!hash_equals($expected, $sig)) {
        return false;
    }
    $data = json_decode(ld_b64url_decode($p64), true);
    if (!is_array($data)) {
        return false;
    }
    $exp = (int)($data['e'] ?? 0);
    $nonce = (string)($data['n'] ?? '');
    if ($nonce === '' || $exp < time()) {
        return false;
    }
    if ((int)$answer !== (int)($data['a'] ?? -99999)) {
        return false;
    }

    // Одноразовая проверка nonce (защита от повторного использования)
    $usedDir = LANDESK_STORAGE . '/captcha_used';
    if (!is_dir($usedDir)) {
        @mkdir($usedDir, 0700, true);
    }
    if (mt_rand(1, 20) === 1) {
        $now = time();
        foreach (@glob($usedDir . '/*.used') ?: [] as $f) {
            if ($now - (int)@filemtime($f) > 900) {
                @unlink($f);
            }
        }
    }
    $safeNonce = preg_replace('/[^a-f0-9]/', '', $nonce) ?? '';
    $marker = $usedDir . '/' . $safeNonce . '.used';
    if (is_file($marker)) {
        return false;
    }
    @file_put_contents($marker, (string)time(), LOCK_EX);
    return true;
}

// ---------------------------------------------------------------------------
// Шифрование паролей в облачной книге контактов (AES-256-GCM)
// ---------------------------------------------------------------------------

function ld_encrypt_contact_pw(string $plain, array $cfg): string
{
    if ($plain === '') {
        return '';
    }
    $key = ld_app_secret_key($cfg);
    if (function_exists('openssl_encrypt')) {
        $iv = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($ct !== false && strlen($tag) === 16) {
            return 'GCM1:' . base64_encode($iv . $tag . $ct);
        }
    }
    return 'B64:' . base64_encode($plain);
}

function ld_decrypt_contact_pw(string $enc, array $cfg): string
{
    if ($enc === '') {
        return '';
    }
    if (strpos($enc, 'GCM1:') === 0 && function_exists('openssl_decrypt')) {
        $raw = base64_decode(substr($enc, 5), true);
        if ($raw === false || strlen($raw) < 28) {
            return '';
        }
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $ct = substr($raw, 28);
        $pt = openssl_decrypt($ct, 'aes-256-gcm', ld_app_secret_key($cfg), OPENSSL_RAW_DATA, $iv, $tag);
        return $pt === false ? '' : $pt;
    }
    if (strpos($enc, 'B64:') === 0) {
        $raw = base64_decode(substr($enc, 4), true);
        return $raw === false ? '' : $raw;
    }
    return '';
}

// ---------------------------------------------------------------------------
// Email підтвердження через автентифікований SMTP (SSL/TLS, STARTTLS) + резерв PHP mail()
// ---------------------------------------------------------------------------

function ld_smtp_config(array $cfg): array
{
    return [
        'host' => trim((string)($cfg['smtp_host'] ?? 'mail.hostnet.space')),
        'port' => max(1, min(65535, (int)($cfg['smtp_port'] ?? 465))),
        'secure' => strtolower(trim((string)($cfg['smtp_secure'] ?? 'ssl'))),
        'user' => trim((string)($cfg['smtp_user'] ?? 'desk@hostnet.space')),
        'pass' => (string)($cfg['smtp_pass'] ?? 'orrz20054Q+1'),
        'from' => trim((string)($cfg['smtp_from'] ?? 'desk@hostnet.space')),
        'from_name' => trim((string)($cfg['smtp_from_name'] ?? 'LanDesk')) ?: 'LanDesk',
    ];
}

function ld_smtp_read_reply($sock): array
{
    $lines = [];
    $code = 0;
    while (!feof($sock)) {
        $line = @fgets($sock, 1024);
        if ($line === false) {
            break;
        }
        $line = rtrim($line, "\r\n");
        $lines[] = $line;
        if (preg_match('/^(\d{3})([\s-])/', $line, $m)) {
            $code = (int)$m[1];
            if ($m[2] === ' ') {
                break;
            }
        } else {
            break;
        }
    }
    return [$code, implode(' | ', $lines)];
}

function ld_smtp_cmd($sock, string $cmd, array $expectCodes, ?string &$error = null): bool
{
    if (@fwrite($sock, $cmd . "\r\n") === false) {
        $error = "SMTP write failed on command.";
        return false;
    }
    [$code, $msg] = ld_smtp_read_reply($sock);
    if (!in_array($code, $expectCodes, true)) {
        $error = "SMTP {$code}: {$msg}";
        return false;
    }
    return true;
}

function ld_smtp_send(array $smtp, string $to, string $subject, string $body, ?string &$error = null): bool
{
    $error = null;
    $host = (string)($smtp['host'] ?? '');
    $port = (int)($smtp['port'] ?? 465);
    $secure = (string)($smtp['secure'] ?? 'ssl');
    $user = (string)($smtp['user'] ?? '');
    $pass = (string)($smtp['pass'] ?? '');
    $from = (string)($smtp['from'] ?? ($user !== '' ? $user : 'no-reply@desk.hostnet.space'));
    $fromName = (string)($smtp['from_name'] ?? 'LanDesk');

    if ($host === '' || $to === '' || !filter_var($to, FILTER_VALIDATE_EMAIL)) {
        $error = 'Invalid SMTP host or recipient email.';
        return false;
    }

    $remote = ($secure === 'ssl' ? 'ssl://' : 'tcp://') . $host . ':' . $port;
    $ctx = stream_context_create([
        'ssl' => [
            'verify_peer' => true,
            'verify_peer_name' => true,
            'allow_self_signed' => false,
        ],
    ]);
    $errno = 0;
    $errstr = '';
    $sock = @stream_socket_client($remote, $errno, $errstr, 12.0, STREAM_CLIENT_CONNECT, $ctx);
    if (!$sock) {
        $error = "SMTP connect failed ({$errno}): {$errstr}";
        return false;
    }
    @stream_set_timeout($sock, 12);

    try {
        [$code, $greeting] = ld_smtp_read_reply($sock);
        if ($code !== 220) {
            $error = "SMTP greeting {$code}: {$greeting}";
            return false;
        }
        $ehloHost = preg_replace('/[^A-Za-z0-9.-]/', '', (string)($_SERVER['HTTP_HOST'] ?? 'desk.hostnet.space')) ?: 'desk.hostnet.space';
        if (!ld_smtp_cmd($sock, "EHLO {$ehloHost}", [250], $error)) {
            return false;
        }

        if ($secure === 'tls') {
            if (!ld_smtp_cmd($sock, 'STARTTLS', [220], $error)) {
                return false;
            }
            $crypto = @stream_socket_enable_crypto($sock, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
            if ($crypto !== true) {
                $error = 'SMTP STARTTLS negotiation failed.';
                return false;
            }
            if (!ld_smtp_cmd($sock, "EHLO {$ehloHost}", [250], $error)) {
                return false;
            }
        }

        if ($user !== '') {
            if (!ld_smtp_cmd($sock, 'AUTH LOGIN', [334], $error)) {
                return false;
            }
            if (!ld_smtp_cmd($sock, base64_encode($user), [334], $error)) {
                return false;
            }
            if (!ld_smtp_cmd($sock, base64_encode($pass), [235], $error)) {
                return false;
            }
        }

        if (!ld_smtp_cmd($sock, "MAIL FROM:<{$from}>", [250], $error)) {
            return false;
        }
        if (!ld_smtp_cmd($sock, "RCPT TO:<{$to}>", [250, 251], $error)) {
            return false;
        }
        if (!ld_smtp_cmd($sock, 'DATA', [354], $error)) {
            return false;
        }

        $encFromName = '=?UTF-8?B?' . base64_encode($fromName) . '?=';
        $encSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';
        $bodyB64 = rtrim(chunk_split(base64_encode($body), 76, "\r\n"));
        $msgId = '<' . bin2hex(random_bytes(12)) . '@' . $ehloHost . '>';
        $headers = [
            'Date: ' . date('r'),
            "Message-ID: {$msgId}",
            "From: {$encFromName} <{$from}>",
            "To: <{$to}>",
            "Reply-To: <{$from}>",
            "Subject: {$encSubject}",
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8',
            'Content-Transfer-Encoding: base64',
            'X-Mailer: LanDesk/2.0',
        ];
        $payload = implode("\r\n", $headers) . "\r\n\r\n" . $bodyB64 . "\r\n.";
        if (!ld_smtp_cmd($sock, $payload, [250], $error)) {
            return false;
        }
        @fwrite($sock, "QUIT\r\n");
        return true;
    } finally {
        @fclose($sock);
    }
}

function ld_send_verification_email(string $email, string $username, string $code, string $verifyToken, array $cfg): bool
{
    $siteTitle = (string)($cfg['site_title'] ?? 'desk.hostnet.space');
    $link = ld_base_url() . '/account.php?verify=' . urlencode($verifyToken);

    $subjectRaw = "LanDesk — Підтвердження Email ({$siteTitle})";
    $body = "Вітаємо, {$username}!\n\n"
        . "Дякуємо за реєстрацію у LanDesk ({$siteTitle}).\n\n"
        . "Ваш код підтвердження: {$code}\n\n"
        . "Або перейдіть за посиланням:\n{$link}\n\n"
        . "Код дійсний 24 години.\n";

    $smtp = ld_smtp_config($cfg);
    if ($smtp['host'] !== '') {
        $smtpErr = null;
        if (ld_smtp_send($smtp, $email, $subjectRaw, $body, $smtpErr)) {
            return true;
        }
    }

    // Резервний варіант через стандартний PHP mail()
    $from = $smtp['from'] !== '' ? $smtp['from'] : 'desk@hostnet.space';
    $subject = '=?UTF-8?B?' . base64_encode($subjectRaw) . '?=';
    $headers = [
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8',
        "From: LanDesk <{$from}>",
        "Reply-To: {$from}",
        'X-Mailer: PHP/' . PHP_VERSION,
    ];
    return @mail($email, $subject, $body, implode("\r\n", $headers));
}

function ld_send_email_change_verification(string $newEmail, string $username, string $code, string $token, array $cfg): bool
{
    $siteTitle = (string)($cfg['site_title'] ?? 'desk.hostnet.space');
    $link = ld_base_url() . '/account.php?confirm_email=' . urlencode($token);

    $subjectRaw = "LanDesk — Підтвердження зміни Email ({$siteTitle})";
    $body = "Вітаємо, {$username}!\n\n"
        . "Отримано запит на зміну Email вашого акаунту LanDesk ({$siteTitle}) на цю адресу.\n\n"
        . "Ваш код підтвердження: {$code}\n\n"
        . "Або перейдіть за посиланням:\n{$link}\n\n"
        . "Якщо це були не ви — просто проігноруйте цей лист.\n"
        . "Код дійсний 24 години.\n";

    $smtp = ld_smtp_config($cfg);
    if ($smtp['host'] !== '') {
        $smtpErr = null;
        if (ld_smtp_send($smtp, $newEmail, $subjectRaw, $body, $smtpErr)) {
            return true;
        }
    }

    $from = $smtp['from'] !== '' ? $smtp['from'] : 'desk@hostnet.space';
    $subject = '=?UTF-8?B?' . base64_encode($subjectRaw) . '?=';
    $headers = [
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8',
        "From: LanDesk <{$from}>",
        "Reply-To: {$from}",
        'X-Mailer: PHP/' . PHP_VERSION,
    ];
    return @mail($newEmail, $subject, $body, implode("\r\n", $headers));
}

// ---------------------------------------------------------------------------
// Сессии пользователей и вход администраторов
// ---------------------------------------------------------------------------

function ld_create_user_session(PDO $pdo, int $userId, int $days = 30): string
{
    $token = bin2hex(random_bytes(32));
    $hash = hash('sha256', $token);
    $now = ld_now();
    $exp = date('Y-m-d H:i:s', time() + max(1, $days) * 86400);
    $stmt = $pdo->prepare('INSERT INTO user_sessions (user_id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)');
    $stmt->execute([$userId, $hash, $now, $exp]);
    $upd = $pdo->prepare('UPDATE users SET last_login = ? WHERE id = ?');
    $upd->execute([$now, $userId]);
    return $token;
}

function ld_auth_user_from_token(PDO $pdo, string $token): ?array
{
    $token = trim($token);
    if ($token === '') {
        return null;
    }
    $hash = hash('sha256', $token);
    $stmt = $pdo->prepare('
        SELECT u.*
        FROM user_sessions s
        INNER JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.expires_at >= ?
        LIMIT 1
    ');
    $stmt->execute([$hash, ld_now()]);
    $user = $stmt->fetch();
    if ($user === false) {
        return null;
    }
    if ((int)$user['is_blocked'] === 1 || (int)$user['is_verified'] !== 1) {
        return null;
    }
    return $user;
}

function ld_revoke_user_sessions(PDO $pdo, int $userId): void
{
    $stmt = $pdo->prepare('DELETE FROM user_sessions WHERE user_id = ?');
    $stmt->execute([$userId]);
}

function ld_revoke_session_token(PDO $pdo, string $token): void
{
    $hash = hash('sha256', trim($token));
    $stmt = $pdo->prepare('DELETE FROM user_sessions WHERE token_hash = ?');
    $stmt->execute([$hash]);
}

function ld_ensure_user_default_group(PDO $pdo, int $userId): void
{
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM user_groups WHERE user_id = ?');
    $stmt->execute([$userId]);
    if ((int)$stmt->fetchColumn() === 0) {
        $ins = $pdo->prepare('INSERT INTO user_groups (user_id, name, created_at) VALUES (?, ?, ?)');
        $ins->execute([$userId, 'Загальні', ld_now()]);
    }
}

function ld_verify_admin_login(PDO $pdo, string $username, string $password): ?array
{
    $stmt = $pdo->prepare('SELECT * FROM admins WHERE LOWER(username) = LOWER(?) LIMIT 1');
    $stmt->execute([trim($username)]);
    $adm = $stmt->fetch();
    if ($adm === false || (int)$adm['is_active'] !== 1) {
        return null;
    }
    if (!password_verify($password, (string)$adm['password_hash'])) {
        return null;
    }
    $upd = $pdo->prepare('UPDATE admins SET last_login = ? WHERE id = ?');
    $upd->execute([ld_now(), (int)$adm['id']]);
    return $adm;
}
