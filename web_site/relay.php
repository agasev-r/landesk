<?php
/**
 * LanDesk PHP Relay Proxy v2.0 для HestiaCP (9-значные ID, БД устройств, блокировка, логи).
 *
 * Трафик между клиентами полностью зашифрован E2E (X25519 + AES-256-GCM).
 * Сервер регистрирует 9-значные ID, хранит метаданные и статус блокировки, и
 * передаёт непрозрачные бинарные фреймы.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';

@ini_set('display_errors', '0');
@set_time_limit(20);
header('Cache-Control: no-store, no-cache, must-revalidate');
header('X-Accel-Buffering: no');

function json_response(int $status, array $data): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function get_header_token(): string
{
    if (!empty($_SERVER['HTTP_X_RELAY_TOKEN'])) {
        return trim((string)$_SERVER['HTTP_X_RELAY_TOKEN']);
    }
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            if (strtolower((string)$k) === 'x-relay-token') {
                return trim((string)$v);
            }
        }
    }
    return '';
}

function ensure_dir(string $path): void
{
    if (!is_dir($path)) {
        @mkdir($path, 0700, true);
    }
}

function atomic_write(string $path, string $data): bool
{
    $dir = dirname($path);
    ensure_dir($dir);
    $tmp = $path . '.tmp.' . getmypid() . '.' . mt_rand(1000, 999999);
    if (@file_put_contents($tmp, $data, LOCK_EX) === false) {
        @unlink($tmp);
        return false;
    }
    if (!@rename($tmp, $path)) {
        @unlink($tmp);
        return false;
    }
    return true;
}

function rrmdir_safe(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    foreach (@scandir($dir) ?: [] as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $full = $dir . '/' . $item;
        if (is_dir($full)) {
            rrmdir_safe($full);
        } else {
            @unlink($full);
        }
    }
    @rmdir($dir);
}

function normalize_room_id(string $raw): string
{
    $clean = trim($raw);
    $compact = preg_replace('/[\s-]+/', '', $clean) ?? '';
    if (preg_match('/^\d{9}$/', $compact)) {
        return $compact;
    }
    return $clean;
}

function validate_room(string $room): bool
{
    return (bool)preg_match('/^\d{9}$/', $room) || (bool)preg_match('/^[A-Za-z0-9._-]{2,48}$/', $room);
}

function validate_sid(string $sid): bool
{
    return (bool)preg_match('/^[a-f0-9]{16,64}$/', $sid);
}

function touch_file(string $path): void
{
    ensure_dir(dirname($path));
    @file_put_contents($path, (string)time(), LOCK_EX);
}

function pop_pending_sessions(string $pendingDir): array
{
    if (!is_dir($pendingDir)) {
        return [];
    }
    $files = @glob($pendingDir . '/*.json') ?: [];
    sort($files, SORT_STRING);
    $sessions = [];
    foreach ($files as $file) {
        $raw = @file_get_contents($file);
        @unlink($file);
        if ($raw === false) {
            continue;
        }
        $decoded = json_decode($raw, true);
        if (is_array($decoded) && !empty($decoded['sid'])) {
            $sessions[] = $decoded;
        }
    }
    return $sessions;
}

function maybe_gc(string $storageDir, int $roomTtl, int $sessionTtl): void
{
    if (mt_rand(1, 30) !== 1) {
        return;
    }
    $now = time();
    $roomsDir = $storageDir . '/rooms';
    if (is_dir($roomsDir)) {
        foreach (@scandir($roomsDir) ?: [] as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $rdir = $roomsDir . '/' . $name;
            $hb = $rdir . '/heartbeat';
            $mtime = is_file($hb) ? (int)@filemtime($hb) : (int)@filemtime($rdir);
            if ($now - $mtime > max(300, $roomTtl * 4)) {
                rrmdir_safe($rdir);
            }
        }
    }
    $sessionsDir = $storageDir . '/sessions';
    if (is_dir($sessionsDir)) {
        foreach (@scandir($sessionsDir) ?: [] as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $sdir = $sessionsDir . '/' . $name;
            $hb = $sdir . '/activity';
            $mtime = is_file($hb) ? (int)@filemtime($hb) : (int)@filemtime($sdir);
            if ($now - $mtime > $sessionTtl) {
                rrmdir_safe($sdir);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Загрузка конфигурации и проверка токена
// ---------------------------------------------------------------------------
if (!ld_is_installed()) {
    json_response(503, [
        'ok' => false,
        'error' => 'Сервер ещё не настроен. Откройте /install.php в браузере.',
    ]);
}

$cfg = ld_config();
if (ld_external_relay_base($cfg) !== '') {
    json_response(410, [
        'ok' => false,
        'error' => 'Версія LanDesk застаріла. Завантажте нову версію з https://desk.hostnet.space',
    ]);
}
$RELAY_SECRET = (string)($cfg['relay_secret'] ?? '');
$STORAGE_DIR = (string)($cfg['relay_storage'] ?? (LANDESK_STORAGE . '/relay_queue'));
$ROOM_TTL_SEC = (int)($cfg['room_ttl_sec'] ?? 45);
$SESSION_TTL_SEC = (int)($cfg['session_ttl_sec'] ?? 120);
$MAX_PUSH_BYTES = 8 * 1024 * 1024;

$providedToken = get_header_token();
if ($RELAY_SECRET === '' || $providedToken === '' || !hash_equals($RELAY_SECRET, $providedToken)) {
    json_response(403, ['ok' => false, 'error' => 'Неверный X-Relay-Token.']);
}

ensure_dir($STORAGE_DIR . '/rooms');
ensure_dir($STORAGE_DIR . '/sessions');
maybe_gc($STORAGE_DIR, $ROOM_TTL_SEC, $SESSION_TTL_SEC);

$action = (string)($_GET['action'] ?? '');

switch ($action) {
    case 'ping':
        json_response(200, [
            'ok' => true,
            'service' => 'HostNet LanDesk Relay',
            'version' => '2.0',
        ]);

    case 'check_online':
        $rawRooms = (string)($_GET['rooms'] ?? '');
        $out = [];
        $pdo = null;
        try {
            $pdo = ld_pdo();
        } catch (Throwable $e) {
            $pdo = null;
        }
        foreach (explode(',', $rawRooms) as $part) {
            $id = normalize_room_id($part);
            if ($id === '' || !validate_room($id)) {
                continue;
            }
            $isBlocked = ld_is_block_marker_set($STORAGE_DIR, $id);
            if (!$isBlocked && $pdo !== null) {
                try {
                    $isBlocked = ld_is_device_blocked($pdo, $id);
                } catch (Throwable $e) {
                    $isBlocked = false;
                }
            }
            $out[$id] = !$isBlocked && ld_is_room_online($STORAGE_DIR, $id, $ROOM_TTL_SEC);
            if (count($out) >= 200) {
                break;
            }
        }
        json_response(200, ['ok' => true, 'online' => $out]);

    case 'host_poll':
        $room = normalize_room_id((string)($_GET['room'] ?? ''));
        if (!validate_room($room)) {
            json_response(400, ['ok' => false, 'error' => 'Некоректний ID пристрою (потрібно 9 цифр).']);
        }
        $wait = max(0.0, min(5.0, (float)($_GET['wait'] ?? 3.0)));
        $rdir = $STORAGE_DIR . '/rooms/' . $room;
        $pendingDir = $rdir . '/pending';

        // Проверяем блокировку до создания комнаты или heartbeat
        try {
            $pdo = ld_pdo();
            if (ld_is_blocked_fast($pdo, $STORAGE_DIR, $room)) {
                rrmdir_safe($rdir);
                json_response(403, ['ok' => false, 'error' => 'Заблоковано адміністратором']);
            }
            ensure_dir($pendingDir);
            $dbMark = $rdir . '/db_sync';
            $needDbSync = !is_file($dbMark) || (time() - (int)@filemtime($dbMark)) >= 15;
            if ($needDbSync) {
                ld_upsert_device(
                    $pdo,
                    $room,
                    (string)($_GET['hostname'] ?? ''),
                    (string)($_GET['local_ip'] ?? ''),
                    ld_client_ip(),
                    (string)($_GET['ver'] ?? '')
                );
                touch_file($dbMark);
            }
        } catch (Throwable $e) {
            if (ld_is_block_marker_set($STORAGE_DIR, $room)) {
                rrmdir_safe($rdir);
                json_response(403, ['ok' => false, 'error' => 'Заблоковано адміністратором']);
            }
            ensure_dir($pendingDir);
        }

        touch_file($rdir . '/heartbeat');

        $deadline = microtime(true) + $wait;
        while (true) {
            if (ld_is_block_marker_set($STORAGE_DIR, $room)) {
                rrmdir_safe($rdir);
                json_response(403, ['ok' => false, 'error' => 'Заблоковано адміністратором']);
            }
            $sessions = pop_pending_sessions($pendingDir);
            if (!empty($sessions)) {
                if (ld_is_block_marker_set($STORAGE_DIR, $room)) {
                    rrmdir_safe($rdir);
                    json_response(403, ['ok' => false, 'error' => 'Заблоковано адміністратором']);
                }
                touch_file($rdir . '/heartbeat');
                json_response(200, ['ok' => true, 'sessions' => $sessions]);
            }
            if (microtime(true) >= $deadline) {
                break;
            }
            usleep(15000);
        }
        if (ld_is_block_marker_set($STORAGE_DIR, $room)) {
            rrmdir_safe($rdir);
            json_response(403, ['ok' => false, 'error' => 'Заблоковано адміністратором']);
        }
        touch_file($rdir . '/heartbeat');
        json_response(200, ['ok' => true, 'sessions' => []]);

    case 'host_offline':
        $room = normalize_room_id((string)($_GET['room'] ?? ''));
        if (!validate_room($room)) {
            json_response(400, ['ok' => false, 'error' => 'Некоректний ID.']);
        }
        rrmdir_safe($STORAGE_DIR . '/rooms/' . $room);
        json_response(200, ['ok' => true]);

    case 'client_connect':
        $room = normalize_room_id((string)($_GET['room'] ?? ''));
        $caller = normalize_room_id((string)($_GET['caller'] ?? ''));
        if (!validate_room($room)) {
            json_response(400, ['ok' => false, 'error' => 'Некоректний ID пристрою.']);
        }
        if ($caller !== '' && !validate_room($caller)) {
            $caller = '';
        }

        try {
            $pdo = ld_pdo();
            if (ld_is_blocked_fast($pdo, $STORAGE_DIR, $room)) {
                json_response(403, ['ok' => false, 'error' => 'Цільовий ПК заблоковано адміністратором.']);
            }
            if ($caller !== '' && ld_is_blocked_fast($pdo, $STORAGE_DIR, $caller)) {
                json_response(403, ['ok' => false, 'error' => 'Ваш ПК заблоковано адміністратором.']);
            }
        } catch (Throwable $e) {
            if (ld_is_block_marker_set($STORAGE_DIR, $room)) {
                json_response(403, ['ok' => false, 'error' => 'Цільовий ПК заблоковано адміністратором.']);
            }
            if ($caller !== '' && ld_is_block_marker_set($STORAGE_DIR, $caller)) {
                json_response(403, ['ok' => false, 'error' => 'Ваш ПК заблоковано адміністратором.']);
            }
        }

        if (!ld_is_room_online($STORAGE_DIR, $room, $ROOM_TTL_SEC)) {
            json_response(404, [
                'ok' => false,
                'error' => 'ПК з ID ' . ld_format_id($room) . ' зараз не в мережі.',
            ]);
        }

        $rdir = $STORAGE_DIR . '/rooms/' . $room;
        $sid = bin2hex(random_bytes(16));
        $sdir = $STORAGE_DIR . '/sessions/' . $sid;
        ensure_dir($sdir . '/c2s');
        ensure_dir($sdir . '/s2c');
        atomic_write($sdir . '/room', $room . "\n" . $caller);
        touch_file($sdir . '/activity');

        $clientIp = ld_client_ip() ?: 'relay';
        $notify = json_encode([
            'sid' => $sid,
            'client_ip' => $clientIp,
            'caller' => $caller,
            'ts' => time(),
        ], JSON_UNESCAPED_SLASHES);

        $pendingFile = $rdir . '/pending/' . sprintf('%.6f', microtime(true)) . '_' . $sid . '.json';
        if (!atomic_write($pendingFile, (string)$notify)) {
            rrmdir_safe($sdir);
            json_response(500, ['ok' => false, 'error' => 'Не вдалося створити сесію.']);
        }

        try {
            $pdo = ld_pdo();
            ld_log_connection($pdo, $room, $clientIp, $caller);
            if (mt_rand(1, 20) === 1) {
                ld_prune_old_connection_logs($pdo, 30);
            }
        } catch (Throwable $e) {
            // ignore
        }

        json_response(200, ['ok' => true, 'sid' => $sid]);

    case 'push':
        $sid = (string)($_GET['sid'] ?? '');
        $dir = (string)($_GET['dir'] ?? '');
        if (!validate_sid($sid) || ($dir !== 'c2s' && $dir !== 's2c')) {
            json_response(400, ['ok' => false, 'error' => 'Некорректные параметры push.']);
        }
        $sdir = $STORAGE_DIR . '/sessions/' . $sid;
        if (!is_dir($sdir) || is_file($sdir . '/closed')) {
            http_response_code(410);
            exit;
        }
        $roomFile = $sdir . '/room';
        if (is_file($roomFile)) {
            foreach (explode("\n", (string)@file_get_contents($roomFile)) as $ridLine) {
                $ridTrim = trim($ridLine);
                if ($ridTrim !== '' && ld_is_block_marker_set($STORAGE_DIR, $ridTrim)) {
                    touch_file($sdir . '/closed');
                    http_response_code(410);
                    exit;
                }
            }
        }
        $body = file_get_contents('php://input');
        if ($body === false || $body === '') {
            http_response_code(204);
            exit;
        }
        if (strlen($body) > $MAX_PUSH_BYTES) {
            json_response(413, ['ok' => false, 'error' => 'Превышен лимит пакета.']);
        }
        $seqName = sprintf('%.6f_%06d.bin', microtime(true), mt_rand(0, 999999));
        if (!atomic_write($sdir . '/' . $dir . '/' . $seqName, $body)) {
            json_response(500, ['ok' => false, 'error' => 'Ошибка записи данных.']);
        }
        touch_file($sdir . '/activity');
        http_response_code(200);
        exit;

    case 'pull':
        $sid = (string)($_GET['sid'] ?? '');
        $dir = (string)($_GET['dir'] ?? '');
        if (!validate_sid($sid) || ($dir !== 'c2s' && $dir !== 's2c')) {
            json_response(400, ['ok' => false, 'error' => 'Некорректные параметры pull.']);
        }
        $sdir = $STORAGE_DIR . '/sessions/' . $sid;
        if (!is_dir($sdir) || is_file($sdir . '/closed')) {
            http_response_code(410);
            exit;
        }
        $roomFile = $sdir . '/room';
        if (is_file($roomFile)) {
            foreach (explode("\n", (string)@file_get_contents($roomFile)) as $ridLine) {
                $ridTrim = trim($ridLine);
                if ($ridTrim !== '' && ld_is_block_marker_set($STORAGE_DIR, $ridTrim)) {
                    touch_file($sdir . '/closed');
                    http_response_code(410);
                    exit;
                }
            }
        }
        $queueDir = $sdir . '/' . $dir;
        $wait = max(0.0, min(4.0, (float)($_GET['wait'] ?? 2.0)));
        $deadline = microtime(true) + $wait;

        while (true) {
            $files = @glob($queueDir . '/*.bin') ?: [];
            if (!empty($files)) {
                sort($files, SORT_STRING);
                $chunks = [];
                foreach ($files as $f) {
                    $chunk = @file_get_contents($f);
                    @unlink($f);
                    if ($chunk !== false && $chunk !== '') {
                        $chunks[] = $chunk;
                    }
                }
                if (!empty($chunks)) {
                    touch_file($sdir . '/activity');
                    $payload = implode('', $chunks);
                    http_response_code(200);
                    header('Content-Type: application/octet-stream');
                    header('Content-Length: ' . strlen($payload));
                    echo $payload;
                    exit;
                }
            }
            if (is_file($sdir . '/closed')) {
                http_response_code(410);
                exit;
            }
            $roomFile = $sdir . '/room';
            if (is_file($roomFile)) {
                foreach (explode("\n", (string)@file_get_contents($roomFile)) as $ridLine) {
                    $ridTrim = trim($ridLine);
                    if ($ridTrim !== '' && ld_is_block_marker_set($STORAGE_DIR, $ridTrim)) {
                        touch_file($sdir . '/closed');
                        http_response_code(410);
                        exit;
                    }
                }
            }
            if (microtime(true) >= $deadline) {
                break;
            }
            usleep(15000);
        }
        touch_file($sdir . '/activity');
        http_response_code(204);
        exit;

    case 'close':
        $sid = (string)($_GET['sid'] ?? '');
        if (!validate_sid($sid)) {
            json_response(400, ['ok' => false, 'error' => 'Некорректный sid.']);
        }
        $sdir = $STORAGE_DIR . '/sessions/' . $sid;
        if (is_dir($sdir)) {
            touch_file($sdir . '/closed');
            touch_file($sdir . '/activity');
        }
        json_response(200, ['ok' => true]);

    default:
        json_response(400, ['ok' => false, 'error' => 'Неизвестное действие.']);
}
