<?php
/**
 * Сесійно-авторизований веб-міст до черги Relay для браузерного клієнта LanDesk.
 * Не розкриває relay_secret у браузер; прив'язує кожну сесію до поточного користувача.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';

@ini_set('display_errors', '0');
@set_time_limit(20);
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
header('X-Accel-Buffering: no');

function wr_json(int $status, array $data): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function wr_header(string $name): string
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

function wr_ensure_dir(string $path): void
{
    if (!is_dir($path)) {
        @mkdir($path, 0700, true);
    }
}

function wr_atomic_write(string $path, string $data): bool
{
    wr_ensure_dir(dirname($path));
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

function wr_touch_file(string $path): void
{
    wr_ensure_dir(dirname($path));
    @file_put_contents($path, (string)time(), LOCK_EX);
}

function wr_rrmdir(string $dir): void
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
            wr_rrmdir($full);
        } else {
            @unlink($full);
        }
    }
    @rmdir($dir);
}

function wr_normalize_room(string $raw): string
{
    $clean = trim($raw);
    $stripped = preg_replace('/^relay:/i', '', $clean) ?? $clean;
    $compact = preg_replace('/[\s-]+/', '', $stripped) ?? '';
    return preg_match('/^\d{9}$/', $compact) ? $compact : '';
}

function wr_validate_sid(string $sid): bool
{
    return (bool)preg_match('/^[a-f0-9]{16,64}$/', $sid);
}

function wr_check_session_blocked(string $storageDir, string $sdir): bool
{
    $roomFile = $sdir . '/room';
    if (!is_file($roomFile)) {
        return false;
    }
    foreach (explode("\n", (string)@file_get_contents($roomFile)) as $line) {
        $rid = trim($line);
        if ($rid !== '' && ld_is_block_marker_set($storageDir, $rid)) {
            wr_touch_file($sdir . '/closed');
            return true;
        }
    }
    return false;
}

if (!ld_is_installed()) {
    wr_json(503, ['ok' => false, 'error' => 'Сервер ще не налаштований.']);
}

ld_security_headers();
ld_start_session();
$uid = (int)($_SESSION['ld_user_id'] ?? 0);
$uname = (string)($_SESSION['ld_user_name'] ?? '');
$csrf = (string)($_SESSION['ld_user_csrf'] ?? '');
// Одразу звільняємо блокування файлу сесії PHP, щоб паралельні pull і push не блокували одне одного
session_write_close();

if ($uid <= 0) {
    wr_json(401, ['ok' => false, 'error' => 'Потрібен вхід в акаунт.']);
}

$cfg = ld_config();
$STORAGE_DIR = (string)($cfg['relay_storage'] ?? (LANDESK_STORAGE . '/relay_queue'));
$ROOM_TTL_SEC = (int)($cfg['room_ttl_sec'] ?? 45);
$MAX_PUSH_BYTES = 8 * 1024 * 1024;

$action = (string)($_GET['action'] ?? '');

// Перевірка CSRF для всіх змінюючих операцій
if (in_array($action, ['connect', 'push', 'close'], true)) {
    $providedCsrf = wr_header('X-CSRF-Token');
    if ($providedCsrf === '' && isset($_GET['csrf'])) {
        $providedCsrf = trim((string)$_GET['csrf']);
    }
    if ($csrf === '' || $providedCsrf === '' || !hash_equals($csrf, $providedCsrf)) {
        wr_json(403, ['ok' => false, 'error' => 'Невірний CSRF-токен. Оновіть сторінку.']);
    }
}

switch ($action) {
    case 'connect':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            wr_json(405, ['ok' => false, 'error' => 'Method not allowed']);
        }
        $rawBody = file_get_contents('php://input');
        $body = is_string($rawBody) && trim($rawBody) !== '' ? json_decode($rawBody, true) : null;
        if (!is_array($body)) {
            $body = $_POST;
        }
        $roomRaw = (string)($body['room'] ?? $_GET['room'] ?? '');
        $room = wr_normalize_room($roomRaw);
        if ($room === '') {
            wr_json(400, ['ok' => false, 'error' => 'Вкажіть коректний 9-значний ID пристрою.']);
        }

        // Обмеження частоти підключень на одного користувача (30 за 60 сек)
        $rateFile = $STORAGE_DIR . '/web_rate_' . $uid . '.json';
        $nowTs = time();
        $hits = [];
        if (is_file($rateFile)) {
            $decodedHits = json_decode((string)@file_get_contents($rateFile), true);
            if (is_array($decodedHits)) {
                foreach ($decodedHits as $ts) {
                    if (is_int($ts) && ($nowTs - $ts) < 60) {
                        $hits[] = $ts;
                    }
                }
            }
        }
        if (count($hits) >= 30) {
            wr_json(429, ['ok' => false, 'error' => 'Забагато спроб підключення. Спробуйте через хвилину.']);
        }
        $hits[] = $nowTs;
        wr_atomic_write($rateFile, (string)json_encode($hits));

        try {
            $pdo = ld_pdo();
            $uStmt = $pdo->prepare('SELECT username, is_blocked, is_verified FROM users WHERE id = ? LIMIT 1');
            $uStmt->execute([$uid]);
            $u = $uStmt->fetch();
            if ($u === false || (int)$u['is_blocked'] === 1 || (int)$u['is_verified'] !== 1) {
                wr_json(403, ['ok' => false, 'error' => 'Акаунт заблоковано або не підтверджено.']);
            }
            if ($uname === '') {
                $uname = (string)$u['username'];
            }
            if (ld_is_blocked_fast($pdo, $STORAGE_DIR, $room)) {
                wr_json(403, ['ok' => false, 'error' => 'Цільовий ПК заблоковано адміністратором.']);
            }
        } catch (Throwable $e) {
            if (ld_is_block_marker_set($STORAGE_DIR, $room)) {
                wr_json(403, ['ok' => false, 'error' => 'Цільовий ПК заблоковано адміністратором.']);
            }
        }

        if (!ld_is_room_online($STORAGE_DIR, $room, $ROOM_TTL_SEC)) {
            wr_json(404, [
                'ok' => false,
                'error' => 'ПК з ID ' . ld_format_id($room) . ' зараз не в мережі.',
            ]);
        }

        $rdir = $STORAGE_DIR . '/rooms/' . $room;
        $sid = bin2hex(random_bytes(16));
        $sdir = $STORAGE_DIR . '/sessions/' . $sid;
        wr_ensure_dir($sdir . '/c2s');
        wr_ensure_dir($sdir . '/s2c');
        wr_atomic_write($sdir . '/room', $room . "\n");
        wr_atomic_write($sdir . '/web_owner', (string)$uid);
        wr_touch_file($sdir . '/activity');

        $clientIp = ld_client_ip() ?: 'web';
        $callerLabel = 'web:' . substr($uname, 0, 40);
        $notify = json_encode([
            'sid' => $sid,
            'client_ip' => $clientIp,
            'caller' => $callerLabel,
            'ts' => time(),
        ], JSON_UNESCAPED_SLASHES);

        $pendingFile = $rdir . '/pending/' . sprintf('%.6f', microtime(true)) . '_' . $sid . '.json';
        if (!wr_atomic_write($pendingFile, (string)$notify)) {
            wr_rrmdir($sdir);
            wr_json(500, ['ok' => false, 'error' => 'Не вдалося створити сесію.']);
        }

        try {
            $pdo = ld_pdo();
            ld_log_connection($pdo, $room, $clientIp, $callerLabel);
            if (mt_rand(1, 20) === 1) {
                ld_prune_old_connection_logs($pdo, 30);
            }
        } catch (Throwable $e) {
            // ignore logging errors
        }

        wr_json(200, ['ok' => true, 'sid' => $sid]);

    case 'push':
        $sid = (string)($_GET['sid'] ?? '');
        if (!wr_validate_sid($sid)) {
            wr_json(400, ['ok' => false, 'error' => 'Некоректний sid.']);
        }
        $sdir = $STORAGE_DIR . '/sessions/' . $sid;
        if (!is_dir($sdir) || is_file($sdir . '/closed')) {
            http_response_code(410);
            exit;
        }
        $owner = trim((string)@file_get_contents($sdir . '/web_owner'));
        if ($owner === '' || !hash_equals($owner, (string)$uid)) {
            wr_json(403, ['ok' => false, 'error' => 'Немає доступу до цієї сесії.']);
        }
        if (wr_check_session_blocked($STORAGE_DIR, $sdir)) {
            http_response_code(410);
            exit;
        }
        $body = file_get_contents('php://input');
        if ($body === false || $body === '') {
            http_response_code(204);
            exit;
        }
        if (strlen($body) > $MAX_PUSH_BYTES) {
            wr_json(413, ['ok' => false, 'error' => 'Перевищено ліміт пакета.']);
        }
        $seqName = sprintf('%.6f_%06d.bin', microtime(true), mt_rand(0, 999999));
        if (!wr_atomic_write($sdir . '/c2s/' . $seqName, $body)) {
            wr_json(500, ['ok' => false, 'error' => 'Помилка запису даних.']);
        }
        wr_touch_file($sdir . '/activity');
        http_response_code(200);
        exit;

    case 'pull':
        $sid = (string)($_GET['sid'] ?? '');
        if (!wr_validate_sid($sid)) {
            wr_json(400, ['ok' => false, 'error' => 'Некоректний sid.']);
        }
        $sdir = $STORAGE_DIR . '/sessions/' . $sid;
        if (!is_dir($sdir) || is_file($sdir . '/closed')) {
            http_response_code(410);
            exit;
        }
        $owner = trim((string)@file_get_contents($sdir . '/web_owner'));
        if ($owner === '' || !hash_equals($owner, (string)$uid)) {
            wr_json(403, ['ok' => false, 'error' => 'Немає доступу до цієї сесії.']);
        }
        if (wr_check_session_blocked($STORAGE_DIR, $sdir)) {
            http_response_code(410);
            exit;
        }

        $queueDir = $sdir . '/s2c';
        $wait = max(0.0, min(3.0, (float)($_GET['wait'] ?? 1.5)));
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
                    wr_touch_file($sdir . '/activity');
                    $payload = implode('', $chunks);
                    http_response_code(200);
                    header('Content-Type: application/octet-stream');
                    header('Content-Length: ' . strlen($payload));
                    echo $payload;
                    exit;
                }
            }
            if (is_file($sdir . '/closed') || wr_check_session_blocked($STORAGE_DIR, $sdir)) {
                http_response_code(410);
                exit;
            }
            if (microtime(true) >= $deadline) {
                break;
            }
            usleep(15000);
        }
        wr_touch_file($sdir . '/activity');
        http_response_code(204);
        exit;

    case 'close':
        $sid = (string)($_GET['sid'] ?? '');
        if (!wr_validate_sid($sid)) {
            wr_json(400, ['ok' => false, 'error' => 'Некоректний sid.']);
        }
        $sdir = $STORAGE_DIR . '/sessions/' . $sid;
        if (is_dir($sdir)) {
            $owner = trim((string)@file_get_contents($sdir . '/web_owner'));
            if ($owner === '' || !hash_equals($owner, (string)$uid)) {
                wr_json(403, ['ok' => false, 'error' => 'Немає доступу до цієї сесії.']);
            }
            wr_touch_file($sdir . '/closed');
            wr_touch_file($sdir . '/activity');
        }
        wr_json(200, ['ok' => true]);

    default:
        wr_json(400, ['ok' => false, 'error' => 'Невідома дія.']);
}
