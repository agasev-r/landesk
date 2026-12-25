<?php
/**
 * Общая библиотека конфигурации и базы данных LanDesk (SQLite или MySQL / MariaDB).
 */

declare(strict_types=1);

if (!defined('LANDESK_APP')) {
    http_response_code(403);
    exit('Forbidden');
}

define('LANDESK_ROOT', dirname(__DIR__));
define('LANDESK_STORAGE', LANDESK_ROOT . '/storage');
define('LANDESK_CONFIG_FILE', LANDESK_STORAGE . '/config.php');
define('LANDESK_LOCK_FILE', LANDESK_STORAGE . '/installed.lock');

function ld_h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function ld_is_installed(): bool
{
    return is_file(LANDESK_CONFIG_FILE) && is_file(LANDESK_LOCK_FILE);
}

function ld_config(): array
{
    if (!is_file(LANDESK_CONFIG_FILE)) {
        return [];
    }
    $cfg = require LANDESK_CONFIG_FILE;
    return is_array($cfg) ? $cfg : [];
}

function ld_save_config(array $cfg): bool
{
    $dir = dirname(LANDESK_CONFIG_FILE);
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    $php = "<?php\n"
        . "if (!defined('LANDESK_APP')) { http_response_code(403); exit('Forbidden'); }\n"
        . "return " . var_export($cfg, true) . ";\n";
    $tmp = LANDESK_CONFIG_FILE . '.tmp.' . getmypid();
    if (@file_put_contents($tmp, $php, LOCK_EX) === false) {
        @unlink($tmp);
        return false;
    }
    @chmod($tmp, 0600);
    if (!@rename($tmp, LANDESK_CONFIG_FILE)) {
        @unlink($tmp);
        return false;
    }
    @chmod(LANDESK_CONFIG_FILE, 0600);
    return true;
}

function ld_pdo(?array $cfg = null): PDO
{
    static $cached = null;
    if ($cfg === null && $cached !== null) {
        return $cached;
    }
    $c = $cfg ?? ld_config();
    $driver = (string)($c['db_driver'] ?? 'sqlite');

    if ($driver === 'mysql') {
        $host = (string)($c['db_host'] ?? '127.0.0.1');
        $port = (int)($c['db_port'] ?? 3306);
        $name = (string)($c['db_name'] ?? '');
        $user = (string)($c['db_user'] ?? '');
        $pass = (string)($c['db_pass'] ?? '');
        $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
        $pdo = new PDO($dsn, $user, $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    } else {
        $dbPath = (string)($c['sqlite_path'] ?? (LANDESK_STORAGE . '/landesk.sqlite'));
        $dir = dirname($dbPath);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $pdo = new PDO('sqlite:' . $dbPath, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        $pdo->exec('PRAGMA busy_timeout = 5000');
        $pdo->exec('PRAGMA journal_mode = WAL');
    }

    if ($cfg === null) {
        $cached = $pdo;
        if (ld_is_installed()) {
            static $migrated = false;
            if (!$migrated) {
                $migrated = true;
                try {
                    ld_ensure_v2_schema($pdo, $driver, $c);
                } catch (Throwable $e) {
                    // ignore migration error if read-only
                }
            }
        }
    }
    return $pdo;
}

function ld_has_column(PDO $pdo, string $driver, string $table, string $column): bool
{
    try {
        if ($driver === 'mysql') {
            $stmt = $pdo->prepare("SHOW COLUMNS FROM `{$table}` LIKE ?");
            $stmt->execute([$column]);
            return $stmt->fetch() !== false;
        }
        $rows = $pdo->query("PRAGMA table_info({$table})")->fetchAll();
        foreach ($rows as $r) {
            if (strcasecmp((string)($r['name'] ?? ''), $column) === 0) {
                return true;
            }
        }
    } catch (Throwable $e) {
        return false;
    }
    return false;
}

function ld_ensure_v2_schema(PDO $pdo, string $driver, ?array $cfg = null): void
{
    if ($driver === 'mysql') {
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS devices (
                id_9 VARCHAR(48) NOT NULL PRIMARY KEY,
                hostname VARCHAR(128) NOT NULL DEFAULT '',
                local_ip VARCHAR(64) NOT NULL DEFAULT '',
                public_ip VARCHAR(64) NOT NULL DEFAULT '',
                app_version VARCHAR(32) NOT NULL DEFAULT '',
                comment VARCHAR(500) NOT NULL DEFAULT '',
                is_blocked TINYINT(1) NOT NULL DEFAULT 0,
                first_seen VARCHAR(32) NOT NULL,
                last_seen VARCHAR(32) NOT NULL,
                total_connections INT NOT NULL DEFAULT 0,
                INDEX idx_last_seen (last_seen),
                INDEX idx_blocked (is_blocked)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS connection_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                target_id VARCHAR(48) NOT NULL,
                caller_id VARCHAR(48) NOT NULL DEFAULT '',
                client_ip VARCHAR(64) NOT NULL DEFAULT '',
                created_at VARCHAR(32) NOT NULL,
                INDEX idx_target (target_id),
                INDEX idx_caller (caller_id),
                INDEX idx_created (created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        if (!ld_has_column($pdo, $driver, 'connection_logs', 'caller_id')) {
            $pdo->exec("ALTER TABLE connection_logs ADD COLUMN caller_id VARCHAR(48) NOT NULL DEFAULT '' AFTER target_id");
        }
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS admins (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(64) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(32) NOT NULL DEFAULT 'admin',
                is_active TINYINT(1) NOT NULL DEFAULT 1,
                created_at VARCHAR(32) NOT NULL,
                last_login VARCHAR(32) NOT NULL DEFAULT ''
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(64) NOT NULL UNIQUE,
                email VARCHAR(190) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                is_verified TINYINT(1) NOT NULL DEFAULT 0,
                verify_code VARCHAR(16) NOT NULL DEFAULT '',
                verify_token VARCHAR(64) NOT NULL DEFAULT '',
                verify_expires VARCHAR(32) NOT NULL DEFAULT '',
                is_blocked TINYINT(1) NOT NULL DEFAULT 0,
                created_at VARCHAR(32) NOT NULL,
                last_login VARCHAR(32) NOT NULL DEFAULT ''
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                token_hash VARCHAR(64) NOT NULL UNIQUE,
                created_at VARCHAR(32) NOT NULL,
                expires_at VARCHAR(32) NOT NULL,
                INDEX idx_user_sess_uid (user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS user_groups (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                name VARCHAR(120) NOT NULL,
                created_at VARCHAR(32) NOT NULL,
                INDEX idx_ugrp_uid (user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS user_contacts (
                id VARCHAR(64) NOT NULL PRIMARY KEY,
                user_id INT NOT NULL,
                name VARCHAR(190) NOT NULL DEFAULT '',
                host VARCHAR(190) NOT NULL,
                port INT NOT NULL DEFAULT 5980,
                password_enc TEXT NOT NULL,
                group_name VARCHAR(120) NOT NULL DEFAULT 'Загальні',
                notes TEXT NOT NULL,
                last_connected VARCHAR(32) NOT NULL DEFAULT '',
                created_at VARCHAR(32) NOT NULL,
                updated_at VARCHAR(32) NOT NULL,
                INDEX idx_uct_uid (user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS user_group_shares (
                id INT AUTO_INCREMENT PRIMARY KEY,
                owner_user_id INT NOT NULL,
                group_id INT NOT NULL,
                target_user_id INT NOT NULL,
                is_blocked TINYINT(1) NOT NULL DEFAULT 0,
                created_at VARCHAR(32) NOT NULL,
                UNIQUE KEY uniq_group_target (group_id, target_user_id),
                INDEX idx_ugs_owner (owner_user_id),
                INDEX idx_ugs_target (target_user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        if (!ld_has_column($pdo, $driver, 'users', 'pending_email')) {
            $pdo->exec("ALTER TABLE users ADD COLUMN pending_email VARCHAR(190) NOT NULL DEFAULT ''");
        }
        if (!ld_has_column($pdo, $driver, 'users', 'email_change_code')) {
            $pdo->exec("ALTER TABLE users ADD COLUMN email_change_code VARCHAR(16) NOT NULL DEFAULT ''");
        }
        if (!ld_has_column($pdo, $driver, 'users', 'email_change_token')) {
            $pdo->exec("ALTER TABLE users ADD COLUMN email_change_token VARCHAR(64) NOT NULL DEFAULT ''");
        }
        if (!ld_has_column($pdo, $driver, 'users', 'email_change_expires')) {
            $pdo->exec("ALTER TABLE users ADD COLUMN email_change_expires VARCHAR(32) NOT NULL DEFAULT ''");
        }
    } else {
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS devices (
                id_9 TEXT NOT NULL PRIMARY KEY,
                hostname TEXT NOT NULL DEFAULT '',
                local_ip TEXT NOT NULL DEFAULT '',
                public_ip TEXT NOT NULL DEFAULT '',
                app_version TEXT NOT NULL DEFAULT '',
                comment TEXT NOT NULL DEFAULT '',
                is_blocked INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                total_connections INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices (last_seen);
            CREATE INDEX IF NOT EXISTS idx_devices_blocked ON devices (is_blocked);

            CREATE TABLE IF NOT EXISTS connection_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id TEXT NOT NULL,
                caller_id TEXT NOT NULL DEFAULT '',
                client_ip TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_logs_target ON connection_logs (target_id);
            CREATE INDEX IF NOT EXISTS idx_logs_created ON connection_logs (created_at);

            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                last_login TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                is_verified INTEGER NOT NULL DEFAULT 0,
                verify_code TEXT NOT NULL DEFAULT '',
                verify_token TEXT NOT NULL DEFAULT '',
                verify_expires TEXT NOT NULL DEFAULT '',
                is_blocked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_login TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_user_sess_uid ON user_sessions (user_id);

            CREATE TABLE IF NOT EXISTS user_groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ugrp_uid ON user_groups (user_id);

            CREATE TABLE IF NOT EXISTS user_contacts (
                id TEXT NOT NULL PRIMARY KEY,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 5980,
                password_enc TEXT NOT NULL DEFAULT '',
                group_name TEXT NOT NULL DEFAULT 'Загальні',
                notes TEXT NOT NULL DEFAULT '',
                last_connected TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_uct_uid ON user_contacts (user_id);

            CREATE TABLE IF NOT EXISTS user_group_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_user_id INTEGER NOT NULL,
                group_id INTEGER NOT NULL,
                target_user_id INTEGER NOT NULL,
                is_blocked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                UNIQUE(group_id, target_user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_ugs_owner ON user_group_shares (owner_user_id);
            CREATE INDEX IF NOT EXISTS idx_ugs_target ON user_group_shares (target_user_id);
        ");
        if (!ld_has_column($pdo, $driver, 'connection_logs', 'caller_id')) {
            $pdo->exec("ALTER TABLE connection_logs ADD COLUMN caller_id TEXT NOT NULL DEFAULT ''");
        }
        if (!ld_has_column($pdo, $driver, 'users', 'pending_email')) {
            $pdo->exec("ALTER TABLE users ADD COLUMN pending_email TEXT NOT NULL DEFAULT ''");
        }
        if (!ld_has_column($pdo, $driver, 'users', 'email_change_code')) {
            $pdo->exec("ALTER TABLE users ADD COLUMN email_change_code TEXT NOT NULL DEFAULT ''");
        }
        if (!ld_has_column($pdo, $driver, 'users', 'email_change_token')) {
            $pdo->exec("ALTER TABLE users ADD COLUMN email_change_token TEXT NOT NULL DEFAULT ''");
        }
        if (!ld_has_column($pdo, $driver, 'users', 'email_change_expires')) {
            $pdo->exec("ALTER TABLE users ADD COLUMN email_change_expires TEXT NOT NULL DEFAULT ''");
        }
    }

    // Автоматически переносим главного админа из config.php в таблицу admins, если она пуста
    $cnt = (int)$pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn();
    if ($cnt === 0) {
        $c = $cfg ?? ld_config();
        $u = trim((string)($c['admin_user'] ?? 'admin'));
        $h = (string)($c['admin_pass_hash'] ?? '');
        if ($u !== '' && $h !== '') {
            $ins = $pdo->prepare('INSERT INTO admins (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, 1, ?)');
            $ins->execute([$u, $h, 'superadmin', ld_now()]);
        }
    }
}

function ld_init_schema(PDO $pdo, string $driver): void
{
    ld_ensure_v2_schema($pdo, $driver, ld_config());
}

function ld_format_id(string $id): string
{
    $digits = preg_replace('/\D+/', '', $id) ?? '';
    if (strlen($digits) === 9 && $digits === $id) {
        return substr($digits, 0, 3) . ' ' . substr($digits, 3, 3) . ' ' . substr($digits, 6, 3);
    }
    return $id;
}

function ld_client_ip(): string
{
    $ip = (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '');
    if (strpos($ip, ',') !== false) {
        $ip = trim(explode(',', $ip, 2)[0]);
    }
    return substr($ip, 0, 64);
}

function ld_now(): string
{
    return date('Y-m-d H:i:s');
}

function ld_external_relay_base(array $cfg): string
{
    if (array_key_exists('external_relay_url', $cfg)) {
        $u = rtrim(trim((string)$cfg['external_relay_url']), '/');
        $u = preg_replace('#/relay\.php$#i', '', $u) ?? $u;
        return rtrim($u, '/');
    }
    if (PHP_SAPI === 'cli' || PHP_SAPI === 'cli-server') {
        return '';
    }
    $host = strtolower(trim((string)($_SERVER['HTTP_HOST'] ?? '')));
    if ($host === '' || strpos($host, '127.0.0.1') === 0 || strpos($host, 'localhost') === 0) {
        return '';
    }
    if ((string)($cfg['relay_secret'] ?? '') === '1eed8f958d5b1d08af3f90857c4301ac') {
        return 'https://relay.hostnet.space';
    }
    return '';
}

function ld_external_relay_admin_token(array $cfg): string
{
    $adm = trim((string)($cfg['relay_admin_secret'] ?? ''));
    if ($adm !== '') {
        return $adm;
    }
    return (string)($cfg['relay_secret'] ?? '');
}

function ld_external_relay_http(
    string $baseUrl,
    string $token,
    string $method,
    string $pathAndQuery,
    ?string $body = null,
    float $timeout = 5.0,
    string $contentType = ''
): array {
    $url = rtrim($baseUrl, '/') . '/' . ltrim($pathAndQuery, '/');
    $method = strtoupper($method);
    $headers = [
        'X-Relay-Token: ' . $token,
        'X-Admin-Token: ' . $token,
    ];
    if ($contentType !== '') {
        $headers[] = 'Content-Type: ' . $contentType;
    }

    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT_MS, max(1000, (int)min(3000, $timeout * 1000)));
        curl_setopt($ch, CURLOPT_TIMEOUT_MS, max(1000, (int)($timeout * 1000)));
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $respBody = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $respType = (string)curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
        curl_close($ch);
        return [
            'status' => $status,
            'body' => is_string($respBody) ? $respBody : '',
            'content_type' => $respType,
        ];
    }

    $httpOpts = [
        'method' => $method,
        'header' => implode("\r\n", $headers) . "\r\nConnection: close\r\n",
        'timeout' => max(1.0, $timeout),
        'ignore_errors' => true,
    ];
    if ($body !== null) {
        $httpOpts['content'] = $body;
    }
    $ctx = stream_context_create(['http' => $httpOpts]);
    $respBody = @file_get_contents($url, false, $ctx);
    $status = 0;
    $respType = '';
    if (isset($http_response_header) && is_array($http_response_header)) {
        foreach ($http_response_header as $idx => $hdr) {
            if ($idx === 0 && preg_match('#\s(\d{3})\b#', $hdr, $m)) {
                $status = (int)$m[1];
            } elseif (stripos($hdr, 'Content-Type:') === 0) {
                $respType = trim(substr($hdr, 13));
            }
        }
    }
    return [
        'status' => $status,
        'body' => is_string($respBody) ? $respBody : '',
        'content_type' => $respType,
    ];
}

function ld_check_rooms_online_map(array $cfg, array $roomIds): array
{
    $storageDir = (string)($cfg['relay_storage'] ?? (LANDESK_STORAGE . '/relay_queue'));
    $roomTtl = (int)($cfg['room_ttl_sec'] ?? 45);
    $unique = [];
    foreach ($roomIds as $raw) {
        $id = preg_replace('/\D+/', '', (string)$raw) ?? '';
        if (strlen($id) === 9) {
            $unique[$id] = true;
        }
    }
    $ids = array_map('strval', array_keys($unique));
    $result = [];
    foreach ($ids as $id) {
        $result[$id] = !ld_is_block_marker_set($storageDir, $id) && ld_is_room_online($storageDir, $id, $roomTtl);
    }

    $extBase = ld_external_relay_base($cfg);
    $token = (string)($cfg['relay_secret'] ?? '');
    if ($extBase !== '' && $token !== '' && !empty($ids)) {
        foreach (array_chunk($ids, 200) as $chunk) {
            $resp = ld_external_relay_http(
                $extBase,
                $token,
                'GET',
                '/relay.php?action=check_online&rooms=' . rawurlencode(implode(',', $chunk)),
                null,
                2.5
            );
            if ($resp['status'] === 200 && $resp['body'] !== '') {
                $data = json_decode($resp['body'], true);
                if (is_array($data) && isset($data['online']) && is_array($data['online'])) {
                    foreach ($data['online'] as $k => $v) {
                        $kid = (string)$k;
                        if ($v && !ld_is_block_marker_set($storageDir, $kid)) {
                            $result[$kid] = true;
                        }
                    }
                }
            }
        }
    }
    return $result;
}

function ld_sync_external_devices(PDO $pdo, array $cfg): void
{
    $extBase = ld_external_relay_base($cfg);
    $token = ld_external_relay_admin_token($cfg);
    if ($extBase === '' || $token === '') {
        return;
    }
    $resp = ld_external_relay_http($extBase, $token, 'GET', '/admin/devices', null, 2.5);
    if ($resp['status'] !== 200 || $resp['body'] === '') {
        return;
    }
    $data = json_decode($resp['body'], true);
    if (!is_array($data) || !isset($data['devices']) || !is_array($data['devices'])) {
        return;
    }
    foreach ($data['devices'] as $d) {
        if (!is_array($d)) {
            continue;
        }
        $id9 = preg_replace('/\D+/', '', (string)($d['device_id'] ?? '')) ?? '';
        if (strlen($id9) !== 9) {
            continue;
        }
        try {
            ld_upsert_device(
                $pdo,
                $id9,
                (string)($d['hostname'] ?? ''),
                (string)($d['local_ip'] ?? ''),
                (string)($d['client_ip'] ?? ''),
                (string)($d['version'] ?? '')
            );
        } catch (Throwable $e) {
            // ignore individual sync errors
        }
    }
}

function ld_is_room_online(string $storageDir, string $roomId, int $ttlSec = 45): bool
{
    $hb = rtrim($storageDir, '/\\') . '/rooms/' . $roomId . '/heartbeat';
    if (!is_file($hb)) {
        return false;
    }
    clearstatcache(true, $hb);
    $mtime = (int)@filemtime($hb);
    return (time() - $mtime) <= $ttlSec;
}

function ld_block_marker_path(string $storageDir, string $id9): string
{
    $safe = preg_replace('/[^A-Za-z0-9._-]/', '', $id9) ?? '';
    return rtrim($storageDir, '/\\') . '/blocked/' . $safe;
}

function ld_is_block_marker_set(string $storageDir, string $id9): bool
{
    if ($id9 === '') {
        return false;
    }
    $path = ld_block_marker_path($storageDir, $id9);
    clearstatcache(true, $path);
    return is_file($path);
}

function ld_is_device_blocked(PDO $pdo, string $id9): bool
{
    $stmt = $pdo->prepare('SELECT is_blocked FROM devices WHERE id_9 = ? LIMIT 1');
    $stmt->execute([$id9]);
    $row = $stmt->fetch();
    return $row !== false && (int)$row['is_blocked'] === 1;
}

function ld_is_blocked_fast(PDO $pdo, string $storageDir, string $id9): bool
{
    if ($id9 === '') {
        return false;
    }
    if (ld_is_block_marker_set($storageDir, $id9)) {
        return true;
    }
    try {
        if (ld_is_device_blocked($pdo, $id9)) {
            $mp = ld_block_marker_path($storageDir, $id9);
            if (!is_dir(dirname($mp))) {
                @mkdir(dirname($mp), 0700, true);
            }
            @file_put_contents($mp, (string)time(), LOCK_EX);
            return true;
        }
    } catch (Throwable $e) {
        return false;
    }
    return false;
}

function ld_set_device_blocked(PDO $pdo, string $storageDir, string $id9, bool $blocked, ?array $cfg = null): void
{
    $stmt = $pdo->prepare('UPDATE devices SET is_blocked = ? WHERE id_9 = ?');
    $stmt->execute([$blocked ? 1 : 0, $id9]);

    $base = rtrim($storageDir, '/\\');
    $mp = ld_block_marker_path($storageDir, $id9);
    if ($blocked) {
        if (!is_dir(dirname($mp))) {
            @mkdir(dirname($mp), 0700, true);
        }
        @file_put_contents($mp, (string)time(), LOCK_EX);

        // Удаляем heartbeat и pending комнаты
        $rdir = $base . '/rooms/' . $id9;
        $hb = $rdir . '/heartbeat';
        if (is_file($hb)) {
            @unlink($hb);
        }
        $pending = $rdir . '/pending';
        if (is_dir($pending)) {
            foreach (@glob($pending . '/*.json') ?: [] as $pf) {
                @unlink($pf);
            }
        }

        // Немедленно обрываем все активные сессии с участием этого ID (как цель или как клиент)
        $sessRoot = $base . '/sessions';
        if (is_dir($sessRoot)) {
            foreach (@scandir($sessRoot) ?: [] as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                $sdir = $sessRoot . '/' . $name;
                $roomFile = $sdir . '/room';
                if (!is_file($roomFile)) {
                    continue;
                }
                $lines = array_map('trim', explode("\n", (string)@file_get_contents($roomFile)));
                if (in_array($id9, $lines, true)) {
                    @file_put_contents($sdir . '/closed', (string)time(), LOCK_EX);
                }
            }
        }
    } else {
        if (is_file($mp)) {
            @unlink($mp);
        }
    }

    // Синхронизируем мгновенную блокировку с внешним Go-релеем (если включён)
    $effCfg = $cfg;
    if ($effCfg === null && function_exists('ld_is_installed') && ld_is_installed()) {
        $effCfg = ld_config();
    }
    if (is_array($effCfg)) {
        $extBase = ld_external_relay_base($effCfg);
        $token = ld_external_relay_admin_token($effCfg);
        if ($extBase !== '' && $token !== '') {
            ld_external_relay_http(
                $extBase,
                $token,
                'POST',
                '/admin/block',
                (string)json_encode(['device_id' => $id9, 'blocked' => $blocked]),
                2.5,
                'application/json'
            );
        }
    }
}

function ld_upsert_device(
    PDO $pdo,
    string $id9,
    string $hostname,
    string $localIp,
    string $publicIp,
    string $appVersion
): void {
    $now = ld_now();
    $hostname = substr(trim($hostname), 0, 128);
    $localIp = substr(trim($localIp), 0, 64);
    $publicIp = substr(trim($publicIp), 0, 64);
    $appVersion = substr(trim($appVersion), 0, 32);

    $stmt = $pdo->prepare('SELECT id_9 FROM devices WHERE id_9 = ? LIMIT 1');
    $stmt->execute([$id9]);
    if ($stmt->fetch() === false) {
        $ins = $pdo->prepare('
            INSERT INTO devices (id_9, hostname, local_ip, public_ip, app_version, comment, is_blocked, first_seen, last_seen, total_connections)
            VALUES (?, ?, ?, ?, ?, \'\', 0, ?, ?, 0)
        ');
        $ins->execute([$id9, $hostname, $localIp, $publicIp, $appVersion, $now, $now]);
    } else {
        $upd = $pdo->prepare('
            UPDATE devices
            SET hostname = CASE WHEN ? <> \'\' THEN ? ELSE hostname END,
                local_ip = CASE WHEN ? <> \'\' THEN ? ELSE local_ip END,
                public_ip = CASE WHEN ? <> \'\' THEN ? ELSE public_ip END,
                app_version = CASE WHEN ? <> \'\' THEN ? ELSE app_version END,
                last_seen = ?
            WHERE id_9 = ?
        ');
        $upd->execute([
            $hostname, $hostname,
            $localIp, $localIp,
            $publicIp, $publicIp,
            $appVersion, $appVersion,
            $now, $id9,
        ]);
    }
}

function ld_log_connection(PDO $pdo, string $targetId, string $clientIp, string $callerId = ''): void
{
    $now = ld_now();
    $ins = $pdo->prepare('INSERT INTO connection_logs (target_id, caller_id, client_ip, created_at) VALUES (?, ?, ?, ?)');
    $ins->execute([$targetId, substr(trim($callerId), 0, 48), substr($clientIp, 0, 64), $now]);

    $upd = $pdo->prepare('UPDATE devices SET total_connections = total_connections + 1, last_seen = ? WHERE id_9 = ?');
    $upd->execute([$now, $targetId]);
}

function ld_prune_old_connection_logs(PDO $pdo, int $days = 30): int
{
    $days = max(1, $days);
    $cutoff = date('Y-m-d H:i:s', time() - $days * 86400);
    $stmt = $pdo->prepare('DELETE FROM connection_logs WHERE created_at < ?');
    $stmt->execute([$cutoff]);
    return $stmt->rowCount();
}

function ld_delete_devices_everywhere(PDO $pdo, string $storageDir, array $ids, ?array $cfg = null): int
{
    $cleanIds = [];
    foreach ($ids as $raw) {
        $id = preg_replace('/[^A-Za-z0-9._-]/', '', trim((string)$raw)) ?? '';
        if ($id !== '') {
            $cleanIds[$id] = true;
        }
    }
    $idList = array_map('strval', array_keys($cleanIds));
    if (empty($idList)) {
        return 0;
    }

    $delStmt = $pdo->prepare('DELETE FROM devices WHERE id_9 = ?');
    $deleted = 0;
    foreach ($idList as $id) {
        $mp = ld_block_marker_path($storageDir, $id);
        if (is_file($mp)) {
            @unlink($mp);
        }
        $delStmt->execute([$id]);
        if ($delStmt->rowCount() > 0) {
            $deleted++;
        }
    }

    $effCfg = $cfg;
    if ($effCfg === null && function_exists('ld_is_installed') && ld_is_installed()) {
        $effCfg = ld_config();
    }
    if (is_array($effCfg)) {
        $extBase = ld_external_relay_base($effCfg);
        $token = ld_external_relay_admin_token($effCfg);
        if ($extBase !== '' && $token !== '') {
            $resp = ld_external_relay_http(
                $extBase,
                $token,
                'POST',
                '/admin/delete',
                (string)json_encode(['device_ids' => $idList]),
                3.0,
                'application/json'
            );
            if ($resp['status'] === 200 && $resp['body'] !== '') {
                $data = json_decode($resp['body'], true);
                if (is_array($data) && isset($data['deleted'])) {
                    $deleted = max($deleted, (int)$data['deleted']);
                }
            }
        }
    }
    return $deleted;
}

function ld_delete_inactive_devices(PDO $pdo, int $days): int
{
    $days = max(1, $days);
    $cutoff = date('Y-m-d H:i:s', time() - $days * 86400);
    $stmt = $pdo->prepare('DELETE FROM devices WHERE last_seen < ?');
    $stmt->execute([$cutoff]);
    return $stmt->rowCount();
}

function ld_generate_secret(int $length = 32): string
{
    return bin2hex(random_bytes(max(16, intdiv($length, 2))));
}

function ld_is_https(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https');
}

function ld_start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    @ini_set('session.use_strict_mode', '1');
    @ini_set('session.use_only_cookies', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => ld_is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function ld_security_headers(): void
{
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
}

function ld_base_url(): string
{
    $scheme = ld_is_https() ? 'https' : 'http';
    $host = (string)($_SERVER['HTTP_HOST'] ?? 'desk.hostnet.space');
    $dir = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    return $scheme . '://' . $host . ($dir === '' ? '' : $dir);
}

function ld_lower(string $s): string
{
    return function_exists('mb_strtolower') ? mb_strtolower($s, 'UTF-8') : strtolower($s);
}

function ld_substr(string $s, int $start, int $len): string
{
    return function_exists('mb_substr') ? mb_substr($s, $start, $len, 'UTF-8') : substr($s, $start, $len);
}

function ld_ensure_user_group(PDO $pdo, int $userId, string $name): string
{
    $clean = trim($name);
    if ($clean === '' || in_array(ld_lower($clean), ['усі', 'все', 'all'], true)) {
        $clean = 'Загальні';
    }
    $clean = ld_substr($clean, 0, 120);
    $stmt = $pdo->prepare('SELECT name FROM user_groups WHERE user_id = ?');
    $stmt->execute([$userId]);
    $cleanLow = ld_lower($clean);
    foreach ($stmt->fetchAll() as $row) {
        if (ld_lower(trim((string)$row['name'])) === $cleanLow) {
            return (string)$row['name'];
        }
    }
    $ins = $pdo->prepare('INSERT INTO user_groups (user_id, name, created_at) VALUES (?, ?, ?)');
    $ins->execute([$userId, $clean, ld_now()]);
    return $clean;
}

function ld_get_incoming_group_shares(PDO $pdo, int $targetUserId): array
{
    $stmt = $pdo->prepare('
        SELECT s.id AS share_id,
               s.group_id,
               s.owner_user_id,
               u.username AS owner_username,
               g.name AS group_name
        FROM user_group_shares s
        INNER JOIN user_groups g ON g.id = s.group_id AND g.user_id = s.owner_user_id
        INNER JOIN users u ON u.id = s.owner_user_id
        WHERE s.target_user_id = ?
          AND s.is_blocked = 0
          AND u.is_blocked = 0
        ORDER BY LOWER(u.username), LOWER(g.name)
    ');
    $stmt->execute([$targetUserId]);
    return $stmt->fetchAll();
}

function ld_get_outgoing_group_shares(PDO $pdo, int $ownerUserId): array
{
    $stmt = $pdo->prepare('
        SELECT s.id AS share_id,
               s.group_id,
               g.name AS group_name,
               s.target_user_id,
               u.username AS target_username,
               u.email AS target_email,
               s.is_blocked,
               s.created_at
        FROM user_group_shares s
        INNER JOIN user_groups g ON g.id = s.group_id AND g.user_id = s.owner_user_id
        INNER JOIN users u ON u.id = s.target_user_id
        WHERE s.owner_user_id = ?
        ORDER BY LOWER(g.name), LOWER(u.username)
    ');
    $stmt->execute([$ownerUserId]);
    return $stmt->fetchAll();
}
