<?php
/**
 * Спільна бібліотека конфігурації та бази даних LanRelay (MySQL / MariaDB або SQLite).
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
        $dbPath = (string)($c['sqlite_path'] ?? (LANDESK_STORAGE . '/lanrelay.sqlite'));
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
                    ld_ensure_schema($pdo, $driver, $c);
                } catch (Throwable $e) {
                    // ignore if read-only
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

function ld_ensure_schema(PDO $pdo, string $driver, ?array $cfg = null): void
{
    if ($driver === 'mysql') {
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
                pending_email VARCHAR(190) NOT NULL DEFAULT '',
                email_change_code VARCHAR(16) NOT NULL DEFAULT '',
                email_change_token VARCHAR(64) NOT NULL DEFAULT '',
                email_change_expires VARCHAR(32) NOT NULL DEFAULT '',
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
                INDEX idx_lr_sess_uid (user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS audit_log (
                id INT AUTO_INCREMENT PRIMARY KEY,
                actor VARCHAR(64) NOT NULL DEFAULT '',
                action VARCHAR(64) NOT NULL,
                details VARCHAR(500) NOT NULL DEFAULT '',
                ip VARCHAR(64) NOT NULL DEFAULT '',
                created_at VARCHAR(32) NOT NULL,
                INDEX idx_lr_audit_created (created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
    } else {
        $pdo->exec("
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
                pending_email TEXT NOT NULL DEFAULT '',
                email_change_code TEXT NOT NULL DEFAULT '',
                email_change_token TEXT NOT NULL DEFAULT '',
                email_change_expires TEXT NOT NULL DEFAULT '',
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
            CREATE INDEX IF NOT EXISTS idx_lr_sess_uid ON user_sessions (user_id);
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '',
                ip TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
        ");
    }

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
    ld_ensure_schema($pdo, $driver, ld_config());
}

function ld_audit(PDO $pdo, string $actor, string $action, string $details = ''): void
{
    try {
        $pdo->prepare('INSERT INTO audit_log (actor, action, details, ip, created_at) VALUES (?, ?, ?, ?, ?)')
            ->execute([substr($actor, 0, 64), substr($action, 0, 64), substr($details, 0, 500), ld_client_ip(), ld_now()]);
    } catch (Throwable $e) {
        // ignore
    }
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

function ld_base_url(): string
{
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    $scheme = $https ? 'https' : 'http';
    $host = (string)($_SERVER['HTTP_HOST'] ?? 'lan.hostnet.space');
    $dir = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    return $scheme . '://' . $host . ($dir === '' ? '' : $dir);
}

function ld_security_headers(): void
{
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: same-origin');
}

function ld_start_session(): void
{
    if (session_status() === PHP_SESSION_NONE) {
        $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
        session_name('lanrelay_sid');
        session_set_cookie_params([
            'httponly' => true,
            'samesite' => 'Lax',
            'secure' => $https,
            'path' => '/',
        ]);
        @session_start();
    }
}

function ld_external_relay_base(array $cfg): string
{
    if (array_key_exists('external_relay_url', $cfg)) {
        $u = rtrim(trim((string)$cfg['external_relay_url']), '/');
        $u = preg_replace('#/relay\.php$#i', '', $u) ?? $u;
        return rtrim($u, '/');
    }
    return 'https://relay.hostnet.space';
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
