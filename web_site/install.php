<?php
/**
 * Веб-инсталлятор LanDesk для HestiaCP (SQLite или MySQL / MariaDB).
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';

$alreadyInstalled = ld_is_installed();
$error = '';
$success = false;
$installedSecret = '';
$installedSiteUrl = ld_base_url();

// Системные проверки
$phpOk = version_compare(PHP_VERSION, '7.4.0', '>=');
$hasPdo = extension_loaded('pdo');
$hasSqlite = extension_loaded('pdo_sqlite');
$hasMysql = extension_loaded('pdo_mysql');
if (!is_dir(LANDESK_STORAGE)) {
    @mkdir(LANDESK_STORAGE, 0700, true);
}
$storageWritable = is_dir(LANDESK_STORAGE) && is_writable(LANDESK_STORAGE);

$defaults = [
    'site_title' => 'desk.hostnet.space',
    'db_driver' => $hasSqlite ? 'sqlite' : 'mysql',
    'db_host' => '127.0.0.1',
    'db_port' => '3306',
    'db_name' => '',
    'db_user' => '',
    'db_pass' => '',
    'admin_user' => 'admin',
    'relay_secret' => '1eed8f958d5b1d08af3f90857c4301ac',
];

if (!$alreadyInstalled && $_SERVER['REQUEST_METHOD'] === 'POST') {
    foreach ($defaults as $k => $v) {
        if (isset($_POST[$k])) {
            $defaults[$k] = trim((string)$_POST[$k]);
        }
    }
    $adminPass = (string)($_POST['admin_pass'] ?? '');
    $adminPass2 = (string)($_POST['admin_pass2'] ?? '');

    if (!$phpOk || !$hasPdo || !$storageWritable) {
        $error = 'Проверьте системные требования (PHP 7.4+, PDO, права записи в папку storage/).';
    } elseif ($defaults['db_driver'] === 'sqlite' && !$hasSqlite) {
        $error = 'Расширение pdo_sqlite не установлено. Выберите MySQL / MariaDB.';
    } elseif ($defaults['db_driver'] === 'mysql' && !$hasMysql) {
        $error = 'Расширение pdo_mysql не установлено. Выберите SQLite.';
    } elseif (strlen($defaults['admin_user']) < 2) {
        $error = 'Логин администратора должен быть минимум 2 символа.';
    } elseif (strlen($adminPass) < 6) {
        $error = 'Пароль администратора должен быть минимум 6 символов.';
    } elseif ($adminPass !== $adminPass2) {
        $error = 'Пароли администратора не совпадают.';
    } elseif (strlen($defaults['relay_secret']) < 12) {
        $error = 'Секретный ключ Relay должен быть минимум 12 символов.';
    } else {
        $cfg = [
            'site_title' => $defaults['site_title'] ?: 'desk.hostnet.space',
            'db_driver' => $defaults['db_driver'],
            'sqlite_path' => LANDESK_STORAGE . '/landesk.sqlite',
            'db_host' => $defaults['db_host'] ?: '127.0.0.1',
            'db_port' => (int)($defaults['db_port'] ?: 3306),
            'db_name' => $defaults['db_name'],
            'db_user' => $defaults['db_user'],
            'db_pass' => $defaults['db_pass'],
            'admin_user' => $defaults['admin_user'],
            'admin_pass_hash' => password_hash($adminPass, PASSWORD_DEFAULT),
            'relay_secret' => $defaults['relay_secret'],
            'relay_admin_secret' => '',
            'external_relay_url' => 'https://relay.hostnet.space',
            'relay_storage' => LANDESK_STORAGE . '/relay_queue',
            'room_ttl_sec' => 45,
            'session_ttl_sec' => 120,
            'smtp_host' => 'mail.hostnet.space',
            'smtp_port' => 465,
            'smtp_secure' => 'ssl',
            'smtp_user' => 'desk@hostnet.space',
            'smtp_pass' => 'orrz20054Q+1',
            'smtp_from' => 'desk@hostnet.space',
            'smtp_from_name' => 'LanDesk',
            'installed_at' => ld_now(),
        ];

        try {
            $pdo = ld_pdo($cfg);
            ld_init_schema($pdo, $cfg['db_driver']);

            $queueDir = $cfg['relay_storage'];
            if (!is_dir($queueDir . '/rooms')) {
                @mkdir($queueDir . '/rooms', 0700, true);
            }
            if (!is_dir($queueDir . '/sessions')) {
                @mkdir($queueDir . '/sessions', 0700, true);
            }

            $phpConfig = "<?php\n"
                . "if (!defined('LANDESK_APP')) { http_response_code(403); exit('Forbidden'); }\n"
                . "return " . var_export($cfg, true) . ";\n";
            if (@file_put_contents(LANDESK_CONFIG_FILE, $phpConfig, LOCK_EX) === false) {
                throw new RuntimeException('Не удалось записать storage/config.php');
            }
            @chmod(LANDESK_CONFIG_FILE, 0600);
            @file_put_contents(LANDESK_LOCK_FILE, ld_now(), LOCK_EX);

            $installedSecret = $cfg['relay_secret'];
            $success = true;
            $alreadyInstalled = true;
        } catch (Throwable $e) {
            $error = 'Ошибка подключения к БД или записи конфига: ' . $e->getMessage();
        }
    }
}
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Установка LanDesk — HestiaCP</title>
    <link rel="icon" type="image/svg+xml" href="assets/favicon.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <link rel="stylesheet" href="assets/style.css?v=<?= (int)@filemtime(__DIR__ . '/assets/style.css') ?>">
</head>
<body>
<header class="topbar">
    <div class="topbar-inner">
        <a class="brand" href="index.php">
            <span class="logo-badge">LD</span>
            <span>LanDesk</span>
            <span class="badge-lan">Инсталлятор</span>
        </a>
        <div class="nav-links">
            <a class="btn btn-secondary btn-sm" href="index.php">На главную</a>
        </div>
    </div>
</header>

<main class="container-narrow">
    <?php if ($success): ?>
        <div class="card">
            <h2 style="margin-top:0;">Установка успешно завершена</h2>
            <div class="alert alert-ok">
                База данных создана, админ-кабинет и PHP Relay готовы к работе на <strong><?= ld_h($defaults['site_title']) ?></strong>.
            </div>
            <div class="form-group">
                <label>URL Relay для вставки в настройки LanDesk</label>
                <div class="code-box">https://relay.hostnet.space/relay.php</div>
            </div>
            <div class="form-group">
                <label>Секретный ключ (X-Relay-Token)</label>
                <div class="code-box"><?= ld_h($installedSecret) ?></div>
            </div>
            <div class="alert alert-warn">
                <strong>Безопасность:</strong> для дополнительной защиты удалите файл <code>install.php</code> с сервера после настройки.
                Если на HestiaCP используется чистый Nginx (без Apache), добавьте в конфиг домена:
                <div class="code-box" style="margin-top:6px;">location ~ ^/(storage|lib)/ { deny all; return 403; }</div>
            </div>
            <div class="toolbar-group" style="margin-top:14px;">
                <a class="btn btn-primary" href="admin.php">Открыть админ-кабинет</a>
                <a class="btn btn-secondary" href="index.php">Перейти на сайт</a>
            </div>
        </div>
    <?php elseif ($alreadyInstalled): ?>
        <div class="card">
            <h2 style="margin-top:0;">LanDesk уже установлен</h2>
            <div class="alert alert-info">
                Файл блокировки <code>storage/installed.lock</code> уже существует. Повторная установка отключена из соображений безопасности.
            </div>
            <div class="toolbar-group">
                <a class="btn btn-primary" href="admin.php">Админ-кабинет</a>
                <a class="btn btn-secondary" href="index.php">На главную</a>
            </div>
        </div>
    <?php else: ?>
        <div class="card">
            <h2 style="margin:0 0 6px;">Мастер установки LanDesk Server</h2>
            <p style="margin:0 0 16px;color:var(--text-sec);font-size:14px;">
                Настройка сайта, базы данных устройств (SQLite или MySQL) и PHP Relay для HestiaCP.
            </p>

            <div class="grid-4" style="margin-bottom:16px;">
                <div class="stat-card" style="padding:10px 12px;">
                    <div class="stat-label">PHP <?= ld_h(PHP_VERSION) ?></div>
                    <div style="font-weight:700;color:<?= $phpOk ? 'var(--success)' : 'var(--accent)' ?>;"><?= $phpOk ? 'OK' : 'Нужен 7.4+' ?></div>
                </div>
                <div class="stat-card" style="padding:10px 12px;">
                    <div class="stat-label">SQLite (PDO)</div>
                    <div style="font-weight:700;color:<?= $hasSqlite ? 'var(--success)' : 'var(--warn)' ?>;"><?= $hasSqlite ? 'Доступен' : 'Нет' ?></div>
                </div>
                <div class="stat-card" style="padding:10px 12px;">
                    <div class="stat-label">MySQL (PDO)</div>
                    <div style="font-weight:700;color:<?= $hasMysql ? 'var(--success)' : 'var(--warn)' ?>;"><?= $hasMysql ? 'Доступен' : 'Нет' ?></div>
                </div>
                <div class="stat-card" style="padding:10px 12px;">
                    <div class="stat-label">Запись storage/</div>
                    <div style="font-weight:700;color:<?= $storageWritable ? 'var(--success)' : 'var(--accent)' ?>;"><?= $storageWritable ? 'OK' : 'Нет прав' ?></div>
                </div>
            </div>

            <?php if ($error): ?>
                <div class="alert alert-err"><?= ld_h($error) ?></div>
            <?php endif; ?>

            <form method="post">
                <div class="form-group">
                    <label>Название / домен сайта</label>
                    <input type="text" name="site_title" value="<?= ld_h($defaults['site_title']) ?>" required>
                </div>

                <div class="form-group">
                    <label>Тип базы данных</label>
                    <select name="db_driver" id="db_driver" onchange="toggleDbFields()">
                        <option value="sqlite" <?= $defaults['db_driver'] === 'sqlite' ? 'selected' : '' ?>>SQLite (рекомендуется — без создания БД в HestiaCP)</option>
                        <option value="mysql" <?= $defaults['db_driver'] === 'mysql' ? 'selected' : '' ?>>MySQL / MariaDB (база из панели HestiaCP)</option>
                    </select>
                </div>

                <div id="mysql_fields" style="display:<?= $defaults['db_driver'] === 'mysql' ? 'block' : 'none' ?>;">
                    <div class="form-row-2">
                        <div class="form-group">
                            <label>Хост MySQL</label>
                            <input type="text" name="db_host" value="<?= ld_h($defaults['db_host']) ?>">
                        </div>
                        <div class="form-group">
                            <label>Порт</label>
                            <input type="number" name="db_port" value="<?= ld_h($defaults['db_port']) ?>">
                        </div>
                    </div>
                    <div class="form-group">
                        <label>Имя базы данных</label>
                        <input type="text" name="db_name" value="<?= ld_h($defaults['db_name']) ?>" placeholder="user_landesk">
                    </div>
                    <div class="form-row-2">
                        <div class="form-group">
                            <label>Пользователь БД</label>
                            <input type="text" name="db_user" value="<?= ld_h($defaults['db_user']) ?>" placeholder="user_landesk">
                        </div>
                        <div class="form-group">
                            <label>Пароль БД</label>
                            <input type="password" name="db_pass" value="<?= ld_h($defaults['db_pass']) ?>">
                        </div>
                    </div>
                </div>

                <hr style="border:none;border-top:1px solid var(--border);margin:18px 0;">

                <div class="form-group">
                    <label>Логин администратора (для /admin.php)</label>
                    <input type="text" name="admin_user" value="<?= ld_h($defaults['admin_user']) ?>" required>
                </div>
                <div class="form-row-2">
                    <div class="form-group">
                        <label>Пароль администратора</label>
                        <input type="password" name="admin_pass" minlength="6" required>
                    </div>
                    <div class="form-group">
                        <label>Повторите пароль</label>
                        <input type="password" name="admin_pass2" minlength="6" required>
                    </div>
                </div>

                <div class="form-group">
                    <label>Секретный ключ Relay (X-Relay-Token для клиентов)</label>
                    <input type="text" name="relay_secret" class="mono" value="<?= ld_h($defaults['relay_secret']) ?>" minlength="12" required>
                    <div style="font-size:12px;color:var(--text-muted);margin-top:4px;">Этот ключ уже встроен в LanDesk.exe — оставьте его как есть, чтобы клиенты подключались автоматически.</div>
                </div>

                <button type="submit" class="btn btn-primary" style="width:100%;margin-top:6px;">
                    Установить и создать базу данных
                </button>
            </form>
        </div>
        <script>
        function toggleDbFields() {
            var sel = document.getElementById('db_driver').value;
            document.getElementById('mysql_fields').style.display = (sel === 'mysql') ? 'block' : 'none';
        }
        </script>
    <?php endif; ?>
</main>
</body>
</html>
