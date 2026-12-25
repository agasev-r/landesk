<?php
/**
 * Політика конфіденційності LanDesk (UA / EN) — для Google Play Console та сайту desk.hostnet.space.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/lang.php';

$lang = ld_site_lang();
$installed = ld_is_installed();
$cfg = $installed ? ld_config() : [];
$siteTitle = (string)($cfg['site_title'] ?? 'desk.hostnet.space');
?>
<!DOCTYPE html>
<html lang="<?= ld_h($lang) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $lang === 'en' ? 'Privacy Policy' : 'Політика конфіденційності' ?> — LanDesk</title>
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
        <nav class="nav-links">
            <a class="btn btn-secondary btn-sm" href="index.php"><?= $lang === 'en' ? 'Home' : 'На головну' ?></a>
            <a class="btn btn-secondary btn-sm" href="<?= ld_h(ld_lang_url($lang === 'uk' ? 'en' : 'uk')) ?>">
                <?= $lang === 'uk' ? 'EN' : 'UA' ?>
            </a>
        </nav>
    </div>
</header>

<main class="container-narrow">
    <article class="card">
        <?php if ($lang === 'en'): ?>
            <h1 style="margin-top:0;">Privacy Policy — LanDesk</h1>
            <p style="color:var(--text-muted);font-size:13px;">Last updated: <?= date('F j, Y') ?></p>

            <p><strong>LanDesk</strong> (<code>space.hostnet.landesk</code>) provides end-to-end encrypted remote desktop viewing and control between Windows computers and Android devices via <code><?= ld_h($siteTitle) ?></code> or direct local network connections.</p>

            <h2>1. Data We Process</h2>
            <ul>
                <li><strong>Device identifier &amp; connectivity metadata:</strong> A randomly generated 9-digit device ID, local/public IP address, device model/hostname, app version, and connection timestamps are processed to route sessions and display online status.</li>
                <li><strong>Optional Cloud Account:</strong> If you choose to create an account, we store your username, email address, securely hashed password, and your encrypted address book (saved device IDs, labels, groups, and passwords). You may use LanDesk locally without registering.</li>
                <li><strong>Remote sessions:</strong> Screen frames, input events, and clipboard content are encrypted end-to-end using <code>X25519 + HKDF-SHA256 + AES-256-GCM</code>. We do not record, inspect, or store screen content on our servers.</li>
            </ul>

            <h2>2. Android AccessibilityService Disclosure</h2>
            <p>LanDesk optionally uses Android's <strong>AccessibilityService API</strong> (<code>RemoteControlAccessibilityService</code>) strictly to perform user-initiated remote touch, swipe, scroll, navigation (Back/Home/Recents), and text input actions <strong>only while an active remote support session is authenticated and running</strong>.</p>
            <ul>
                <li>It does <strong>not</strong> collect, transmit, or sell personal or sensitive user data outside an active session.</li>
                <li>It does <strong>not</strong> read screen contents in the background or alter device settings without your explicit interaction.</li>
                <li>You can disable this permission at any time in Android Settings → Accessibility → LanDesk.</li>
            </ul>

            <h2>3. Screen Capture (MediaProjection)</h2>
            <p>Screen sharing via Android's <strong>MediaProjection API</strong> runs only after you explicitly press <em>Start screen sharing</em> and grant the system capture dialog. A persistent foreground notification with a <em>Stop</em> button is always displayed during sharing.</p>

            <h2>4. Data Retention &amp; Deletion</h2>
            <p>Temporary connection logs are retained for up to 30 days for security and abuse prevention. You may request deletion of your cloud account and stored contacts at any time by contacting us below.</p>

            <h2>5. Contact Developer</h2>
            <p>
                Email: <a href="mailto:roman@hostnet.space">roman@hostnet.space</a><br>
                Telegram: <a href="https://t.me/agasev" target="_blank" rel="noopener">t.me/agasev</a><br>
                Phone: <a href="tel:+380669919970">+380669919970</a>
            </p>
        <?php else: ?>
            <h1 style="margin-top:0;">Політика конфіденційності — LanDesk</h1>
            <p style="color:var(--text-muted);font-size:13px;">Останнє оновлення: <?= date('d.m.Y') ?></p>

            <p><strong>LanDesk</strong> (<code>space.hostnet.landesk</code>) забезпечує захищений віддалений перегляд і керування комп’ютерами Windows та смартфонами Android через <code><?= ld_h($siteTitle) ?></code> або напряму в локальній мережі.</p>

            <h2>1. Які дані обробляються</h2>
            <ul>
                <li><strong>Ідентифікатор пристрою та технічні дані підключення:</strong> випадково згенерований 9-значний ID, локальна/зовнішня IP-адреса, модель/ім’я пристрою, версія додатку та час з’єднання — для маршрутизації сеансів і відображення онлайн-статусу.</li>
                <li><strong>Хмарний акаунт (необов’язково):</strong> якщо ви реєструєтесь для хмарної книги контактів, зберігаються логін, email, хеш пароля та ваші контакти (назви, ID/IP, групи, паролі у зашифрованому вигляді). Програмою можна користуватися й без реєстрації.</li>
                <li><strong>Вміст віддалених сеансів:</strong> кадри екрана, події керування та буфер обміну шифруються наскрізним шифруванням <code>X25519 + HKDF-SHA256 + AES-256-GCM</code>. Ми не записуємо, не переглядаємо і не зберігаємо зображення екрана на сервері.</li>
            </ul>

            <h2>2. Використання Android AccessibilityService</h2>
            <p>Додаток може використовувати <strong>AccessibilityService API</strong> (<code>RemoteControlAccessibilityService</code>) виключно для виконання жестів натискання, свайпів, прокрутки, кнопок навігації (Назад / Додому / Недавні) та введення тексту <strong>лише під час активного авторизованого сеансу віддаленої допомоги</strong>.</p>
            <ul>
                <li>Сервіс <strong>не</strong> збирає, не передає і не продає особисті чи конфіденційні дані поза активним сеансом.</li>
                <li>Сервіс <strong>не</strong> зчитує вміст екрана у фоновому режимі та не змінює налаштування без вашої участі.</li>
                <li>Ви можете будь-коли вимкнути цей дозвіл у меню Android: Налаштування → Спеціальні можливості → LanDesk.</li>
            </ul>

            <h2>3. Захоплення екрана (MediaProjection)</h2>
            <p>Трансляція екрана через <strong>MediaProjection API</strong> запускається виключно після того, як ви натиснете <em>Увімкнути доступ до екрана</em> та підтвердите системний запит Android. Під час трансляції завжди показується постійне сповіщення з кнопкою <em>Зупинити</em>.</p>

            <h2>4. Зберігання та видалення даних</h2>
            <p>Тимчасові журнали підключень зберігаються до 30 днів для безпеки. Ви можете будь-коли запросити повне видалення акаунту та збережених контактів, звернувшись за контактами нижче.</p>

            <h2>5. Контакти розробника</h2>
            <p>
                Email: <a href="mailto:roman@hostnet.space">roman@hostnet.space</a><br>
                Telegram: <a href="https://t.me/agasev" target="_blank" rel="noopener">t.me/agasev</a><br>
                Телефон: <a href="tel:+380669919970">+380669919970</a>
            </p>
        <?php endif; ?>
    </article>
</main>

<footer class="footer">
    <div class="footer-inner">
        <div><strong>LanDesk</strong> &copy; <?= date('Y') ?> <?= ld_h($siteTitle) ?></div>
        <div class="contacts-list">
            <a href="privacy.php"><?= $lang === 'en' ? 'Privacy Policy' : 'Політика конфіденційності' ?></a>
            <a href="https://t.me/agasev" target="_blank" rel="noopener">t.me/agasev</a>
            <a href="mailto:roman@hostnet.space">roman@hostnet.space</a>
        </div>
    </div>
</footer>
</body>
</html>
