<?php
/**
 * Головна сторінка LanDesk (desk.hostnet.space) — UA / EN.
 * Сучасний світлий дизайн без технічних деталей бэкенду та без публічної адмін-кнопки.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/lang.php';

$lang = ld_site_lang();
$installed = ld_is_installed();
$cfg = $installed ? ld_config() : [];
$siteTitle = (string)($cfg['site_title'] ?? 'desk.hostnet.space');

$exePath = __DIR__ . '/downloads/LanDesk.exe';
$exeExists = is_file($exePath);
$exeSizeMb = $exeExists ? number_format(filesize($exePath) / (1024 * 1024), 1) : '';
$exeDate = $exeExists ? date('d.m.Y', filemtime($exePath)) : '';
$exeMtime = $exeExists ? (int)filemtime($exePath) : 0;

$clientExePath = __DIR__ . '/downloads/LanDeskClient.exe';
$clientExeExists = is_file($clientExePath);
$clientExeSizeMb = $clientExeExists ? number_format(filesize($clientExePath) / (1024 * 1024), 1) : '';
$clientExeDate = $clientExeExists ? date('d.m.Y', filemtime($clientExePath)) : '';
$clientExeMtime = $clientExeExists ? (int)filemtime($clientExePath) : 0;

$apkPath = __DIR__ . '/downloads/LanDesk.apk';
$apkExists = is_file($apkPath);
$apkSizeMb = $apkExists ? number_format(filesize($apkPath) / (1024 * 1024), 1) : '';
$apkDate = $apkExists ? date('d.m.Y', filemtime($apkPath)) : '';
$apkMtime = $apkExists ? (int)filemtime($apkPath) : 0;

$relayExePath = __DIR__ . '/downloads/LanRelay.exe';
$relayExeExists = is_file($relayExePath);
$relayExeSizeMb = $relayExeExists ? number_format(filesize($relayExePath) / (1024 * 1024), 1) : '';
$relayExeMtime = $relayExeExists ? (int)filemtime($relayExePath) : 0;

$relayApkPath = __DIR__ . '/downloads/LanRelay.apk';
$relayApkExists = is_file($relayApkPath);
$relayApkSizeMb = $relayApkExists ? number_format(filesize($relayApkPath) / (1024 * 1024), 1) : '';
$relayApkMtime = $relayApkExists ? (int)filemtime($relayApkPath) : 0;

$versionsFile = __DIR__ . '/downloads/versions.json';
$versionsData = [];
if (is_file($versionsFile)) {
    $vDecoded = json_decode((string)@file_get_contents($versionsFile), true);
    if (is_array($vDecoded)) {
        $versionsData = $vDecoded;
    }
}
$latestVersion = trim((string)($versionsData['latest_version'] ?? '2.2.0')) ?: '2.2.0';
$appVersions = isset($versionsData['apps']) && is_array($versionsData['apps']) ? $versionsData['apps'] : [];
$getAppVer = static function (string $key) use ($appVersions, $latestVersion): string {
    $v = trim((string)($appVersions[$key]['version'] ?? ''));
    return $v !== '' ? $v : $latestVersion;
};
$verLandesk = $getAppVer('landesk');
$verClient = $getAppVer('landesk_client');
$verRelay = $getAppVer('lanrelay');
$verApk = $getAppVer('landesk_apk');
$verRelayApk = $getAppVer('lanrelay_apk');

$latestMtime = max($exeMtime, $clientExeMtime, $apkMtime, $relayExeMtime, $relayApkMtime);
$latestDate = $latestMtime > 0 ? date('d.m.Y', $latestMtime) : '';

$T = $lang === 'en' ? [
    'title' => 'LanDesk — Remote Desktop & LanRelay',
    'nav_features' => 'Features',
    'nav_lanrelay' => 'LanRelay',
    'nav_guide' => 'How it works',
    'nav_contacts' => 'Contacts',
    'nav_account' => 'Account',
    'eyebrow' => "v{$latestVersion} · Windows · Android · Web · LanRelay",
    'h1_a' => 'Instant remote access',
    'h1_b' => 'by 9-digit ID or IP',
    'hero_sub' => 'Fast remote desktop and private virtual networks (LanRelay) for Windows PCs, servers, Android smartphones, and your browser. Protected with end-to-end encryption — ready in seconds.',
    'dl_client_t' => 'LanDesk Client (Windows)',
    'dl_client_s' => 'LanDeskClient.exe · Client only + Settings',
    'dl_win_t' => 'LanDesk (Full)',
    'dl_win_s' => 'LanDesk.exe · Admin + Client',
    'dl_and_t' => 'Download for Android',
    'dl_and_s' => 'LanDesk.apk · Android 8.0+',
    'dl_lr_t' => 'LanRelay (Network)',
    'dl_lr_s' => 'LanRelay.exe · PC / Domain / Service',
    'dl_lr_apk_t' => 'LanRelay (Android VPN)',
    'dl_lr_apk_s' => 'LanRelay.apk · Private LAN & Exit Node',
    'open_web' => 'Open Web Address Book →',
    'updated' => 'Updated',
    'no_exe' => 'LanDesk.exe coming soon',
    't_e2e' => 'E2E Encryption',
    't_fast' => 'No install required',
    't_lang' => 'UA / EN Interface',
    'online' => 'Online',
    'chip_both' => 'PIN + custom password',
    'chip_rot' => 'Auto PIN rotation',
    'chip_lr' => 'LanRelay VPN',
    'plat_h' => 'One tool across all your devices',
    'plat_p' => 'Connect from office, home, or on the go — desktop, private network, mobile, or right inside the browser.',
    'p1_h' => 'Windows Desktop',
    'p1_p' => 'Choose the lightweight LanDesk Client (no admin panel, with Settings) for clients, or full LanDesk (with Address Book & Admin panel). Both support Quick Start and 1-click Install.',
    'p1_l_client' => 'Get LanDeskClient.exe (Client) →',
    'p1_l' => 'Get LanDesk.exe (Full) →',
    'p_lr_h' => 'LanRelay — Private Networks',
    'p_lr_p' => 'Dedicated virtual LAN apps for Windows & Android with a permanent 100.64.x.y IP, Exit Node internet routing, VRF subnets, and built-in firewall. Separate teal network icon — easy to tell apart from LanDesk.',
    'p_lr_l_dl' => 'Get LanRelay.exe (Windows) →',
    'p_lr_l_apk' => 'Get LanRelay.apk (Android) →',
    'p_lr_l_web' => 'Manage networks in Account →',
    'p2_h' => 'Android Mobile',
    'p2_p' => 'Control Windows computers by touch or virtual trackpad with LanDesk, or join your private 100.64.0.0/10 network & Exit Node with the separate LanRelay VPN app.',
    'p2_l' => 'Get LanDesk.apk (Remote) →',
    'p2_l_lr' => 'Get LanRelay.apk (Network) →',
    'p3_h' => 'Web Portal & Cloud Book',
    'p3_p' => 'View live online status, manage encrypted contacts & groups, share groups with teammates, and connect directly in the browser.',
    'p3_l' => 'Open Account →',
    'feat_h' => 'Everything you need for daily support',
    'feat_p' => 'Clean interface without bloat, built for fast remote help, private networks, and IT teams.',
    'f1_h' => '9-digit ID & direct IP',
    'f1_p' => 'Reach any computer over the internet using a 9-digit ID, or connect directly by local IP inside your office LAN.',
    'f2_h' => 'Dual password protection',
    'f2_p' => 'Use a one-time 4-digit PIN (auto-rotated after each session) and your own permanent password simultaneously.',
    'f3_h' => 'Cloud Contacts & Sharing',
    'f3_p' => 'Organize devices into groups, save encrypted passwords, and share selected groups with colleagues by login or email.',
    'f4_h' => 'Two-pane File Manager',
    'f4_p' => 'Transfer files and folders in both directions with a classic side-by-side local/remote panel plus clipboard sync.',
    'f5_h' => 'Client-Only & View-Only',
    'f5_p' => 'Give clients the dedicated LanDesk Client without the admin panel (with full Settings), or switch modes in the full app. View-Only mode lets you inspect screens safely.',
    'f6_h' => 'End-to-End Encryption',
    'f6_p' => 'Every screen frame, keystroke, and clipboard message is encrypted device-to-device with X25519 + AES-256-GCM.',
    'f7_h' => 'LanRelay Private Networks (100.64.0.0/10)',
    'f7_p' => 'Every PC gets a hardware-bound permanent IP and stays isolated by default. Join groups with an LD-XXXX-XXXX invite code in Mesh or Admin-Only mode — inside LanDesk or standalone LanRelay.exe.',
    'f8_h' => 'VRF Routing & Exit Node',
    'f8_p' => 'Route specific domains (FQDN), office subnets, or full internet traffic through a Gateway PC with automatic backup failover, configured centrally in your web account.',
    'f9_h' => 'Firewall, AD Domain & Windows Server',
    'f9_p' => 'Built-in per-network firewall (Open / Strict / Stealth plus port and IP rules). Universal install for regular PCs, AD domain users, and 24/7 Windows Server services with session picker.',
    'lr_h' => 'LanRelay — Private virtual LAN without port forwarding',
    'lr_p' => 'Every device receives an isolated permanent IP (100.64.x.y) and cannot see or ping other devices until explicitly joined into a group by invite code.',
    'lr1_t' => 'Permanent 100.64.x.y IP',
    'lr1_d' => 'Launch LanDesk, LanRelay.exe (Windows), or LanRelay.apk (Android) — your private IP is bound to hardware and stays identical even after reinstalling.',
    'lr2_t' => 'Create a network in Account',
    'lr2_d' => 'Open the LanRelay tab in your web account, create a Mesh (all see all) or Admin-Only group, and copy the LD-XXXX-XXXX invite code.',
    'lr3_t' => 'Connect PCs, AD domain or servers',
    'lr3_d' => 'Paste the invite code and turn on the tunnel. Install per-user, for all AD domain users, or as a 24/7 Windows Server service.',
    'lr4_t' => 'VRF routes & firewall',
    'lr4_d' => 'Configure FQDN domain routes, office subnets, or Exit Node with failover in your account, and restrict incoming ports in the built-in client firewall.',
    'lr_cta_web' => 'Manage networks in Account →',
    'guide_h' => 'Start in under a minute',
    'guide_p' => 'No complicated setup or router configuration required.',
    's1_t' => 'Launch LanDesk',
    's1_d' => 'Download and open on Windows or Android — works immediately or install with one click.',
    's2_t' => 'Share ID & PIN',
    's2_d' => 'Send your 9-digit ID (or local IP) and 4-digit PIN shown on the main card.',
    's3_t' => 'Connect in 1 click',
    's3_d' => 'Enter the ID and password, choose Control or View-Only, and you are connected.',
    's4_t' => 'Save & Stay Ready',
    's4_d' => 'Keep LanDesk in the tray — hover the icon anytime to see your rounded ID, IP & PIN card.',
    'contacts_h' => 'Support & Contacts',
    'contacts_p' => 'Need help, setup advice, or want to suggest an improvement? Reach out directly:',
    'tg' => 'Telegram',
    'phone' => 'Phone',
    'email' => 'Email',
    'privacy' => 'Privacy Policy',
] : [
    'title' => 'LanDesk — Віддалений робочий стіл і LanRelay',
    'nav_features' => 'Можливості',
    'nav_lanrelay' => 'LanRelay',
    'nav_guide' => 'Як працює',
    'nav_contacts' => 'Контакти',
    'nav_account' => 'Акаунт',
    'eyebrow' => "v{$latestVersion} · Windows · Android · Web · LanRelay",
    'h1_a' => 'Швидкий віддалений доступ',
    'h1_b' => 'за 9-значним ID або IP',
    'hero_sub' => 'Легкий додаток для віддаленого керування та приватних віртуальних мереж (LanRelay) для ПК Windows, серверів, смартфонів Android і браузера. Захищений наскрізним шифруванням.',
    'dl_client_t' => 'LanDesk Client (Для клієнтів)',
    'dl_client_s' => 'LanDeskClient.exe · Без адмін-панелі + Налаштування',
    'dl_win_t' => 'LanDesk (Повна)',
    'dl_win_s' => 'LanDesk.exe · Адмін + Клієнт',
    'dl_and_t' => 'Завантажити для Android',
    'dl_and_s' => 'LanDesk.apk · Android 8.0+',
    'dl_lr_t' => 'LanRelay (мережа)',
    'dl_lr_s' => 'LanRelay.exe · ПК / Домен / Сервер',
    'dl_lr_apk_t' => 'LanRelay (Android VPN)',
    'dl_lr_apk_s' => 'LanRelay.apk · Приватна мережа та Exit Node',
    'open_web' => 'Відкрити веб-довідник →',
    'updated' => 'Оновлено',
    'no_exe' => 'LanDesk.exe скоро буде доступний',
    't_e2e' => 'Наскрізне шифрування',
    't_fast' => 'Запуск без встановлення',
    't_lang' => 'UA / EN інтерфейс',
    'online' => 'Онлайн',
    'chip_both' => 'PIN + постійний пароль',
    'chip_rot' => 'Автозміна PIN',
    'chip_lr' => 'LanRelay VPN',
    'plat_h' => 'Одна система для всіх ваших пристроїв',
    'plat_p' => 'Підключайтеся з офісу, дому чи в дорозі — з комп’ютера, приватної мережі, телефону або прямо у браузері.',
    'p1_h' => 'Windows (ПК та ноутбуки)',
    'p1_p' => 'Обирайте легку клієнтську версію LanDesk Client (без адмін-панелі, з налаштуваннями) або повний LanDesk (із книгою контактів та панеллю адміна).',
    'p1_l_client' => 'Завантажити LanDeskClient.exe (Клієнт) →',
    'p1_l' => 'Завантажити LanDesk.exe (Повна) →',
    'p_lr_h' => 'LanRelay — Приватні мережі',
    'p_lr_p' => 'Окремі додатки для Windows та Android із постійним IP 100.64.x.y, виходом в інтернет через Exit Node, VRF-маршрутами та фаєрволом. Окрема бірюзова іконка — не плутається з LanDesk.',
    'p_lr_l_dl' => 'Завантажити LanRelay.exe (Windows) →',
    'p_lr_l_apk' => 'Завантажити LanRelay.apk (Android) →',
    'p_lr_l_web' => 'Відкрити мережі в акаунті →',
    'p2_h' => 'Android (телефони)',
    'p2_p' => 'Керуйте комп’ютерами з LanDesk або підключайтесь до приватної мережі 100.64.0.0/10 і виходьте в інтернет через свій шлюз в окремому додатку LanRelay.',
    'p2_l' => 'Завантажити LanDesk.apk (Віддалений доступ) →',
    'p2_l_lr' => 'Завантажити LanRelay.apk (Приватна мережа) →',
    'p3_h' => 'Веб-кабінет і хмарна книга',
    'p3_p' => 'Живий онлайн-статус пристроїв, групи та спільний доступ із колегами, а також підключення прямо через браузер.',
    'p3_l' => 'Відкрити акаунт →',
    'feat_h' => 'Усе потрібне для щоденної підтримки',
    'feat_p' => 'Акуратний інтерфейс без зайвих налаштувань — для швидкої допомоги, приватних мереж та IT-команд.',
    'f1_h' => '9-значний ID та локальний IP',
    'f1_p' => 'Підключайтеся через інтернет за 9-значним ID або напряму за локальним IP у мережі офісу чи дому.',
    'f2_h' => 'Подвійний захист паролем',
    'f2_p' => 'Одночасно працюють одноразовий 4-значний PIN (автооновлення після сеансу) та ваш постійний пароль.',
    'f3_h' => 'Хмарні контакти та спільні групи',
    'f3_p' => 'Зберігайте пристрої у групах із зашифрованими паролями та діліться потрібними групами з колегами за логіном або email.',
    'f4_h' => 'Двопанельний файловий менеджер',
    'f4_p' => 'Передавайте файли та папки в обидва боки у зручних панелях «Локальний / Віддалений» і синхронізуйте буфер обміну.',
    'f5_h' => 'Клієнтська версія та «Перегляд»',
    'f5_p' => 'Окрема програма LanDesk Client без адмін-панелі (з налаштуваннями) для клієнтів та режим безпечного перегляду без керування.',
    'f6_h' => 'Наскрізне шифрування',
    'f6_p' => 'Кожен кадр екрана, натискання клавіш і буфер обміну шифруються між пристроями за стандартом X25519 + AES-256-GCM.',
    'f7_h' => 'Приватні мережі LanRelay (100.64.0.0/10)',
    'f7_p' => 'Кожен ПК отримує постійний IP із прив’язкою до заліза та ізольований за замовчуванням. Додавайте в групу за кодом LD-XXXX-XXXX (Mesh або лише для адміна) — у LanDesk чи окремому LanRelay.exe.',
    'f8_h' => 'Маршрутизація VRF та Exit Node',
    'f8_p' => 'Спрямовуйте потрібні домени (FQDN), офісні підмережі або весь інтернет-трафік через ПК-шлюз із резервним перемиканням — керування з веб-кабінету.',
    'f9_h' => 'Фаєрвол, Домен AD та Windows Server',
    'f9_p' => 'Вбудований фаєрвол для кожної мережі (Відкрито / Строгий / Стелс + правила портів та IP). Універсальне встановлення для ПК, домену AD та служби Windows Server 24/7 з вибором сесії.',
    'lr_h' => 'LanRelay — приватна мережа без прокидання портів',
    'lr_p' => 'Кожен пристрій отримує ізольований постійний IP (100.64.x.y) і не бачить та не пінгує інші ПК, доки ви не додасте його в групу за кодом запрошення.',
    'lr1_t' => 'Постійний IP 100.64.x.y',
    'lr1_d' => 'Запустіть LanDesk, LanRelay.exe (Windows) або LanRelay.apk (Android) — приватний IP прив’язується до заліза й не змінюється навіть після перевстановлення.',
    'lr2_t' => 'Створіть мережу в акаунті',
    'lr2_d' => 'У вкладці LanRelay веб-кабінету створіть групу Mesh (усі бачать усіх) або Admin-Only та скопіюйте код запрошення LD-XXXX-XXXX.',
    'lr3_t' => 'Підключіть ПК, домен або сервер',
    'lr3_d' => 'Вставте код запрошення та увімкніть тунель. Ставиться для користувача, для всіх користувачів домену AD або як служба Windows Server 24/7.',
    'lr4_t' => 'VRF-маршрути та фаєрвол',
    'lr4_d' => 'Налаштуйте в кабінеті маршрути за доменами (FQDN), офісні підмережі або Exit Node з резервуванням, а вбудований фаєрвол клієнта захистить порти.',
    'lr_cta_web' => 'Керувати мережами в акаунті →',
    'guide_h' => 'Початок роботи за 1 хвилину',
    'guide_p' => 'Без складних налаштувань та прокидання портів на роутері.',
    's1_t' => 'Запустіть LanDesk',
    's1_d' => 'Завантажте на Windows або Android — працює одразу або встановлюється в один клік.',
    's2_t' => 'Передайте ID та PIN',
    's2_d' => 'Надішліть 9-значний ID (або IP) і 4-значний PIN, які видно на головній картці.',
    's3_t' => 'Підключення в 1 клік',
    's3_d' => 'Введіть ID і пароль, оберіть «Керування» чи «Тільки перегляд» і працюйте.',
    's4_t' => 'Завжди під рукою',
    's4_d' => 'Згорніть у трей — при наведенні на значок з’являється заокруглена картка з ID, IP і PIN.',
    'contacts_h' => 'Підтримка та контакти',
    'contacts_p' => 'Маєте запитання, потрібна допомога або ідея для покращення? Пишіть напряму:',
    'tg' => 'Telegram',
    'phone' => 'Телефон',
    'email' => 'Email',
    'privacy' => 'Політика конфіденційності',
];
?>
<!DOCTYPE html>
<html lang="<?= ld_h($lang) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= ld_h($T['title']) ?> — <?= ld_h($siteTitle) ?></title>
    <meta name="description" content="<?= ld_h($T['hero_sub']) ?>">
    <link rel="icon" type="image/svg+xml" href="assets/favicon.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <link rel="stylesheet" href="assets/style.css?v=<?= (int)@filemtime(__DIR__ . '/assets/style.css') ?>">
</head>
<body class="ld-body">

<header class="ld-topbar">
    <div class="ld-topbar-inner">
        <a class="brand" href="index.php">
            <img src="assets/favicon.svg" alt="LanDesk" width="32" height="32" style="border-radius:9px;">
            <span>LanDesk</span>
            <span class="badge-lan"><?= ld_h($siteTitle) ?></span>
        </a>
        <nav class="ld-nav">
            <a class="ld-nav-link" href="#features"><?= ld_h($T['nav_features']) ?></a>
            <a class="ld-nav-link" href="#lanrelay"><?= ld_h($T['nav_lanrelay']) ?></a>
            <a class="ld-nav-link" href="#guide"><?= ld_h($T['nav_guide']) ?></a>
            <a class="ld-nav-link" href="#contacts"><?= ld_h($T['nav_contacts']) ?></a>
            <a class="btn btn-secondary btn-sm" href="account.php" style="margin-left:4px;"><?= ld_h($T['nav_account']) ?></a>
            <a class="btn btn-secondary btn-sm" href="<?= ld_h(ld_lang_url($lang === 'uk' ? 'en' : 'uk')) ?>">
                <?= $lang === 'uk' ? 'EN' : 'UA' ?>
            </a>
        </nav>
    </div>
</header>

<main class="ld-container">
    <!-- HERO -->
    <section class="ld-hero">
        <div>
            <div class="ld-eyebrow">
                <span class="ld-pulse-dot"></span>
                <span><?= ld_h($T['eyebrow']) ?></span>
            </div>
            <h1><?= ld_h($T['h1_a']) ?><br><span><?= ld_h($T['h1_b']) ?></span></h1>
            <p class="ld-hero-sub"><?= ld_h($T['hero_sub']) ?></p>

            <div class="ld-dl-row">
                <?php if ($clientExeExists): ?>
                    <a class="ld-btn-dl ld-btn-client" href="downloads/LanDeskClient.exe" download>
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                            <path d="M3 5.5 10.5 4.4v7.1H3V5.5zm8.5-1.2L21 3v8.5h-9.5V4.3zM3 12.5h7.5v7.1L3 18.5v-6zm8.5 0H21V21l-9.5-1.3v-7.2z"/>
                        </svg>
                        <span>
                            <?= ld_h($T['dl_client_t']) ?> <span class="ver-tag" style="margin-left:4px;">v<?= ld_h($verClient) ?></span>
                            <small><?= ld_h($T['dl_client_s']) ?> (<?= ld_h($clientExeSizeMb) ?> MB)</small>
                        </span>
                    </a>
                <?php endif; ?>

                <?php if ($exeExists): ?>
                    <a class="ld-btn-dl ld-btn-win" href="downloads/LanDesk.exe" download>
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                            <path d="M3 5.5 10.5 4.4v7.1H3V5.5zm8.5-1.2L21 3v8.5h-9.5V4.3zM3 12.5h7.5v7.1L3 18.5v-6zm8.5 0H21V21l-9.5-1.3v-7.2z"/>
                        </svg>
                        <span>
                            <?= ld_h($T['dl_win_t']) ?> <span class="ver-tag" style="margin-left:4px;">v<?= ld_h($verLandesk) ?></span>
                            <small><?= ld_h($T['dl_win_s']) ?> (<?= ld_h($exeSizeMb) ?> MB)</small>
                        </span>
                    </a>
                <?php elseif (!$clientExeExists): ?>
                    <span class="ld-btn-dl btn-secondary" style="cursor:default;"><?= ld_h($T['no_exe']) ?></span>
                <?php endif; ?>

                <?php if ($apkExists): ?>
                    <a class="ld-btn-dl ld-btn-and" href="downloads/LanDesk.apk" download>
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                            <path d="M17.6 9.48l1.84-3.18c.16-.31.04-.69-.26-.85a.637.637 0 0 0-.83.22l-1.88 3.24a11.463 11.463 0 0 0-8.94 0L5.65 5.67a.643.643 0 0 0-.87-.2c-.28.18-.37.54-.22.83L6.4 9.48A10.78 10.78 0 0 0 1 18h22a10.78 10.78 0 0 0-5.4-8.52zM7 15.25a1.25 1.25 0 1 1 0-2.5 1.25 1.25 0 0 1 0 2.5zm10 0a1.25 1.25 0 1 1 0-2.5 1.25 1.25 0 0 1 0 2.5z"/>
                        </svg>
                        <span>
                            <?= ld_h($T['dl_and_t']) ?> <span class="ver-tag" style="margin-left:4px;">v<?= ld_h($verApk) ?></span>
                            <small><?= ld_h($T['dl_and_s']) ?> (<?= ld_h($apkSizeMb) ?> MB)</small>
                        </span>
                    </a>
                <?php endif; ?>

                <?php if ($relayExeExists): ?>
                    <a class="ld-btn-dl ld-btn-relay" href="downloads/LanRelay.exe" download>
                        <img src="assets/lanrelay.svg" alt="" width="20" height="20" style="border-radius:5px;">
                        <span>
                            <?= ld_h($T['dl_lr_t']) ?> <span class="ver-tag" style="margin-left:4px;">v<?= ld_h($verRelay) ?></span>
                            <small><?= ld_h($T['dl_lr_s']) ?> (<?= ld_h($relayExeSizeMb) ?> MB)</small>
                        </span>
                    </a>
                <?php endif; ?>

                <?php if ($relayApkExists): ?>
                    <a class="ld-btn-dl ld-btn-relay" href="downloads/LanRelay.apk" download>
                        <img src="assets/lanrelay.svg" alt="" width="20" height="20" style="border-radius:5px;">
                        <span>
                            <?= ld_h($T['dl_lr_apk_t']) ?> <span class="ver-tag" style="margin-left:4px;">v<?= ld_h($verRelayApk) ?></span>
                            <small><?= ld_h($T['dl_lr_apk_s']) ?> (<?= ld_h($relayApkSizeMb) ?> MB)</small>
                        </span>
                    </a>
                <?php endif; ?>
            </div>

            <div style="margin-top:14px;display:flex;align-items:center;gap:16px;flex-wrap:wrap;">
                <a class="ld-btn-ghost" href="account.php"><?= ld_h($T['open_web']) ?></a>
                <?php if ($latestDate !== ''): ?>
                    <span style="font-size:12px;color:#94a3b8;"><?= ld_h($T['updated']) ?>: <?= ld_h($latestDate) ?></span>
                <?php endif; ?>
            </div>

            <div class="ld-trust-row">
                <span class="ld-trust-item">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                    <?= ld_h($T['t_e2e']) ?>
                </span>
                <span class="ld-trust-item">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
                    <?= ld_h($T['t_fast']) ?>
                </span>
                <span class="ld-trust-item">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                    <?= ld_h($T['t_lang']) ?>
                </span>
            </div>
        </div>

        <div class="ld-preview-wrap">
            <div class="ld-window">
                <div class="ld-win-hdr">
                    <span class="ld-win-brand">
                        <img src="assets/favicon.svg" alt="" width="24" height="24" style="border-radius:7px;">
                        LanDesk
                    </span>
                    <span class="ld-online-pill">
                        <span class="ld-pulse-dot" style="width:6px;height:6px;"></span>
                        <?= ld_h($T['online']) ?>
                    </span>
                </div>

                <div class="ld-id-row">
                    <span class="ld-row-key">ID</span>
                    <span class="ld-row-val red">482 910 345</span>
                </div>
                <div class="ld-data-row">
                    <span class="ld-row-key">IP</span>
                    <span class="ld-row-val">192.168.1.50</span>
                </div>
                <div class="ld-data-row">
                    <span class="ld-row-key">VPN</span>
                    <span class="ld-row-val teal">100.64.42.18</span>
                </div>
                <div class="ld-data-row" style="margin-bottom:0;">
                    <span class="ld-row-key">PIN</span>
                    <span class="ld-row-val">7 4 1 9</span>
                </div>

                <div class="ld-win-chips">
                    <span class="ld-chip ok">✓ <?= ld_h($T['chip_both']) ?></span>
                    <span class="ld-chip">↻ <?= ld_h($T['chip_rot']) ?></span>
                    <span class="ld-chip">🌐 <?= ld_h($T['chip_lr']) ?></span>
                </div>
            </div>
        </div>
    </section>

    <!-- PLATFORMS -->
    <section class="ld-section">
        <div class="ld-sec-head">
            <h2><?= ld_h($T['plat_h']) ?></h2>
            <p><?= ld_h($T['plat_p']) ?></p>
        </div>
        <div class="ld-platforms">
            <div class="ld-plat-card">
                <span class="ld-icon-box">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor"><path d="M3 5.5 10.5 4.4v7.1H3V5.5zm8.5-1.2L21 3v8.5h-9.5V4.3zM3 12.5h7.5v7.1L3 18.5v-6zm8.5 0H21V21l-9.5-1.3v-7.2z"/></svg>
                </span>
                <h3><?= ld_h($T['p1_h']) ?></h3>
                <p><?= ld_h($T['p1_p']) ?></p>
                <?php if ($clientExeExists || $exeExists): ?>
                    <div class="ld-plat-links">
                        <?php if ($clientExeExists): ?>
                            <a class="ld-plat-link" style="color:#0284c7;" href="downloads/LanDeskClient.exe" download><?= ld_h($T['p1_l_client']) ?></a>
                        <?php endif; ?>
                        <?php if ($exeExists): ?>
                            <a class="ld-plat-link" href="downloads/LanDesk.exe" download><?= ld_h($T['p1_l']) ?></a>
                        <?php endif; ?>
                    </div>
                <?php endif; ?>
            </div>
            <div class="ld-plat-card">
                <img src="assets/lanrelay.svg" alt="LanRelay" width="44" height="44" style="border-radius:12px;">
                <h3><?= ld_h($T['p_lr_h']) ?></h3>
                <p><?= ld_h($T['p_lr_p']) ?></p>
                <div class="ld-plat-links">
                    <?php if ($relayExeExists): ?>
                        <a class="ld-plat-link" style="color:#0f766e;" href="downloads/LanRelay.exe" download><?= ld_h($T['p_lr_l_dl']) ?></a>
                    <?php endif; ?>
                    <?php if ($relayApkExists): ?>
                        <a class="ld-plat-link" style="color:#0f766e;" href="downloads/LanRelay.apk" download><?= ld_h($T['p_lr_l_apk']) ?></a>
                    <?php endif; ?>
                    <a class="ld-plat-link" style="color:#0284c7;" href="account.php?tab=lanrelay"><?= ld_h($T['p_lr_l_web']) ?></a>
                </div>
            </div>
            <div class="ld-plat-card">
                <span class="ld-icon-box green">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor"><path d="M17.6 9.48l1.84-3.18c.16-.31.04-.69-.26-.85a.637.637 0 0 0-.83.22l-1.88 3.24a11.463 11.463 0 0 0-8.94 0L5.65 5.67a.643.643 0 0 0-.87-.2c-.28.18-.37.54-.22.83L6.4 9.48A10.78 10.78 0 0 0 1 18h22a10.78 10.78 0 0 0-5.4-8.52zM7 15.25a1.25 1.25 0 1 1 0-2.5 1.25 1.25 0 0 1 0 2.5zm10 0a1.25 1.25 0 1 1 0-2.5 1.25 1.25 0 0 1 0 2.5z"/></svg>
                </span>
                <h3><?= ld_h($T['p2_h']) ?></h3>
                <p><?= ld_h($T['p2_p']) ?></p>
                <div class="ld-plat-links">
                    <?php if ($apkExists): ?>
                        <a class="ld-plat-link" style="color:#15803d;" href="downloads/LanDesk.apk" download><?= ld_h($T['p2_l']) ?></a>
                    <?php endif; ?>
                    <?php if ($relayApkExists): ?>
                        <a class="ld-plat-link" style="color:#0f766e;" href="downloads/LanRelay.apk" download><?= ld_h($T['p2_l_lr']) ?></a>
                    <?php endif; ?>
                </div>
            </div>
            <div class="ld-plat-card">
                <span class="ld-icon-box blue">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                </span>
                <h3><?= ld_h($T['p3_h']) ?></h3>
                <p><?= ld_h($T['p3_p']) ?></p>
                <a class="ld-plat-link" style="color:#0284c7;" href="account.php"><?= ld_h($T['p3_l']) ?></a>
            </div>
        </div>
    </section>

    <!-- BENTO FEATURES -->
    <section id="features" class="ld-section">
        <div class="ld-sec-head">
            <h2><?= ld_h($T['feat_h']) ?></h2>
            <p><?= ld_h($T['feat_p']) ?></p>
        </div>
        <div class="ld-bento">
            <div class="ld-feat-card">
                <span class="ld-icon-box"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg></span>
                <h3><?= ld_h($T['f1_h']) ?></h3>
                <p><?= ld_h($T['f1_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box slate"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></span>
                <h3><?= ld_h($T['f2_h']) ?></h3>
                <p><?= ld_h($T['f2_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box blue"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg></span>
                <h3><?= ld_h($T['f3_h']) ?></h3>
                <p><?= ld_h($T['f3_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box green"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg></span>
                <h3><?= ld_h($T['f4_h']) ?></h3>
                <p><?= ld_h($T['f4_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box slate"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></span>
                <h3><?= ld_h($T['f5_h']) ?></h3>
                <p><?= ld_h($T['f5_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></span>
                <h3><?= ld_h($T['f6_h']) ?></h3>
                <p><?= ld_h($T['f6_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box teal"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span>
                <h3><?= ld_h($T['f7_h']) ?></h3>
                <p><?= ld_h($T['f7_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box blue"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="18" r="3"/><circle cx="18" cy="6" r="3"/><path d="M8.6 16.4 15.4 7.6"/><path d="M12 6h6v6"/><path d="M6 12v3"/></svg></span>
                <h3><?= ld_h($T['f8_h']) ?></h3>
                <p><?= ld_h($T['f8_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box green"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></span>
                <h3><?= ld_h($T['f9_h']) ?></h3>
                <p><?= ld_h($T['f9_p']) ?></p>
            </div>
        </div>
    </section>

    <!-- LANRELAY GUIDE -->
    <section id="lanrelay" class="ld-section">
        <div class="ld-sec-head">
            <h2><?= ld_h($T['lr_h']) ?></h2>
            <p><?= ld_h($T['lr_p']) ?></p>
        </div>
        <div class="ld-steps-grid">
            <div class="ld-step-card">
                <span class="ld-step-badge teal">1</span>
                <h3><?= ld_h($T['lr1_t']) ?></h3>
                <p><?= ld_h($T['lr1_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge teal">2</span>
                <h3><?= ld_h($T['lr2_t']) ?></h3>
                <p><?= ld_h($T['lr2_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge teal">3</span>
                <h3><?= ld_h($T['lr3_t']) ?></h3>
                <p><?= ld_h($T['lr3_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge teal">4</span>
                <h3><?= ld_h($T['lr4_t']) ?></h3>
                <p><?= ld_h($T['lr4_d']) ?></p>
            </div>
        </div>
        <div class="ld-relay-cta">
            <?php if ($relayExeExists): ?>
                <a class="ld-btn-dl ld-btn-relay" href="downloads/LanRelay.exe" download>
                    <img src="assets/lanrelay.svg" alt="" width="20" height="20" style="border-radius:5px;">
                    <span>
                        <?= ld_h($T['dl_lr_t']) ?>
                        <small><?= ld_h($T['dl_lr_s']) ?> (<?= ld_h($relayExeSizeMb) ?> MB)</small>
                    </span>
                </a>
            <?php endif; ?>
            <?php if ($relayApkExists): ?>
                <a class="ld-btn-dl ld-btn-relay" href="downloads/LanRelay.apk" download>
                    <img src="assets/lanrelay.svg" alt="" width="20" height="20" style="border-radius:5px;">
                    <span>
                        <?= ld_h($T['dl_lr_apk_t']) ?>
                        <small><?= ld_h($T['dl_lr_apk_s']) ?> (<?= ld_h($relayApkSizeMb) ?> MB)</small>
                    </span>
                </a>
            <?php endif; ?>
            <a class="ld-btn-ghost" href="account.php?tab=lanrelay"><?= ld_h($T['lr_cta_web']) ?></a>
        </div>
    </section>

    <!-- 4-STEP GUIDE -->
    <section id="guide" class="ld-section">
        <div class="ld-sec-head">
            <h2><?= ld_h($T['guide_h']) ?></h2>
            <p><?= ld_h($T['guide_p']) ?></p>
        </div>
        <div class="ld-steps-grid">
            <div class="ld-step-card">
                <span class="ld-step-badge">1</span>
                <h3><?= ld_h($T['s1_t']) ?></h3>
                <p><?= ld_h($T['s1_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge">2</span>
                <h3><?= ld_h($T['s2_t']) ?></h3>
                <p><?= ld_h($T['s2_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge">3</span>
                <h3><?= ld_h($T['s3_t']) ?></h3>
                <p><?= ld_h($T['s3_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge">4</span>
                <h3><?= ld_h($T['s4_t']) ?></h3>
                <p><?= ld_h($T['s4_d']) ?></p>
            </div>
        </div>
    </section>

    <!-- CONTACTS -->
    <section id="contacts" class="ld-section" style="padding-bottom:64px;">
        <div class="ld-contacts-panel">
            <h2 style="margin:0 0 6px;font-size:24px;font-weight:800;letter-spacing:-0.02em;"><?= ld_h($T['contacts_h']) ?></h2>
            <p style="margin:0;color:#64748b;font-size:14.5px;"><?= ld_h($T['contacts_p']) ?></p>
            <div class="ld-contacts-grid">
                <a class="ld-contact-tile" href="https://t.me/agasev" target="_blank" rel="noopener">
                    <span class="ld-icon-box blue" style="width:40px;height:40px;border-radius:10px;">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M9.78 18.65l.28-4.23 7.68-6.92c.34-.31-.07-.46-.52-.19L7.74 13.3 3.64 12c-.88-.25-.89-.86.2-1.3l15.97-6.16c.73-.33 1.43.18 1.15 1.3l-2.72 12.81c-.19.91-.74 1.13-1.5.71L12.6 16.3l-1.99 1.93c-.23.23-.42.42-.83.42z"/></svg>
                    </span>
                    <span>
                        <small><?= ld_h($T['tg']) ?></small>
                        <strong>t.me/agasev</strong>
                    </span>
                </a>
                <a class="ld-contact-tile" href="tel:+380669919970">
                    <span class="ld-icon-box green" style="width:40px;height:40px;border-radius:10px;">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.127.96.361 1.903.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0 1 22 16.92z"/></svg>
                    </span>
                    <span>
                        <small><?= ld_h($T['phone']) ?></small>
                        <strong>+380669919970</strong>
                    </span>
                </a>
                <a class="ld-contact-tile" href="mailto:roman@hostnet.space">
                    <span class="ld-icon-box" style="width:40px;height:40px;border-radius:10px;">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 5L2 7"/></svg>
                    </span>
                    <span>
                        <small><?= ld_h($T['email']) ?></small>
                        <strong>roman@hostnet.space</strong>
                    </span>
                </a>
            </div>
        </div>
    </section>
</main>

<footer class="footer">
    <div class="footer-inner" style="max-width:1180px;">
        <div><strong>LanDesk</strong> &copy; <?= date('Y') ?> <?= ld_h($siteTitle) ?></div>
        <div class="contacts-list">
            <a href="privacy.php"><?= ld_h($T['privacy']) ?></a>
            <a href="https://t.me/agasev" target="_blank" rel="noopener">t.me/agasev</a>
            <a href="tel:+380669919970">+380669919970</a>
            <a href="mailto:roman@hostnet.space">roman@hostnet.space</a>
        </div>
    </div>
</footer>

</body>
</html>
