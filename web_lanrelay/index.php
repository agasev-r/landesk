<?php
/**
 * Головна сторінка LanRelay (lan.hostnet.space) — UA / EN.
 * Окремий продукт: хмарний роутер, ізольовані мережі 100.64.0.0/10, VRF, WireGuard / L2TP / PPTP.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/lang.php';

$lang = ld_site_lang();
$installed = ld_is_installed();
$cfg = $installed ? ld_config() : [];
$siteTitle = (string)($cfg['site_title'] ?? 'lan.hostnet.space');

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
$latestVersion = trim((string)($versionsData['latest_version'] ?? '2.3.0')) ?: '2.3.0';
$appVersions = isset($versionsData['apps']) && is_array($versionsData['apps']) ? $versionsData['apps'] : [];
$getAppVer = static function (string $key) use ($appVersions, $latestVersion): string {
    $v = trim((string)($appVersions[$key]['version'] ?? ''));
    return $v !== '' ? $v : $latestVersion;
};
$verRelay = $getAppVer('lanrelay');
$verRelayApk = $getAppVer('lanrelay_apk');

$latestMtime = max($relayExeMtime, $relayApkMtime);
$latestDate = $latestMtime > 0 ? date('d.m.Y', $latestMtime) : '';

$T = $lang === 'en' ? [
    'title' => 'LanRelay — Zero-Trust Virtual LAN & Cloud Router',
    'nav_features' => 'Features',
    'nav_guide' => 'How it works',
    'nav_landesk' => 'LanDesk RDP',
    'nav_contacts' => 'Contacts',
    'nav_account' => 'Account',
    'eyebrow' => "v{$latestVersion} · 100.64.0.0/10 · VRF · WireGuard · SD-WAN",
    'h1_a' => 'Private virtual networks',
    'h1_b' => 'with cloud VRF routing',
    'hero_sub' => 'Connect Windows PCs, AD domains, servers, Android phones, and MikroTik routers into isolated zero-trust LANs (100.64.0.0/10) with FQDN/subnet routing, Exit Node failover, WireGuard, L2TP/IPsec, and outbound VPN uplinks.',
    'dl_win_t' => 'LanRelay for Windows',
    'dl_win_s' => 'LanRelay.exe · PC / AD Domain / 24/7 Service',
    'dl_and_t' => 'LanRelay for Android',
    'dl_and_s' => 'LanRelay.apk · Private LAN & Exit Node VPN',
    'open_web' => 'Manage Networks in Account →',
    'updated' => 'Updated',
    'no_exe' => 'LanRelay.exe coming soon',
    't_e2e' => 'X25519 + AES-256-GCM',
    't_iso' => 'Isolated zero-trust groups',
    't_router' => 'Cloud router (no VPS WAN)',
    'online' => 'Bridge Active',
    'chip_dist' => 'Distance 1–255',
    'chip_wg' => 'WireGuard / MikroTik',
    'chip_fw' => 'Stateful Firewall',
    'feat_h' => 'Cloud router & virtual switch built for real networks',
    'feat_p' => 'Every device stays isolated by default. Our server routes encrypted packets strictly inside your groups — never exposing VPS WAN internet.',
    'f1_h' => 'Permanent 100.64.0.0/10 IP',
    'f1_p' => 'Each device receives its own hardware-bound 9-digit LanRelay ID (separate from LanDesk) and permanent virtual IP from the 100.64.0.0/10 pool.',
    'f2_h' => 'Mesh, Admin-Only & Distance',
    'f2_p' => 'Join devices with an LD-XXXX-XXXX invite code. Choose Mesh or Admin-Only hub topology and tune route metric (distance 1–255) across multiple groups.',
    'f3_h' => 'VRF Routing & Exit Node',
    'f3_p' => 'Route FQDN domains, corporate subnets, or full internet traffic through your own Gateway PC or uplink with automatic primary → backup failover.',
    'f4_h' => 'Inbound VPN Clients',
    'f4_p' => 'Connect MikroTik, Linux, Windows, iOS, or Android directly via WireGuard (with .conf & RouterOS v7 CLI export), L2TP/IPsec, or PPTP — no agent needed.',
    'f5_h' => 'Outbound Server VPN Uplinks',
    'f5_p' => 'Attach your own external WireGuard, PPTP, or L2TP+IPsec server as an isolated VRF uplink gateway (UPLINK:name) inside any group.',
    'f6_h' => 'Firewall, AD Domain & Service',
    'f6_p' => 'Built-in stateful firewall (Open / Strict / Stealth + port rules). Run portable, per-user, for all AD domain users, or as a 24/7 Windows Server service.',
    'guide_h' => 'Launch your private network in 4 steps',
    'guide_p' => 'No static IP or router port forwarding required.',
    's1_t' => 'Create a network',
    's1_d' => 'Sign in to lan.hostnet.space/account.php, create a Mesh or Admin-Only group, and copy your LD-XXXX-XXXX invite code.',
    's2_t' => 'Install LanRelay',
    's2_d' => 'Run LanRelay.exe on Windows or LanRelay.apk on Android — it gets a unique 9-digit LanRelay ID and permanent 100.64.x.y IP.',
    's3_t' => 'Join by code or VPN',
    's3_d' => 'Enter the invite code in the app, or create a WireGuard / L2TP / PPTP client for MikroTik right in your account.',
    's4_t' => 'Configure VRF & Failover',
    's4_d' => 'Define subnet routes, FQDN domain policies, outbound VPN uplinks, and Exit Node gateways from one clean web portal.',
    'contacts_h' => 'Support & Ecosystem',
    'contacts_p' => 'Need help setting up MikroTik, WireGuard, or AD Domain deployment? Contact us directly:',
    'tg' => 'Telegram',
    'phone' => 'Phone',
    'email' => 'Email',
    'privacy' => 'Privacy Policy',
    'cross_t' => 'Need remote desktop?',
    'cross_l' => 'Open LanDesk (desk.hostnet.space) →',
] : [
    'title' => 'LanRelay — Приватні віртуальні мережі та хмарний роутер',
    'nav_features' => 'Можливості',
    'nav_guide' => 'Як працює',
    'nav_landesk' => 'LanDesk RDP',
    'nav_contacts' => 'Контакти',
    'nav_account' => 'Акаунт',
    'eyebrow' => "v{$latestVersion} · 100.64.0.0/10 · VRF · WireGuard · SD-WAN",
    'h1_a' => 'Приватні віртуальні мережі',
    'h1_b' => 'із хмарною VRF-маршрутизацією',
    'hero_sub' => 'Об’єднуйте ПК Windows, домени AD, сервери, Android-телефони та MikroTik у захищені ізольовані мережі (100.64.0.0/10) із маршрутами за доменами/підмережами, Exit Node, WireGuard, L2TP/IPsec та зовнішніми VPN-аплинками.',
    'dl_win_t' => 'LanRelay для Windows',
    'dl_win_s' => 'LanRelay.exe · ПК / Домен AD / Служба 24/7',
    'dl_and_t' => 'LanRelay для Android',
    'dl_and_s' => 'LanRelay.apk · Приватна мережа та Exit Node',
    'open_web' => 'Керувати мережами в акаунті →',
    'updated' => 'Оновлено',
    'no_exe' => 'LanRelay.exe скоро буде доступний',
    't_e2e' => 'X25519 + AES-256-GCM',
    't_iso' => 'Ізольовані zero-trust групи',
    't_router' => 'Хмарний роутер (без WAN VPS)',
    'online' => 'Міст активний',
    'chip_dist' => 'Дистанція 1–255',
    'chip_wg' => 'WireGuard / MikroTik',
    'chip_fw' => 'Stateful фаєрвол',
    'feat_h' => 'Хмарний роутер і віртуальний комутатор для реальних мереж',
    'feat_p' => 'Кожен пристрій ізольований за замовчуванням. Сервер маршрутизує пакети виключно всередині ваших груп — без роздачі інтернету через WAN VPS.',
    'f1_h' => 'Постійний IP 100.64.0.0/10',
    'f1_p' => 'Кожен пристрій отримує власний апаратний 9-значний ID LanRelay (окремо від LanDesk) і постійний віртуальний IP із пулу 100.64.0.0/10.',
    'f2_h' => 'Mesh, Admin-Only і дистанція',
    'f2_p' => 'Додавайте пристрої за кодом запрошення LD-XXXX-XXXX. Обирайте Mesh або Admin-Only та налаштовуйте метрику мережі (дистанція 1–255).',
    'f3_h' => 'VRF-маршрути та Exit Node',
    'f3_p' => 'Спрямовуйте домени (FQDN), офісні підмережі або весь інтернет через ваш ПК-шлюз чи аплинк із резервуванням Primary → Backup.',
    'f4_h' => 'Вхідні VPN-клієнти',
    'f4_p' => 'Підключайте MikroTik, Linux, Windows, iOS чи Android напряму через WireGuard (експорт .conf та команд RouterOS v7), L2TP/IPsec або PPTP.',
    'f5_h' => 'Зовнішні VPN-аплинки сервера',
    'f5_p' => 'Підключайте ваш зовнішній WireGuard, PPTP або L2TP+IPsec сервер як ізольований шлюз (UPLINK:назва) прямо всередині VRF групи.',
    'f6_h' => 'Фаєрвол, Домен AD і Служба',
    'f6_p' => 'Вбудований stateful-фаєрвол (Відкрито / Строгий / Стелс + правила портів). Працює портативно, у домені AD та як служба Windows Server 24/7.',
    'guide_h' => 'Запуск приватної мережі за 4 кроки',
    'guide_p' => 'Без білого IP та прокидання портів на роутері.',
    's1_t' => 'Створіть мережу',
    's1_d' => 'Увійдіть у lan.hostnet.space/account.php, створіть групу Mesh або Admin-Only та скопіюйте код запрошення LD-XXXX-XXXX.',
    's2_t' => 'Встановіть LanRelay',
    's2_d' => 'Запустіть LanRelay.exe на Windows або LanRelay.apk на Android — пристрій отримає власний 9-значний ID LanRelay та IP 100.64.x.y.',
    's3_t' => 'Додайте ПК або VPN',
    's3_d' => 'Введіть код запрошення у програмі або створіть WireGuard / L2TP / PPTP клієнт для MikroTik прямо в кабінеті.',
    's4_t' => 'Налаштуйте VRF і Failover',
    's4_d' => 'Керуйте підмережами, доменами FQDN, зовнішніми VPN-аплинками та шлюзами Exit Node з єдиного веб-порталу.',
    'contacts_h' => 'Підтримка та екосистема',
    'contacts_p' => 'Потрібна допомога з налаштуванням MikroTik, WireGuard або домену AD? Пишіть напряму:',
    'tg' => 'Telegram',
    'phone' => 'Телефон',
    'email' => 'Email',
    'privacy' => 'Політика конфіденційності',
    'cross_t' => 'Потрібен віддалений робочий стіл?',
    'cross_l' => 'Відкрити LanDesk (desk.hostnet.space) →',
];
?>
<!DOCTYPE html>
<html lang="<?= ld_h($lang) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= ld_h($T['title']) ?> — <?= ld_h($siteTitle) ?></title>
    <meta name="description" content="<?= ld_h($T['hero_sub']) ?>">
    <link rel="icon" type="image/svg+xml" href="assets/lanrelay.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <link rel="stylesheet" href="assets/style.css?v=<?= (int)@filemtime(__DIR__ . '/assets/style.css') ?>">
    <style>
        .lr-accent-text { color: #0d9488; }
        .lr-btn-win { background: linear-gradient(135deg, #0d9488, #0f766e); color: #fff; box-shadow: 0 8px 20px rgba(13,148,136,.24); }
        .lr-btn-win:hover { filter: brightness(1.05); text-decoration: none; color: #fff; }
        .lr-btn-and { background: #0f172a; color: #fff; box-shadow: 0 8px 20px rgba(15,23,42,.18); }
        .lr-btn-and:hover { background: #1e293b; text-decoration: none; color: #fff; }
        .lr-badge-dot { background: #0d9488; }
    </style>
</head>
<body class="ld-body">

<header class="ld-topbar">
    <div class="ld-topbar-inner">
        <a class="brand" href="index.php">
            <img src="assets/lanrelay.svg" alt="LanRelay" width="32" height="32" style="border-radius:9px;">
            <span>LanRelay</span>
            <span class="badge-lan"><?= ld_h($siteTitle) ?></span>
        </a>
        <nav class="ld-nav">
            <a class="ld-nav-link" href="#features"><?= ld_h($T['nav_features']) ?></a>
            <a class="ld-nav-link" href="#guide"><?= ld_h($T['nav_guide']) ?></a>
            <a class="ld-nav-link" href="#contacts"><?= ld_h($T['nav_contacts']) ?></a>
            <a class="ld-nav-link" href="https://desk.hostnet.space" target="_blank" rel="noopener"><?= ld_h($T['nav_landesk']) ?> ↗</a>
            <a class="btn btn-primary btn-sm" href="account.php" style="margin-left:4px;"><?= ld_h($T['nav_account']) ?></a>
            <a class="btn btn-secondary btn-sm" href="<?= ld_h(ld_lang_url($lang === 'uk' ? 'en' : 'uk')) ?>">
                <?= $lang === 'uk' ? 'EN' : 'UA' ?>
            </a>
        </nav>
    </div>
</header>

<main class="ld-container">
    <section class="ld-hero">
        <div>
            <div class="ld-eyebrow" style="background:#ccfbf1;color:#0f766e;border-color:#99f6e4;">
                <span class="ld-pulse-dot lr-badge-dot"></span>
                <span><?= ld_h($T['eyebrow']) ?></span>
            </div>
            <h1><?= ld_h($T['h1_a']) ?><br><span class="lr-accent-text"><?= ld_h($T['h1_b']) ?></span></h1>
            <p class="ld-hero-sub"><?= ld_h($T['hero_sub']) ?></p>

            <div class="ld-dl-row">
                <?php if ($relayExeExists): ?>
                    <a class="ld-btn-dl lr-btn-win" href="downloads/LanRelay.exe" download>
                        <img src="assets/lanrelay.svg" alt="" width="22" height="22" style="border-radius:6px;">
                        <span>
                            <?= ld_h($T['dl_win_t']) ?> <span class="ver-tag" style="margin-left:4px;">v<?= ld_h($verRelay) ?></span>
                            <small><?= ld_h($T['dl_win_s']) ?> (<?= ld_h($relayExeSizeMb) ?> MB)</small>
                        </span>
                    </a>
                <?php else: ?>
                    <span class="ld-btn-dl btn-secondary" style="cursor:default;"><?= ld_h($T['no_exe']) ?></span>
                <?php endif; ?>

                <?php if ($relayApkExists): ?>
                    <a class="ld-btn-dl lr-btn-and" href="downloads/LanRelay.apk" download>
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                            <path d="M17.6 9.48l1.84-3.18c.16-.31.04-.69-.26-.85a.637.637 0 0 0-.83.22l-1.88 3.24a11.463 11.463 0 0 0-8.94 0L5.65 5.67a.643.643 0 0 0-.87-.2c-.28.18-.37.54-.22.83L6.4 9.48A10.78 10.78 0 0 0 1 18h22a10.78 10.78 0 0 0-5.4-8.52zM7 15.25a1.25 1.25 0 1 1 0-2.5 1.25 1.25 0 0 1 0 2.5zm10 0a1.25 1.25 0 1 1 0-2.5 1.25 1.25 0 0 1 0 2.5z"/>
                        </svg>
                        <span>
                            <?= ld_h($T['dl_and_t']) ?> <span class="ver-tag" style="margin-left:4px;">v<?= ld_h($verRelayApk) ?></span>
                            <small><?= ld_h($T['dl_and_s']) ?> (<?= ld_h($relayApkSizeMb) ?> MB)</small>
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
                <span class="ld-trust-item">🔒 <?= ld_h($T['t_e2e']) ?></span>
                <span class="ld-trust-item">🛡 <?= ld_h($T['t_iso']) ?></span>
                <span class="ld-trust-item">🧭 <?= ld_h($T['t_router']) ?></span>
            </div>
        </div>

        <div class="ld-preview-wrap">
            <div class="ld-window" style="border-color:#99f6e4;">
                <div class="ld-win-hdr">
                    <span class="ld-win-brand">
                        <img src="assets/lanrelay.svg" alt="" width="24" height="24" style="border-radius:7px;">
                        LanRelay
                    </span>
                    <span class="ld-online-pill">
                        <span class="ld-pulse-dot" style="width:6px;height:6px;"></span>
                        <?= ld_h($T['online']) ?>
                    </span>
                </div>

                <div class="ld-id-row" style="background:#f0fdfa;border-color:#99f6e4;">
                    <span class="ld-row-key">VPN IP</span>
                    <span class="ld-row-val teal">100.64.42.18</span>
                </div>
                <div class="ld-data-row">
                    <span class="ld-row-key">ID</span>
                    <span class="ld-row-val">731 204 889</span>
                </div>
                <div class="ld-data-row">
                    <span class="ld-row-key">ROUTE</span>
                    <span class="ld-row-val">192.168.10.0/24 → GW</span>
                </div>
                <div class="ld-data-row" style="margin-bottom:0;">
                    <span class="ld-row-key">EXIT</span>
                    <span class="ld-row-val">UPLINK:Office-WG</span>
                </div>

                <div class="ld-win-chips">
                    <span class="ld-chip ok">✓ <?= ld_h($T['chip_dist']) ?></span>
                    <span class="ld-chip">🔑 <?= ld_h($T['chip_wg']) ?></span>
                    <span class="ld-chip">🛡 <?= ld_h($T['chip_fw']) ?></span>
                </div>
            </div>
        </div>
    </section>

    <section id="features" class="ld-section">
        <div class="ld-sec-head">
            <h2><?= ld_h($T['feat_h']) ?></h2>
            <p><?= ld_h($T['feat_p']) ?></p>
        </div>
        <div class="ld-bento">
            <div class="ld-feat-card">
                <span class="ld-icon-box teal">🌐</span>
                <h3><?= ld_h($T['f1_h']) ?></h3>
                <p><?= ld_h($T['f1_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box blue">📐</span>
                <h3><?= ld_h($T['f2_h']) ?></h3>
                <p><?= ld_h($T['f2_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box teal">🧭</span>
                <h3><?= ld_h($T['f3_h']) ?></h3>
                <p><?= ld_h($T['f3_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box green">🔑</span>
                <h3><?= ld_h($T['f4_h']) ?></h3>
                <p><?= ld_h($T['f4_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box blue">⇄</span>
                <h3><?= ld_h($T['f5_h']) ?></h3>
                <p><?= ld_h($T['f5_p']) ?></p>
            </div>
            <div class="ld-feat-card">
                <span class="ld-icon-box slate">🛡</span>
                <h3><?= ld_h($T['f6_h']) ?></h3>
                <p><?= ld_h($T['f6_p']) ?></p>
            </div>
        </div>
    </section>

    <section id="guide" class="ld-section">
        <div class="ld-sec-head">
            <h2><?= ld_h($T['guide_h']) ?></h2>
            <p><?= ld_h($T['guide_p']) ?></p>
        </div>
        <div class="ld-steps-grid">
            <div class="ld-step-card">
                <span class="ld-step-badge teal">1</span>
                <h3><?= ld_h($T['s1_t']) ?></h3>
                <p><?= ld_h($T['s1_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge teal">2</span>
                <h3><?= ld_h($T['s2_t']) ?></h3>
                <p><?= ld_h($T['s2_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge teal">3</span>
                <h3><?= ld_h($T['s3_t']) ?></h3>
                <p><?= ld_h($T['s3_d']) ?></p>
            </div>
            <div class="ld-step-card">
                <span class="ld-step-badge teal">4</span>
                <h3><?= ld_h($T['s4_t']) ?></h3>
                <p><?= ld_h($T['s4_d']) ?></p>
            </div>
        </div>
    </section>

    <section id="contacts" class="ld-section" style="padding-bottom:64px;">
        <div class="ld-contacts-panel">
            <h2 style="margin:0 0 6px;font-size:24px;font-weight:800;letter-spacing:-0.02em;"><?= ld_h($T['contacts_h']) ?></h2>
            <p style="margin:0;color:#64748b;font-size:14.5px;"><?= ld_h($T['contacts_p']) ?></p>
            <div class="ld-contacts-grid">
                <a class="ld-contact-tile" href="https://t.me/agasev" target="_blank" rel="noopener">
                    <span class="ld-icon-box blue" style="width:40px;height:40px;border-radius:10px;">✈</span>
                    <span>
                        <small><?= ld_h($T['tg']) ?></small>
                        <strong>t.me/agasev</strong>
                    </span>
                </a>
                <a class="ld-contact-tile" href="tel:+380669919970">
                    <span class="ld-icon-box green" style="width:40px;height:40px;border-radius:10px;">☎</span>
                    <span>
                        <small><?= ld_h($T['phone']) ?></small>
                        <strong>+380 66 991 99 70</strong>
                    </span>
                </a>
                <a class="ld-contact-tile" href="mailto:roman@hostnet.space">
                    <span class="ld-icon-box teal" style="width:40px;height:40px;border-radius:10px;">✉</span>
                    <span>
                        <small><?= ld_h($T['email']) ?></small>
                        <strong>roman@hostnet.space</strong>
                    </span>
                </a>
            </div>
            <div style="margin-top:16px;padding-top:14px;border-top:1px solid #e2e8f0;font-size:13.5px;color:#64748b;display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
                <span><?= ld_h($T['cross_t']) ?></span>
                <a href="https://desk.hostnet.space" target="_blank" rel="noopener" style="font-weight:700;"><?= ld_h($T['cross_l']) ?></a>
            </div>
        </div>
    </section>
</main>

<footer class="footer">
    <div class="footer-inner">
        <div><strong>LanRelay</strong> &copy; <?= date('Y') ?> <?= ld_h($siteTitle) ?></div>
        <div class="contacts-list">
            <a href="https://desk.hostnet.space" target="_blank" rel="noopener">LanDesk</a>
            <a href="privacy.php"><?= ld_h($T['privacy']) ?></a>
            <a href="https://t.me/agasev" target="_blank" rel="noopener">t.me/agasev</a>
            <a href="mailto:roman@hostnet.space">roman@hostnet.space</a>
        </div>
    </div>
</footer>
</body>
</html>
