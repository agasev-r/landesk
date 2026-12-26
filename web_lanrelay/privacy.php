<?php
/**
 * Політика конфіденційності LanRelay (UA / EN) — lan.hostnet.space.
 */

declare(strict_types=1);

define('LANDESK_APP', true);
require_once __DIR__ . '/lib/db.php';
require_once __DIR__ . '/lib/lang.php';

$lang = ld_site_lang();
$installed = ld_is_installed();
$cfg = $installed ? ld_config() : [];
$siteTitle = (string)($cfg['site_title'] ?? 'lan.hostnet.space');
?>
<!DOCTYPE html>
<html lang="<?= ld_h($lang) ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $lang === 'en' ? 'Privacy Policy' : 'Політика конфіденційності' ?> — LanRelay</title>
    <link rel="icon" type="image/svg+xml" href="assets/lanrelay.svg">
    <link rel="icon" type="image/x-icon" href="assets/favicon.ico">
    <link rel="stylesheet" href="assets/style.css?v=<?= (int)@filemtime(__DIR__ . '/assets/style.css') ?>">
</head>
<body>
<header class="topbar">
    <div class="topbar-inner">
        <a class="brand" href="index.php">
            <img src="assets/lanrelay.svg" alt="LanRelay" width="34" height="34" style="border-radius:9px;">
            <span>LanRelay</span>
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
            <h1 style="margin-top:0;">Privacy Policy — LanRelay</h1>
            <p style="color:var(--text-muted);font-size:13px;">Last updated: <?= date('F j, Y') ?></p>
            <p><strong>LanRelay</strong> (<code>space.hostnet.lanrelay</code>) provides isolated zero-trust virtual private networks (<code>100.64.0.0/10</code>), VRF routing, and VPN bridges via <code><?= ld_h($siteTitle) ?></code> and <code>relay.hostnet.space</code>.</p>
            <h2>1. Data We Process</h2>
            <ul>
                <li><strong>Device metadata:</strong> 9-digit hardware-derived LanRelay Device ID, assigned virtual IP (<code>100.64.x.y</code>), hostname, endpoint address, and group membership needed to route encrypted packets between authorized peers.</li>
                <li><strong>Account data:</strong> Username, verified email address, and securely hashed password for managing your virtual networks and VPN clients.</li>
                <li><strong>Encrypted traffic:</strong> Peer-to-peer payloads are encrypted end-to-end with <code>X25519 + AES-256-GCM</code>. We act strictly as a cloud router / virtual switch and do not inspect packet payloads or provide public VPS WAN internet exit.</li>
            </ul>
            <h2>2. Contact</h2>
            <p>Email: <a href="mailto:roman@hostnet.space">roman@hostnet.space</a> · Telegram: <a href="https://t.me/agasev" target="_blank" rel="noopener">t.me/agasev</a></p>
        <?php else: ?>
            <h1 style="margin-top:0;">Політика конфіденційності — LanRelay</h1>
            <p style="color:var(--text-muted);font-size:13px;">Останнє оновлення: <?= date('d.m.Y') ?></p>
            <p><strong>LanRelay</strong> (<code>space.hostnet.lanrelay</code>) забезпечує ізольовані приватні віртуальні мережі (<code>100.64.0.0/10</code>), VRF-маршрутизацію та VPN-мости через <code><?= ld_h($siteTitle) ?></code> і <code>relay.hostnet.space</code>.</p>
            <h2>1. Які дані обробляються</h2>
            <ul>
                <li><strong>Технічні дані пристрою:</strong> 9-значний апаратний ID LanRelay, призначений віртуальний IP (<code>100.64.x.y</code>), ім’я хоста, endpoint-адреса та членство у групах для маршрутизації пакетів між дозволеними учасниками.</li>
                <li><strong>Дані акаунту:</strong> логін, підтверджений Email і захищений хеш пароля для керування вашими віртуальними мережами та VPN-клієнтами.</li>
                <li><strong>Шифрований трафік:</strong> дані між учасниками шифруються наскрізним шифруванням <code>X25519 + AES-256-GCM</code>. Сервер працює виключно як хмарний маршрутизатор / віртуальний комутатор і не аналізує вміст пакетів та не надає публічний вихід в інтернет через VPS.</li>
            </ul>
            <h2>2. Контакти</h2>
            <p>Email: <a href="mailto:roman@hostnet.space">roman@hostnet.space</a> · Telegram: <a href="https://t.me/agasev" target="_blank" rel="noopener">t.me/agasev</a></p>
        <?php endif; ?>
    </article>
</main>
<footer class="footer">
    <div class="footer-inner">
        <div><strong>LanRelay</strong> &copy; <?= date('Y') ?> <?= ld_h($siteTitle) ?> · <a href="https://desk.hostnet.space" target="_blank" rel="noopener">LanDesk</a></div>
        <div class="contacts-list">
            <a href="privacy.php"><?= $lang === 'en' ? 'Privacy Policy' : 'Політика конфіденційності' ?></a>
            <a href="https://t.me/agasev" target="_blank" rel="noopener">t.me/agasev</a>
            <a href="mailto:roman@hostnet.space">roman@hostnet.space</a>
        </div>
    </div>
</footer>
</body>
</html>
