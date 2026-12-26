<?php
/**
 * Вибір мови веб-сайту LanRelay: українська (uk — за замовчуванням) або English (en).
 */

declare(strict_types=1);

if (!defined('LANDESK_APP')) {
    http_response_code(403);
    exit('Forbidden');
}

function ld_site_lang(): string
{
    if (isset($_GET['lang']) && in_array($_GET['lang'], ['uk', 'en'], true)) {
        $lang = (string)$_GET['lang'];
        @setcookie('lr_lang', $lang, time() + 86400 * 180, '/');
        return $lang;
    }
    if (isset($_COOKIE['lr_lang']) && in_array($_COOKIE['lr_lang'], ['uk', 'en'], true)) {
        return (string)$_COOKIE['lr_lang'];
    }
    return 'uk';
}

function ld_lang_url(string $targetLang): string
{
    $params = $_GET;
    $params['lang'] = $targetLang;
    return '?' . http_build_query($params);
}
