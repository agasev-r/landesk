# LanDesk v2.1.0 + LanRelay (`desk.hostnet.space`)

Платформа удалённого рабочего стола и приватных zero-trust виртуальных сетей (аналог AnyDesk + Hamachi/ZeroTier) со сквозным шифрованием.

> Подробный журнал работ и план на следующий этап: [docs/CHANGELOG_2026-12-25.md](docs/CHANGELOG_2026-12-25.md)

## Основные возможности

### Удалённый рабочий стол (LanDesk)
- **Постоянный 9-значный ID** (`482 910 345`) с привязкой к оборудованию (HDD/NVMe + SMBIOS / Android ID) для работы за NAT/CGNAT.
- **Локальный IP** для прямого быстрого подключения внутри LAN.
- **Гибкая аутентификация**: динамический 4-значный PIN, свой постоянный пароль или оба одновременно + опциональное подтверждение входящих подключений.
- **Универсальный установщик**: портативный запуск без установки, установка для текущего пользователя, для всех пользователей домена AD или как служба Windows 24/7 (`LanDeskService`) с выбором пользовательской RDS-сессии.
- **Функциональность**: передача файлов (двухпанельный менеджер), синхронизация буфера обмена, режим «только просмотр», мультимонитор, скриншоты, облачная книга контактов и группы (с общим доступом).
- **Сквозное E2E-шифрование**: `X25519 + HKDF-SHA256 + AES-256-GCM`.

### Виртуальная сеть (LanRelay — `100.64.0.0/10`)
- **Протокол `LDR1` (UDP `:5981`)** с E2E-шифрованием трафика между пирами и доступом по Zero-Trust Join-кодам (`LD-XXXX-XXXX`).
- **Userspace Exit-Node NAT** (`TCP`, `UDP`, `ICMP Echo`) по умолчанию на всех Windows-ПК — работает без Hyper-V / WinNAT / ICS, поддерживает multi-NIC и быстрый отказ от `QUIC`.
- **VRF-маршрутизация**: подсети (CIDR), домены (`FQDN` / `*.corp.local`) с динамическими `/32`-маршрутами через встроенный DNS-прокси, Exit Node с резервированием (`primary` → `failover`) и обязательным обходом `*.hostnet.space`.
- **Клиентский stateful-фаєрвол** (`Open` / `Strict` / `Stealth`, пользовательские правила по портам и CIDR).
- **Единый 4-вкладочный дашборд** в стиле Android (**Мережа / Піри / Маршрути / Фаєрвол**) в Windows-приложениях и на Android, с живыми счётчиками `TX / RX`, индикатором активного Exit Node и статусом установленных маршрутов в ОС.

## Клиенты и приложения

- **Windows**:
  - `dist\LanDesk.exe` — полный клиент (удалённый стол + LanRelay + админ-режим).
  - `dist\LanDeskClient.exe` — версия для пользователей без админ-панели.
  - `dist\LanRelay.exe` — лёгкий клиент только для виртуальных сетей (ПК / домен AD / служба `LanRelayService` 24/7).
- **Android**:
  - `web_site\downloads\LanDesk.apk` — мобильный клиент удалённого доступа.
  - `web_site\downloads\LanRelay.apk` (`2.1.0`, `versionCode=2`) — отдельный VPN-клиент с вкладкой **Маршрути** (подсети CIDR + домены FQDN/wildcard + встроенный DNS `100.64.0.53`).

## Серверная инфраструктура

1. **Веб-портал (HestiaCP — `desk.hostnet.space`)**:
   - Упакован в `desk_hostnet_space_hestia.zip` (`28` файлов из `web_site/`).
   - Первичная установка: загрузить архив в `public_html`, включить SSL Let's Encrypt и открыть `https://desk.hostnet.space/install.php` (после установки удалить `install.php`).
   - В `https://desk.hostnet.space/admin.php`: устройства, история (30 дн.), пользователи, администраторы, управление IP-пулом `100.64.0.0/10`, сетями и VRF-маршрутами, **онлайн-мониторинг сервера, портов (`UDP :5981`, `HTTPS/HTTP`), активных сессий, UDP-потоков и здоровья маршрутов** (автообновление каждые 3 с).
   - Для чистого Nginx (без Apache):
     ```nginx
     location ~ ^/(storage|lib)/ { deny all; return 403; }
     ```
2. **Выделенный Go Relay & LanRelay v3.0 (`relay.hostnet.space`)**:
   - Исходники в `relay_server/`, работает как `systemd`-служба `landesk-relay` (совместимость с Go `1.19.8`).
   - Разделённые токены: клиентский `LANDESK_RELAY_TOKEN` (`X-Relay-Token`) и секретный `LANDESK_ADMIN_TOKEN` (`X-Admin-Token`, только для HestiaCP и Go-сервера).

## Сборка и тестирование

```powershell
# Python-клиент и тесты
pip install -r requirements.txt
python main.py
python -m pytest tests/test_v2_features.py -k "nat_ or exit_route_reconciliation or lanrelay_ or startup_ or routes_ or windows_domain_routing or admin_php_live_monitor" -q

# Сборка Windows EXE
python -m PyInstaller --noconfirm LanDesk.spec
python -m PyInstaller --noconfirm LanDeskClient.spec
python -m PyInstaller --noconfirm LanRelay.spec

# Android LanRelay APK
Set-Location android_app
.\gradlew.bat :lanrelay:testDebugUnitTest :lanrelay:assembleRelease
```

```bash
# Go Relay тесты и сборка (Linux VPS, Go 1.19.8)
cd /opt/landesk-relay && go test -v ./... && go build -o /usr/local/bin/landesk-relay .
```

## Контакты разработчика

- **Сайт:** [desk.hostnet.space](https://desk.hostnet.space)
- **Telegram:** [t.me/agasev](https://t.me/agasev)
- **Телефон:** `+380669919970`
- **Email:** [roman@hostnet.space](mailto:roman@hostnet.space)
