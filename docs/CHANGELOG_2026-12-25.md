# Итоги работы и состояние проекта — 25.12.2026

Релизная ветка: `main` (диапазон коммитов за день: `768def3` → `0088047`).

---

## 1. Обзор экосистемы на конец дня

| Компонент | Версия / Назначение | Артефакт / Адрес |
| --- | --- | --- |
| **Веб-портал (HestiaCP)** | Сайт, облачный справочник, ЛК и админка с онлайн-мониторингом | `https://desk.hostnet.space` • `desk_hostnet_space_hestia.zip` (`28` файлов, `82,124,559` Б) |
| **Go Relay & LanRelay** | Выделенный релей RDP + плоскость VPN UDP `:5981` + телеметрия `/admin/live` | `https://relay.hostnet.space` (`systemd: landesk-relay`, v3.0, Go `1.19.8`, **активен**) |
| **LanDesk.exe** | Полный Windows-клиент (удалённый стол + LanRelay + админ-режим) | `dist\LanDesk.exe` (`27,105,914` Б) |
| **LanDeskClient.exe** | Клиентская сборка без админ-панели | `dist\LanDeskClient.exe` (`27,104,849` Б) |
| **LanRelay.exe** | Отдельное универсальное VPN-приложение (ПК / домен AD / сервер) | `dist\LanRelay.exe` (`25,926,527` Б) |
| **LanDesk.apk** | Android-клиент удалённого доступа | `web_site\downloads\LanDesk.apk` |
| **LanRelay.apk** | Отдельный Android VPN-клиент с маршрутами подсетей и доменов | `web_site\downloads\LanRelay.apk` (`2.1.0`, `versionCode=2`, `1,997,698` Б) |

---

## 2. Что сделано по подсистемам

### А. Привязка ID к железу, домен AD и службы Windows
Коммиты: `768def3`, `22afffd`, `6f5e84f`, `c3fa2e1`

- **Стабильный 9-значный ID** привязан к железу (серийный номер HDD/NVMe + fallback SMBIOS на Windows, `ANDROID_ID` на Android) и не меняется при переустановке ОС.
- **Универсальный режим установки**:
  - Текущий пользователь (без прав администратора).
  - Все пользователи / домен Active Directory.
  - Системная служба Windows 24/7 (`LanDeskService` / `LanRelayService`) + выбор пользовательской RDS-сессии в стиле AnyDesk.
- **Стартовый диалог** (`landesk/ui/startup_dialog.py`): предлагает «Запустить без установки» (портативный запуск) или «Установить с правами админа + VPN (Wintun + служба 24/7)».
- **Исправления переустановки и службы**:
  - `safe_replace_exe` и `_terminate_processes_using_exe` в `landesk/installer.py` устранили `PermissionError [WinError 32]`.
  - В `landesk/lanrelay_service.py` добавлены корректные 64-битные типы `wintypes.HANDLE` для SCM (служба больше не зависает в `START_PENDING`), плюс очистка старого процесса по `BINARY_PATH_NAME` из `sc.exe qc`.
  - Исключён конфликт GUI ↔ служба: `LanRelayService` владеет UDP-портом и ключом X25519, а GUI управляет и читает статус через `runtime_prefs.json` и `service_status.json` (`delegate_to_service=True`).

### Б. LanRelay VPN и VRF-маршрутизация на Windows
Коммиты: `13c49d0`, `8b28081`, `b9153ca`, `497cd6a`, `017adaf`, `8e1836c`, `6cbc770`, `d10b1c0`, `88e0970`, `0088047`

- **Транспорт и шифрование**: протокол `LDR1` поверх UDP `:5981`, сквозное шифрование `X25519 + HKDF-SHA256 + AES-256-GCM`, пул адресов `100.64.0.0/10`, Zero-Trust доступ по Join-кодам (`LD-XXXX-XXXX`), встроенный stateful-фаєрвол (`Open` / `Strict` / `Stealth`, правила по портам/CIDR).
- **Универсальный шлюз Exit Node (`landesk/lanrelay_nat.py`)**:
  - Userspace NAT (`TCP`, `UDP`, `ICMP Echo`) без требований к Hyper-V / WinNAT / ICS — включён по умолчанию на всех ПК (`lanrelay_is_gateway=True`).
  - Мгновенный отказ от `QUIC` (`UDP 443` → `ICMP Type 3 Code 3`) для быстрого fallback браузеров на TCP.
  - IPv4-фрагментация для крупных UDP-ответов (`max_mtu=1360`), TCP `MSS=1280`, AIMD `cwnd`, RFC 5681 Fast Retransmit.
  - Поддержка multi-NIC шлюзов (`_pick_outbound_if` с защитой от петли в Wintun).
- **Исправления маршрутизации на Windows**:
  - `landesk/wintun_drv.py`: OEM-безопасный вывод `_run_net_cmd` (`encoding="oem"`, `errors="replace"` — нет падений на русской/украинской Windows CP866), нативное получение `IfIndex` через IP Helper API (`ConvertInterfaceAliasToLuid` + `ConvertInterfaceLuidToIndex`), поддержка PPPoE / on-link шлюза (`0.0.0.0`), правила `profile=any protocol=any` для транзита.
  - `landesk/fqdn_dns.py` + `landesk/lanrelay.py`: таблица динамических доменных `/32`-маршрутов (`register_domain_ips`, `domain_host_routes`, `static_domain_targets`) с приоритетом над подсетями и Exit Node и очисткой устаревших записей.
  - `_reconcile_subnet_routes()` вызывается при каждом `refresh_now()` при активном туннеле, нормализует CIDR, ставит подсети и `/32`-домены с `metric=5`, динамически поднимает/останавливает `FqdnDnsProxy` и заранее резолвит статические домены через `1.1.1.1`/`8.8.8.8` с привязкой к физическому интерфейсу.
  - Постоянная защита от самопетли: прямой обход `*.hostnet.space` и `/32` bypass-маршруты до релей-сервера перед `0.0.0.0/1` + `128.0.0.0/1`.
- **Новый UI в стиле Android (`landesk/ui/lanrelay_dashboard.py`)**:
  - Единый бирюзовый 4-вкладочный дашборд для `LanDesk`, `LanDesk Client` и `LanRelay.exe`: **Мережа / Піри / Маршрути / Фаєрвол**.
  - Крупная кнопка «Підключитися / Відключитися», карточки **VPN IP** и **ID**, живые счётчики **TX / RX**, селектор **Exit Node** с живым бейджем `✓ Інтернет через: ...`, сводка маршрутов, Join-код и автоопрос каждые 2 с.
  - Вкладка **Маршрути** (`landesk/ui/routes_panel.py`) теперь показывает реальное число и превью маршрутов, применённых в ОС Windows (`applied_routes`).

### В. Android-приложение `LanRelay.apk`
Коммиты: `c019077`, `c7e4d72`

- Отдельный пакет `space.hostnet.lanrelay` с бирюзовой иконкой, `VpnService`, выбором Exit Node, Join-кодами и stateful-фаєрволом.
- Добавлена 4-я вкладка **«Маршрути / Routes»**:
  - Добавление и удаление локальных маршрутов по **подсетям (CIDR)** и **доменам (`FQDN` / `*.local`)** с выбором шлюза и сохранением в `SharedPreferences`.
  - Новый модуль `DnsPacketHelper.kt` (RFC 1035 парсер + IPv4/UDP-билдер с контрольными суммами) и расширенный `VrfRouter.kt` (точные и wildcard-домены, bypass `*.hostnet.space`, динамические `/32`-маршруты).
  - Встроенный виртуальный DNS `100.64.0.53` в `LanRelayVpnService.kt`: перехватывает DNS-запросы при выключенном Exit Node, резолвит через `1.1.1.1`/`8.8.8.8` с `protect(sock)` и добавляет `/32`-маршрут до возврата ответа приложению; при активном Exit Node пассивно слушает DNS-ответы (`srcPort == 53`) для переопределения шлюза по доменам.
- Поднят `versionCode` до `2` (`versionName = "2.1.0"`).

### Г. Безопасность, Go Relay v3.0 и онлайн-мониторинг в админке
Коммиты: `794c407`, `c207a51`, `8825d00`, `b726db5`, `0088047`

- **Разделение токенов**: клиентский `X-Relay-Token` отделён от секретного `LANDESK_ADMIN_TOKEN` (`X-Admin-Token`), который знают только HestiaCP и Go-сервер (в `.exe`/`.apk` не попадает).
- **Расширенная админка и массовые действия**: управление пулом `100.64.0.0/10`, сетями LanRelay и VRF-маршрутами, массовые операции галочками (блок/разблок/удаление/смена IP/добавление в сеть).
- **Go Relay v3.0 (развёрнут на `relay.hostnet.space`)**:
  - Новые защищённые `X-Admin-Token` эндпоинты:
    - `GET /admin/live` — ресурсы VPS (`CPU`/`RAM`/`Swap`/`Disk`/`Go Heap`/`Goroutines`/`Uptime`), скорости по портам (`UDP :5981`, `HTTPS/HTTP Relay`, `NIC VPS`), живые активные релей-сессии (`C2S`/`S2C`, очереди, возраст/idle), активные **UDP `:5981` потоки** между пірами, состояние всех VRF-маршрутов (`primary` / `failover` / `offline` / `disabled`) и топ устройств.
    - `POST /admin/session/close` — принудительное завершение активной релей-сессии по `sid`.
- **Онлайн-мониторинг в `web_site/admin.php`**:
  - Прокси-эндпоинт `admin.php?ajax=live_monitor` (не передаёт `X-Admin-Token` в браузер) и CSRF-защищённое действие `admin_close_session`.
  - На вкладке **LanRelay** добавлен автообновляемый (каждые 3 с, с паузой и ping мс) дашборд: ресурсы сервера, трафик по портам, активные сессии, UDP-потоки, статус VRF-маршрутов и топ устройств.

---

## 3. Проверки на момент завершения дня

- **Python (`pytest`)**: `17 passed` (включая `test_lanrelay_android_style_dashboard_metrics_and_exit`, `test_windows_domain_routing_and_locale_safe_wintun`, `test_admin_php_live_monitor_endpoint`).
- **PHP (`php -l web_site/admin.php`)**: без синтаксических ошибок.
- **Go (`go test -v ./...` на VPS, Go `1.19.8`)**: `10/10 PASS` (`0.289s`), служба `landesk-relay` → `active`, `GET /admin/live` → `ok: true`.
- **Android JUnit (`:lanrelay:testDebugUnitTest`)**: `5/5 passed, 0 failures`; `:lanrelay:assembleRelease` → `BUILD SUCCESSFUL`.
- **SHA-256 архива `desk_hostnet_space_hestia.zip`**: совпадение проверено для `LanDesk.exe`, `LanDeskClient.exe`, `LanRelay.exe`, `LanRelay.apk` и `admin.php`.

---

## 4. Команды для разработки, сборки и деплоя

### Python-тесты (Windows, PowerShell)
```powershell
python -m pytest tests/test_v2_features.py -k "nat_ or exit_route_reconciliation or lanrelay_ or startup_ or routes_ or windows_domain_routing or admin_php_live_monitor" -q
```

### Пересборка 3 Windows EXE
```powershell
python -m PyInstaller --noconfirm LanDesk.spec
python -m PyInstaller --noconfirm LanDeskClient.spec
python -m PyInstaller --noconfirm LanRelay.spec
```
После сборки скопировать из `dist\` в `web_site\downloads\` и перепаковать `desk_hostnet_space_hestia.zip` (`28` файлов, без `storage/config.php`).

### Сборка и тесты Android `LanRelay.apk`
```powershell
Set-Location "d:\rdp rem\android_app"
.\gradlew.bat :lanrelay:testDebugUnitTest :lanrelay:assembleRelease
```
Готовый APK: `android_app\lanrelay\build\outputs\apk\release\lanrelay-release.apk` → копировать в `web_site\downloads\LanRelay.apk`.

### Тесты и перезапуск Go-сервера на VPS (`relay.hostnet.space`)
Файлы из `relay_server\` загружаются в `/opt/landesk-relay/`:
```bash
cd /opt/landesk-relay
go test -v ./...
go build -o /usr/local/bin/landesk-relay.new .
mv /usr/local/bin/landesk-relay.new /usr/local/bin/landesk-relay
systemctl restart landesk-relay
systemctl is-active landesk-relay
```
> Код Go должен оставаться совместимым с **Go 1.19.8** (без `min`/`max` builtins и пакетов `slices`/`maps`).

---

## 5. Чек-лист на завтра

1. **Выкатить на продакшн**:
   - Загрузить свежий `desk_hostnet_space_hestia.zip` на HestiaCP (`desk.hostnet.space`, сохранив `storage/config.php`).
   - Переустановить обновлённые `LanDesk.exe` / `LanRelay.exe` на клиентском ПК и шлюзе, а также `LanRelay.apk` (`versionCode=2`) на телефоне.
2. **Проверить вживую**:
   - Применение подсетей (CIDR), доменов (`FQDN` / `*.local`) и облачных VRF-маршрутов на обоих Windows-ПК (вкладка «Маршрути» → строка `✓ В системі Windows: ...`) и на Android.
   - Живое обновление графиков/таблиц **UDP `:5981`**, активных сессий, UDP-потоков и статусов VRF-маршрутов в `admin.php?tab=lanrelay`.
   - При необходимости — проверить и задокументировать поведение, если единственный VRF-маршрут `exit` привязан к самому шлюзу (от самопетли он намеренно не применяется на самом шлюзе `679587108`).
3. **Возможные следующие доработки**:
   - Автоматическая проверка обновлений клиентов (EXE/APK) и уведомление в UI.
   - Экспорт/импорт правил маршрутов и фаєрвола, профили маршрутов для команд.
   - Исторические графики нагрузки/трафика (за 1 ч / 24 ч) в онлайн-мониторе `admin.php`.
   - Нагрузочный тест P2P hole-punching (прямое UDP-соединение между пирами без релея).
