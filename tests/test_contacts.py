"""Тесты конфигурации, локальной SQLite БД контактов, миграции и редактора групп."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from landesk.config import AppConfig, SecretBox, generate_dynamic_pin, get_builtin_relay_token
from landesk.contacts import Contact, ContactManager


def test_generate_dynamic_pin_format():
    pins = {generate_dynamic_pin() for _ in range(50)}
    for pin in pins:
        assert len(pin) == 4
        assert pin.isdigit()
    assert len(pins) > 10


def test_secret_box_and_config(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")
    cfg = AppConfig(
        port=6100,
        password_mode="custom",
        rotate_on_disconnect=True,
        autostart=True,
        autostart_mode="mini",
        mini_always_on_top=False,
    )
    cfg.set_custom_password("СуперПароль!23", box)
    cfg_path = cfg.save(tmp_path / "config.json")

    raw_text = cfg_path.read_text(encoding="utf-8")
    assert "СуперПароль!23" not in raw_text

    loaded = AppConfig.load(cfg_path)
    assert loaded.port == 6100
    assert loaded.password_mode == "custom"
    assert loaded.rotate_on_disconnect is True
    assert loaded.autostart is True
    assert loaded.autostart_mode == "mini"
    assert loaded.mini_always_on_top is False
    assert loaded.get_custom_password(box) == "СуперПароль!23"


def test_config_theme_migration_mini_mode_and_relay_token(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")

    # Старый конфиг v1 с тёмной темой и ID вида PC-1234 мигрирует на светлую тему и 9 цифр
    v1_path = tmp_path / "v1_config.json"
    v1_path.write_text(
        json.dumps({"port": 5980, "appearance": "dark", "relay_room_id": "PC-1148"}),
        encoding="utf-8",
    )
    migrated = AppConfig.load(v1_path)
    assert migrated.appearance == "light"
    assert migrated.theme_version == 2
    assert len(migrated.relay_room_id) == 9 and migrated.relay_room_id.isdigit()
    assert migrated.relay_url == "https://relay.hostnet.space/relay.php"

    # Старый URL desk.hostnet.space/relay.php автоматически мигрирует на Go-релей relay.hostnet.space
    legacy_url_path = tmp_path / "legacy_url.json"
    legacy_url_path.write_text(
        json.dumps({"relay_url": "https://desk.hostnet.space/relay.php"}),
        encoding="utf-8",
    )
    assert AppConfig.load(legacy_url_path).relay_url == "https://relay.hostnet.space/relay.php"

    # Конфиг v2 сохраняет выбранную тему, режим мини-окна и шифрованный Relay-токен
    migrated.appearance = "dark"
    migrated.last_window_mode = "mini"
    migrated.mini_pos_x = 800
    migrated.mini_pos_y = 500
    migrated.relay_url = "https://example.com/landesk/relay.php"
    migrated.set_relay_token("MyRelaySecretToken!", box)
    migrated.relay_auto_connect = True
    migrated.save(v1_path)

    assert "MyRelaySecretToken!" not in v1_path.read_text(encoding="utf-8")
    reloaded = AppConfig.load(v1_path)
    assert reloaded.appearance == "dark"
    assert reloaded.last_window_mode == "mini"
    assert (reloaded.mini_pos_x, reloaded.mini_pos_y) == (800, 500)
    assert reloaded.get_relay_token(box) == "MyRelaySecretToken!"
    assert reloaded.relay_auto_connect is True


def test_contacts_sqlite_crud_encryption_search_import_export(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")
    db_path = tmp_path / "landesk.db"
    mgr = ContactManager(db_path, box)
    try:
        c1 = mgr.add(
            Contact(
                name="Бухгалтерия",
                host="192.168.1.25",
                port=5980,
                password="MySecretPassword99",
                group="Офис",
                notes="Главный ПК",
            )
        )
        c2 = mgr.add(
            Contact(
                name="Склад-1",
                host="192.168.1.40",
                port=5981,
                password="4829",
                group="Склад",
            )
        )
    finally:
        mgr.close()

    # Сырой файл SQLite не должен содержать открытый пароль
    raw = db_path.read_bytes()
    assert b"MySecretPassword99" not in raw
    conn = sqlite3.connect(str(db_path))
    try:
        pw_enc = conn.execute("SELECT password_enc FROM contacts WHERE id = ?", (c1.id,)).fetchone()[0]
        assert pw_enc and pw_enc != "MySecretPassword99"
    finally:
        conn.close()

    mgr2 = ContactManager(db_path, box)
    mgr3 = ContactManager(tmp_path / "landesk2.db", box)
    try:
        assert len(mgr2.list_all()) == 2
        assert mgr2.get(c1.id).password == "MySecretPassword99"
        assert mgr2.find_by_host("192.168.1.40", 5981).id == c2.id

        # Поиск и фильтрация по группам
        assert mgr2.list_groups() == ["Усі", "Загальні", "Офис", "Склад"]
        assert [c.name for c in mgr2.search(query="главный")] == ["Бухгалтерия"]
        assert [c.name for c in mgr2.search(group="Склад")] == ["Склад-1"]

        # Обновление
        c2.notes = "Обновлено"
        assert mgr2.update(c2) is True
        mgr2.mark_connected(c2.id)
        assert mgr2.get(c2.id).last_connected != ""

        # Экспорт / импорт
        exp_path = tmp_path / "export.json"
        mgr2.export_json(exp_path, include_passwords=True)

        added = mgr3.import_json(exp_path)
        assert added == 2
        assert mgr3.import_json(exp_path) == 0

        # Экспорт без паролей
        exp_nopw = tmp_path / "export_nopw.json"
        mgr3.export_json(exp_nopw, include_passwords=False)
        assert "MySecretPassword99" not in exp_nopw.read_text(encoding="utf-8")

        # Удаление
        assert mgr3.delete(mgr3.find_by_host("192.168.1.25", 5980).id) is True
        assert len(mgr3.list_all()) == 1
    finally:
        mgr2.close()
        mgr3.close()


def test_groups_crud_rename_and_delete(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")
    mgr = ContactManager(tmp_path / "landesk.db", box)
    try:
        # Создание группы и проверка дубликата (кириллица без учёта регистра)
        g_office = mgr.create_group("Офис")
        with pytest.raises(ValueError):
            mgr.create_group("офис")
        with pytest.raises(ValueError):
            mgr.create_group("Все")
        with pytest.raises(ValueError):
            mgr.create_group("   ")

        # Пустая группа видна в list_groups()
        g_empty = mgr.create_group("Филиал")
        assert "Филиал" in mgr.list_groups()

        # Добавляем контакт в "Офис"
        c = mgr.add(Contact(name="ПК-1", host="192.168.0.10", group="Офис"))
        assert mgr.get(c.id).group == "Офис"

        # Переименование группы обновляет отображаемую группу у контакта
        renamed = mgr.rename_group(g_office.id, "Главный офис")
        assert renamed.name == "Главный офис"
        assert renamed.contact_count == 1
        assert mgr.get(c.id).group == "Главный офис"
        assert [x.name for x in mgr.search(group="Главный офис")] == ["ПК-1"]
        assert mgr.search(group="Офис") == []

        # Удаление группы переносит контакты в "Загальні"
        mgr.delete_group(renamed.id)
        assert mgr.get(c.id).group == "Загальні"
        assert "Главный офис" not in mgr.list_groups()

        # Удаляем пустую группу "Филиал"
        mgr.delete_group(g_empty.id)

        # Нельзя удалить последнюю оставшуюся группу
        only = mgr.list_group_infos()
        assert len(only) == 1
        with pytest.raises(ValueError):
            mgr.delete_group(only[0].id)
    finally:
        mgr.close()


def test_legacy_contacts_enc_migration(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")
    legacy_file = tmp_path / "contacts.enc"
    legacy_data = [
        {
            "id": "legacy-1",
            "name": "Старый ПК",
            "host": "10.10.0.5",
            "port": 5980,
            "password": "LegacyPassword!",
            "group": "Серверы",
            "notes": "Из старого файла",
            "last_connected": "2026-01-01 12:00",
        }
    ]
    legacy_file.write_bytes(box.encrypt_bytes(json.dumps(legacy_data, ensure_ascii=False).encode("utf-8")))

    mgr = ContactManager(tmp_path / "landesk.db", box)
    try:
        items = mgr.list_all()
        assert len(items) == 1
        assert items[0].name == "Старый ПК"
        assert items[0].password == "LegacyPassword!"
        assert items[0].group == "Серверы"
        assert not legacy_file.exists()
        assert (tmp_path / "contacts.enc.migrated").exists()
    finally:
        mgr.close()


def test_builtin_relay_token_fallback_and_override(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")
    builtin = get_builtin_relay_token()
    assert len(builtin) == 32
    assert builtin == "1eed8f958d5b1d08af3f90857c4301ac"

    cfg = AppConfig()
    assert cfg.get_relay_token(box) == builtin

    # При наличии пользовательского токена используется он
    cfg.set_relay_token("CustomOverrideToken123", box)
    assert cfg.get_relay_token(box) == "CustomOverrideToken123"

    # При сохранении и загрузке relay_auto_connect всегда True
    cfg.relay_auto_connect = False
    p = cfg.save(tmp_path / "cfg.json")
    reloaded = AppConfig.load(p)
    assert reloaded.relay_auto_connect is True
    assert reloaded.get_relay_token(box) == "CustomOverrideToken123"

    # Без кастомного токена после загрузки отдаётся встроенный
    reloaded.relay_token_enc = ""
    assert reloaded.get_relay_token(box) == builtin


def test_connection_history_crud_upsert_encryption_and_search(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")
    db_path = tmp_path / "landesk.db"
    mgr = ContactManager(db_path, box)
    try:
        e1 = mgr.record_history("482910345", 5980, name="482 910 345", password="HistSecret!1")
        assert e1.connect_count == 1
        assert e1.password == "HistSecret!1"

        # Повторное подключение без пароля сохраняет прежний пароль и увеличивает счётчик
        e1b = mgr.record_history("482910345", 5980, name="Офіс-2", password="")
        assert e1b.id == e1.id
        assert e1b.connect_count == 2
        assert e1b.name == "Офіс-2"
        assert e1b.password == "HistSecret!1"

        e2 = mgr.record_history("192.168.1.50", 5981, name="Бухгалтерія", password="4321")
        items = mgr.list_history()
        assert len(items) == 2
        assert items[0].id == e2.id
        assert items[1].id == e1.id

        # Поиск по 9-значному ID с пробелами и без
        assert [x.host for x in mgr.list_history(query="482 910")] == ["482910345"]
        assert [x.host for x in mgr.list_history(query="482910345")] == ["482910345"]
        assert [x.host for x in mgr.list_history(query="бухгалт")] == ["192.168.1.50"]

        # Сырой файл БД не содержит открытого пароля истории
        raw = db_path.read_bytes()
        assert b"HistSecret!1" not in raw

        # Удаление и очистка
        assert mgr.delete_history(e2.id) is True
        assert mgr.get_history(e2.id) is None
        assert len(mgr.list_history()) == 1

        mgr.clear_history()
        assert mgr.list_history() == []
    finally:
        mgr.close()
