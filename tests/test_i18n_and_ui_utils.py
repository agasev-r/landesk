"""Тесты локализации UA/EN, иконок, установщика и Ctrl+C/V/A на кириллических раскладках."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from types import SimpleNamespace

from landesk import i18n
from landesk.installer import get_install_dir, get_installed_exe_path
from landesk.ui.clipboard_fix import _handle_ctrl_keypress

ROOT = Path(__file__).resolve().parent.parent


def test_i18n_key_parity_and_no_jargon():
    uk = i18n._TRANSLATIONS["uk"]
    en = i18n._TRANSLATIONS["en"]
    assert set(uk.keys()) == set(en.keys())
    for k in uk:
        assert uk[k].strip()
        assert en[k].strip()
    # Пользовательский интерфейс не должен раскрывать детали бэкенда
    banned = ("hestiacp", "php relay", "relay.php", "x-relay-token")
    for table in (uk, en):
        for val in table.values():
            low = val.lower()
            for term in banned:
                assert term not in low, f"Unexpected backend term '{term}' in '{val}'"


def test_i18n_switching():
    try:
        i18n.set_language("uk")
        assert i18n.get_language() == "uk"
        assert "Налаштування" in i18n.t("btn_settings")
        i18n.set_language("en")
        assert i18n.get_language() == "en"
        assert "Settings" in i18n.t("btn_settings")
    finally:
        i18n.set_language("uk")


def test_assets_and_icons_exist():
    assert (ROOT / "assets" / "landesk.ico").exists()
    assert (ROOT / "assets" / "landesk.png").exists()
    assert (ROOT / "web_site" / "assets" / "favicon.ico").exists()
    assert (ROOT / "web_site" / "assets" / "favicon.svg").exists()


def test_installer_paths():
    assert get_install_dir().name == "LanDesk"
    assert get_installed_exe_path().name == "LanDesk.exe"


def test_universal_cyrillic_shortcuts_on_entry():
    root = tk.Tk()
    root.withdraw()
    try:
        entry = tk.Entry(root)
        entry.pack()
        entry.insert(0, "Привіт123")
        entry.selection_clear()

        # Имитация Ctrl+A на украинской/русской раскладке (keycode=65, keysym='Cyrillic_ef')
        res_a = _handle_ctrl_keypress(SimpleNamespace(widget=entry, keycode=65, keysym="Cyrillic_ef"))
        assert res_a == "break"
        assert entry.selection_present() is True
        assert entry.selection_get() == "Привіт123"

        # Имитация Ctrl+C на кириллице (keycode=67, keysym='Cyrillic_es')
        res_c = _handle_ctrl_keypress(SimpleNamespace(widget=entry, keycode=67, keysym="Cyrillic_es"))
        assert res_c == "break"

        # Имитация Ctrl+V на кириллице (keycode=86, keysym='Cyrillic_em')
        res_v = _handle_ctrl_keypress(SimpleNamespace(widget=entry, keycode=86, keysym="Cyrillic_em"))
        assert res_v == "break"

        # Имитация Ctrl+X на кириллице (keycode=88, keysym='Cyrillic_che')
        res_x = _handle_ctrl_keypress(SimpleNamespace(widget=entry, keycode=88, keysym="Cyrillic_che"))
        assert res_x == "break"
    finally:
        root.destroy()
