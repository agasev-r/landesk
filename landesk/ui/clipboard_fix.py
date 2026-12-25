"""Универсальные горячие клавиши Ctrl+C / V / X / A / Z для раскладок UA / RU / EN."""

from __future__ import annotations

import tkinter as tk

# Физические коды клавиш Windows (не зависят от активной раскладки клавиатуры)
_VK_A = 65  # A / Ф
_VK_C = 67  # C / С
_VK_V = 86  # V / М
_VK_X = 88  # X / Ч
_VK_Z = 90  # Z / Я


def _handle_ctrl_keypress(event: tk.Event) -> str | None:
    widget = event.widget
    if not isinstance(widget, (tk.Entry, tk.Text)):
        return None

    # Если клавиша уже распознана как ASCII, на Windows Ctrl+буква работает сама;
    # на кириллических раскладках (UA/RU) Tk часто игнорирует их — обрабатываем всегда безопасно.
    kc = getattr(event, "keycode", 0)
    keysym = (getattr(event, "keysym", "") or "").lower()

    if kc == _VK_C or keysym in ("c", "cyrillic_es"):
        if not keysym == "c":
            widget.event_generate("<<Copy>>")
            return "break"
    elif kc == _VK_V or keysym in ("v", "cyrillic_em"):
        if not keysym == "v":
            widget.event_generate("<<Paste>>")
            return "break"
    elif kc == _VK_X or keysym in ("x", "cyrillic_che"):
        if not keysym == "x":
            widget.event_generate("<<Cut>>")
            return "break"
    elif kc == _VK_A or keysym in ("a", "cyrillic_ef"):
        if isinstance(widget, tk.Entry):
            widget.select_range(0, "end")
            widget.icursor("end")
        else:
            widget.tag_add("sel", "1.0", "end-1c")
        return "break"
    elif kc == _VK_Z or keysym in ("z", "cyrillic_ya"):
        if not keysym == "z":
            try:
                widget.event_generate("<<Undo>>")
            except tk.TclError:
                pass
            return "break"
    return None


def install_universal_shortcuts(root: tk.Misc) -> None:
    """Подключает Ctrl+C/V/X/A/Z во всех полях ввода независимо от раскладки UA/RU/EN."""
    root.bind_all("<Control-KeyPress>", _handle_ctrl_keypress, add="+")
