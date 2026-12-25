"""Утилиты загрузки ресурсов (иконка окна и трея) для dev и PyInstaller."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

from PIL import Image, ImageDraw


def get_asset_path(filename: str) -> Path:
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    else:
        base = Path(__file__).resolve().parent.parent
    return base / "assets" / filename


def apply_window_icon(window) -> None:
    """Устанавливает иконку окна LanDesk (безопасно для всех ОС)."""
    ico_path = get_asset_path("landesk.ico")
    if ico_path.exists():
        try:
            window.iconbitmap(str(ico_path))
            return
        except Exception:
            pass
    png_path = get_asset_path("landesk.png")
    if png_path.exists():
        try:
            from PIL import ImageTk

            img = Image.open(png_path)
            photo = ImageTk.PhotoImage(img)
            window.iconphoto(True, photo)
            window._icon_photo_ref = photo
        except Exception:
            pass


def load_tray_icon(size: int = 64) -> Image.Image:
    """Загружает значок для системного трея из assets/landesk.png."""
    png_path: Optional[Path] = get_asset_path("landesk.png")
    if png_path and png_path.exists():
        try:
            img = Image.open(png_path).convert("RGBA")
            return img.resize((size, size), Image.Resampling.LANCZOS)
        except Exception:
            pass
    # Запасная процедурная иконка
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([4, 4, size - 4, size - 4], radius=14, fill="#E53935")
    draw.polygon([(20, 18), (34, 32), (20, 46), (26, 46), (40, 32), (26, 18)], fill="white")
    draw.polygon([(33, 18), (47, 32), (33, 46), (39, 46), (51, 32), (39, 18)], fill="#FFE4E1")
    return img
