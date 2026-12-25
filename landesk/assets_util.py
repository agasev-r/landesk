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


def apply_window_icon(window, icon_name: str = "landesk") -> None:
    """Устанавливает иконку окна (LanDesk или LanRelay, безопасно для всех ОС)."""
    ico_path = get_asset_path(f"{icon_name}.ico")
    if ico_path.exists():
        try:
            window.iconbitmap(str(ico_path))
            return
        except Exception:
            pass
    png_path = get_asset_path(f"{icon_name}.png")
    if png_path.exists():
        try:
            from PIL import ImageTk

            img = Image.open(png_path)
            photo = ImageTk.PhotoImage(img)
            window.iconphoto(True, photo)
            window._icon_photo_ref = photo
        except Exception:
            pass


def load_tray_icon(size: int = 64, icon_name: str = "landesk") -> Image.Image:
    """Загружает значок для системного трея из assets/{icon_name}.png."""
    png_path: Optional[Path] = get_asset_path(f"{icon_name}.png")
    if png_path and png_path.exists():
        try:
            img = Image.open(png_path).convert("RGBA")
            return img.resize((size, size), Image.Resampling.LANCZOS)
        except Exception:
            pass
    # Запасная процедурная иконка
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    if icon_name == "lanrelay":
        draw.rounded_rectangle([4, 4, size - 4, size - 4], radius=14, fill="#0D9488")
        cx, cy = size // 2, size // 2
        pts = [(cx, int(size * 0.22)), (int(size * 0.25), int(size * 0.66)), (int(size * 0.75), int(size * 0.66))]
        for p in pts:
            draw.line([(cx, cy), p], fill="white", width=max(2, size // 18))
        r = max(4, size // 10)
        for px, py in pts + [(cx, cy)]:
            draw.ellipse([px - r, py - r, px + r, py + r], fill="white")
        return img
    draw.rounded_rectangle([4, 4, size - 4, size - 4], radius=14, fill="#E53935")
    draw.polygon([(20, 18), (34, 32), (20, 46), (26, 46), (40, 32), (26, 18)], fill="white")
    draw.polygon([(33, 18), (47, 32), (33, 46), (39, 46), (51, 32), (39, 18)], fill="#FFE4E1")
    return img
