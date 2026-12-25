"""Округла картка-підказка при наведенні на значок LanDesk у треї (у стилі сайту)."""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from typing import TYPE_CHECKING, Optional, Tuple

import customtkinter as ctk

from ..assets_util import load_tray_icon
from ..i18n import t
from ..network import format_device_id
from . import theme

if TYPE_CHECKING:
    from .main_window import MainWindow

_GWL_EXSTYLE = -20
_WS_EX_TRANSPARENT = 0x00000020
_WS_EX_TOOLWINDOW = 0x00000080
_WS_EX_NOACTIVATE = 0x08000000
_MONITOR_DEFAULTTONEAREST = 2
_SPI_GETWORKAREA = 0x0030


class _MONITORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", wintypes.RECT),
        ("rcWork", wintypes.RECT),
        ("dwFlags", wintypes.DWORD),
    ]


def _get_monitor_work_area(cursor_x: int, cursor_y: int) -> Tuple[int, int, int, int]:
    """Повертає робочу область (left, top, right, bottom) монітора під курсором."""
    if sys.platform == "win32":
        user32 = ctypes.windll.user32
        try:
            pt = wintypes.POINT(int(cursor_x), int(cursor_y))
            hmon = user32.MonitorFromPoint(pt, _MONITOR_DEFAULTTONEAREST)
            if hmon:
                info = _MONITORINFO()
                info.cbSize = ctypes.sizeof(_MONITORINFO)
                if user32.GetMonitorInfoW(hmon, ctypes.byref(info)):
                    r = info.rcWork
                    return int(r.left), int(r.top), int(r.right), int(r.bottom)
        except Exception:
            pass
        try:
            rect = wintypes.RECT()
            if user32.SystemParametersInfoW(_SPI_GETWORKAREA, 0, ctypes.byref(rect), 0):
                return int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)
        except Exception:
            pass
    return 0, 0, 1920, 1040


def compute_popup_position(
    cursor_x: int,
    cursor_y: int,
    width: int,
    height: int,
    work_rect: Optional[Tuple[int, int, int, int]] = None,
) -> Tuple[int, int]:
    """Обчислює позицію картки над значком трею (або над переповненням ^), у межах екрана."""
    left, top, right, bottom = (
        work_rect if work_rect is not None else _get_monitor_work_area(cursor_x, cursor_y)
    )
    x = min(max(left + 10, int(cursor_x) - int(width) // 2), right - int(width) - 12)
    y = min(int(cursor_y) - int(height) - 18, bottom - int(height) - 10)
    if y < top + 10:
        y = min(bottom - int(height) - 10, max(top + 10, int(cursor_y) + 22))
    return int(x), int(y)


def _apply_win32_popup_styles(window: ctk.CTkToplevel) -> None:
    """Робить картку click-through, прихованою з Alt+Tab і без перехоплення фокусу."""
    if sys.platform != "win32":
        return
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetParent(window.winfo_id()) or window.winfo_id()
        if not hwnd:
            return
        get_long = getattr(user32, "GetWindowLongPtrW", None) or user32.GetWindowLongW
        set_long = getattr(user32, "SetWindowLongPtrW", None) or user32.SetWindowLongW
        ex_style = get_long(hwnd, _GWL_EXSTYLE)
        new_style = ex_style | _WS_EX_TOOLWINDOW | _WS_EX_NOACTIVATE | _WS_EX_TRANSPARENT
        if new_style != ex_style:
            set_long(hwnd, _GWL_EXSTYLE, new_style)
    except Exception:
        pass


class TrayHoverPopup(ctk.CTkToplevel):
    """Заокруглена світла картка (ID / IP / PIN), ідентична картці на сайті desk.hostnet.space."""

    WIDTH = 304
    HEIGHT = 224
    _CHROMA_KEY = "#010203"

    def __init__(self, master: "MainWindow") -> None:
        super().__init__(master)
        self._app = master

        self.withdraw()
        self.overrideredirect(True)
        self.resizable(False, False)
        self.configure(fg_color=self._CHROMA_KEY)

        if sys.platform == "win32":
            try:
                self.wm_attributes("-transparentcolor", self._CHROMA_KEY)
            except Exception:
                pass
            try:
                self.attributes("-topmost", True)
            except Exception:
                pass

        self._build_ui()
        self.refresh()
        self.update_idletasks()
        _apply_win32_popup_styles(self)

    def _build_ui(self) -> None:
        # Заокруглена зовнішня картка (як .hero-mock на сайті: #F8FAFC, бордер #CBD5E1)
        card = ctk.CTkFrame(
            self,
            fg_color="#F8FAFC",
            corner_radius=16,
            border_width=1.5,
            border_color="#CBD5E1",
        )
        card.pack(fill="both", expand=True, padx=2, pady=2)

        # Заголовок: іконка + LanDesk ліворуч, статус ● Онлайн праворуч
        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=14, pady=(11, 7))

        brand = ctk.CTkFrame(hdr, fg_color="transparent")
        brand.pack(side="left")

        logo_img = load_tray_icon(44)
        self._logo_img = ctk.CTkImage(light_image=logo_img, dark_image=logo_img, size=(20, 20))
        ctk.CTkLabel(brand, text="", image=self._logo_img).pack(side="left", padx=(0, 7))
        ctk.CTkLabel(
            brand,
            text="LanDesk",
            font=theme.font_title(14),
            text_color="#0F172A",
        ).pack(side="left")

        self.status_lbl = ctk.CTkLabel(
            hdr,
            text=f"● {t('tray_st_online')}",
            font=theme.font_body(11, bold=True),
            text_color="#16A34A",
        )
        self.status_lbl.pack(side="right")

        # 4 білих заокруглених рядки (ID / IP / LanRelay IP / PIN)
        self.id_val_lbl = self._build_row(card, "ID", "#E53935", bottom_pad=5)
        self.ip_val_lbl = self._build_row(card, "IP", "#0F172A", bottom_pad=5)
        self.lanrelay_ip_val_lbl = self._build_row(card, "LANRELAY", "#2563EB", bottom_pad=5)
        self.pw_val_lbl, self.pw_key_lbl = self._build_row(
            card,
            t("mini_pin"),
            "#0F172A",
            bottom_pad=10,
            return_key=True,
        )

    def _build_row(
        self,
        parent: ctk.CTkFrame,
        label_text: str,
        value_color: str,
        *,
        bottom_pad: int,
        return_key: bool = False,
    ):
        row = ctk.CTkFrame(
            parent,
            fg_color="#FFFFFF",
            corner_radius=10,
            border_width=1,
            border_color="#E2E8F0",
            height=35,
        )
        row.pack(fill="x", padx=14, pady=(0, bottom_pad))
        row.pack_propagate(False)

        key_lbl = ctk.CTkLabel(
            row,
            text=label_text,
            font=theme.font_mono(12, bold=True),
            text_color="#64748B",
            anchor="w",
        )
        key_lbl.pack(side="left", padx=(12, 6))

        val_lbl = ctk.CTkLabel(
            row,
            text="",
            font=theme.font_mono(15, bold=True),
            text_color=value_color,
            anchor="e",
        )
        val_lbl.pack(side="right", padx=(6, 12))

        if return_key:
            return val_lbl, key_lbl
        return val_lbl

    def refresh(self) -> None:
        if not self.winfo_exists():
            return
        rst = self._app.relay_agent.status
        if rst.state == "online":
            st_text = f"● {t('tray_st_online')}"
            st_color = "#16A34A"
        elif rst.state == "connecting":
            st_text = f"● {t('tray_st_connecting')}"
            st_color = "#D97706"
        else:
            st_text = f"● {t('tray_st_offline')}"
            st_color = "#DC2626"
        self.status_lbl.configure(text=st_text, text_color=st_color)

        self.id_val_lbl.configure(text=format_device_id(self._app.config.relay_room_id))
        self.ip_val_lbl.configure(text=self._app._selected_ip)
        self.lanrelay_ip_val_lbl.configure(text=getattr(self._app, "_lanrelay_ip", "") or "—")

        if self._app.config.password_mode == "dynamic":
            pin = self._app.server.get_dynamic_pin()
            self.pw_key_lbl.configure(text=t("mini_pin"))
            self.pw_val_lbl.configure(text=" ".join(pin) if len(pin) == 4 else pin)
        else:
            custom_pw = self._app.config.get_custom_password(self._app.secret_box)
            if not custom_pw and self._app.config.allow_both_passwords:
                pin = self._app.server.get_dynamic_pin()
                self.pw_key_lbl.configure(text=t("mini_pin"))
                self.pw_val_lbl.configure(text=" ".join(pin) if len(pin) == 4 else pin)
            else:
                self.pw_key_lbl.configure(text=t("mini_pw"))
                if not custom_pw:
                    display = t("mini_pw_unset")
                else:
                    display = custom_pw if len(custom_pw) <= 18 else custom_pw[:17] + "…"
                self.pw_val_lbl.configure(text=display)

    def show_at(self, cursor_x: int, cursor_y: int) -> None:
        if not self.winfo_exists():
            return
        self.refresh()
        x, y = compute_popup_position(cursor_x, cursor_y, self.WIDTH, self.HEIGHT)
        self.geometry(f"{self.WIDTH}x{self.HEIGHT}+{x}+{y}")
        self.deiconify()
        self.lift()
        self.update_idletasks()
        _apply_win32_popup_styles(self)

    def hide(self) -> None:
        if self.winfo_exists():
            self.withdraw()
