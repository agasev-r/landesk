"""Окно просмотра и управления удалённым рабочим столом."""

from __future__ import annotations

import queue
import sys
import tempfile
import threading
import time
import tkinter as tk
import uuid
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable, Dict, List, Optional, Tuple

import customtkinter as ctk
from PIL import Image, ImageTk

from ..assets_util import apply_window_icon
from ..client import RemoteClient
from ..i18n import t
from ..input_ctrl import (
    get_clipboard_payload,
    get_clipboard_text,
    set_clipboard_files,
    set_clipboard_text,
)
from ..server import QUALITY_PRESETS
from . import theme
from .file_manager import FileManagerWindow

_AUTO_CLIP_MAX_BYTES = 100 * 1024 * 1024   # 100 МБ для авто-синхронизации по Ctrl+C
_MANUAL_CLIP_MAX_BYTES = 2 * 1024 * 1024 * 1024  # 2 ГБ для ручного запроса


def _human_size(num: int) -> str:
    val = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{int(num)} B"

# Таблица преобразования Tk keysym -> Win32 VK-код
_KEYSYM_TO_VK: Dict[str, int] = {
    "BackSpace": 0x08,
    "Tab": 0x09,
    "ISO_Left_Tab": 0x09,
    "Return": 0x0D,
    "KP_Enter": 0x0D,
    "Shift_L": 0xA0,
    "Shift_R": 0xA1,
    "Control_L": 0xA2,
    "Control_R": 0xA3,
    "Alt_L": 0xA4,
    "Alt_R": 0xA5,
    "Pause": 0x13,
    "Caps_Lock": 0x14,
    "Escape": 0x1B,
    "space": 0x20,
    "Prior": 0x21,
    "Next": 0x22,
    "End": 0x23,
    "Home": 0x24,
    "Left": 0x25,
    "Up": 0x26,
    "Right": 0x27,
    "Down": 0x28,
    "Print": 0x2C,
    "Insert": 0x2D,
    "Delete": 0x2E,
    "Win_L": 0x5B,
    "Super_L": 0x5B,
    "Win_R": 0x5C,
    "Super_R": 0x5C,
    "Menu": 0x5D,
    "Num_Lock": 0x90,
    "Scroll_Lock": 0x91,
    "KP_0": 0x60,
    "KP_1": 0x61,
    "KP_2": 0x62,
    "KP_3": 0x63,
    "KP_4": 0x64,
    "KP_5": 0x65,
    "KP_6": 0x66,
    "KP_7": 0x67,
    "KP_8": 0x68,
    "KP_9": 0x69,
    "KP_Multiply": 0x6A,
    "KP_Add": 0x6B,
    "KP_Subtract": 0x6D,
    "KP_Decimal": 0x6E,
    "KP_Divide": 0x6F,
}
for _i in range(1, 13):
    _KEYSYM_TO_VK[f"F{_i}"] = 0x6F + _i


def _event_to_vk(event: tk.Event) -> Optional[int]:
    if event.keysym in _KEYSYM_TO_VK:
        return _KEYSYM_TO_VK[event.keysym]
    # На Windows event.keycode совпадает с Win32 VK-кодом для букв, цифр и OEM-клавиш (русская раскладка: ж, э, б, ю, х, ъ, ё, ., -, =, \)
    kc = getattr(event, "keycode", 0)
    if isinstance(kc, int):
        if 0x30 <= kc <= 0x5A:
            return kc
        if sys.platform == "win32" and (0xBA <= kc <= 0xDF or kc == 0xE2):
            return kc
    if len(event.keysym) == 1:
        ch = event.keysym.upper()
        if "A" <= ch <= "Z" or "0" <= ch <= "9":
            return ord(ch)
    return None


class ViewerWindow(ctk.CTkToplevel):
    """Окно удалённого сеанса с масштабированием, тулбаром, передачей файлов и буфером обмена."""

    def __init__(
        self,
        master: ctk.CTk,
        client: RemoteClient,
        title: str,
        on_close: Optional[Callable[[], None]] = None,
        *,
        view_only: bool = False,
    ) -> None:
        super().__init__(master)
        self.client = client
        self._on_close_cb = on_close
        self._closed = False
        self._fullscreen = False
        self._view_only = bool(view_only)
        self._scale_mode = "fit"  # "fit" | "1:1"
        self._last_frame_version = -1
        self._current_img: Optional[Image.Image] = None
        self._photo_ref: Optional[ImageTk.PhotoImage] = None
        self._render_rect: Tuple[int, int, int, int] = (0, 0, 1, 1)  # x, y, w, h на canvas
        self._last_move_sent = 0.0
        self._status_toast = ""
        self._status_toast_until = 0.0
        self._session_title = title
        self._file_manager: Optional[FileManagerWindow] = None
        self._clip_transfer_lock = threading.Lock()
        self._last_synced_text = ""
        self._last_pulled_clip_files: List[str] = []
        self._last_remote_clip_sig: Optional[Tuple[tuple, int]] = None
        self._pressed_vks: set[int] = set()
        self._ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()

        self.title(f"LanDesk — {title}")
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        vw = min(1280, max(640, int(sw * 0.92)))
        vh = min(800, max(420, int(sh * 0.88)))
        vx = max(0, (sw - vw) // 2)
        vy = max(0, (sh - vh) // 2)
        self.geometry(f"{vw}x{vh}+{vx}+{vy}")
        self.minsize(min(560, max(360, sw - 40)), min(380, max(280, sh - 60)))
        self.configure(fg_color="#0D0F12")
        apply_window_icon(self)

        # Колбэки клиента
        self.client.on_clipboard_received = lambda text: self.after(0, self._on_clipboard_received, text)
        self.client.on_file_ack = lambda info: self.after(0, self._on_file_ack, info)
        self.client.on_disconnected = lambda reason: self.after(0, self._on_remote_disconnected, reason)

        self._build_toolbar(title)
        self._build_canvas()
        self._bind_events()
        self._apply_view_only_ui()

        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(20, self._render_loop)
        self.after(100, self._canvas.focus_set)

    def _build_toolbar(self, title: str) -> None:
        bar = ctk.CTkFrame(self, fg_color=theme.BG_TOPBAR, height=46, corner_radius=0, border_width=1, border_color=theme.BORDER_SUBTLE)
        bar.pack(fill="x", side="top")
        bar.pack_propagate(False)

        # Слева: название + телеметрия
        left = ctk.CTkFrame(bar, fg_color="transparent")
        left.pack(side="left", padx=10, fill="y")

        ctk.CTkLabel(
            left,
            text=f"● {title}",
            font=theme.font_body(13, bold=True),
            text_color=theme.SUCCESS,
        ).pack(side="left", padx=(0, 10))

        self.stats_label = ctk.CTkLabel(
            left,
            text="0 FPS • — мс",
            font=theme.font_body(12),
            text_color=theme.TEXT_SECONDARY,
        )
        self.stats_label.pack(side="left")

        # Справа: Отключиться
        ctk.CTkButton(
            bar,
            text=t("viewer_disconnect"),
            width=114,
            height=30,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            font=theme.font_body(12, bold=True),
            command=self.close,
        ).pack(side="right", padx=(6, 10), pady=7)

        # Центр/право: инструменты
        tools = ctk.CTkFrame(bar, fg_color="transparent")
        tools.pack(side="right", padx=4)

        # Монитор
        self._monitor_map: Dict[str, int] = {}
        mon_names = []
        for m in self.client.monitors:
            label = str(m.get("name") or f"Монитор {m.get('index', 0) + 1}")
            idx = int(m.get("index", 0))
            self._monitor_map[label] = idx
            mon_names.append(label)
        if not mon_names:
            mon_names = ["Монитор 1"]
            self._monitor_map["Монитор 1"] = 0

        if len(mon_names) > 1:
            self.monitor_menu = ctk.CTkOptionMenu(
                tools,
                values=mon_names,
                width=145,
                height=28,
                font=theme.font_body(11),
                command=self._on_monitor_change,
            )
            self.monitor_menu.pack(side="left", padx=3)

        # Качество
        self.quality_menu = ctk.CTkOptionMenu(
            tools,
            values=[t("viewer_q_balanced"), t("viewer_q_fast"), t("viewer_q_high")],
            width=92,
            height=28,
            font=theme.font_body(11),
            command=self._on_quality_change,
        )
        self.quality_menu.set(t("viewer_q_balanced"))
        self.quality_menu.pack(side="left", padx=3)

        # Масштаб
        self.scale_btn = ctk.CTkButton(
            tools,
            text=t("viewer_fit"),
            width=74,
            height=28,
            fg_color=theme.BTN_SECONDARY,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=theme.TEXT_PRIMARY,
            font=theme.font_body(11),
            command=self._toggle_scale,
        )
        self.scale_btn.pack(side="left", padx=3)

        # Полный экран
        ctk.CTkButton(
            tools,
            text="⛶",
            width=32,
            height=28,
            fg_color=theme.BTN_SECONDARY,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=theme.TEXT_PRIMARY,
            command=self._toggle_fullscreen,
        ).pack(side="left", padx=3)

        # Режим просмотра без управления
        self.view_only_btn = ctk.CTkButton(
            tools,
            text=t("viewer_mode_control"),
            width=96,
            height=28,
            fg_color=theme.BTN_SECONDARY,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=theme.TEXT_PRIMARY,
            font=theme.font_body(11, bold=True),
            command=self._toggle_view_only,
        )
        self.view_only_btn.pack(side="left", padx=3)

        # Буфер обмена (текст + файлы)
        self.clip_menu = ctk.CTkOptionMenu(
            tools,
            values=[t("viewer_clip"), t("viewer_clip_send"), t("viewer_clip_get")],
            width=102,
            height=28,
            font=theme.font_body(11),
            command=self._on_clipboard_action,
        )
        self.clip_menu.set(t("viewer_clip"))
        self.clip_menu.pack(side="left", padx=3)

        # Спецклавиши
        self.keys_menu = ctk.CTkOptionMenu(
            tools,
            values=[t("viewer_keys"), "Win", "Alt+Tab", t("viewer_taskmgr"), t("viewer_desktop")],
            width=116,
            height=28,
            font=theme.font_body(11),
            command=self._on_special_key,
        )
        self.keys_menu.set(t("viewer_keys"))
        self.keys_menu.pack(side="left", padx=3)

        # Двухпанельный файловый менеджер (как Total Commander)
        ctk.CTkButton(
            tools,
            text=t("viewer_files"),
            width=78,
            height=28,
            fg_color=theme.BTN_SECONDARY,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=theme.TEXT_PRIMARY,
            font=theme.font_body(11, bold=True),
            command=self._open_file_manager,
        ).pack(side="left", padx=3)

        # Скриншот
        ctk.CTkButton(
            tools,
            text="📷",
            width=32,
            height=28,
            fg_color=theme.BTN_SECONDARY,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=theme.TEXT_PRIMARY,
            command=self._save_screenshot,
        ).pack(side="left", padx=3)

    def _build_canvas(self) -> None:
        container = tk.Frame(self, bg="#0D0F12")
        container.pack(fill="both", expand=True)

        self._h_scroll = tk.Scrollbar(container, orient="horizontal")
        self._v_scroll = tk.Scrollbar(container, orient="vertical")
        self._canvas = tk.Canvas(
            container,
            bg="#0D0F12",
            highlightthickness=0,
            cursor="arrow",
            xscrollcommand=self._h_scroll.set,
            yscrollcommand=self._v_scroll.set,
        )
        self._h_scroll.config(command=self._canvas.xview)
        self._v_scroll.config(command=self._canvas.yview)
        self._canvas.pack(fill="both", expand=True)
        self._canvas_img_id = self._canvas.create_image(0, 0, anchor="nw")
        self._placeholder_id = self._canvas.create_text(
            400,
            300,
            text=t("viewer_waiting"),
            fill="#9CA3AF",
            font=("Segoe UI", 14),
        )

    def _bind_events(self) -> None:
        self._canvas.bind("<Motion>", self._on_mouse_move)
        self._canvas.bind("<ButtonPress-1>", lambda e: self._on_mouse_btn(e, "down", "left"))
        self._canvas.bind("<ButtonRelease-1>", lambda e: self._on_mouse_btn(e, "up", "left"))
        self._canvas.bind("<ButtonPress-2>", lambda e: self._on_mouse_btn(e, "down", "middle"))
        self._canvas.bind("<ButtonRelease-2>", lambda e: self._on_mouse_btn(e, "up", "middle"))
        self._canvas.bind("<ButtonPress-3>", lambda e: self._on_mouse_btn(e, "down", "right"))
        self._canvas.bind("<ButtonRelease-3>", lambda e: self._on_mouse_btn(e, "up", "right"))
        self._canvas.bind("<MouseWheel>", self._on_mouse_wheel)
        self._canvas.bind("<KeyPress>", self._on_key_press)
        self._canvas.bind("<KeyRelease>", self._on_key_release)
        self._canvas.bind("<FocusOut>", lambda _e: self._release_all_vks())
        self._canvas.bind("<Configure>", lambda _e: self._redraw_current_frame())
        self.bind("<F11>", lambda _e: self._toggle_fullscreen())

    def _show_toast(self, text: str, duration: float = 3.0) -> None:
        self._status_toast = text
        self._status_toast_until = time.monotonic() + duration

    # ------------------------------------------------------------------
    # Рендер кадров
    # ------------------------------------------------------------------

    def _safe_ui(self, fn: Callable[[], None]) -> None:
        if not self._closed:
            self._ui_queue.put(fn)

    def _render_loop(self) -> None:
        if self._closed:
            return
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                if not self._closed and self.winfo_exists():
                    fn()
            except Exception:
                pass
        ver, img = self.client.get_latest_frame(self._last_frame_version)
        if img is not None:
            self._last_frame_version = ver
            self._current_img = img
            self._redraw_current_frame()

        if time.monotonic() < self._status_toast_until and self._status_toast:
            self.stats_label.configure(text=self._status_toast, text_color=theme.WARNING)
        else:
            fps = self.client.fps
            rtt = self.client.latency_ms
            rtt_txt = f"{rtt:.0f} мс" if rtt > 0 else "— мс"
            self.stats_label.configure(text=f"{fps:.0f} FPS • {rtt_txt}", text_color=theme.TEXT_SECONDARY)

        self.after(16, self._render_loop)

    def _redraw_current_frame(self) -> None:
        cw = max(1, self._canvas.winfo_width())
        ch = max(1, self._canvas.winfo_height())
        if self._current_img is None:
            self._canvas.coords(self._placeholder_id, cw // 2, ch // 2)
            return

        self._canvas.itemconfigure(self._placeholder_id, state="hidden")
        iw, ih = self._current_img.size

        if self._scale_mode == "fit":
            ratio = min(cw / iw, ch / ih)
            dw = max(1, int(iw * ratio))
            dh = max(1, int(ih * ratio))
            ox = (cw - dw) // 2
            oy = (ch - dh) // 2
            disp = self._current_img.resize((dw, dh), Image.Resampling.BILINEAR) if (dw, dh) != (iw, ih) else self._current_img
            self._photo_ref = ImageTk.PhotoImage(disp)
            self._canvas.coords(self._canvas_img_id, ox, oy)
            self._canvas.itemconfigure(self._canvas_img_id, image=self._photo_ref)
            self._canvas.configure(scrollregion=(0, 0, cw, ch))
            self._render_rect = (ox, oy, dw, dh)
        else:
            self._photo_ref = ImageTk.PhotoImage(self._current_img)
            self._canvas.coords(self._canvas_img_id, 0, 0)
            self._canvas.itemconfigure(self._canvas_img_id, image=self._photo_ref)
            self._canvas.configure(scrollregion=(0, 0, iw, ih))
            self._render_rect = (0, 0, iw, ih)

    # ------------------------------------------------------------------
    # Преобразование координат и ввод
    # ------------------------------------------------------------------

    def _map_mouse(self, event: tk.Event) -> Optional[Tuple[float, float]]:
        ox, oy, dw, dh = self._render_rect
        if dw <= 1 or dh <= 1:
            return None
        cx = self._canvas.canvasx(event.x) if self._scale_mode == "1:1" else event.x
        cy = self._canvas.canvasy(event.y) if self._scale_mode == "1:1" else event.y
        nx = (cx - ox) / dw
        ny = (cy - oy) / dh
        if nx < 0.0 or nx > 1.0 or ny < 0.0 or ny > 1.0:
            return None
        return nx, ny

    def _on_mouse_move(self, event: tk.Event) -> None:
        if self._view_only:
            return
        now = time.monotonic()
        if now - self._last_move_sent < 0.016:  # ~60 Гц
            return
        coords = self._map_mouse(event)
        if coords is None:
            return
        self._last_move_sent = now
        self.client.send_mouse("move", coords[0], coords[1])

    def _on_mouse_btn(self, event: tk.Event, action: str, button: str) -> None:
        self._canvas.focus_set()
        if self._view_only:
            return
        coords = self._map_mouse(event)
        if coords is None:
            return
        self.client.send_mouse(action, coords[0], coords[1], button=button)

    def _on_mouse_wheel(self, event: tk.Event) -> None:
        if self._view_only:
            return
        coords = self._map_mouse(event)
        if coords is None:
            return
        delta = 1 if event.delta > 0 else -1
        self.client.send_mouse("wheel", coords[0], coords[1], delta=delta)

    def _release_all_vks(self) -> None:
        if not self._pressed_vks:
            return
        vks = list(self._pressed_vks)
        self._pressed_vks.clear()
        if self._closed or self._view_only:
            return
        for vk in vks:
            try:
                self.client.send_key("up", vk=vk)
            except Exception:
                pass

    def _on_key_press(self, event: tk.Event) -> Optional[str]:
        if event.keysym == "F11":
            return None
        if self._view_only:
            return None
        state = int(event.state) if isinstance(event.state, int) else 0
        ctrl = bool(state & 0x0004)
        alt = bool(state & 0x0008) or bool(state & 0x20000)
        shift = bool(state & 0x0001)
        ctrl_or_alt = ctrl or alt

        vk = _event_to_vk(event)
        # Двусторонняя синхронизация буфера обмена (включая файлы CF_HDROP) на UA/RU/EN раскладках
        if ctrl and not alt and not shift and vk in (0x43, 0x56, 0x58):
            if vk == 0x56:  # Ctrl+V: Локальный -> Удалённый
                kind, payload = get_clipboard_payload()
                if kind == "files":
                    paths = list(payload)  # type: ignore[arg-type]
                    if paths and paths != self._last_pulled_clip_files:
                        self._push_clipboard_files_async(paths, auto_paste=True)
                        return "break"
                elif kind == "text":
                    text = str(payload)
                    if text and text != self._last_synced_text:
                        self._last_synced_text = text
                        self.client.send_clipboard(text)
            else:  # Ctrl+C / Ctrl+X: Удалённый -> Локальный
                self.after(260, lambda: (not self._closed) and self._pull_clipboard_async(manual=False))

        # Печатаемые символы (кроме Space, чтобы пробел шёл как VK_SPACE) отправляем как Unicode
        ch = event.char
        if ch and not ctrl_or_alt and event.keysym != "space" and vk != 0x20 and ord(ch) > 32 and ord(ch) != 127:
            for sh_vk in (0xA0, 0xA1, 0x10):
                if sh_vk in self._pressed_vks:
                    self._pressed_vks.discard(sh_vk)
                    self.client.send_key("up", vk=sh_vk)
            self.client.send_key("unicode", text=ch)
            return None

        if vk is not None:
            if shift and vk not in (0xA0, 0xA1, 0x10) and not any(s in self._pressed_vks for s in (0xA0, 0xA1, 0x10)):
                self._pressed_vks.add(0xA0)
                self.client.send_key("down", vk=0xA0)
            self._pressed_vks.add(vk)
            self.client.send_key("down", vk=vk)
        return None

    def _on_key_release(self, event: tk.Event) -> None:
        if event.keysym == "F11" or self._view_only:
            return
        vk = _event_to_vk(event)
        if vk is not None and vk in self._pressed_vks:
            self._pressed_vks.discard(vk)
            self.client.send_key("up", vk=vk)

    # ------------------------------------------------------------------
    # Действия панели инструментов
    # ------------------------------------------------------------------

    def _on_monitor_change(self, label: str) -> None:
        idx = self._monitor_map.get(label, 0)
        self.client.set_stream_config(monitor=idx)
        self._canvas.focus_set()

    def _on_quality_change(self, choice: str) -> None:
        mapping = {
            t("viewer_q_fast"): "fast",
            t("viewer_q_balanced"): "balanced",
            t("viewer_q_high"): "high",
        }
        preset = mapping.get(choice, "balanced")
        q, scale, fps = QUALITY_PRESETS[preset]
        self.client.set_stream_config(quality=q, scale=scale, fps=fps)
        self._canvas.focus_set()

    def _toggle_scale(self) -> None:
        if self._scale_mode == "fit":
            self._scale_mode = "1:1"
            self.scale_btn.configure(text="1:1")
            self._h_scroll.pack(side="bottom", fill="x", before=self._canvas)
            self._v_scroll.pack(side="right", fill="y", before=self._canvas)
        else:
            self._scale_mode = "fit"
            self.scale_btn.configure(text=t("viewer_fit"))
            self._h_scroll.pack_forget()
            self._v_scroll.pack_forget()
        self._redraw_current_frame()
        self._canvas.focus_set()

    def _toggle_fullscreen(self) -> None:
        self._fullscreen = not self._fullscreen
        self.attributes("-fullscreen", self._fullscreen)
        self._canvas.focus_set()

    def _apply_view_only_ui(self) -> None:
        if self._view_only:
            self.view_only_btn.configure(
                text=t("viewer_mode_view_only"),
                fg_color="#FEF3C7",
                hover_color="#FDE68A",
                text_color="#92400E",
                border_width=1,
                border_color="#F59E0B",
            )
            self.keys_menu.configure(state="disabled")
            self.title(f"LanDesk — {self._session_title} [{t('viewer_view_only_badge')}]")
        else:
            self.view_only_btn.configure(
                text=t("viewer_mode_control"),
                fg_color=theme.BTN_SECONDARY,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.TEXT_PRIMARY,
                border_width=1,
                border_color=theme.BORDER_SUBTLE,
            )
            self.keys_menu.configure(state="normal")
            self.title(f"LanDesk — {self._session_title}")

    def set_view_only(self, enabled: bool, *, show_toast: bool = True) -> None:
        self._view_only = bool(enabled)
        self._apply_view_only_ui()
        if show_toast:
            self._show_toast(t("viewer_view_only_on") if self._view_only else t("viewer_view_only_off"), duration=3.0)
        self._canvas.focus_set()

    def _toggle_view_only(self) -> None:
        self.set_view_only(not self._view_only, show_toast=True)

    def _on_clipboard_action(self, choice: str) -> None:
        self.clip_menu.set(t("viewer_clip"))
        if choice == t("viewer_clip_send"):
            kind, payload = get_clipboard_payload()
            if kind == "files":
                self._push_clipboard_files_async(list(payload), auto_paste=False)  # type: ignore[arg-type]
            elif kind == "text":
                text = str(payload)
                self._last_synced_text = text
                self.client.send_clipboard(text)
                self._show_toast(t("viewer_clip_sent"))
            else:
                self._show_toast(t("viewer_clip_empty"))
        elif choice == t("viewer_clip_get"):
            self._pull_clipboard_async(manual=True)
        self._canvas.focus_set()

    def _push_clipboard_files_async(self, local_paths: List[str], *, auto_paste: bool) -> None:
        if not self._clip_transfer_lock.acquire(blocking=False):
            return

        def _worker() -> None:
            try:
                info = self.client.fs_drives()
                shortcuts = dict(info.get("shortcuts") or {})
                temp_root = shortcuts.get("temp_clip") or ""
                if not temp_root:
                    raise RuntimeError("Не вдалося знайти тимчасову папку на віддаленому ПК.")
                sep = "\\" if "\\" in temp_root or (len(temp_root) >= 2 and temp_root[1] == ":") else "/"
                batch_dir = f"{temp_root.rstrip(chr(92) + '/')}{sep}{uuid.uuid4().hex[:10]}"
                self.client.fs_mkdir(batch_dir)

                remote_paths = self.client.upload_paths(
                    local_paths,
                    batch_dir,
                    overwrite=True,
                    silent=True,
                    progress_cb=lambda done, total, name: self._safe_ui(
                        lambda d=done, tot=total, n=name: self._show_toast(
                            t("viewer_clip_sending", name=n or "...", pct=int(d * 100 / max(1, tot))),
                            5.0,
                        )
                    ),
                )
                ok = self.client.fs_clip_set_files(remote_paths)
                if not ok:
                    raise RuntimeError("Не вдалося записати файли у буфер віддаленого ПК.")
                if auto_paste:
                    self.client.send_combo("paste")
                self._safe_ui(
                    lambda cnt=len(remote_paths): self._show_toast(
                        t("viewer_clip_files_sent", count=cnt),
                        4.0,
                    )
                )
            except Exception as exc:
                self._safe_ui(lambda e=str(exc): self._show_toast(t("viewer_clip_err", err=e), 5.0))
            finally:
                self._clip_transfer_lock.release()

        threading.Thread(target=_worker, name="LanDesk-ClipPush", daemon=True).start()

    def _pull_clipboard_async(self, *, manual: bool) -> None:
        if manual:
            self._show_toast(t("viewer_clip_req"), duration=3.0)
        if not self._clip_transfer_lock.acquire(blocking=False):
            return

        def _worker() -> None:
            try:
                info = self.client.fs_clip_inspect()
                kind = str(info.get("kind") or "empty")
                if kind == "text":
                    text = str(info.get("text") or "")
                    if text and (manual or text != self._last_synced_text):
                        self._last_synced_text = text
                        self._safe_ui(lambda txt=text: self._on_clipboard_received(txt))
                    elif manual:
                        self._safe_ui(lambda: self._show_toast(t("viewer_clip_empty"), 2.5))
                    return
                if kind != "files":
                    if manual:
                        self._safe_ui(lambda: self._show_toast(t("viewer_clip_empty"), 2.5))
                    return

                top_paths = [str(p) for p in (info.get("top_paths") or [])]
                total_bytes = int(info.get("total_bytes") or 0)
                sig = (tuple(top_paths), total_bytes)
                if not manual and sig == self._last_remote_clip_sig:
                    return

                limit = _MANUAL_CLIP_MAX_BYTES if manual else _AUTO_CLIP_MAX_BYTES
                if total_bytes > limit:
                    self._safe_ui(
                        lambda sz=total_bytes: self._show_toast(
                            t("viewer_clip_too_big", size=_human_size(sz)),
                            5.0,
                        )
                    )
                    return

                local_batch = Path(tempfile.gettempdir()) / "LanDesk_Clip" / uuid.uuid4().hex[:10]
                local_batch.mkdir(parents=True, exist_ok=True)
                local_paths = self.client.download_paths(
                    top_paths,
                    local_batch,
                    overwrite=True,
                    progress_cb=lambda done, total, name: self._safe_ui(
                        lambda d=done, tot=total, n=name: self._show_toast(
                            t("viewer_clip_getting", name=n or "...", pct=int(d * 100 / max(1, tot))),
                            5.0,
                        )
                    ),
                )
                str_paths = [str(p.resolve()) for p in local_paths if p.exists()]
                if not str_paths:
                    return
                ok = set_clipboard_files(str_paths)
                if not ok:
                    raise RuntimeError("Не вдалося помістити файли у локальний буфер.")
                self._last_remote_clip_sig = sig
                self._last_pulled_clip_files = str_paths
                self._safe_ui(
                    lambda cnt=len(str_paths): self._show_toast(
                        t("viewer_clip_files_got", count=cnt),
                        4.5,
                    )
                )
            except Exception as exc:
                if manual:
                    self._safe_ui(lambda e=str(exc): self._show_toast(t("viewer_clip_err", err=e), 5.0))
            finally:
                self._clip_transfer_lock.release()

        threading.Thread(target=_worker, name="LanDesk-ClipPull", daemon=True).start()

    def _on_clipboard_received(self, text: str) -> None:
        if self._closed:
            return
        set_clipboard_text(text)
        self._last_synced_text = text
        self._show_toast(t("viewer_clip_got", count=len(text)))

    def _on_special_key(self, choice: str) -> None:
        self.keys_menu.set(t("viewer_keys"))
        if self._view_only:
            return
        combo_map = {
            "Win": "win",
            "Alt+Tab": "alt_tab",
            t("viewer_taskmgr"): "task_mgr",
            t("viewer_desktop"): "show_desktop",
        }
        combo = combo_map.get(choice)
        if combo:
            self.client.send_combo(combo)
        self._canvas.focus_set()

    def _open_file_manager(self) -> None:
        if self._file_manager is not None and self._file_manager.winfo_exists():
            self._file_manager.deiconify()
            self._file_manager.lift()
            self._file_manager.focus_force()
            return

        def _on_fm_close() -> None:
            self._file_manager = None

        self._file_manager = FileManagerWindow(
            self,
            self.client,
            title=self._session_title,
            on_close=_on_fm_close,
        )

    def _send_file_dialog(self) -> None:
        path = filedialog.askopenfilename(parent=self, title=t("viewer_file_dialog"))
        if not path:
            return
        fname = Path(path).name
        self._show_toast(t("viewer_file_sending", name=fname, pct=0), duration=10.0)

        def _worker() -> None:
            try:
                self.client.send_file(
                    path,
                    progress_cb=lambda sent, total: self.after(
                        0,
                        self._show_toast,
                        t("viewer_file_sending", name=fname, pct=int(sent * 100 / max(1, total))),
                        5.0,
                    ),
                )
            except Exception as exc:
                self.after(0, lambda: messagebox.showerror("LanDesk", t("viewer_file_err", err=exc), parent=self))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_file_ack(self, info: dict) -> None:
        if self._closed:
            return
        name = info.get("name", "file")
        self._show_toast(t("viewer_file_done", name=name), duration=4.0)

    def _save_screenshot(self) -> None:
        if self._current_img is None:
            return
        default_name = f"LanDesk_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
        path = filedialog.asksaveasfilename(
            parent=self,
            title=t("viewer_shot_title"),
            defaultextension=".png",
            initialfile=default_name,
            filetypes=[("PNG", "*.png"), ("JPEG", "*.jpg")],
        )
        if not path:
            return
        try:
            self._current_img.save(path)
            self._show_toast(t("viewer_shot_saved"))
        except OSError as exc:
            messagebox.showerror("LanDesk", t("viewer_shot_err", err=exc), parent=self)

    def _on_remote_disconnected(self, reason: str) -> None:
        if self._closed:
            return
        messagebox.showinfo("LanDesk", reason or t("viewer_ended"), parent=self)
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._release_all_vks()
        self._closed = True
        if self._file_manager is not None:
            try:
                self._file_manager.close()
            except Exception:
                pass
            self._file_manager = None
        try:
            self.client.disconnect()
        except Exception:
            pass
        if self._on_close_cb:
            try:
                self._on_close_cb()
            except Exception:
                pass
        self.destroy()
