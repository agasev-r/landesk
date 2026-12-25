"""Сучасні діалоги у стилі AnyDesk: вхідний запит на підключення та вікно очікування."""

from __future__ import annotations

import sys
import time
from typing import Callable, Optional

import customtkinter as ctk

from ..assets_util import apply_window_icon, load_tray_icon
from ..i18n import t
from . import theme


def _caller_icon(client_name: str) -> str:
    low = (client_name or "").lower()
    if low.startswith("web:") or "browser" in low or "web" in low:
        return "🌐"
    if any(k in low for k in ("android", "samsung", "xiaomi", "redmi", "poco", "pixel", "oneplus", "huawei", "oppo", "realme")):
        return "📱"
    return "💻"


def _play_attention_beep() -> None:
    if sys.platform != "win32":
        return
    try:
        import winsound

        winsound.MessageBeep(winsound.MB_ICONASTERISK)
    except Exception:
        pass


class IncomingRequestDialog(ctk.CTkToplevel):
    """Картка вхідного підключення у стилі AnyDesk (з таймером і кнопками Прийняти / Відхилити)."""

    WIDTH = 396
    HEIGHT = 270

    def __init__(
        self,
        master: ctk.CTk,
        *,
        client_name: str,
        addr: str,
        timeout_sec: int = 45,
        on_decision: Callable[[bool], None],
    ) -> None:
        super().__init__(master)
        self._on_decision = on_decision
        self._timeout = max(10, int(timeout_sec))
        self._deadline = time.monotonic() + self._timeout
        self._decided = False
        self._timer_id: Optional[str] = None

        self.title(t("incoming_title"))
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        # Не ставимо transient(master), щоб діалог показувався поверх усіх вікон,
        # навіть коли головне вікно LanDesk згорнуто в системний трей!
        try:
            self.attributes("-topmost", True)
        except Exception:
            pass

        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        if sw >= self.WIDTH + 40 and sh >= self.HEIGHT + 80:
            x = sw - self.WIDTH - 22
            y = sh - self.HEIGHT - 64
        else:
            x = max(0, (sw - self.WIDTH) // 2)
            y = max(0, (sh - self.HEIGHT) // 2)
        self.geometry(f"{self.WIDTH}x{self.HEIGHT}+{x}+{y}")

        self._build_ui(client_name=client_name, addr=addr)

        self.protocol("WM_DELETE_WINDOW", lambda: self._decide(False))
        self.bind("<Escape>", lambda _e: self._decide(False))
        self.bind("<Return>", lambda _e: self._decide(True))

        try:
            self.deiconify()
            self.lift()
            self.focus_force()
        except Exception:
            pass

        _play_attention_beep()
        self._tick()

    def _build_ui(self, *, client_name: str, addr: str) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=theme.BG_CARD,
            corner_radius=14,
            border_width=1.5,
            border_color=theme.ID_CARD_BORDER,
        )
        card.pack(fill="both", expand=True, padx=10, pady=10)

        # Червона акцентна смужка зверху (як в AnyDesk)
        ctk.CTkFrame(card, fg_color=theme.ACCENT, height=4, corner_radius=2).pack(
            fill="x", padx=14, pady=(10, 0)
        )

        # Заголовок: іконка + заголовок + таймер-пігулка
        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=16, pady=(10, 8))

        logo_img = load_tray_icon(40)
        self._logo = ctk.CTkImage(light_image=logo_img, dark_image=logo_img, size=(24, 24))
        ctk.CTkLabel(hdr, text="", image=self._logo).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(
            hdr,
            text=t("incoming_title"),
            font=theme.font_title(15),
            text_color=theme.TEXT_PRIMARY,
        ).pack(side="left")

        self.timer_lbl = ctk.CTkLabel(
            hdr,
            text=t("incoming_sec", sec=self._timeout),
            font=theme.font_mono(11),
            text_color=theme.WARNING,
            fg_color=theme.WARNING_BG,
            corner_radius=999,
            padx=9,
            pady=2,
        )
        self.timer_lbl.pack(side="right")

        # Картка того, хто підключається
        caller_box = ctk.CTkFrame(
            card,
            fg_color=theme.BG_CARD_ALT,
            corner_radius=10,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        caller_box.pack(fill="x", padx=16, pady=(0, 10))

        avatar = ctk.CTkLabel(
            caller_box,
            text=_caller_icon(client_name),
            width=46,
            height=46,
            font=theme.font_body(22),
            fg_color=theme.RELAY_BG,
            corner_radius=12,
        )
        avatar.pack(side="left", padx=(12, 10), pady=12)

        info_col = ctk.CTkFrame(caller_box, fg_color="transparent")
        info_col.pack(side="left", fill="both", expand=True, padx=(0, 12), pady=10)

        safe_name = (client_name or addr or "Remote PC").strip()
        if len(safe_name) > 28:
            safe_name = safe_name[:27] + "…"
        ctk.CTkLabel(
            info_col,
            text=safe_name,
            font=theme.font_body(14, bold=True),
            text_color=theme.TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x")

        ctk.CTkLabel(
            info_col,
            text=addr,
            font=theme.font_mono(11),
            text_color=theme.RELAY_TEXT,
            anchor="w",
        ).pack(fill="x", pady=(1, 0))

        ctk.CTkLabel(
            info_col,
            text=t("incoming_sub"),
            font=theme.font_body(10),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        # Смужка зворотного відліку
        self.progress = ctk.CTkProgressBar(
            card,
            height=6,
            corner_radius=3,
            fg_color=theme.BORDER_SUBTLE,
            progress_color=theme.ACCENT,
        )
        self.progress.set(1.0)
        self.progress.pack(fill="x", padx=16, pady=(0, 12))

        # Дві великі кнопки: Прийняти / Відхилити
        btns = ctk.CTkFrame(card, fg_color="transparent")
        btns.pack(fill="x", padx=16, pady=(0, 14))
        btns.grid_columnconfigure(0, weight=1, uniform="act")
        btns.grid_columnconfigure(1, weight=1, uniform="act")

        ctk.CTkButton(
            btns,
            text=t("incoming_decline"),
            height=38,
            fg_color=theme.BADGE_BG,
            hover_color="#FECACA",
            text_color=theme.DANGER,
            border_width=1,
            border_color="#FCA5A5",
            corner_radius=9,
            font=theme.font_body(12, bold=True),
            command=lambda: self._decide(False),
        ).grid(row=0, column=0, sticky="ew", padx=(0, 5))

        ctk.CTkButton(
            btns,
            text=t("incoming_accept"),
            height=38,
            fg_color=theme.SUCCESS,
            hover_color="#15803D",
            text_color="white",
            corner_radius=9,
            font=theme.font_body(12, bold=True),
            command=lambda: self._decide(True),
        ).grid(row=0, column=1, sticky="ew", padx=(5, 0))

    def _tick(self) -> None:
        self._timer_id = None
        if self._decided or not self.winfo_exists():
            return
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            self._decide(False)
            return
        sec_int = max(1, int(remaining + 0.9))
        self.timer_lbl.configure(text=t("incoming_sec", sec=sec_int))
        self.progress.set(max(0.0, min(1.0, remaining / float(self._timeout))))
        self._timer_id = self.after(150, self._tick)

    def _decide(self, accepted: bool) -> None:
        if self._decided:
            return
        self._decided = True
        if self._timer_id is not None:
            try:
                self.after_cancel(self._timer_id)
            except Exception:
                pass
            self._timer_id = None
        try:
            self._on_decision(bool(accepted))
        finally:
            try:
                if self.winfo_exists():
                    self.destroy()
            except Exception:
                pass


class ConnectingDialog(ctk.CTkToplevel):
    """Вікно статусу підключення та очікування підтвердження з боку віддаленого ПК."""

    WIDTH = 372
    HEIGHT = 212

    def __init__(
        self,
        master: ctk.CTk,
        *,
        target: str,
        on_cancel: Callable[[], None],
    ) -> None:
        super().__init__(master)
        self._target = target
        self._on_cancel = on_cancel
        self._closed = False
        self._waiting = False
        self._timeout = 45
        self._deadline = 0.0
        self._timer_id: Optional[str] = None

        self.title(t("conn_dlg_title"))
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        try:
            self.transient(master)
        except Exception:
            pass

        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        try:
            mx = master.winfo_x()
            my = master.winfo_y()
            mw = master.winfo_width() or sw
            mh = master.winfo_height() or sh
            x = max(0, min(sw - self.WIDTH, mx + (mw - self.WIDTH) // 2))
            y = max(0, min(sh - self.HEIGHT, my + (mh - self.HEIGHT) // 2))
        except Exception:
            x = max(0, (sw - self.WIDTH) // 2)
            y = max(0, (sh - self.HEIGHT) // 2)
        self.geometry(f"{self.WIDTH}x{self.HEIGHT}+{x}+{y}")

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.bind("<Escape>", lambda _e: self._cancel())

    def _build_ui(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=theme.BG_CARD,
            corner_radius=14,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        card.pack(fill="both", expand=True, padx=10, pady=10)

        hdr = ctk.CTkFrame(card, fg_color="transparent")
        hdr.pack(fill="x", padx=16, pady=(16, 8))

        logo_img = load_tray_icon(40)
        self._logo = ctk.CTkImage(light_image=logo_img, dark_image=logo_img, size=(24, 24))
        ctk.CTkLabel(hdr, text="", image=self._logo).pack(side="left", padx=(0, 8))

        self.status_lbl = ctk.CTkLabel(
            hdr,
            text=t("conn_dlg_connecting", target=self._target),
            font=theme.font_title(13),
            text_color=theme.TEXT_PRIMARY,
            anchor="w",
        )
        self.status_lbl.pack(side="left", fill="x", expand=True)

        self.timer_lbl = ctk.CTkLabel(
            hdr,
            text="",
            font=theme.font_mono(11),
            text_color=theme.WARNING,
            fg_color=theme.WARNING_BG,
            corner_radius=999,
            padx=8,
            pady=2,
        )

        self.sub_lbl = ctk.CTkLabel(
            card,
            text=t("conn_dlg_securing"),
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
            anchor="w",
            justify="left",
            wraplength=320,
        )
        self.sub_lbl.pack(fill="x", padx=16, pady=(0, 12))

        self.progress = ctk.CTkProgressBar(
            card,
            height=7,
            corner_radius=4,
            fg_color=theme.BORDER_SUBTLE,
            progress_color=theme.ACCENT,
            mode="indeterminate",
        )
        self.progress.pack(fill="x", padx=16, pady=(0, 14))
        self.progress.start()

        ctk.CTkButton(
            card,
            text=t("cancel"),
            height=34,
            width=124,
            **theme.secondary_btn_style(),
            font=theme.font_body(11, bold=True),
            command=self._cancel,
        ).pack(pady=(0, 14))

    def set_waiting_confirmation(self, host_name: str, timeout_sec: int = 45) -> None:
        if self._closed or not self.winfo_exists():
            return
        self._waiting = True
        self._timeout = max(10, int(timeout_sec))
        self._deadline = time.monotonic() + self._timeout

        display_host = (host_name or self._target).strip()
        if len(display_host) > 26:
            display_host = display_host[:25] + "…"

        self.status_lbl.configure(text=t("conn_dlg_waiting"), text_color=theme.WARNING)
        self.sub_lbl.configure(text=t("conn_dlg_waiting_sub", host=display_host))
        self.timer_lbl.configure(text=t("incoming_sec", sec=self._timeout))
        self.timer_lbl.pack(side="right", padx=(6, 0))

        try:
            self.progress.stop()
        except Exception:
            pass
        self.progress.configure(mode="determinate", progress_color=theme.WARNING)
        self.progress.set(1.0)

        try:
            self.lift()
        except Exception:
            pass

        if self._timer_id is None:
            self._tick()

    def _tick(self) -> None:
        self._timer_id = None
        if self._closed or not self._waiting or not self.winfo_exists():
            return
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            self.timer_lbl.configure(text=t("incoming_sec", sec=0))
            self.progress.set(0.0)
            return
        sec_int = max(1, int(remaining + 0.9))
        self.timer_lbl.configure(text=t("incoming_sec", sec=sec_int))
        self.progress.set(max(0.0, min(1.0, remaining / float(self._timeout))))
        self._timer_id = self.after(200, self._tick)

    def _cancel(self) -> None:
        if self._closed:
            return
        self.finish()
        try:
            self._on_cancel()
        except Exception:
            pass

    def finish(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._timer_id is not None:
            try:
                self.after_cancel(self._timer_id)
            except Exception:
                pass
            self._timer_id = None
        try:
            self.progress.stop()
        except Exception:
            pass
        try:
            if self.winfo_exists():
                self.destroy()
        except Exception:
            pass


class SessionSelectDialog(ctk.CTkToplevel):
    """AnyDesk-стиль діалог вибору користувача/сесії Windows при підключенні до сервера (RDS)."""

    def __init__(
        self,
        master: ctk.CTk,
        *,
        host_name: str,
        sessions: list,
        on_decision: Callable[[Optional[int]], None],
    ) -> None:
        super().__init__(master)
        self._sessions = list(sessions or [])
        self._on_decision = on_decision
        self._decided = False
        self._selected_sid: Optional[int] = (
            int(self._sessions[0]["session_id"]) if self._sessions else None
        )
        self._row_frames: dict[int, ctk.CTkFrame] = {}

        self.title(t("sess_pick_title"))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = 430
        h = min(460, max(290, 200 + len(self._sessions) * 56))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        self.attributes("-topmost", True)
        self.protocol("WM_DELETE_WINDOW", lambda: self._decide(None))
        self.bind("<Escape>", lambda _e: self._decide(None))

        card = ctk.CTkFrame(
            self,
            fg_color=theme.BG_CARD,
            corner_radius=14,
            border_width=1,
            border_color=theme.ID_CARD_BORDER,
        )
        card.pack(fill="both", expand=True, padx=14, pady=14)

        ctk.CTkLabel(
            card,
            text=t("sess_pick_heading", host=host_name or "Windows Server"),
            font=theme.font_title(15),
            text_color=theme.TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", padx=18, pady=(16, 2))
        ctk.CTkLabel(
            card,
            text=t("sess_pick_sub"),
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
            anchor="w",
        ).pack(fill="x", padx=18, pady=(0, 10))

        scroll = ctk.CTkScrollableFrame(card, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        for s in self._sessions:
            sid = int(s.get("session_id", 0))
            disp = str(s.get("display_name") or s.get("username") or f"Session {sid}")
            st_lbl = str(s.get("state_label") or "active")
            is_active = st_lbl in ("active", "connected")
            station = "Console" if s.get("is_console") else str(s.get("station_name") or "RDP")
            meta = f"Session {sid} • {station} • {t('sess_state_active') if is_active else t('sess_state_disc')}"

            row = ctk.CTkFrame(
                scroll,
                fg_color=theme.ID_CARD_BG if sid == self._selected_sid else theme.BG_CARD_ALT,
                corner_radius=10,
                border_width=1,
                border_color=theme.ACCENT if sid == self._selected_sid else theme.BORDER_SUBTLE,
                height=50,
            )
            row.pack(fill="x", padx=4, pady=3)
            row.pack_propagate(False)
            self._row_frames[sid] = row

            dot = ctk.CTkLabel(
                row,
                text="●",
                font=theme.font_body(12),
                text_color=theme.SUCCESS if is_active else theme.WARNING,
                width=22,
            )
            dot.pack(side="left", padx=(10, 4))

            info_col = ctk.CTkFrame(row, fg_color="transparent")
            info_col.pack(side="left", fill="both", expand=True, pady=5)
            lbl_name = ctk.CTkLabel(
                info_col,
                text=disp,
                font=theme.font_body(12, bold=True),
                text_color=theme.TEXT_PRIMARY,
                anchor="w",
            )
            lbl_name.pack(fill="x")
            lbl_meta = ctk.CTkLabel(
                info_col,
                text=meta,
                font=theme.font_body(10),
                text_color=theme.TEXT_MUTED,
                anchor="w",
            )
            lbl_meta.pack(fill="x")

            for widget in (row, dot, info_col, lbl_name, lbl_meta):
                widget.bind("<Button-1>", lambda _e, s_id=sid: self._select(s_id))
                widget.bind("<Double-Button-1>", lambda _e, s_id=sid: (self._select(s_id), self._decide(s_id)))

        btns = ctk.CTkFrame(card, fg_color="transparent")
        btns.pack(fill="x", padx=18, pady=(0, 14))
        ctk.CTkButton(
            btns,
            text=t("cancel"),
            width=100,
            height=34,
            **theme.secondary_btn_style(),
            command=lambda: self._decide(None),
        ).pack(side="right")
        ctk.CTkButton(
            btns,
            text=t("btn_connect"),
            width=136,
            height=34,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(11, bold=True),
            command=lambda: self._decide(self._selected_sid),
        ).pack(side="right", padx=(0, 8))

        self.lift()
        try:
            self.focus_force()
        except Exception:
            pass

    def _select(self, sid: int) -> None:
        self._selected_sid = sid
        for s_id, frame in self._row_frames.items():
            if not frame.winfo_exists():
                continue
            if s_id == sid:
                frame.configure(fg_color=theme.ID_CARD_BG, border_color=theme.ACCENT)
            else:
                frame.configure(fg_color=theme.BG_CARD_ALT, border_color=theme.BORDER_SUBTLE)

    def _decide(self, sid: Optional[int]) -> None:
        if self._decided:
            return
        self._decided = True
        try:
            if self.winfo_exists():
                self.destroy()
        except Exception:
            pass
        try:
            self._on_decision(sid)
        except Exception:
            pass

