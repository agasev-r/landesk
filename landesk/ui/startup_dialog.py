"""Стартове вікно вибору запуску: портативно без встановлення або встановлення з правами адміністратора + VPN."""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from typing import Optional, Tuple

import customtkinter as ctk

from .. import __version__
from ..assets_util import apply_window_icon
from ..config import LANRELAY_REG_KEY, AppConfig, get_data_dir, get_lanrelay_data_dir
from ..i18n import get_language, set_language, t
from ..installer import get_installed_exe_path, install_application, launch_elevated_install
from ..lanrelay_service import (
    elevate_lanrelay_install,
    get_lanrelay_installed_exe_path,
    install_lanrelay_application,
)
from ..wts_sessions import is_user_admin
from . import theme


def should_show_startup_prompt(
    config: AppConfig,
    *,
    is_installed_dir: bool,
    start_minimized: bool,
    no_prompt_flag: bool,
    force_prompt_flag: bool = False,
) -> bool:
    """Визначає, чи потрібно показати діалог вибору запуску/встановлення."""
    if force_prompt_flag:
        return True
    return bool(
        sys.platform == "win32"
        and getattr(sys, "frozen", False)
        and not is_installed_dir
        and not start_minimized
        and not no_prompt_flag
        and not getattr(config, "skip_startup_prompt", False)
    )


class StartupInstallerDialog(ctk.CTk):
    """Стартовий майстер вибору: швидкий запуск без встановлення або повне встановлення з VPN-протоколами."""

    def __init__(
        self,
        app_kind: str = "landesk",
        *,
        config: Optional[AppConfig] = None,
        config_path: Optional[Path] = None,
        data_dir: Optional[Path] = None,
    ) -> None:
        super().__init__()
        ctk.set_appearance_mode("light")

        self.app_kind = app_kind if app_kind in ("landesk", "landesk_client", "lanrelay") else "landesk"
        self._reg_key = LANRELAY_REG_KEY if self.app_kind == "lanrelay" else r"Software\LanDesk"
        self._hw_ns = "LanRelay" if self.app_kind == "lanrelay" else "LanDesk"
        default_dir = get_lanrelay_data_dir() if self.app_kind == "lanrelay" else get_data_dir()
        self._data_dir = Path(data_dir) if data_dir is not None else default_dir
        self._config_path = Path(config_path) if config_path is not None else (self._data_dir / "config.json")
        self.config = (
            config
            if config is not None
            else AppConfig.load(
                self._config_path,
                use_registry_id=True,
                use_hardware_id=True,
                registry_key=self._reg_key,
                hw_namespace=self._hw_ns,
            )
        )
        set_language(self.config.language)

        self.result: str = "exit"
        self.installed_exe: Optional[Path] = None
        self._installing = False

        if self.app_kind == "lanrelay":
            self._app_display = "LanRelay"
            self._accent = "#0D9488"
            self._accent_hover = "#0F766E"
            self._badge_bg = "#CCFBF1"
            self._badge_fg = "#0F766E"
            self._icon_name = "lanrelay"
        elif self.app_kind == "landesk_client":
            self._app_display = "LanDesk Client"
            self._accent = theme.ACCENT
            self._accent_hover = theme.ACCENT_HOVER
            self._badge_bg = "#FEE2E2"
            self._badge_fg = "#B91C1C"
            self._icon_name = "landesk"
        else:
            self._app_display = "LanDesk"
            self._accent = theme.ACCENT
            self._accent_hover = theme.ACCENT_HOVER
            self._badge_bg = "#FEE2E2"
            self._badge_fg = "#B91C1C"
            self._icon_name = "landesk"

        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(520, max(380, sw - 40))
        h = min(560, max(460, sh - 80))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.resizable(False, False)
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self, icon_name=self._icon_name)

        self.desktop_var = ctk.BooleanVar(value=True)
        self.startmenu_var = ctk.BooleanVar(value=True)
        self.vpn_var = ctk.BooleanVar(value=False)
        self.rdp_svc_var = ctk.BooleanVar(value=False)
        self.skip_var = ctk.BooleanVar(value=bool(self.config.skip_startup_prompt))

        self._build_ui()
        self._apply_texts()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Escape>", lambda _e: self._on_close())

    def _build_ui(self) -> None:
        # Верхня панель бренду
        topbar = ctk.CTkFrame(self, fg_color=theme.BG_TOPBAR, height=56, corner_radius=0)
        topbar.pack(fill="x", side="top")
        topbar.pack_propagate(False)
        ctk.CTkFrame(self, fg_color=theme.BORDER_SUBTLE, height=1, corner_radius=0).pack(fill="x", side="top")

        brand_row = ctk.CTkFrame(topbar, fg_color="transparent")
        brand_row.pack(side="left", padx=18, pady=12)

        ctk.CTkLabel(
            brand_row,
            text=self._app_display,
            font=theme.font_title(19),
            text_color=theme.TEXT_PRIMARY,
        ).pack(side="left")

        ctk.CTkLabel(
            brand_row,
            text=f"v{__version__}",
            font=theme.font_body(10, bold=True),
            text_color=self._badge_fg,
            fg_color=self._badge_bg,
            corner_radius=6,
            padx=7,
            pady=2,
        ).pack(side="left", padx=(8, 0))

        self.lang_btn = ctk.CTkButton(
            topbar,
            text="EN" if get_language() == "uk" else "UA",
            width=46,
            height=28,
            font=theme.font_body(11, bold=True),
            **theme.secondary_btn_style(),
            command=self._toggle_language,
        )
        self.lang_btn.pack(side="right", padx=16)

        # Основний контейнер
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=18, pady=14)

        self.subtitle_lbl = ctk.CTkLabel(
            body,
            text="",
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
            wraplength=470,
            justify="left",
        )
        self.subtitle_lbl.pack(anchor="w", pady=(0, 12))

        # Картка 1: Встановити (Рекомендовано)
        install_card = ctk.CTkFrame(
            body,
            fg_color=theme.BG_CARD,
            corner_radius=12,
            border_width=2,
            border_color=self._accent,
        )
        install_card.pack(fill="x", pady=(0, 12))

        head_row = ctk.CTkFrame(install_card, fg_color="transparent")
        head_row.pack(fill="x", padx=16, pady=(14, 4))

        self.badge_lbl = ctk.CTkLabel(
            head_row,
            text="",
            font=theme.font_body(10, bold=True),
            text_color=self._badge_fg,
            fg_color=self._badge_bg,
            corner_radius=6,
            padx=8,
            pady=2,
        )
        self.badge_lbl.pack(side="left")

        self.install_title_lbl = ctk.CTkLabel(
            install_card,
            text="",
            font=theme.font_title(14),
            text_color=theme.TEXT_PRIMARY,
            wraplength=445,
            justify="left",
        )
        self.install_title_lbl.pack(anchor="w", padx=16, pady=(2, 4))

        self.install_desc_lbl = ctk.CTkLabel(
            install_card,
            text="",
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
            wraplength=445,
            justify="left",
        )
        self.install_desc_lbl.pack(anchor="w", padx=16, pady=(0, 8))

        opts_frame = ctk.CTkFrame(install_card, fg_color="transparent")
        opts_frame.pack(fill="x", padx=16, pady=(0, 10))

        row1 = ctk.CTkFrame(opts_frame, fg_color="transparent")
        row1.pack(fill="x", pady=(0, 4))
        self.chk_desktop = ctk.CTkCheckBox(
            row1,
            text="",
            variable=self.desktop_var,
            checkbox_width=17,
            checkbox_height=17,
            font=theme.font_body(11),
            text_color=theme.TEXT_PRIMARY,
        )
        self.chk_desktop.pack(side="left", padx=(0, 18))

        self.chk_startmenu = ctk.CTkCheckBox(
            row1,
            text="",
            variable=self.startmenu_var,
            checkbox_width=17,
            checkbox_height=17,
            font=theme.font_body(11),
            text_color=theme.TEXT_PRIMARY,
        )
        self.chk_startmenu.pack(side="left")

        self.chk_vpn = None
        self.chk_rdp_svc = None
        if self.app_kind != "lanrelay":
            self.chk_rdp_svc = ctk.CTkCheckBox(
                opts_frame,
                text="",
                variable=self.rdp_svc_var,
                checkbox_width=17,
                checkbox_height=17,
                font=theme.font_body(11),
                text_color=theme.TEXT_SECONDARY,
            )
            self.chk_rdp_svc.pack(anchor="w", pady=(2, 2))

        self.install_btn = ctk.CTkButton(
            install_card,
            text="",
            height=38,
            corner_radius=9,
            fg_color=self._accent,
            hover_color=self._accent_hover,
            text_color="white",
            font=theme.font_body(12, bold=True),
            command=self._on_install,
        )
        self.install_btn.pack(fill="x", padx=16, pady=(2, 14))

        # Картка 2: Запустити без встановлення
        quick_card = ctk.CTkFrame(
            body,
            fg_color=theme.BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        quick_card.pack(fill="x", pady=(0, 10))

        self.quick_title_lbl = ctk.CTkLabel(
            quick_card,
            text="",
            font=theme.font_title(13),
            text_color=theme.TEXT_PRIMARY,
        )
        self.quick_title_lbl.pack(anchor="w", padx=16, pady=(12, 3))

        self.quick_desc_lbl = ctk.CTkLabel(
            quick_card,
            text="",
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
            wraplength=445,
            justify="left",
        )
        self.quick_desc_lbl.pack(anchor="w", padx=16, pady=(0, 10))

        self.quick_btn = ctk.CTkButton(
            quick_card,
            text="",
            height=36,
            font=theme.font_body(12, bold=True),
            **theme.secondary_btn_style(),
            command=self._on_quick_start,
        )
        self.quick_btn.pack(fill="x", padx=16, pady=(0, 14))

        # Статус встановлення / помилок
        self.status_lbl = ctk.CTkLabel(
            body,
            text="",
            font=theme.font_body(10),
            text_color=theme.WARNING,
            wraplength=470,
            justify="left",
        )
        self.status_lbl.pack(anchor="w", pady=(0, 4))

        # Нижній рядок: Більше не питати
        self.skip_chk = ctk.CTkCheckBox(
            body,
            text="",
            variable=self.skip_var,
            checkbox_width=16,
            checkbox_height=16,
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
        )
        self.skip_chk.pack(anchor="w", side="bottom", pady=(2, 2))

    def _apply_texts(self) -> None:
        self.title(t("startup_title", app=self._app_display, version=__version__))
        self.lang_btn.configure(text="EN" if get_language() == "uk" else "UA")
        self.subtitle_lbl.configure(text=t("startup_subtitle"))
        self.badge_lbl.configure(text=t("startup_badge_rec"))
        self.install_title_lbl.configure(text=t("startup_install_title"))
        desc_key = "startup_install_desc_lanrelay" if self.app_kind == "lanrelay" else "startup_install_desc_landesk"
        self.install_desc_lbl.configure(text=t(desc_key))
        self.chk_desktop.configure(text=t("install_desktop"))
        self.chk_startmenu.configure(text=t("install_startmenu"))
        if self.chk_vpn is not None:
            self.chk_vpn.configure(text=t("startup_chk_vpn"))
        if self.chk_rdp_svc is not None:
            self.chk_rdp_svc.configure(text=t("startup_chk_rdp_svc"))
        self.install_btn.configure(text=t("startup_btn_install"))
        self.quick_title_lbl.configure(text=t("startup_quick_title"))
        self.quick_desc_lbl.configure(text=t("startup_quick_desc"))
        self.quick_btn.configure(text=t("startup_btn_quick"))
        self.skip_chk.configure(text=t("startup_skip_chk"))

    def _toggle_language(self) -> None:
        new_lang = "en" if get_language() == "uk" else "uk"
        set_language(new_lang)
        self.config.language = new_lang
        try:
            self.config.save(self._config_path)
        except Exception:
            pass
        self._apply_texts()

    def _save_skip_pref(self) -> None:
        self.config.skip_startup_prompt = bool(self.skip_var.get())
        try:
            self.config.save(self._config_path)
        except Exception:
            pass

    def _on_quick_start(self) -> None:
        if self._installing:
            return
        self._save_skip_pref()
        self.result = "quick"
        self.destroy()

    def _on_close(self) -> None:
        if self._installing:
            return
        self.result = "exit"
        self.destroy()

    def _on_install(self) -> None:
        if self._installing:
            return
        self._installing = True
        self.install_btn.configure(state="disabled")
        self.quick_btn.configure(state="disabled")
        self.lang_btn.configure(state="disabled")
        self.status_lbl.configure(text=t("startup_installing"), text_color=theme.TEXT_SECONDARY)

        create_desktop = bool(self.desktop_var.get())
        create_startmenu = bool(self.startmenu_var.get())
        install_vpn = (self.app_kind == "lanrelay")
        rdp_svc = bool(self.rdp_svc_var.get()) if self.app_kind != "lanrelay" else False
        src_data = self._data_dir

        def _worker() -> None:
            ok = False
            err_msg = ""
            target_exe: Optional[Path] = None
            try:
                if self.app_kind == "lanrelay":
                    target_exe = get_lanrelay_installed_exe_path("service")
                    if is_user_admin():
                        target_exe = install_lanrelay_application(
                            create_desktop=create_desktop,
                            create_start_menu=create_startmenu,
                            enable_autostart=True,
                            autostart_mode="tray",
                            scope="service",
                            source_data_dir=src_data,
                        )
                        ok = True
                    else:
                        ok = elevate_lanrelay_install(
                            scope="service",
                            create_desktop=create_desktop,
                            create_start_menu=create_startmenu,
                            enable_autostart=True,
                            autostart_mode="tray",
                            source_data_dir=src_data,
                            wait=True,
                        )
                else:
                    scope = "service" if rdp_svc else "all_users"
                    target_exe = get_installed_exe_path(scope)
                    script_name = "client_main.py" if self.app_kind == "landesk_client" else "main.py"
                    if is_user_admin():
                        install_application(
                            create_desktop=create_desktop,
                            create_start_menu=create_startmenu,
                            enable_autostart=True,
                            autostart_mode="tray",
                            scope=scope,
                            install_service=(scope == "service"),
                            install_vpn=install_vpn,
                            source_data_dir=src_data,
                        )
                        ok = True
                    else:
                        ok = launch_elevated_install(
                            scope,
                            create_desktop=create_desktop,
                            create_start_menu=create_startmenu,
                            enable_autostart=True,
                            autostart_mode="tray",
                            install_vpn=install_vpn,
                            source_data_dir=src_data,
                            wait=True,
                            script_name=script_name,
                        )
            except Exception as exc:
                err_msg = str(exc)
                ok = False

            try:
                if self.winfo_exists():
                    self.after(0, lambda: self._finish_install(ok, target_exe, err_msg))
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _finish_install(self, ok: bool, target_exe: Optional[Path], err_msg: str) -> None:
        self._installing = False
        if ok:
            self.result = "installed"
            self.installed_exe = target_exe
            self.destroy()
            return
        self.install_btn.configure(state="normal")
        self.quick_btn.configure(state="normal")
        self.lang_btn.configure(state="normal")
        msg = t("install_err", err=err_msg) if err_msg else t("startup_uac_cancelled")
        self.status_lbl.configure(text=msg, text_color=theme.WARNING)


def run_startup_chooser(
    app_kind: str,
    *,
    data_dir: Optional[Path] = None,
) -> Tuple[str, Optional[Path]]:
    """Відкриває стартовий діалог вибору запуску/встановлення та повертає (result, installed_exe)."""
    reg_key = LANRELAY_REG_KEY if app_kind == "lanrelay" else r"Software\LanDesk"
    hw_ns = "LanRelay" if app_kind == "lanrelay" else "LanDesk"
    default_dir = get_lanrelay_data_dir() if app_kind == "lanrelay" else get_data_dir()
    d_dir = Path(data_dir) if data_dir is not None else default_dir
    cfg_path = d_dir / "config.json"
    cfg = AppConfig.load(
        cfg_path,
        use_registry_id=True,
        use_hardware_id=True,
        registry_key=reg_key,
        hw_namespace=hw_ns,
    )
    set_language(cfg.language)
    dlg = StartupInstallerDialog(app_kind=app_kind, config=cfg, config_path=cfg_path, data_dir=d_dir)
    dlg.mainloop()
    return dlg.result, dlg.installed_exe
