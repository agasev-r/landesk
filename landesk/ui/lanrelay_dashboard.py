"""Спільний дашборд LanRelay у стилі Android-додатку (4 вкладки, Exit Node, TX/RX, маршрути, фаєрвол)."""

from __future__ import annotations

from typing import Callable, Dict, List, Optional

import customtkinter as ctk

from ..i18n import t
from ..input_ctrl import set_clipboard_text
from ..lanrelay import LanRelaySnapshot
from ..lanrelay_fw import LanRelayFirewall
from ..lanrelay_service import is_lanrelay_service_active, read_lanrelay_service_status
from ..network import format_device_id
from . import theme
from .firewall_panel import FirewallPanel
from .routes_panel import RoutesPanel

# Фірмова бірюзова палітра LanRelay (ідентична Android-додатку)
TEAL = "#0D9488"
TEAL_HOVER = "#0F766E"
TEAL_BG = ("#CCFBF1", "#134E4A")
TEAL_TEXT = ("#0F766E", "#5EEAD4")
TEAL_BORDER = ("#99F6E4", "#0F766E")


def _format_bytes(n: int) -> str:
    """Форматує байти у зручний вигляд (B / KB / MB / GB)."""
    val = max(0, int(n or 0))
    if val < 1024:
        return f"{val} B"
    if val < 1024 * 1024:
        return f"{val / 1024:.1f} KB"
    if val < 1024 * 1024 * 1024:
        return f"{val / (1024 * 1024):.1f} MB"
    return f"{val / (1024 * 1024 * 1024):.2f} GB"


def _teal_segmented_style() -> dict:
    return {
        "fg_color": theme.SEG_BG,
        "selected_color": (TEAL, TEAL),
        "selected_hover_color": (TEAL_HOVER, TEAL_HOVER),
        "unselected_color": ("#F1F5F9", "#262B34"),
        "unselected_hover_color": ("#E2E8F0", "#323946"),
        "text_color": ("#0F172A", "#F8FAFC"),
        "text_color_disabled": theme.TEXT_MUTED,
        "corner_radius": 8,
    }


class LanRelayDashboard(ctk.CTkFrame):
    """Єдина панель LanRelay для вікна LanDesk (LanRelayDialog) та окремого LanRelay.exe."""

    def __init__(
        self,
        master,
        *,
        device_id: str,
        firewall: LanRelayFirewall,
        is_gateway: bool = True,
        auto_connect: bool = True,
        exit_mode: str = "auto",
        local_routes: Optional[List[Dict]] = None,
        on_toggle_tunnel: Optional[Callable[[], None]] = None,
        on_refresh: Optional[Callable[[], None]] = None,
        on_gateway_toggle: Optional[Callable[[bool], None]] = None,
        on_auto_connect_toggle: Optional[Callable[[bool], None]] = None,
        on_routes_changed: Optional[Callable[[str, List[Dict]], None]] = None,
        on_fw_changed: Optional[Callable[[LanRelayFirewall], None]] = None,
        on_join_group: Optional[Callable[[str], None]] = None,
        on_leave_group: Optional[Callable[[str, str], None]] = None,
        on_copy: Optional[Callable[[str], None]] = None,
        on_autostart_click: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self._device_id = device_id or ""
        self._exit_mode = str(exit_mode or "auto").strip() or "auto"
        self._local_routes: List[Dict] = [dict(r) for r in (local_routes or []) if isinstance(r, dict)]
        self._last_snap = LanRelaySnapshot()
        self._exit_label_to_mode: Dict[str, str] = {}
        self._current_tab_key = t("lr_tab_network")

        self._on_toggle_tunnel = on_toggle_tunnel
        self._on_refresh = on_refresh
        self._on_gateway_toggle = on_gateway_toggle
        self._on_auto_connect_toggle = on_auto_connect_toggle
        self._on_routes_changed = on_routes_changed
        self._on_fw_changed = on_fw_changed
        self._on_join_group = on_join_group
        self._on_leave_group = on_leave_group
        self._on_copy = on_copy
        self._on_autostart_click = on_autostart_click

        self._build_ui(firewall=firewall, is_gateway=is_gateway, auto_connect=auto_connect)

    def _copy_text(self, value: str) -> None:
        val = (value or "").strip()
        if not val:
            return
        set_clipboard_text(val)
        if self._on_copy:
            try:
                self._on_copy(val)
            except Exception:
                pass

    def _build_ui(self, *, firewall: LanRelayFirewall, is_gateway: bool, auto_connect: bool) -> None:
        # Верхня смужка статусу + оновлення
        top_strip = ctk.CTkFrame(self, fg_color="transparent")
        top_strip.pack(fill="x", pady=(0, 8))

        self.status_badge = ctk.CTkLabel(
            top_strip,
            text=t("lr_status_badge_off"),
            font=theme.font_body(11, bold=True),
            text_color=theme.TEXT_SECONDARY,
            fg_color=theme.BTN_SECONDARY,
            corner_radius=12,
            padx=12,
            pady=3,
        )
        self.status_badge.pack(side="left")

        self.nat_lbl = ctk.CTkLabel(
            top_strip,
            text="",
            font=theme.font_body(10),
            text_color=theme.TEXT_MUTED,
        )
        self.nat_lbl.pack(side="left", padx=(8, 0))

        self.refresh_btn = ctk.CTkButton(
            top_strip,
            text=t("lr_refresh"),
            width=88,
            height=28,
            **theme.secondary_btn_style(),
            font=theme.font_body(10, bold=True),
            command=lambda: self._on_refresh() if self._on_refresh else None,
        )
        self.refresh_btn.pack(side="right")

        # 4 вкладки у стилі Android: Мережа / Піри / Маршрути / Фаєрвол
        tab_values = [t("lr_tab_network"), t("lr_tab_peers"), t("lr_tab_routes"), t("lr_tab_firewall")]
        self.tab_seg = ctk.CTkSegmentedButton(
            self,
            values=tab_values,
            height=32,
            font=theme.font_body(11, bold=True),
            **_teal_segmented_style(),
            command=self.set_tab,
        )
        self.tab_seg.set(t("lr_tab_network"))
        self.tab_seg.pack(fill="x", pady=(0, 8))

        # --- Вкладка 1: Мережа ---
        self.network_tab = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.network_tab.pack(fill="both", expand=True)

        # Hero-картка VPN (велика кнопка + IP / ID + TX / RX + опції)
        hero = ctk.CTkFrame(
            self.network_tab,
            fg_color=theme.BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        hero.pack(fill="x", pady=(0, 8))

        self.tunnel_btn = ctk.CTkButton(
            hero,
            text=t("lr_btn_connect_vpn"),
            height=42,
            fg_color=TEAL,
            hover_color=TEAL_HOVER,
            text_color="white",
            corner_radius=10,
            font=theme.font_body(13, bold=True),
            command=lambda: self._on_toggle_tunnel() if self._on_toggle_tunnel else None,
        )
        self.tunnel_btn.pack(fill="x", padx=12, pady=(12, 8))

        # Рядок двох карток: VPN IP та ID пристрою
        pills = ctk.CTkFrame(hero, fg_color="transparent")
        pills.pack(fill="x", padx=12, pady=(0, 6))
        pills.grid_columnconfigure(0, weight=1, uniform="creds")
        pills.grid_columnconfigure(1, weight=1, uniform="creds")

        ip_pill = ctk.CTkFrame(pills, fg_color=TEAL_BG, corner_radius=9, border_width=1, border_color=TEAL_BORDER)
        ip_pill.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        ip_hdr = ctk.CTkFrame(ip_pill, fg_color="transparent")
        ip_hdr.pack(fill="x", padx=10, pady=(6, 0))
        ctk.CTkLabel(ip_hdr, text="VPN IP", font=theme.font_body(9, bold=True), text_color=TEAL_TEXT).pack(side="left")
        ctk.CTkButton(
            ip_hdr,
            text=t("copy"),
            width=46,
            height=20,
            fg_color=theme.BG_CARD,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=TEAL_TEXT,
            border_width=1,
            border_color=TEAL_BORDER,
            corner_radius=6,
            font=theme.font_body(9, bold=True),
            command=lambda: self._copy_text(self._last_snap.virtual_ip),
        ).pack(side="right")
        self.ip_lbl = ctk.CTkLabel(ip_pill, text=t("lr_ip_pending"), font=theme.font_mono(16), text_color=TEAL_TEXT)
        self.ip_lbl.pack(anchor="w", padx=10, pady=(2, 7))

        id_pill = ctk.CTkFrame(pills, fg_color=theme.BG_CARD_ALT, corner_radius=9, border_width=1, border_color=theme.BORDER_SUBTLE)
        id_pill.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        id_hdr = ctk.CTkFrame(id_pill, fg_color="transparent")
        id_hdr.pack(fill="x", padx=10, pady=(6, 0))
        ctk.CTkLabel(id_hdr, text=t("lr_id_lbl"), font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY).pack(side="left")
        formatted_id = format_device_id(self._device_id)
        ctk.CTkButton(
            id_hdr,
            text=t("copy"),
            width=46,
            height=20,
            **theme.secondary_btn_style(),
            font=theme.font_body(9, bold=True),
            command=lambda: self._copy_text(formatted_id),
        ).pack(side="right")
        self.id_lbl = ctk.CTkLabel(id_pill, text=formatted_id, font=theme.font_mono(15), text_color=theme.TEXT_PRIMARY)
        self.id_lbl.pack(anchor="w", padx=10, pady=(2, 7))

        # Лічильники трафіку TX / RX (як у Android-додатку)
        traffic = ctk.CTkFrame(hero, fg_color=theme.BG_CARD_ALT, corner_radius=8, border_width=1, border_color=theme.BORDER_SUBTLE)
        traffic.pack(fill="x", padx=12, pady=(0, 6))
        traffic.grid_columnconfigure(0, weight=1, uniform="tr")
        traffic.grid_columnconfigure(1, weight=1, uniform="tr")

        self.tx_lbl = ctk.CTkLabel(
            traffic,
            text=f"{t('lr_tx_lbl')}: 0 B",
            font=theme.font_mono(11),
            text_color=theme.TEXT_PRIMARY,
        )
        self.tx_lbl.grid(row=0, column=0, sticky="w", padx=12, pady=5)

        self.rx_lbl = ctk.CTkLabel(
            traffic,
            text=f"{t('lr_rx_lbl')}: 0 B",
            font=theme.font_mono(11),
            text_color=TEAL_TEXT,
        )
        self.rx_lbl.grid(row=0, column=1, sticky="e", padx=12, pady=5)

        # Підрядок стану та помилок
        self.state_lbl = ctk.CTkLabel(
            hero,
            text=t("lr_tunnel_off"),
            font=theme.font_body(10, bold=True),
            text_color=theme.TEXT_SECONDARY,
        )
        self.state_lbl.pack(anchor="w", padx=12, pady=(0, 2))

        self.err_lbl = ctk.CTkLabel(
            hero,
            text="",
            font=theme.font_body(10),
            text_color=theme.DANGER,
            wraplength=500,
            justify="left",
        )
        self.err_lbl.pack(anchor="w", padx=12, pady=(0, 2))

        # Компактні прапорці: Шлюз та Автопідключення (+ кнопка автозапуску для LanRelay.exe)
        self.gw_var = ctk.BooleanVar(value=bool(is_gateway))
        ctk.CTkCheckBox(
            hero,
            text=t("lr_gateway_chk"),
            variable=self.gw_var,
            checkbox_width=15,
            checkbox_height=15,
            fg_color=TEAL,
            hover_color=TEAL_HOVER,
            font=theme.font_body(10),
            text_color=theme.TEXT_PRIMARY,
            command=lambda: self._on_gateway_toggle(bool(self.gw_var.get())) if self._on_gateway_toggle else None,
        ).pack(anchor="w", padx=12, pady=(2, 3))

        opt_bottom = ctk.CTkFrame(hero, fg_color="transparent")
        opt_bottom.pack(fill="x", padx=12, pady=(0, 10))
        self.auto_conn_var = ctk.BooleanVar(value=bool(auto_connect))
        ctk.CTkCheckBox(
            opt_bottom,
            text=t("lr_auto_connect_chk"),
            variable=self.auto_conn_var,
            checkbox_width=15,
            checkbox_height=15,
            fg_color=TEAL,
            hover_color=TEAL_HOVER,
            font=theme.font_body(10),
            text_color=theme.TEXT_SECONDARY,
            command=lambda: self._on_auto_connect_toggle(bool(self.auto_conn_var.get())) if self._on_auto_connect_toggle else None,
        ).pack(side="left")

        self.autostart_btn: Optional[ctk.CTkButton] = None
        if self._on_autostart_click is not None:
            self.autostart_btn = ctk.CTkButton(
                opt_bottom,
                text="",
                width=122,
                height=24,
                corner_radius=6,
                font=theme.font_body(9, bold=True),
                command=self._on_autostart_click,
            )
            self.autostart_btn.pack(side="right")

        # Картка Exit Node прямо на головній вкладці (видно звідки береться інтернет!)
        exit_card = ctk.CTkFrame(
            self.network_tab,
            fg_color=theme.BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        exit_card.pack(fill="x", pady=(0, 8))

        ctk.CTkLabel(
            exit_card,
            text=t("lr_exit_mode_lbl"),
            font=theme.font_body(11, bold=True),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=12, pady=(9, 4))

        self.exit_menu = ctk.CTkOptionMenu(
            exit_card,
            values=[t("lr_exit_auto"), t("lr_exit_off")],
            height=30,
            font=theme.font_body(11),
            **theme.option_menu_style(),
            command=self._on_quick_exit_selected,
        )
        self.exit_menu.pack(fill="x", padx=12, pady=(0, 6))

        self.exit_active_lbl = ctk.CTkLabel(
            exit_card,
            text=t("lr_exit_none"),
            font=theme.font_body(11, bold=True),
            text_color=theme.TEXT_MUTED,
            wraplength=500,
            justify="left",
        )
        self.exit_active_lbl.pack(anchor="w", padx=12, pady=(0, 9))

        # Коротке зведення активних маршрутів прямо на вкладці Мережа
        rt_card = ctk.CTkFrame(
            self.network_tab,
            fg_color=theme.BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        rt_card.pack(fill="x", pady=(0, 8))
        rt_row = ctk.CTkFrame(rt_card, fg_color="transparent")
        rt_row.pack(fill="x", padx=12, pady=9)
        self.routes_summary_lbl = ctk.CTkLabel(
            rt_row,
            text=t("lr_routes_summary_none"),
            font=theme.font_body(10),
            text_color=theme.TEXT_SECONDARY,
            wraplength=360,
            justify="left",
        )
        self.routes_summary_lbl.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(
            rt_row,
            text=t("lr_routes_open_btn"),
            width=102,
            height=26,
            fg_color=TEAL_BG,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=TEAL_TEXT,
            border_width=1,
            border_color=TEAL_BORDER,
            corner_radius=7,
            font=theme.font_body(10, bold=True),
            command=lambda: self.set_tab(t("lr_tab_routes")),
        ).pack(side="right", padx=(8, 0))

        # Картка Join-коду
        join_card = ctk.CTkFrame(
            self.network_tab,
            fg_color=theme.BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        join_card.pack(fill="x", pady=(0, 4))
        ctk.CTkLabel(
            join_card,
            text=t("lr_join_heading"),
            font=theme.font_body(9, bold=True),
            text_color=theme.TEXT_SECONDARY,
        ).pack(anchor="w", padx=12, pady=(9, 4))
        jrow = ctk.CTkFrame(join_card, fg_color="transparent")
        jrow.pack(fill="x", padx=12, pady=(0, 10))
        self.join_entry = ctk.CTkEntry(
            jrow,
            placeholder_text=t("lr_join_ph"),
            height=30,
            font=theme.font_mono(12),
            **theme.entry_style(),
        )
        self.join_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.join_entry.bind("<Return>", lambda _e: self._handle_join())
        ctk.CTkButton(
            jrow,
            text=t("lr_join_btn"),
            width=116,
            height=30,
            fg_color=TEAL,
            hover_color=TEAL_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(11, bold=True),
            command=self._handle_join,
        ).pack(side="right")

        # --- Вкладка 2: Піри та групи ---
        self.peers_tab = ctk.CTkScrollableFrame(self, fg_color="transparent")

        ctk.CTkLabel(
            self.peers_tab,
            text=t("lr_groups_heading"),
            font=theme.font_body(10, bold=True),
            text_color=theme.TEXT_SECONDARY,
        ).pack(anchor="w", pady=(2, 4))
        self.groups_box = ctk.CTkFrame(self.peers_tab, fg_color="transparent")
        self.groups_box.pack(fill="x", pady=(0, 10))

        ctk.CTkLabel(
            self.peers_tab,
            text=t("lr_peers_heading"),
            font=theme.font_body(10, bold=True),
            text_color=theme.TEXT_SECONDARY,
        ).pack(anchor="w", pady=(2, 4))
        self.peers_box = ctk.CTkFrame(self.peers_tab, fg_color="transparent")
        self.peers_box.pack(fill="x", pady=(0, 6))

        # --- Вкладка 3: Маршрути ---
        self.routes_panel = RoutesPanel(
            self,
            exit_mode=self._exit_mode,
            local_routes=self._local_routes,
            on_changed=self._handle_routes_panel_changed,
        )

        # --- Вкладка 4: Фаєрвол ---
        self.firewall_panel = FirewallPanel(
            self,
            firewall,
            on_changed=self._on_fw_changed,
        )

        # Нижня підказка прямого обходу доменів
        self.bypass_lbl = ctk.CTkLabel(
            self,
            text="",
            font=theme.font_body(10),
            text_color=TEAL_TEXT,
        )
        self.bypass_lbl.pack(anchor="w", pady=(6, 0))

    def set_tab(self, val: str) -> None:
        """Перемикає вкладку; підтримує застаріле ім'я lr_tab_networks для сумісності тестів."""
        target = t("lr_tab_network") if val == t("lr_tab_networks") else val
        self._current_tab_key = target
        try:
            self.tab_seg.set(target)
        except Exception:
            pass

        self.network_tab.pack_forget()
        self.peers_tab.pack_forget()
        self.routes_panel.pack_forget()
        self.firewall_panel.pack_forget()

        if target == t("lr_tab_firewall"):
            self.firewall_panel.refresh()
            self.firewall_panel.pack(fill="both", expand=True, before=self.bypass_lbl)
        elif target == t("lr_tab_routes"):
            self.routes_panel.refresh(self._last_snap)
            self.routes_panel.pack(fill="both", expand=True, before=self.bypass_lbl)
        elif target == t("lr_tab_peers"):
            self.peers_tab.pack(fill="both", expand=True, before=self.bypass_lbl)
        else:
            self.network_tab.pack(fill="both", expand=True, before=self.bypass_lbl)

    def _handle_join(self) -> None:
        code = self.join_entry.get().strip().upper()
        if not code:
            return
        if self._on_join_group:
            self._on_join_group(code)

    def clear_join_entry(self) -> None:
        self.join_entry.delete(0, "end")

    def _peer_display(self, peer: Dict) -> str:
        host = str(peer.get("hostname") or peer.get("device_id") or "").strip()
        vip = str(peer.get("virtual_ip") or "").strip()
        gw_s = f" · {t('lr_gw_badge')}" if peer.get("is_gateway") else ""
        return f"{host} ({vip}{gw_s})" if host else vip

    def _sync_exit_options(self, peers: List[Dict]) -> None:
        auto_lbl = t("lr_exit_auto")
        off_lbl = t("lr_exit_off")
        exit_map: Dict[str, str] = {auto_lbl: "auto", off_lbl: "off"}

        for p in peers:
            vip = str(p.get("virtual_ip") or "").strip()
            if not vip:
                continue
            exit_map[self._peer_display(p)] = vip

        if self._exit_mode not in ("auto", "off") and self._exit_mode not in exit_map.values():
            exit_map[self._exit_mode] = self._exit_mode

        self._exit_label_to_mode = exit_map
        self.exit_menu.configure(values=list(exit_map.keys()))
        selected = auto_lbl
        for lbl, mode in exit_map.items():
            if mode == self._exit_mode:
                selected = lbl
                break
        self.exit_menu.set(selected)

    def _on_quick_exit_selected(self, label: str) -> None:
        mode = self._exit_label_to_mode.get(label, "auto")
        if mode == self._exit_mode:
            return
        self._exit_mode = mode
        # Синхронізуємо вкладку Маршрути
        self.routes_panel._exit_mode = mode
        if self._on_routes_changed:
            self._on_routes_changed(self._exit_mode, [dict(r) for r in self._local_routes])
        self._update_exit_active_label(self._last_snap)
        if self.routes_panel.winfo_ismapped():
            self.routes_panel.refresh(self._last_snap)

    def _handle_routes_panel_changed(self, exit_mode: str, local_routes: List[Dict]) -> None:
        self._exit_mode = str(exit_mode or "auto").strip() or "auto"
        self._local_routes = [dict(r) for r in local_routes if isinstance(r, dict)]
        if self._on_routes_changed:
            self._on_routes_changed(self._exit_mode, [dict(r) for r in self._local_routes])
        self._sync_exit_options(list(self._last_snap.peers or []))
        self._update_exit_active_label(self._last_snap)
        self._update_routes_summary(self._last_snap)

    def _resolve_display_exit_hop(self, snap: LanRelaySnapshot) -> str:
        if snap.active_exit_hop:
            return str(snap.active_exit_hop).strip()
        if self._exit_mode == "off":
            return ""
        if self._exit_mode not in ("auto", "off"):
            return self._exit_mode
        for rt in snap.vrf_routes or []:
            if str(rt.get("kind") or "").lower() == "exit":
                pip = str(rt.get("primary_ip") or "").strip()
                if pip and pip != snap.virtual_ip:
                    return pip
        return ""

    def _update_exit_active_label(self, snap: LanRelaySnapshot) -> None:
        if self._exit_mode == "off":
            self.exit_active_lbl.configure(text=t("lr_exit_direct_off"), text_color=theme.TEXT_MUTED)
            return
        hop = self._resolve_display_exit_hop(snap)
        if not hop:
            self.exit_active_lbl.configure(text=t("lr_exit_none"), text_color=theme.TEXT_MUTED)
            return
        label = hop
        for p in snap.peers or []:
            if str(p.get("virtual_ip") or "").strip() == hop:
                host = str(p.get("hostname") or p.get("device_id") or "").strip()
                label = f"{host} ({hop})" if host else hop
                break
        self.exit_active_lbl.configure(
            text=t("lr_exit_active_fmt", target=label),
            text_color=theme.SUCCESS,
        )

    def _update_routes_summary(self, snap: LanRelaySnapshot) -> None:
        routes = list(snap.vrf_routes or [])
        if not routes:
            self.routes_summary_lbl.configure(text=t("lr_routes_summary_none"), text_color=theme.TEXT_MUTED)
            return
        subnets = sum(1 for r in routes if str(r.get("kind") or "").lower() == "subnet")
        domains = sum(1 for r in routes if str(r.get("kind") or "").lower() == "domain")
        self.routes_summary_lbl.configure(
            text=t("lr_routes_summary_cnt", count=len(routes), subnets=subnets, domains=domains),
            text_color=theme.TEXT_PRIMARY,
        )

    def set_busy_status(self, text: str, *, disable_tunnel_btn: bool = False) -> None:
        self.state_lbl.configure(text=text, text_color=theme.WARNING)
        self.status_badge.configure(text=t("lr_status_badge_wait"), text_color=theme.WARNING, fg_color=theme.WARNING_BG)
        if disable_tunnel_btn:
            self.tunnel_btn.configure(state="disabled")

    def render_snapshot(self, snap: LanRelaySnapshot) -> None:
        self._last_snap = snap
        self.ip_lbl.configure(text=snap.virtual_ip or t("lr_ip_pending"))

        tx_b = int(getattr(snap, "tx_bytes", 0) or 0)
        rx_b = int(getattr(snap, "rx_bytes", 0) or 0)
        nat_txt = str(snap.nat_status or "")
        svc_active = is_lanrelay_service_active()
        cur_state = str(snap.tunnel_state or "stopped")

        if svc_active:
            svc = read_lanrelay_service_status() or {}
            cur_state = str(svc.get("tunnel_state") or cur_state)
            nat_txt = str(svc.get("nat_status") or nat_txt)
            if "tx_bytes" in svc:
                try:
                    tx_b = max(tx_b, int(svc.get("tx_bytes") or 0))
                except (TypeError, ValueError):
                    pass
            if "rx_bytes" in svc:
                try:
                    rx_b = max(rx_b, int(svc.get("rx_bytes") or 0))
                except (TypeError, ValueError):
                    pass

        self.tx_lbl.configure(text=f"{t('lr_tx_lbl')}: {_format_bytes(tx_b)}")
        self.rx_lbl.configure(text=f"{t('lr_rx_lbl')}: {_format_bytes(rx_b)}")
        self.nat_lbl.configure(text=nat_txt)

        if cur_state == "active":
            self.status_badge.configure(text=t("lr_status_badge_on"), text_color=theme.SUCCESS, fg_color=theme.SUCCESS_BG)
            self.state_lbl.configure(
                text=t("lr_service_active") if svc_active else t("lr_tunnel_on"),
                text_color=theme.SUCCESS,
            )
            self.tunnel_btn.configure(
                text=t("lr_btn_disconnect_vpn"),
                state="normal",
                fg_color=theme.DANGER,
                hover_color=theme.DANGER_HOVER,
                text_color="white",
            )
        elif cur_state == "starting":
            self.status_badge.configure(text=t("lr_status_badge_wait"), text_color=theme.WARNING, fg_color=theme.WARNING_BG)
            self.state_lbl.configure(text=t("lr_vpn_connecting"), text_color=theme.WARNING)
            self.tunnel_btn.configure(
                text=t("lr_btn_disconnect_vpn"),
                state="normal",
                fg_color=theme.DANGER,
                hover_color=theme.DANGER_HOVER,
                text_color="white",
            )
        else:
            self.status_badge.configure(text=t("lr_status_badge_off"), text_color=theme.TEXT_SECONDARY, fg_color=theme.BTN_SECONDARY)
            self.state_lbl.configure(text=t("lr_tunnel_off"), text_color=theme.TEXT_SECONDARY)
            self.tunnel_btn.configure(
                text=t("lr_btn_connect_vpn"),
                state="normal",
                fg_color=TEAL,
                hover_color=TEAL_HOVER,
                text_color="white",
            )

        self.err_lbl.configure(text=snap.last_error or "")
        domains = ", ".join(snap.bypass_domains or ["*.hostnet.space"])
        self.bypass_lbl.configure(text=f"🛡 {t('lr_bypass_badge', domains=domains)}")

        self._sync_exit_options(list(snap.peers or []))
        self._update_exit_active_label(snap)
        self._update_routes_summary(snap)
        self._render_groups_and_peers(snap)

        if self.routes_panel.winfo_ismapped():
            self.routes_panel.refresh(snap)

    def _render_groups_and_peers(self, snap: LanRelaySnapshot) -> None:
        for child in self.groups_box.winfo_children():
            child.destroy()
        for child in self.peers_box.winfo_children():
            child.destroy()

        if not snap.groups:
            ctk.CTkLabel(
                self.groups_box,
                text=t("lr_no_groups"),
                font=theme.font_body(10),
                text_color=theme.TEXT_MUTED,
                wraplength=490,
                justify="left",
            ).pack(anchor="w", padx=4, pady=4)
        else:
            for g in snap.groups:
                gid = str(g.get("id") or "")
                gname = str(g.get("name") or gid)
                gmode = str(g.get("mode") or "mesh")
                card = ctk.CTkFrame(
                    self.groups_box,
                    fg_color=theme.BG_CARD,
                    corner_radius=10,
                    border_width=1,
                    border_color=theme.BORDER_SUBTLE,
                )
                card.pack(fill="x", pady=(0, 6))
                row = ctk.CTkFrame(card, fg_color="transparent")
                row.pack(fill="x", padx=12, pady=8)
                ctk.CTkLabel(row, text=gname, font=theme.font_body(12, bold=True), text_color=theme.TEXT_PRIMARY).pack(side="left")
                ctk.CTkLabel(
                    row,
                    text=gmode,
                    font=theme.font_body(9, bold=True),
                    text_color=TEAL_TEXT,
                    fg_color=TEAL_BG,
                    corner_radius=6,
                    padx=7,
                    pady=1,
                ).pack(side="left", padx=(8, 0))
                try:
                    gdist = int(g.get("distance") or 10)
                except (TypeError, ValueError):
                    gdist = 10
                ctk.CTkLabel(
                    row,
                    text=f"D:{gdist}",
                    font=theme.font_mono(9),
                    text_color=theme.TEXT_SECONDARY,
                    fg_color=theme.BG_CARD_ALT,
                    corner_radius=6,
                    padx=6,
                    pady=1,
                ).pack(side="left", padx=(5, 0))
                if self._on_leave_group is not None:
                    ctk.CTkButton(
                        row,
                        text=t("lr_leave"),
                        width=68,
                        height=24,
                        **theme.secondary_btn_style(),
                        font=theme.font_body(10),
                        command=lambda _g=gid, _n=gname: self._on_leave_group(_g, _n),
                    ).pack(side="right")

        peers = list(snap.peers or [])
        if not peers:
            ctk.CTkLabel(
                self.peers_box,
                text=t("lr_no_peers"),
                font=theme.font_body(10),
                text_color=theme.TEXT_MUTED,
                wraplength=490,
                justify="left",
            ).pack(anchor="w", padx=4, pady=4)
            return

        for p in peers:
            card = ctk.CTkFrame(
                self.peers_box,
                fg_color=theme.BG_CARD,
                corner_radius=10,
                border_width=1,
                border_color=theme.BORDER_SUBTLE,
            )
            card.pack(fill="x", pady=(0, 5))
            row = ctk.CTkFrame(card, fg_color="transparent")
            row.pack(fill="x", padx=10, pady=7)

            online = bool(p.get("online"))
            dot_color = theme.SUCCESS if online else theme.OFFLINE
            ctk.CTkLabel(row, text="●", font=theme.font_body(13, bold=True), text_color=dot_color).pack(side="left", padx=(2, 8))

            info = ctk.CTkFrame(row, fg_color="transparent")
            info.pack(side="left", fill="x", expand=True)
            name_line = ctk.CTkFrame(info, fg_color="transparent")
            name_line.pack(anchor="w")
            host = str(p.get("hostname") or p.get("device_id") or "")
            ctk.CTkLabel(name_line, text=host, font=theme.font_body(11, bold=True), text_color=theme.TEXT_PRIMARY).pack(side="left")
            if p.get("is_gateway"):
                ctk.CTkLabel(
                    name_line,
                    text=t("lr_gw_badge"),
                    font=theme.font_body(9, bold=True),
                    text_color=TEAL_TEXT,
                    fg_color=TEAL_BG,
                    corner_radius=5,
                    padx=5,
                    pady=0,
                ).pack(side="left", padx=(6, 0))

            dev_id = format_device_id(str(p.get("device_id") or "")) if p.get("device_id") else ""
            status_txt = t("lr_online") if online else t("lr_offline")
            sub_txt = f"{dev_id} · {status_txt}" if dev_id else status_txt
            ctk.CTkLabel(info, text=sub_txt, font=theme.font_body(9), text_color=dot_color if online else theme.TEXT_MUTED).pack(anchor="w")

            vip = str(p.get("virtual_ip") or "")
            if vip:
                ctk.CTkButton(
                    row,
                    text="📋",
                    width=26,
                    height=24,
                    **theme.secondary_btn_style(),
                    font=theme.font_body(10),
                    command=lambda v=vip: self._copy_text(v),
                ).pack(side="right", padx=(6, 0))
                ctk.CTkLabel(row, text=vip, font=theme.font_mono(11), text_color=TEAL_TEXT).pack(side="right")
