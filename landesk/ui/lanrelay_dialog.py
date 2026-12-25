"""Диалог управления виртуальной сетью LanRelay (100.64.0.0/10, Join-код, пиры, VRF)."""

from __future__ import annotations

import sys
import threading
import time
from tkinter import messagebox
from typing import TYPE_CHECKING, Dict, List

import customtkinter as ctk

from ..assets_util import apply_window_icon
from ..config import get_data_dir
from ..i18n import t
from ..input_ctrl import set_clipboard_text
from ..lanrelay import LanRelayError, LanRelaySnapshot
from ..lanrelay_service import (
    elevate_install_vpn_service,
    is_lanrelay_service_active,
    read_lanrelay_service_status,
    write_lanrelay_runtime_prefs,
)
from ..wts_sessions import is_user_admin
from . import theme
from .firewall_panel import FirewallPanel
from .routes_panel import RoutesPanel

if TYPE_CHECKING:
    from .main_window import MainWindow


class LanRelayDialog(ctk.CTkToplevel):
    """Окно управления LanRelay: постоянный IP, тунель, Join-код, список пиров и VRF."""

    def __init__(self, master: "MainWindow") -> None:
        super().__init__(master)
        self._app = master
        self._agent = master.lanrelay_agent

        self.title(t("lr_title"))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(600, max(440, sw - 60))
        h = min(650, max(480, sh - 80))
        self.geometry(f"{w}x{h}")
        self.minsize(420, 440)
        self.configure(fg_color=theme.BG_APP)
        self.transient(master)
        apply_window_icon(self)

        self._closed = False
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()
        self.render_snapshot(self._agent.snapshot())
        self.after(50, self._refresh_async)
        self.after(2000, self._poll_live_status)

    def _on_close(self) -> None:
        self._closed = True
        self.destroy()

    def destroy(self) -> None:
        self._closed = True
        super().destroy()

    def _post_ui(self, fn) -> None:
        if self._closed:
            return
        self._app._enqueue_ui(lambda: fn() if not self._closed else None)

    def _build_ui(self) -> None:
        wrap = ctk.CTkFrame(self, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=14, pady=12)

        # Заголовок
        hdr = ctk.CTkFrame(wrap, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 8))
        title_col = ctk.CTkFrame(hdr, fg_color="transparent")
        title_col.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(title_col, text=t("lr_title"), font=theme.font_title(16), text_color=theme.TEXT_PRIMARY).pack(anchor="w")
        ctk.CTkLabel(title_col, text=t("lr_subtitle"), font=theme.font_body(10), text_color=theme.TEXT_SECONDARY, wraplength=440, justify="left").pack(anchor="w")
        ctk.CTkButton(hdr, text=t("lr_refresh"), width=88, height=28, **theme.secondary_btn_style(), font=theme.font_body(11, bold=True), command=self._refresh_async).pack(side="right")

        # Карточка IP + Тунель
        ip_card = ctk.CTkFrame(wrap, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        ip_card.pack(fill="x", pady=(0, 8))

        ctk.CTkLabel(ip_card, text=t("lr_my_ip"), font=theme.font_body(9, bold=True), text_color=theme.RELAY_TEXT).pack(anchor="w", padx=12, pady=(8, 3))
        ip_row = ctk.CTkFrame(ip_card, fg_color=theme.ID_CARD_BG, corner_radius=8, border_width=1, border_color=theme.ID_CARD_BORDER)
        ip_row.pack(fill="x", padx=12, pady=(0, 6))
        self.ip_lbl = ctk.CTkLabel(ip_row, text=t("lr_ip_pending"), font=theme.font_mono(18), text_color=theme.ACCENT)
        self.ip_lbl.pack(side="left", padx=12, pady=6)
        ctk.CTkButton(ip_row, text=t("copy"), width=62, height=26, **theme.secondary_btn_style(), font=theme.font_body(10, bold=True), command=self._copy_ip).pack(side="right", padx=8)

        ctrl_row = ctk.CTkFrame(ip_card, fg_color="transparent")
        ctrl_row.pack(fill="x", padx=12, pady=(0, 6))
        self.state_lbl = ctk.CTkLabel(ctrl_row, text=t("lr_tunnel_off"), font=theme.font_body(11, bold=True), text_color=theme.TEXT_SECONDARY)
        self.state_lbl.pack(side="left")
        self.tunnel_btn = ctk.CTkButton(
            ctrl_row,
            text=t("lr_tunnel_start"),
            width=142,
            height=28,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=7,
            font=theme.font_body(11, bold=True),
            command=self._toggle_tunnel,
        )
        self.tunnel_btn.pack(side="right")

        self.gw_var = ctk.BooleanVar(value=bool(self._app.config.lanrelay_is_gateway))
        ctk.CTkCheckBox(
            ip_card,
            text=t("lr_gateway_chk"),
            variable=self.gw_var,
            checkbox_width=16,
            checkbox_height=16,
            font=theme.font_body(11),
            text_color=theme.TEXT_PRIMARY,
            command=self._on_gateway_toggle,
        ).pack(anchor="w", padx=12, pady=(0, 3))

        self.auto_conn_var = ctk.BooleanVar(value=bool(self._app.config.lanrelay_auto_connect))
        ctk.CTkCheckBox(
            ip_card,
            text=t("lr_auto_connect_chk"),
            variable=self.auto_conn_var,
            checkbox_width=16,
            checkbox_height=16,
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
            command=self._on_auto_connect_toggle,
        ).pack(anchor="w", padx=12, pady=(0, 6))

        self.err_lbl = ctk.CTkLabel(ip_card, text="", font=theme.font_body(10), text_color=theme.DANGER, wraplength=540, justify="left")
        self.err_lbl.pack(anchor="w", padx=12, pady=(0, 6))

        # Вкладки: Мережі / Маршрути / Фаєрвол
        self.tab_seg = ctk.CTkSegmentedButton(
            wrap,
            values=[t("lr_tab_networks"), t("lr_tab_routes"), t("lr_tab_firewall")],
            height=28,
            font=theme.font_body(11, bold=True),
            **theme.segmented_style(),
            command=self._on_tab_change,
        )
        self.tab_seg.set(t("lr_tab_networks"))
        self.tab_seg.pack(fill="x", pady=(0, 8))

        self.networks_tab = ctk.CTkFrame(wrap, fg_color="transparent")
        self.networks_tab.pack(fill="both", expand=True)

        # Карточка Join-кода
        join_card = ctk.CTkFrame(self.networks_tab, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        join_card.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(join_card, text=t("lr_join_heading"), font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY).pack(anchor="w", padx=12, pady=(8, 4))
        jrow = ctk.CTkFrame(join_card, fg_color="transparent")
        jrow.pack(fill="x", padx=12, pady=(0, 9))
        self.join_entry = ctk.CTkEntry(jrow, placeholder_text=t("lr_join_ph"), height=30, font=theme.font_mono(13), **theme.entry_style())
        self.join_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.join_entry.bind("<Return>", lambda _e: self._join_group())
        ctk.CTkButton(
            jrow,
            text=t("lr_join_btn"),
            width=112,
            height=30,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=7,
            font=theme.font_body(11, bold=True),
            command=self._join_group,
        ).pack(side="right")

        # Прокручувана зона груп, пиров и VRF
        self.scroll = ctk.CTkScrollableFrame(self.networks_tab, fg_color="transparent")
        self.scroll.pack(fill="both", expand=True)

        self.groups_lbl = ctk.CTkLabel(self.scroll, text=t("lr_groups_heading"), font=theme.font_body(10, bold=True), text_color=theme.TEXT_SECONDARY)
        self.groups_lbl.pack(anchor="w", pady=(2, 4))
        self.groups_box = ctk.CTkFrame(self.scroll, fg_color="transparent")
        self.groups_box.pack(fill="x", pady=(0, 10))

        self.vrf_lbl = ctk.CTkLabel(self.scroll, text=t("lr_vrf_heading"), font=theme.font_body(10, bold=True), text_color=theme.TEXT_SECONDARY)
        self.vrf_lbl.pack(anchor="w", pady=(2, 4))
        self.vrf_box = ctk.CTkFrame(self.scroll, fg_color="transparent")
        self.vrf_box.pack(fill="x", pady=(0, 6))

        self.routes_panel = RoutesPanel(
            wrap,
            exit_mode=self._app.config.lanrelay_exit_mode,
            local_routes=self._app.config.lanrelay_local_routes,
            on_changed=self._on_routes_changed,
        )
        self.firewall_panel = FirewallPanel(wrap, self._agent.firewall, on_changed=self._on_fw_changed)

        self.bypass_lbl = ctk.CTkLabel(wrap, text="", font=theme.font_body(10), text_color=theme.SUCCESS)
        self.bypass_lbl.pack(anchor="w", pady=(4, 0))

    def _on_tab_change(self, val: str) -> None:
        self.networks_tab.pack_forget()
        self.routes_panel.pack_forget()
        self.firewall_panel.pack_forget()
        if val == t("lr_tab_firewall"):
            self.firewall_panel.refresh()
            self.firewall_panel.pack(fill="both", expand=True, before=self.bypass_lbl)
        elif val == t("lr_tab_routes"):
            self.routes_panel.refresh(self._agent.snapshot())
            self.routes_panel.pack(fill="both", expand=True, before=self.bypass_lbl)
        else:
            self.networks_tab.pack(fill="both", expand=True, before=self.bypass_lbl)

    def _on_routes_changed(self, exit_mode: str, local_routes: List[Dict]) -> None:
        self._app.config.lanrelay_exit_mode = exit_mode
        self._app.config.lanrelay_local_routes = list(local_routes)
        self._app.config.save()
        write_lanrelay_runtime_prefs(exit_mode=exit_mode, local_routes=local_routes)
        self._agent.set_routing_prefs(exit_mode=exit_mode, local_routes=local_routes)

    def _on_fw_changed(self, fw) -> None:
        data = fw.to_dict()
        self._app.config.lanrelay_fw_enabled = bool(data["enabled"])
        self._app.config.lanrelay_fw_default_in = str(data["default_in"])
        self._app.config.lanrelay_fw_allow_icmp = bool(data["allow_icmp"])
        self._app.config.lanrelay_fw_rules = list(data["rules"])
        self._app.config.save()
        write_lanrelay_runtime_prefs(firewall=data)

    def _copy_ip(self) -> None:
        vip = self._agent.snapshot().virtual_ip
        if vip:
            set_clipboard_text(vip)
            self._app._flash_status(f"{t('copied')} {vip}")

    def _on_gateway_toggle(self) -> None:
        val = bool(self.gw_var.get())
        self._app.config.lanrelay_is_gateway = val
        self._app.config.save()
        write_lanrelay_runtime_prefs(is_gateway=val)
        self._agent.set_gateway(val)

    def _on_auto_connect_toggle(self) -> None:
        val = bool(self.auto_conn_var.get())
        self._app.config.lanrelay_auto_connect = val
        self._app.config.save()
        write_lanrelay_runtime_prefs(auto_connect=val)

    def _poll_live_status(self) -> None:
        if self._closed or not self.winfo_exists():
            return
        if is_lanrelay_service_active():
            self._refresh_async()
        self.after(2000, self._poll_live_status)

    def _refresh_async(self) -> None:
        def worker() -> None:
            snap = self._agent.refresh_now()
            self._post_ui(lambda s=snap: self._safe_render(s))

        threading.Thread(target=worker, daemon=True).start()

    def _safe_render(self, snap: LanRelaySnapshot) -> None:
        if not self._closed and self.winfo_exists():
            self.render_snapshot(snap)

    def _prompt_install_vpn_service(self) -> None:
        self._app.config.save()
        if not messagebox.askyesno(t("warning"), t("lr_uac_install_ask"), parent=self):
            return
        src_dir = getattr(self._app, "_data_dir", None) or get_data_dir()
        if not elevate_install_vpn_service(source_data_dir=src_dir, is_landesk_exe=True):
            return
        self.tunnel_btn.configure(state="disabled")
        self.state_lbl.configure(text=t("lr_uac_installing"), text_color=theme.WARNING)

        def _wait_svc() -> None:
            ok_svc = False
            for _ in range(24):
                time.sleep(0.5)
                if is_lanrelay_service_active():
                    ok_svc = True
                    break

            def _ui() -> None:
                if not self.winfo_exists():
                    return
                if ok_svc:
                    svc = read_lanrelay_service_status() or {}
                    if svc.get("virtual_ip"):
                        self.ip_lbl.configure(text=str(svc["virtual_ip"]))
                    self.state_lbl.configure(text=t("lr_service_active"), text_color=theme.SUCCESS)
                    messagebox.showinfo(t("ok"), t("lr_uac_service_ready"), parent=self)
                else:
                    self.tunnel_btn.configure(state="normal")
                    self.render_snapshot(self._agent.snapshot())

            self._post_ui(_ui)

        threading.Thread(target=_wait_svc, daemon=True).start()

    def _toggle_tunnel(self) -> None:
        if is_lanrelay_service_active():
            svc = read_lanrelay_service_status() or {}
            cur_state = str(svc.get("tunnel_state") or self._agent.snapshot().tunnel_state or "")
            want_on = cur_state not in ("active", "starting")
            write_lanrelay_runtime_prefs(tunnel_enabled=want_on)
            self._app.config.lanrelay_enabled = want_on
            self._app.config.save()
            self.state_lbl.configure(
                text=t("lr_vpn_connecting") if want_on else t("lr_vpn_disconnecting"),
                text_color=theme.WARNING,
            )
            self.after(1200, self._refresh_async)
            return

        snap = self._agent.snapshot()
        if snap.tunnel_state == "active":
            self._agent.stop_tunnel()
            self._app.config.lanrelay_enabled = False
            self._app.config.save()
            self.render_snapshot(self._agent.snapshot())
            return

        if sys.platform == "win32" and not is_user_admin():
            self._prompt_install_vpn_service()
            return

        self.tunnel_btn.configure(state="disabled")

        def worker() -> None:
            ok, err = self._agent.start_tunnel()
            if ok:
                self._app.config.lanrelay_enabled = True
                self._app.config.save()
            s = self._agent.snapshot()

            def ui() -> None:
                if not self.winfo_exists():
                    return
                self.tunnel_btn.configure(state="normal")
                self.render_snapshot(s)
                if not ok and err:
                    low = err.lower()
                    if "administrator" in low or "access" in low:
                        self._prompt_install_vpn_service()

            self._post_ui(ui)

        threading.Thread(target=worker, daemon=True).start()

    def _join_group(self) -> None:
        code = self.join_entry.get().strip().upper()
        if not code:
            return

        def worker() -> None:
            try:
                res = self._agent.join_group(code)
                gname = str((res.get("group") or {}).get("name") or code)

                def ok_ui() -> None:
                    if not self.winfo_exists():
                        return
                    self.join_entry.delete(0, "end")
                    messagebox.showinfo(t("ok"), t("lr_join_ok", name=gname), parent=self)
                    self.render_snapshot(self._agent.snapshot())

                self._post_ui(ok_ui)
            except LanRelayError as exc:
                msg = str(exc)
                self._post_ui(lambda m=msg: messagebox.showerror(t("error"), t("lr_join_err", err=m), parent=self) if self.winfo_exists() else None)

        threading.Thread(target=worker, daemon=True).start()

    def _leave_group(self, gid: str, name: str) -> None:
        if not messagebox.askyesno(t("warning"), t("lr_leave_confirm", name=name), parent=self):
            return

        def worker() -> None:
            try:
                self._agent.leave_group(gid)
            except Exception:
                pass
            snap = self._agent.snapshot()
            self._post_ui(lambda s=snap: self._safe_render(s))

        threading.Thread(target=worker, daemon=True).start()

    def render_snapshot(self, snap: LanRelaySnapshot) -> None:
        self.ip_lbl.configure(text=snap.virtual_ip or t("lr_ip_pending"))
        if is_lanrelay_service_active():
            svc = read_lanrelay_service_status() or {}
            cur_state = str(svc.get("tunnel_state") or snap.tunnel_state or "")
            nat_txt = str(svc.get("nat_status") or snap.nat_status or "")
            if cur_state == "active":
                label = t("lr_service_active")
                if nat_txt:
                    label = f"{label} • {nat_txt}"
                self.state_lbl.configure(text=label, text_color=theme.SUCCESS)
                self.tunnel_btn.configure(text=t("lr_tunnel_stop"), state="normal", fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER, text_color="white")
            elif cur_state == "starting":
                self.state_lbl.configure(text=t("lr_vpn_connecting"), text_color=theme.WARNING)
                self.tunnel_btn.configure(text=t("lr_tunnel_stop"), state="normal", fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER, text_color="white")
            else:
                self.state_lbl.configure(text=t("lr_tunnel_off"), text_color=theme.TEXT_SECONDARY)
                self.tunnel_btn.configure(text=t("lr_tunnel_start"), state="normal", fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white")
        elif snap.tunnel_state == "active":
            self.state_lbl.configure(text=t("lr_tunnel_on"), text_color=theme.SUCCESS)
            self.tunnel_btn.configure(text=t("lr_tunnel_stop"), state="normal", fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER, text_color="white")
        else:
            self.state_lbl.configure(text=t("lr_tunnel_off"), text_color=theme.TEXT_SECONDARY)
            self.tunnel_btn.configure(text=t("lr_tunnel_start"), state="normal", fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white")

        self.err_lbl.configure(text=snap.last_error or "")
        domains = ", ".join(snap.bypass_domains or ["*.hostnet.space"])
        self.bypass_lbl.configure(text=f"🛡 {t('lr_bypass_badge', domains=domains)}")

        # Очистка списков
        for child in self.groups_box.winfo_children():
            child.destroy()
        for child in self.vrf_box.winfo_children():
            child.destroy()

        if not snap.groups:
            ctk.CTkLabel(
                self.groups_box,
                text=t("lr_no_groups"),
                font=theme.font_body(11),
                text_color=theme.TEXT_MUTED,
                wraplength=520,
                justify="left",
            ).pack(anchor="w", padx=6, pady=6)
        else:
            peers_by_gid: Dict[str, List[Dict]] = {}
            for p in snap.peers:
                for gid in p.get("group_ids") or []:
                    peers_by_gid.setdefault(str(gid), []).append(p)

            for g in snap.groups:
                gid = str(g.get("id") or "")
                gname = str(g.get("name") or gid)
                gmode = str(g.get("mode") or "mesh")
                card = ctk.CTkFrame(self.groups_box, fg_color=theme.BG_CARD, corner_radius=9, border_width=1, border_color=theme.BORDER_SUBTLE)
                card.pack(fill="x", pady=(0, 6))

                top = ctk.CTkFrame(card, fg_color="transparent")
                top.pack(fill="x", padx=10, pady=(6, 4))
                ctk.CTkLabel(top, text=f"{gname}  ({gmode})", font=theme.font_body(12, bold=True), text_color=theme.TEXT_PRIMARY).pack(side="left")
                ctk.CTkButton(
                    top,
                    text=t("lr_leave"),
                    width=64,
                    height=22,
                    **theme.secondary_btn_style(),
                    font=theme.font_body(10),
                    command=lambda _g=gid, _n=gname: self._leave_group(_g, _n),
                ).pack(side="right")

                for p in peers_by_gid.get(gid, []):
                    prow = ctk.CTkFrame(card, fg_color=theme.BG_CARD_ALT, corner_radius=6)
                    prow.pack(fill="x", padx=10, pady=(0, 4))
                    online = bool(p.get("online"))
                    dot_color = theme.SUCCESS if online else theme.TEXT_MUTED
                    status_txt = t("lr_online") if online else t("lr_offline")
                    host = str(p.get("hostname") or p.get("device_id") or "")
                    vip = str(p.get("virtual_ip") or "")
                    gw_tag = " [GW]" if p.get("is_gateway") else ""
                    ctk.CTkLabel(prow, text="●", font=theme.font_body(12, bold=True), text_color=dot_color).pack(side="left", padx=(8, 4), pady=4)
                    ctk.CTkLabel(prow, text=f"{host}{gw_tag}", font=theme.font_body(11, bold=True), text_color=theme.TEXT_PRIMARY).pack(side="left")
                    ctk.CTkLabel(prow, text=status_txt, font=theme.font_body(10), text_color=dot_color).pack(side="left", padx=(6, 0))
                    ctk.CTkLabel(prow, text=vip, font=theme.font_mono(11), text_color=theme.RELAY_TEXT).pack(side="right", padx=8)

        if not snap.vrf_routes:
            ctk.CTkLabel(
                self.vrf_box,
                text=t("lr_vrf_none"),
                font=theme.font_body(10),
                text_color=theme.TEXT_MUTED,
                wraplength=520,
                justify="left",
            ).pack(anchor="w", padx=6, pady=4)
        else:
            kind_labels = {
                "domain": t("lr_vrf_domain"),
                "subnet": t("lr_vrf_subnet"),
                "exit": t("lr_vrf_exit"),
            }
            for rt in snap.vrf_routes:
                rcard = ctk.CTkFrame(self.vrf_box, fg_color=theme.BG_CARD, corner_radius=7, border_width=1, border_color=theme.BORDER_SUBTLE)
                rcard.pack(fill="x", pady=(0, 4))
                kind = str(rt.get("kind") or "")
                klbl = kind_labels.get(kind, kind)
                target = str(rt.get("target") or "")
                pip = str(rt.get("primary_ip") or rt.get("primary_device_id") or "")
                bip = str(rt.get("backup_ip") or "")
                route_txt = f"{klbl}: {target}  →  {pip}"
                if bip:
                    route_txt += f"  ({t('lr_vrf_failover')}: {bip})"
                ctk.CTkLabel(rcard, text=route_txt, font=theme.font_mono(11), text_color=theme.TEXT_PRIMARY).pack(anchor="w", padx=10, pady=5)
        if hasattr(self, "routes_panel") and self.routes_panel.winfo_ismapped():
            self.routes_panel.refresh(snap)
