"""Вкладка «Маршрути» для LanRelay: вибір Exit Node та локальні маршрути підмереж/доменів."""

from __future__ import annotations

import ipaddress
from tkinter import messagebox
from typing import Callable, Dict, List, Optional

import customtkinter as ctk

from ..i18n import t
from ..lanrelay import LanRelaySnapshot
from . import theme


class RoutesPanel(ctk.CTkFrame):
    """Панель керування виходом в інтернет (Exit Node) та локальними маршрутами VPN."""

    def __init__(
        self,
        master,
        *,
        exit_mode: str = "auto",
        local_routes: Optional[List[Dict]] = None,
        on_changed: Optional[Callable[[str, List[Dict]], None]] = None,
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self._exit_mode = str(exit_mode or "auto").strip() or "auto"
        self._local_routes: List[Dict] = [dict(r) for r in (local_routes or []) if isinstance(r, dict)]
        self._on_changed = on_changed
        self._last_snap: Optional[LanRelaySnapshot] = None
        self._peer_label_to_ip: Dict[str, str] = {}
        self._exit_label_to_mode: Dict[str, str] = {}

        # 1. Exit Node selector
        exit_card = ctk.CTkFrame(
            self,
            fg_color=theme.BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        exit_card.pack(fill="x", pady=(0, 8))

        ctk.CTkLabel(
            exit_card,
            text=t("lr_exit_mode_lbl"),
            font=theme.font_body(11, bold=True),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w", padx=12, pady=(8, 4))

        self.exit_menu = ctk.CTkOptionMenu(
            exit_card,
            values=[t("lr_exit_auto"), t("lr_exit_off")],
            height=30,
            font=theme.font_body(11),
            **theme.option_menu_style(),
            command=self._on_exit_selected,
        )
        self.exit_menu.pack(fill="x", padx=12, pady=(0, 10))

        # 2. Add local route form
        add_card = ctk.CTkFrame(
            self,
            fg_color=theme.BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        add_card.pack(fill="x", pady=(0, 8))

        ctk.CTkLabel(
            add_card,
            text=t("lr_add_route_heading"),
            font=theme.font_body(9, bold=True),
            text_color=theme.TEXT_SECONDARY,
        ).pack(anchor="w", padx=12, pady=(8, 4))

        r1 = ctk.CTkFrame(add_card, fg_color="transparent")
        r1.pack(fill="x", padx=12, pady=(0, 5))

        self.kind_menu = ctk.CTkOptionMenu(
            r1,
            values=[t("lr_vrf_subnet"), t("lr_vrf_domain")],
            width=116,
            height=28,
            font=theme.font_body(10, bold=True),
            **theme.option_menu_style(),
        )
        self.kind_menu.pack(side="left", padx=(0, 6))

        self.target_entry = ctk.CTkEntry(
            r1,
            placeholder_text=t("lr_route_target_ph"),
            height=28,
            font=theme.font_mono(11),
            **theme.entry_style(),
        )
        self.target_entry.pack(side="left", fill="x", expand=True)
        self.target_entry.bind("<Return>", lambda _e: self._add_route())

        r2 = ctk.CTkFrame(add_card, fg_color="transparent")
        r2.pack(fill="x", padx=12, pady=(0, 9))

        self.gw_menu = ctk.CTkOptionMenu(
            r2,
            values=[t("lr_route_gw_ph")],
            height=28,
            font=theme.font_body(10),
            **theme.option_menu_style(),
        )
        self.gw_menu.pack(side="left", fill="x", expand=True, padx=(0, 6))

        ctk.CTkButton(
            r2,
            text=t("lr_route_add_btn"),
            width=96,
            height=28,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=7,
            font=theme.font_body(10, bold=True),
            command=self._add_route,
        ).pack(side="right")

        # 3. Active routes list
        ctk.CTkLabel(
            self,
            text=t("lr_vrf_heading"),
            font=theme.font_body(10, bold=True),
            text_color=theme.TEXT_SECONDARY,
        ).pack(anchor="w", pady=(2, 4))

        self.routes_scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.routes_scroll.pack(fill="both", expand=True)

        self.os_routes_lbl = ctk.CTkLabel(
            self,
            text=t("lr_os_routes_stopped"),
            font=theme.font_mono(9),
            text_color=theme.TEXT_MUTED,
            wraplength=480,
            justify="left",
        )
        self.os_routes_lbl.pack(anchor="w", pady=(4, 0))

        self._render_exit_and_gw_options([])
        self._render_routes([])

    def _emit_changed(self) -> None:
        if self._on_changed:
            self._on_changed(self._exit_mode, [dict(r) for r in self._local_routes])

    def _peer_label(self, peer: Dict) -> str:
        host = str(peer.get("hostname") or peer.get("device_id") or "").strip()
        vip = str(peer.get("virtual_ip") or "").strip()
        return f"{host} ({vip})" if host else vip

    def _render_exit_and_gw_options(self, peers: List[Dict]) -> None:
        auto_lbl = t("lr_exit_auto")
        off_lbl = t("lr_exit_off")
        exit_map: Dict[str, str] = {auto_lbl: "auto", off_lbl: "off"}
        gw_map: Dict[str, str] = {}

        for p in peers:
            vip = str(p.get("virtual_ip") or "").strip()
            if not vip:
                continue
            lbl = self._peer_label(p)
            exit_map[lbl] = vip
            gw_map[lbl] = vip

        # If saved forced exit IP is currently not in peer list, keep it visible
        if self._exit_mode not in ("auto", "off") and self._exit_mode not in exit_map.values():
            exit_map[self._exit_mode] = self._exit_mode

        self._exit_label_to_mode = exit_map
        self._peer_label_to_ip = gw_map

        exit_values = list(exit_map.keys())
        self.exit_menu.configure(values=exit_values)
        selected_exit = auto_lbl
        for lbl, mode in exit_map.items():
            if mode == self._exit_mode:
                selected_exit = lbl
                break
        self.exit_menu.set(selected_exit)

        gw_values = list(gw_map.keys()) if gw_map else [t("lr_route_gw_ph")]
        prev_gw = self.gw_menu.get()
        self.gw_menu.configure(values=gw_values)
        self.gw_menu.set(prev_gw if prev_gw in gw_values else gw_values[0])

    def _on_exit_selected(self, label: str) -> None:
        mode = self._exit_label_to_mode.get(label, "auto")
        if mode != self._exit_mode:
            self._exit_mode = mode
            self._emit_changed()

    def _add_route(self) -> None:
        raw_target = self.target_entry.get().strip()
        gw_lbl = self.gw_menu.get()
        gw_ip = self._peer_label_to_ip.get(gw_lbl, "")
        kind_lbl = self.kind_menu.get()
        kind = "domain" if kind_lbl == t("lr_vrf_domain") else "subnet"

        if not raw_target or not gw_ip:
            messagebox.showwarning(t("warning"), t("lr_route_invalid"), parent=self.winfo_toplevel())
            return

        if kind == "subnet":
            try:
                net = ipaddress.IPv4Network(raw_target, strict=False)
                target = str(net)
            except ValueError:
                messagebox.showwarning(t("warning"), t("lr_route_invalid"), parent=self.winfo_toplevel())
                return
        else:
            target = raw_target.lower().rstrip(".")
            if not target or " " in target:
                messagebox.showwarning(t("warning"), t("lr_route_invalid"), parent=self.winfo_toplevel())
                return

        # Replace duplicate target if present
        self._local_routes = [r for r in self._local_routes if not (r.get("kind") == kind and str(r.get("target")) == target)]
        self._local_routes.append(
            {
                "kind": kind,
                "target": target,
                "primary_ip": gw_ip,
                "local": True,
            }
        )
        self.target_entry.delete(0, "end")
        self._emit_changed()
        if self._last_snap is not None:
            self.refresh(self._last_snap)
        else:
            self._render_routes([])

    def _delete_local_route(self, kind: str, target: str) -> None:
        self._local_routes = [r for r in self._local_routes if not (r.get("kind") == kind and str(r.get("target")) == target)]
        self._emit_changed()
        if self._last_snap is not None:
            self.refresh(self._last_snap)
        else:
            self._render_routes([])

    def _render_routes(self, cloud_routes: List[Dict]) -> None:
        for child in self.routes_scroll.winfo_children():
            child.destroy()

        combined: List[Dict] = [dict(r) for r in cloud_routes if not r.get("local")]
        for lr in self._local_routes:
            item = dict(lr)
            item["local"] = True
            combined.append(item)

        if not combined:
            ctk.CTkLabel(
                self.routes_scroll,
                text=t("lr_vrf_none"),
                font=theme.font_body(10),
                text_color=theme.TEXT_MUTED,
                wraplength=460,
                justify="left",
            ).pack(anchor="w", padx=6, pady=6)
            return

        kind_labels = {
            "domain": t("lr_vrf_domain"),
            "subnet": t("lr_vrf_subnet"),
            "exit": t("lr_vrf_exit"),
        }
        for rt in combined:
            is_local = bool(rt.get("local"))
            kind = str(rt.get("kind") or "")
            klbl = kind_labels.get(kind, kind)
            target = str(rt.get("target") or "")
            pip = str(rt.get("primary_ip") or rt.get("primary_device_id") or "")
            bip = str(rt.get("backup_ip") or "")

            card = ctk.CTkFrame(
                self.routes_scroll,
                fg_color=theme.BG_CARD,
                corner_radius=7,
                border_width=1,
                border_color=theme.BORDER_SUBTLE,
            )
            card.pack(fill="x", pady=(0, 4))

            txt = f"{klbl}: {target}  →  {pip}"
            if bip:
                txt += f"  ({t('lr_vrf_failover')}: {bip})"
            ctk.CTkLabel(
                card,
                text=txt,
                font=theme.font_mono(10),
                text_color=theme.TEXT_PRIMARY,
            ).pack(side="left", padx=(10, 6), pady=5)

            if is_local:
                ctk.CTkButton(
                    card,
                    text="✕",
                    width=24,
                    height=22,
                    fg_color=theme.BADGE_BG,
                    hover_color=theme.BTN_SECONDARY_HOVER,
                    text_color=theme.DANGER,
                    corner_radius=6,
                    font=theme.font_body(10, bold=True),
                    command=lambda _k=kind, _t=target: self._delete_local_route(_k, _t),
                ).pack(side="right", padx=(2, 6), pady=4)

            badge_txt = t("lr_route_local_tag") if is_local else t("lr_route_cloud_tag")
            ctk.CTkLabel(
                card,
                text=badge_txt,
                font=theme.font_body(9, bold=True),
                text_color=theme.GROUP_TEXT if is_local else theme.RELAY_TEXT,
                fg_color=theme.GROUP_BG if is_local else theme.RELAY_BG,
                corner_radius=5,
                padx=6,
                pady=1,
            ).pack(side="right", padx=(4, 4), pady=4)

            if not is_local and rt.get("group_distance") is not None:
                try:
                    gd_val = int(rt.get("group_distance") or 10)
                except (TypeError, ValueError):
                    gd_val = 10
                ctk.CTkLabel(
                    card,
                    text=f"D:{gd_val}",
                    font=theme.font_mono(9),
                    text_color=theme.TEXT_SECONDARY,
                    fg_color=theme.BG_CARD_ALT,
                    corner_radius=5,
                    padx=5,
                    pady=1,
                ).pack(side="right", padx=(2, 2), pady=4)

    def refresh(self, snap: LanRelaySnapshot) -> None:
        self._last_snap = snap
        self._render_exit_and_gw_options(list(snap.peers or []))
        self._render_routes(list(snap.vrf_routes or []))
        applied = list(getattr(snap, "applied_routes", []) or [])
        if applied:
            preview = ", ".join(applied[:3])
            if len(applied) > 3:
                preview += f" (+{len(applied) - 3})"
            self.os_routes_lbl.configure(
                text=t("lr_os_routes_active", count=len(applied), preview=preview),
                text_color=theme.SUCCESS,
            )
        else:
            self.os_routes_lbl.configure(
                text=t("lr_os_routes_stopped"),
                text_color=theme.TEXT_MUTED,
            )
