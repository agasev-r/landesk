"""Багаторазова панель легковагового фаєрволу LanRelay (для діалогу та LanRelay.exe)."""

from __future__ import annotations

from typing import Callable, Optional

import customtkinter as ctk

from ..i18n import t
from ..lanrelay_fw import FirewallRule, LanRelayFirewall
from . import theme


class FirewallPanel(ctk.CTkFrame):
    """Керування stateful-фаєрволом LanRelay: пресети, ICMP, швидкі порти, правила."""

    def __init__(
        self,
        master,
        firewall: LanRelayFirewall,
        on_changed: Optional[Callable[[LanRelayFirewall], None]] = None,
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self.firewall = firewall
        self._on_changed = on_changed
        self._build_ui()
        self.refresh()

    def _notify(self) -> None:
        if self._on_changed:
            try:
                self._on_changed(self.firewall)
            except Exception:
                pass

    def _build_ui(self) -> None:
        # Верхня картка: вмикач, пресети, ICMP та лічильники
        top_card = ctk.CTkFrame(self, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        top_card.pack(fill="x", pady=(0, 8))

        hdr = ctk.CTkFrame(top_card, fg_color="transparent")
        hdr.pack(fill="x", padx=12, pady=(8, 4))
        self.en_var = ctk.BooleanVar(value=bool(self.firewall.enabled))
        ctk.CTkSwitch(
            hdr,
            text=t("fw_enable"),
            variable=self.en_var,
            font=theme.font_body(11, bold=True),
            text_color=theme.TEXT_PRIMARY,
            command=self._on_toggle_enabled,
        ).pack(side="left")
        self.stats_lbl = ctk.CTkLabel(hdr, text="", font=theme.font_mono(10), text_color=theme.TEXT_SECONDARY)
        self.stats_lbl.pack(side="right")

        preset_row = ctk.CTkFrame(top_card, fg_color="transparent")
        preset_row.pack(fill="x", padx=12, pady=(2, 4))
        ctk.CTkLabel(preset_row, text=t("fw_presets"), font=theme.font_body(10, bold=True), text_color=theme.TEXT_SECONDARY).pack(side="left", padx=(0, 6))
        self.btn_open = ctk.CTkButton(preset_row, text=t("fw_preset_open"), width=82, height=24, corner_radius=6, font=theme.font_body(10, bold=True), command=lambda: self._apply_preset("open"))
        self.btn_open.pack(side="left", padx=(0, 4))
        self.btn_strict = ctk.CTkButton(preset_row, text=t("fw_preset_strict"), width=82, height=24, corner_radius=6, font=theme.font_body(10, bold=True), command=lambda: self._apply_preset("strict"))
        self.btn_strict.pack(side="left", padx=(0, 4))
        self.btn_stealth = ctk.CTkButton(preset_row, text=t("fw_preset_stealth"), width=82, height=24, corner_radius=6, font=theme.font_body(10, bold=True), command=lambda: self._apply_preset("stealth"))
        self.btn_stealth.pack(side="left")

        self.icmp_var = ctk.BooleanVar(value=bool(self.firewall.allow_icmp))
        ctk.CTkCheckBox(
            top_card,
            text=t("fw_allow_icmp"),
            variable=self.icmp_var,
            checkbox_width=15,
            checkbox_height=15,
            font=theme.font_body(10),
            text_color=theme.TEXT_PRIMARY,
            command=self._on_toggle_icmp,
        ).pack(anchor="w", padx=12, pady=(2, 8))

        # Швидкі порти
        qp_row = ctk.CTkFrame(self, fg_color="transparent")
        qp_row.pack(fill="x", pady=(0, 6))
        ctk.CTkLabel(qp_row, text=t("fw_quick_ports"), font=theme.font_body(9, bold=True), text_color=theme.TEXT_SECONDARY).pack(side="left", padx=(0, 6))
        for label, proto, port, note in (
            ("+ RDP 3389", "tcp", "3389", "RDP"),
            ("+ SMB 445", "tcp", "445", "SMB"),
            ("+ SSH 22", "tcp", "22", "SSH"),
            ("+ Web 80,443", "tcp", "80,443", "HTTP/HTTPS"),
        ):
            ctk.CTkButton(
                qp_row,
                text=label,
                height=22,
                width=78,
                **theme.secondary_btn_style(),
                font=theme.font_body(9, bold=True),
                command=lambda pr=proto, pt=port, cm=note: self._quick_add(pr, pt, cm),
            ).pack(side="left", padx=(0, 4))

        # Форма додавання правила
        add_card = ctk.CTkFrame(self, fg_color=theme.BG_CARD, corner_radius=10, border_width=1, border_color=theme.BORDER_SUBTLE)
        add_card.pack(fill="x", pady=(0, 8))
        r1 = ctk.CTkFrame(add_card, fg_color="transparent")
        r1.pack(fill="x", padx=10, pady=(7, 3))
        self.act_menu = ctk.CTkOptionMenu(r1, values=["allow", "deny"], width=72, height=26, font=theme.font_body(10), **theme.option_menu_style())
        self.act_menu.set("allow")
        self.act_menu.pack(side="left", padx=(0, 4))
        self.dir_menu = ctk.CTkOptionMenu(r1, values=["in", "out", "both"], width=66, height=26, font=theme.font_body(10), **theme.option_menu_style())
        self.dir_menu.set("in")
        self.dir_menu.pack(side="left", padx=(0, 4))
        self.proto_menu = ctk.CTkOptionMenu(r1, values=["tcp", "udp", "icmp", "any"], width=68, height=26, font=theme.font_body(10), **theme.option_menu_style())
        self.proto_menu.set("tcp")
        self.proto_menu.pack(side="left", padx=(0, 4))
        self.port_entry = ctk.CTkEntry(r1, placeholder_text=t("fw_port_ph"), height=26, font=theme.font_mono(10), **theme.entry_style())
        self.port_entry.pack(side="left", fill="x", expand=True)

        r2 = ctk.CTkFrame(add_card, fg_color="transparent")
        r2.pack(fill="x", padx=10, pady=(0, 7))
        self.peer_entry = ctk.CTkEntry(r2, placeholder_text=t("fw_peer_ph"), width=140, height=26, font=theme.font_mono(10), **theme.entry_style())
        self.peer_entry.pack(side="left", padx=(0, 4))
        self.comment_entry = ctk.CTkEntry(r2, placeholder_text=t("fw_comment_ph"), height=26, font=theme.font_body(10), **theme.entry_style())
        self.comment_entry.pack(side="left", fill="x", expand=True, padx=(0, 4))
        ctk.CTkButton(
            r2,
            text=t("btn_add"),
            width=74,
            height=26,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=6,
            font=theme.font_body(10, bold=True),
            command=self._on_add_rule,
        ).pack(side="right")

        # Список правил
        self.rules_scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.rules_scroll.pack(fill="both", expand=True)

    def _on_toggle_enabled(self) -> None:
        self.firewall.enabled = bool(self.en_var.get())
        self._notify()
        self.refresh()

    def _on_toggle_icmp(self) -> None:
        self.firewall.allow_icmp = bool(self.icmp_var.get())
        self._notify()
        self.refresh()

    def _apply_preset(self, preset: str) -> None:
        self.firewall.apply_preset(preset)
        self.icmp_var.set(bool(self.firewall.allow_icmp))
        self._notify()
        self.refresh()

    def _quick_add(self, proto: str, ports: str, comment: str) -> None:
        self.firewall.add_rule(FirewallRule(action="allow", direction="in", protocol=proto, ports=ports, comment=comment))
        self._notify()
        self.refresh()

    def _on_add_rule(self) -> None:
        rule = FirewallRule(
            action=self.act_menu.get(),
            direction=self.dir_menu.get(),
            protocol=self.proto_menu.get(),
            ports=self.port_entry.get().strip(),
            peer=self.peer_entry.get().strip(),
            comment=self.comment_entry.get().strip(),
        )
        self.firewall.add_rule(rule)
        self.port_entry.delete(0, "end")
        self.peer_entry.delete(0, "end")
        self.comment_entry.delete(0, "end")
        self._notify()
        self.refresh()

    def _on_delete_rule(self, rule_id: str) -> None:
        self.firewall.remove_rule(rule_id)
        self._notify()
        self.refresh()

    def refresh(self) -> None:
        st = self.firewall.stats()
        self.en_var.set(bool(st["enabled"]))
        self.icmp_var.set(bool(st["allow_icmp"]))
        allowed = st["allowed_in"] + st["allowed_out"]
        blocked = st["blocked_in"] + st["blocked_out"]
        self.stats_lbl.configure(text=t("fw_counters", allowed=allowed, blocked=blocked))

        # Підсвічування активного пресета
        active_preset = "open" if st["default_in"] == "allow" else ("strict" if st["allow_icmp"] else "stealth")
        for key, btn in (("open", self.btn_open), ("strict", self.btn_strict), ("stealth", self.btn_stealth)):
            if key == active_preset:
                btn.configure(fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER, text_color="white", border_width=0)
            else:
                btn.configure(fg_color=theme.BTN_SECONDARY, hover_color=theme.BTN_SECONDARY_HOVER, text_color=theme.TEXT_PRIMARY, border_width=1, border_color=theme.BORDER_SUBTLE)

        for child in self.rules_scroll.winfo_children():
            child.destroy()

        if not self.firewall.rules:
            ctk.CTkLabel(self.rules_scroll, text=t("fw_no_rules"), font=theme.font_body(10), text_color=theme.TEXT_MUTED).pack(anchor="w", padx=6, pady=6)
            return

        for rule in self.firewall.rules:
            row = ctk.CTkFrame(self.rules_scroll, fg_color=theme.BG_CARD, corner_radius=7, border_width=1, border_color=theme.BORDER_SUBTLE)
            row.pack(fill="x", pady=(0, 4))
            act_color = theme.SUCCESS if rule.action == "allow" else theme.DANGER
            ctk.CTkLabel(row, text=rule.action.upper(), font=theme.font_mono(9, bold=True), text_color=act_color, width=42).pack(side="left", padx=(8, 4), pady=4)
            parts = [rule.direction.upper(), rule.protocol.upper()]
            if rule.ports:
                parts.append(f":{rule.ports}")
            if rule.peer:
                parts.append(f"← {rule.peer}")
            if rule.comment:
                parts.append(f"({rule.comment})")
            ctk.CTkLabel(row, text=" ".join(parts), font=theme.font_mono(10), text_color=theme.TEXT_PRIMARY, anchor="w").pack(side="left", fill="x", expand=True)
            ctk.CTkButton(
                row,
                text="✕",
                width=24,
                height=22,
                **theme.secondary_btn_style(),
                font=theme.font_body(10),
                command=lambda rid=rule.id: self._on_delete_rule(rid),
            ).pack(side="right", padx=6)
