"""Светлая современная палитра и типографика LanDesk (с поддержкой тёмной темы)."""

from __future__ import annotations

import customtkinter as ctk

# Фирменные акценты
ACCENT = "#E53935"
ACCENT_HOVER = "#C62828"
SUCCESS = "#16A34A"
SUCCESS_BG = ("#DCFCE7", "#14532D")
WARNING = "#D97706"
WARNING_BG = ("#FEF3C7", "#451A03")
DANGER = "#DC2626"
DANGER_HOVER = "#B91C1C"
OFFLINE = "#94A3B8"

# Адаптивные пары (light, dark) для CustomTkinter — современный светлый дизайн (Supremo / Fluent)
BG_APP = ("#F1F5F9", "#0F172A")
BG_CARD = ("#FFFFFF", "#1E293B")
BG_CARD_ALT = ("#F8FAFC", "#253144")
BG_TOPBAR = ("#FFFFFF", "#0F172A")
BG_INPUT = ("#FFFFFF", "#1E293B")
BORDER_SUBTLE = ("#E2E8F0", "#334155")
BORDER_INPUT = ("#CBD5E1", "#475569")
TEXT_PRIMARY = ("#0F172A", "#F8FAFC")
TEXT_SECONDARY = ("#475569", "#94A3B8")
TEXT_MUTED = ("#64748B", "#64748B")
BTN_SECONDARY = ("#F1F5F9", "#283548")
BTN_SECONDARY_HOVER = ("#E2E8F0", "#334155")
BADGE_BG = ("#FEE2E2", "#450A0A")
BADGE_TEXT = ("#B91C1C", "#FCA5A5")
GROUP_BG = ("#EFF6FF", "#1E3A5F")
GROUP_TEXT = ("#1D4ED8", "#93C5FD")
RELAY_BG = ("#E0F2FE", "#0C4A6E")
RELAY_TEXT = ("#0369A1", "#7DD3FC")
SEG_BG = ("#F1F5F9", "#1E293B")
SEG_UNSELECTED = ("#F1F5F9", "#1E293B")
SEG_UNSELECTED_HOVER = ("#E2E8F0", "#334155")

# Таблица контактов (Supremo compact style) и акценты режимов
ROW_EVEN = ("#FFFFFF", "#1E293B")
ROW_ODD = ("#F8FAFC", "#243044")
ROW_HOVER = ("#EFF6FF", "#2C3B55")
TABLE_HDR_BG = ("#F1F5F9", "#1E293B")
ID_CARD_BG = ("#EFF6FF", "#172554")
ID_CARD_BORDER = ("#BFDBFE", "#1D4ED8")
ADMIN_PILL_BG = ("#EEF2FF", "#312E81")
ADMIN_PILL_TEXT = ("#4338CA", "#A5B4FC")
SHARED_BG = ("#F3E8FF", "#3B0764")
SHARED_TEXT = ("#7E22CE", "#D8B4FE")


def font_title(size: int = 20) -> ctk.CTkFont:
    return ctk.CTkFont(family="Segoe UI", size=size, weight="bold")


def font_body(size: int = 13, bold: bool = False) -> ctk.CTkFont:
    return ctk.CTkFont(family="Segoe UI", size=size, weight="bold" if bold else "normal")


def font_mono(size: int = 22, bold: bool = True) -> ctk.CTkFont:
    return ctk.CTkFont(family="Consolas", size=size, weight="bold" if bold else "normal")


def entry_style() -> dict:
    return {
        "fg_color": BG_INPUT,
        "border_color": BORDER_INPUT,
        "border_width": 1,
        "text_color": TEXT_PRIMARY,
        "placeholder_text_color": TEXT_MUTED,
        "corner_radius": 8,
    }


def option_menu_style() -> dict:
    return {
        "fg_color": BTN_SECONDARY,
        "button_color": BTN_SECONDARY_HOVER,
        "button_hover_color": BORDER_INPUT,
        "text_color": TEXT_PRIMARY,
        "dropdown_fg_color": BG_CARD,
        "dropdown_hover_color": BTN_SECONDARY,
        "dropdown_text_color": TEXT_PRIMARY,
        "corner_radius": 8,
    }


def segmented_style() -> dict:
    return {
        "fg_color": SEG_BG,
        "selected_color": ("#FEE2E2", "#E53935"),
        "selected_hover_color": ("#FECACA", "#C62828"),
        "unselected_color": ("#F1F5F9", "#262B34"),
        "unselected_hover_color": ("#E2E8F0", "#323946"),
        "text_color": ("#0F172A", "#F8FAFC"),
        "corner_radius": 7,
    }


def secondary_btn_style() -> dict:
    return {
        "fg_color": BTN_SECONDARY,
        "hover_color": BTN_SECONDARY_HOVER,
        "text_color": TEXT_PRIMARY,
        "border_width": 1,
        "border_color": BORDER_SUBTLE,
        "corner_radius": 8,
    }
