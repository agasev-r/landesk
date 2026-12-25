"""Двухпанельный файловый менеджер LanDesk в стиле Total Commander (Локальный ПК ↔ Удалённый ПК)."""

from __future__ import annotations

import os
import queue
import shutil
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk
from typing import Callable, Dict, List, Optional, Tuple

import customtkinter as ctk

from ..assets_util import apply_window_icon
from ..client import RemoteClient
from ..i18n import t
from ..server import _get_shortcuts, _list_drives
from . import theme
from .clipboard_fix import install_universal_shortcuts


def _format_size(num: int) -> str:
    val = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{int(val)} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{int(num)} B"


def _join_path(base: str, name: str) -> str:
    b = (base or "").rstrip("\\/")
    sep = "\\" if "\\" in b or (len(b) >= 2 and b[1] == ":") else "/"
    if not b:
        return name
    return f"{b}{sep}{name}"


def _list_local_dir(path_str: str) -> Tuple[str, str, List[dict]]:
    p = Path(path_str) if path_str else Path.home()
    if not p.exists() or not p.is_dir():
        raise FileNotFoundError(str(p))
    entries: List[dict] = []
    with os.scandir(p) as it:
        for entry in it:
            try:
                st = entry.stat(follow_symlinks=False)
                is_dir = entry.is_dir(follow_symlinks=False)
                entries.append(
                    {
                        "name": entry.name,
                        "is_dir": is_dir,
                        "size": 0 if is_dir else int(st.st_size),
                        "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                    }
                )
            except OSError:
                continue
    entries.sort(key=lambda e: (0 if e["is_dir"] else 1, e["name"].lower()))
    parent = str(p.parent) if p.parent != p else ""
    return str(p), parent, entries


class _FilePane(ctk.CTkFrame):
    """Одна панель файлового менеджера (локальная или удалённая)."""

    def __init__(
        self,
        master,
        *,
        title: str,
        is_remote: bool,
        on_navigate: Callable[[str], None],
        on_mkdir: Callable[[], None],
        on_delete: Callable[[], None],
        on_copy_opposite: Callable[[], None],
        on_shortcut: Callable[[str], None],
    ) -> None:
        super().__init__(
            master,
            fg_color=theme.BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        self.is_remote = is_remote
        self.on_navigate = on_navigate
        self.on_mkdir = on_mkdir
        self.on_delete = on_delete
        self.on_copy_opposite = on_copy_opposite
        self.on_shortcut = on_shortcut

        self.current_path = ""
        self.parent_path = ""
        self._entry_meta: Dict[str, dict] = {}
        self._drives: List[str] = []

        # Заголовок + диски + быстрые кнопки
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=8, pady=(8, 4))

        ctk.CTkLabel(
            hdr,
            text=title,
            font=theme.font_body(12, bold=True),
            text_color=theme.RELAY_TEXT if is_remote else theme.TEXT_PRIMARY,
        ).pack(side="left", padx=(2, 6))

        self.drive_menu = ctk.CTkOptionMenu(
            hdr,
            values=["C:\\"],
            width=76,
            height=24,
            font=theme.font_body(11),
            **theme.option_menu_style(),
            command=lambda val: self.on_navigate(val),
        )
        self.drive_menu.pack(side="left", padx=(0, 6))

        for icon, key, tip in (
            ("⬇", "downloads", t("fm_downloads")),
            ("🖥", "desktop", t("fm_desktop")),
            ("🏠", "home", t("fm_home")),
        ):
            btn = ctk.CTkButton(
                hdr,
                text=icon,
                width=28,
                height=24,
                **theme.secondary_btn_style(),
                font=theme.font_body(11),
                command=lambda k=key: self.on_shortcut(k),
            )
            btn.pack(side="right", padx=(3, 0))

        # Панель пути и действий
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=8, pady=(0, 5))

        ctk.CTkButton(
            bar,
            text="⬆",
            width=28,
            height=28,
            **theme.secondary_btn_style(),
            font=theme.font_body(12),
            command=self.go_up,
        ).pack(side="left", padx=(0, 4))

        self.path_entry = ctk.CTkEntry(
            bar,
            height=28,
            font=theme.font_body(11),
            **theme.entry_style(),
        )
        self.path_entry.pack(side="left", fill="x", expand=True, padx=(0, 4))
        self.path_entry.bind("<Return>", lambda _e: self.on_navigate(self.path_entry.get().strip()))

        ctk.CTkButton(
            bar,
            text="↻",
            width=28,
            height=28,
            **theme.secondary_btn_style(),
            font=theme.font_body(12),
            command=lambda: self.on_navigate(self.current_path),
        ).pack(side="left", padx=(0, 3))

        ctk.CTkButton(
            bar,
            text="+📁",
            width=36,
            height=28,
            **theme.secondary_btn_style(),
            font=theme.font_body(11),
            command=self.on_mkdir,
        ).pack(side="left", padx=(0, 3))

        ctk.CTkButton(
            bar,
            text="🗑",
            width=28,
            height=28,
            fg_color=theme.BTN_SECONDARY,
            hover_color=theme.DANGER,
            text_color=theme.TEXT_PRIMARY,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
            corner_radius=7,
            font=theme.font_body(11),
            command=self.on_delete,
        ).pack(side="left")

        # Таблица файлов (ttk.Treeview)
        tree_wrap = tk.Frame(self, bg="#FFFFFF", highlightbackground="#CBD5E1", highlightthickness=1)
        tree_wrap.pack(fill="both", expand=True, padx=8, pady=(0, 4))

        self.tree = ttk.Treeview(
            tree_wrap,
            columns=("size", "mtime"),
            show="tree headings",
            selectmode="extended",
            style="LanDesk.Treeview",
        )
        self.tree.heading("#0", text=t("fm_col_name"), anchor="w")
        self.tree.heading("size", text=t("fm_col_size"), anchor="e")
        self.tree.heading("mtime", text=t("fm_col_mtime"), anchor="w")
        self.tree.column("#0", width=230, minwidth=120, anchor="w")
        self.tree.column("size", width=80, minwidth=60, anchor="e", stretch=False)
        self.tree.column("mtime", width=116, minwidth=95, anchor="w", stretch=False)

        vscroll = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.tree.yview)
        hscroll = ttk.Scrollbar(tree_wrap, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vscroll.grid(row=0, column=1, sticky="ns")
        hscroll.grid(row=1, column=0, sticky="ew")
        tree_wrap.grid_rowconfigure(0, weight=1)
        tree_wrap.grid_columnconfigure(0, weight=1)

        self.tree.bind("<Double-Button-1>", self._on_double_click)
        self.tree.bind("<Return>", self._on_double_click)
        self.tree.bind("<BackSpace>", lambda _e: self.go_up())
        self.tree.bind("<F5>", lambda _e: self.on_copy_opposite())
        self.tree.bind("<F7>", lambda _e: self.on_mkdir())
        self.tree.bind("<Delete>", lambda _e: self.on_delete())
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._update_footer())

        self.footer_lbl = ctk.CTkLabel(
            self,
            text=t("fm_items_count", count=0, sel=0),
            font=theme.font_body(10),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        )
        self.footer_lbl.pack(fill="x", padx=10, pady=(0, 6))

    def set_drives(self, drives: List[str]) -> None:
        if not drives:
            return
        self._drives = list(drives)
        self.drive_menu.configure(values=self._drives)

    def set_listing(self, path: str, parent: str, entries: List[dict]) -> None:
        self.current_path = path
        self.parent_path = parent
        self.path_entry.delete(0, "end")
        self.path_entry.insert(0, path)

        for d in self._drives:
            if path.lower().startswith(d.lower()):
                self.drive_menu.set(d)
                break

        self.tree.delete(*self.tree.get_children())
        self._entry_meta.clear()

        if parent:
            iid = self.tree.insert("", "end", text="📁 ..", values=("", ""))
            self._entry_meta[iid] = {"name": "..", "is_dir": True, "is_parent": True}

        dir_tag = t("fm_dir_tag")
        for item in entries:
            name = str(item.get("name") or "")
            is_dir = bool(item.get("is_dir"))
            size = int(item.get("size") or 0)
            mtime = str(item.get("mtime") or "")
            disp = f"📁 {name}" if is_dir else f"📄 {name}"
            size_txt = dir_tag if is_dir else _format_size(size)
            iid = self.tree.insert("", "end", text=disp, values=(size_txt, mtime))
            self._entry_meta[iid] = {"name": name, "is_dir": is_dir, "is_parent": False}

        self._update_footer()

    def set_loading(self, text: Optional[str] = None) -> None:
        self.footer_lbl.configure(text=text or t("fm_loading"), text_color=theme.WARNING)

    def set_error(self, err: str) -> None:
        self.footer_lbl.configure(text=t("fm_err", err=err), text_color=theme.DANGER)

    def _update_footer(self) -> None:
        total = sum(1 for m in self._entry_meta.values() if not m.get("is_parent"))
        sel = len(self.get_selected_paths())
        self.footer_lbl.configure(
            text=t("fm_items_count", count=total, sel=sel),
            text_color=theme.TEXT_MUTED,
        )

    def go_up(self) -> None:
        if self.parent_path:
            self.on_navigate(self.parent_path)

    def _on_double_click(self, _event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        meta = self._entry_meta.get(selection[0])
        if not meta:
            return
        if meta.get("is_parent"):
            self.go_up()
        elif meta.get("is_dir"):
            self.on_navigate(_join_path(self.current_path, meta["name"]))

    def get_selected_paths(self) -> List[str]:
        paths: List[str] = []
        for iid in self.tree.selection():
            meta = self._entry_meta.get(iid)
            if not meta or meta.get("is_parent"):
                continue
            paths.append(_join_path(self.current_path, meta["name"]))
        return paths


class FileManagerWindow(ctk.CTkToplevel):
    """Двухпанельное окно обмена файлами и папками (как Total Commander)."""

    def __init__(
        self,
        master,
        client: RemoteClient,
        title: str,
        on_close: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(master)
        self.client = client
        self._on_close_cb = on_close
        self._closed = False
        self._always_on_top = True
        self._transfer_busy = False
        self._cancel_event = threading.Event()
        self._ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._local_shortcuts: Dict[str, str] = _get_shortcuts()
        self._remote_shortcuts: Dict[str, str] = {}

        self.title(t("fm_title", title=title))
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w = min(1040, max(740, int(sw * 0.80)))
        h = min(640, max(480, int(sh * 0.78)))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.minsize(min(720, max(480, sw - 40)), min(460, max(360, sh - 60)))
        self.configure(fg_color=theme.BG_APP)
        apply_window_icon(self)
        install_universal_shortcuts(self)
        try:
            self.transient(master)
        except Exception:
            pass
        try:
            self.attributes("-topmost", True)
        except Exception:
            pass
        self.lift()
        self.after(
            40,
            lambda: (not self._closed and self.winfo_exists())
            and (self.lift(), self.focus_force()),
        )

        self._configure_tree_style()
        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.bind("<Escape>", lambda _e: self.close())

        # Стартовая загрузка обеих панелей
        self.local_pane.set_drives(_list_drives())
        self._navigate_local(self._local_shortcuts.get("home") or str(Path.home()))
        self._init_remote()
        self.after(25, self._drain_ui_queue)

    @staticmethod
    def _configure_tree_style() -> None:
        style = ttk.Style()
        try:
            if style.theme_use() not in ("clam", "alt", "default"):
                style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            "LanDesk.Treeview",
            background="#FFFFFF",
            foreground="#0F172A",
            fieldbackground="#FFFFFF",
            rowheight=24,
            font=("Segoe UI", 9),
            borderwidth=0,
        )
        style.configure(
            "LanDesk.Treeview.Heading",
            background="#F1F5F9",
            foreground="#334155",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padding=(6, 4),
        )
        style.map(
            "LanDesk.Treeview",
            background=[("selected", "#DBEAFE")],
            foreground=[("selected", "#0F172A")],
        )

    def _build_ui(self) -> None:
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.pack(fill="both", expand=True, padx=10, pady=(10, 6))
        main.grid_rowconfigure(0, weight=1)
        main.grid_columnconfigure(0, weight=1, uniform="pane")
        main.grid_columnconfigure(1, weight=0)
        main.grid_columnconfigure(2, weight=1, uniform="pane")

        self.local_pane = _FilePane(
            main,
            title=t("fm_local"),
            is_remote=False,
            on_navigate=self._navigate_local,
            on_mkdir=self._mkdir_local,
            on_delete=self._delete_local,
            on_copy_opposite=self._send_to_remote,
            on_shortcut=lambda k: self._navigate_local(self._local_shortcuts.get(k) or str(Path.home())),
        )
        self.local_pane.grid(row=0, column=0, sticky="nsew")

        # Центральная колонка переноса (→ / ←)
        mid = ctk.CTkFrame(main, fg_color="transparent", width=102)
        mid.grid(row=0, column=1, padx=6, sticky="ns")
        mid.grid_propagate(False)

        inner_mid = ctk.CTkFrame(mid, fg_color="transparent")
        inner_mid.place(relx=0.5, rely=0.5, anchor="center")

        self.send_btn = ctk.CTkButton(
            inner_mid,
            text=t("fm_send"),
            width=94,
            height=34,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=8,
            font=theme.font_body(11, bold=True),
            command=self._send_to_remote,
        )
        self.send_btn.pack(pady=(0, 8))

        self.recv_btn = ctk.CTkButton(
            inner_mid,
            text=t("fm_recv"),
            width=94,
            height=34,
            fg_color=theme.RELAY_BG,
            hover_color=theme.BTN_SECONDARY_HOVER,
            text_color=theme.RELAY_TEXT,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
            corner_radius=8,
            font=theme.font_body(11, bold=True),
            command=self._recv_from_remote,
        )
        self.recv_btn.pack()

        self.remote_pane = _FilePane(
            main,
            title=t("fm_remote"),
            is_remote=True,
            on_navigate=self._navigate_remote,
            on_mkdir=self._mkdir_remote,
            on_delete=self._delete_remote,
            on_copy_opposite=self._recv_from_remote,
            on_shortcut=lambda k: self._navigate_remote(self._remote_shortcuts.get(k) or ""),
        )
        self.remote_pane.grid(row=0, column=2, sticky="nsew")

        # Нижняя полоса статуса и прогресса
        bottom = ctk.CTkFrame(
            self,
            fg_color=theme.BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=theme.BORDER_SUBTLE,
        )
        bottom.pack(fill="x", padx=10, pady=(0, 10))

        row = ctk.CTkFrame(bottom, fg_color="transparent")
        row.pack(fill="x", padx=10, pady=(7, 4))

        self.status_lbl = ctk.CTkLabel(
            row,
            text=t("fm_ready"),
            font=theme.font_body(11),
            text_color=theme.TEXT_SECONDARY,
            anchor="w",
        )
        self.status_lbl.pack(side="left", fill="x", expand=True)

        self.cancel_btn = ctk.CTkButton(
            row,
            text=t("cancel"),
            width=82,
            height=24,
            **theme.secondary_btn_style(),
            font=theme.font_body(10),
            state="disabled",
            command=self._cancel_transfer,
        )
        self.cancel_btn.pack(side="right", padx=(6, 0))

        self.pin_btn = ctk.CTkButton(
            row,
            text="📌",
            width=28,
            height=24,
            fg_color=theme.ACCENT,
            hover_color=theme.ACCENT_HOVER,
            text_color="white",
            corner_radius=6,
            font=theme.font_body(10),
            command=self._toggle_topmost,
        )
        self.pin_btn.pack(side="right", padx=(6, 0))

        self.progress = ctk.CTkProgressBar(bottom, height=7, progress_color=theme.ACCENT)
        self.progress.pack(fill="x", padx=10, pady=(0, 8))
        self.progress.set(0.0)

    def _toggle_topmost(self) -> None:
        self._always_on_top = not self._always_on_top
        try:
            self.attributes("-topmost", self._always_on_top)
        except Exception:
            pass
        if self._always_on_top:
            self.pin_btn.configure(
                fg_color=theme.ACCENT,
                hover_color=theme.ACCENT_HOVER,
                text_color="white",
                border_width=0,
            )
            self.lift()
        else:
            self.pin_btn.configure(
                fg_color=theme.BTN_SECONDARY,
                hover_color=theme.BTN_SECONDARY_HOVER,
                text_color=theme.TEXT_SECONDARY,
                border_width=1,
                border_color=theme.BORDER_SUBTLE,
            )

    def _run_modal(self, fn: Callable[[], object]):
        if self._always_on_top:
            try:
                self.attributes("-topmost", False)
            except Exception:
                pass
        try:
            return fn()
        finally:
            if not self._closed and self.winfo_exists() and self._always_on_top:
                try:
                    self.attributes("-topmost", True)
                    self.lift()
                except Exception:
                    pass

    def _safe_ui(self, fn: Callable[[], None]) -> None:
        if self._closed:
            return
        self._ui_queue.put(fn)

    def _drain_ui_queue(self) -> None:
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
        if not self._closed:
            self.after(25, self._drain_ui_queue)

    # ------------------------------------------------------------------
    # Навигация и операции: Локальный ПК
    # ------------------------------------------------------------------

    def _navigate_local(self, path_str: str) -> None:
        try:
            cur, parent, entries = _list_local_dir(path_str)
            self.local_pane.set_listing(cur, parent, entries)
        except Exception as exc:
            self.local_pane.set_error(str(exc))

    def _mkdir_local(self) -> None:
        if not self.local_pane.current_path:
            return
        name = self._run_modal(lambda: simpledialog.askstring(t("fm_new_folder"), t("fm_new_folder_prompt"), parent=self))
        if not name or not name.strip():
            return
        try:
            (Path(self.local_pane.current_path) / name.strip()).mkdir(parents=True, exist_ok=True)
            self._navigate_local(self.local_pane.current_path)
        except Exception as exc:
            self._run_modal(lambda: messagebox.showerror("LanDesk", str(exc), parent=self))

    def _delete_local(self) -> None:
        paths = self.local_pane.get_selected_paths()
        if not paths:
            return
        preview = "\n".join(Path(p).name for p in paths[:6])
        if len(paths) > 6:
            preview += f"\n... (+{len(paths) - 6})"
        if not self._run_modal(
            lambda: messagebox.askyesno(
                t("fm_delete_title"),
                t("fm_delete_confirm", count=len(paths), preview=preview),
                parent=self,
            )
        ):
            return
        try:
            for raw in paths:
                p = Path(raw)
                if p.is_dir():
                    shutil.rmtree(p)
                elif p.exists():
                    p.unlink()
            self._navigate_local(self.local_pane.current_path)
        except Exception as exc:
            self._run_modal(lambda: messagebox.showerror("LanDesk", str(exc), parent=self))

    # ------------------------------------------------------------------
    # Навигация и операции: Удалённый ПК
    # ------------------------------------------------------------------

    def _init_remote(self) -> None:
        self.remote_pane.set_loading()

        def _worker() -> None:
            try:
                info = self.client.fs_drives()
                drives = list(info.get("drives") or [])
                shortcuts = dict(info.get("shortcuts") or {})
                start_dir = shortcuts.get("desktop") or shortcuts.get("home") or (drives[0] if drives else "")
                listing = self.client.fs_list(start_dir)

                def _apply() -> None:
                    self._remote_shortcuts = shortcuts
                    self.remote_pane.set_drives(drives)
                    self.remote_pane.set_listing(
                        str(listing.get("path") or start_dir),
                        str(listing.get("parent") or ""),
                        list(listing.get("entries") or []),
                    )

                self._safe_ui(_apply)
            except Exception as exc:
                self._safe_ui(lambda e=str(exc): self.remote_pane.set_error(e))

        threading.Thread(target=_worker, daemon=True).start()

    def _navigate_remote(self, path_str: str) -> None:
        self.remote_pane.set_loading()

        def _worker() -> None:
            try:
                listing = self.client.fs_list(path_str)
                self._safe_ui(
                    lambda: self.remote_pane.set_listing(
                        str(listing.get("path") or path_str),
                        str(listing.get("parent") or ""),
                        list(listing.get("entries") or []),
                    )
                )
            except Exception as exc:
                self._safe_ui(lambda e=str(exc): self.remote_pane.set_error(e))

        threading.Thread(target=_worker, daemon=True).start()

    def _mkdir_remote(self) -> None:
        if not self.remote_pane.current_path:
            return
        name = self._run_modal(lambda: simpledialog.askstring(t("fm_new_folder"), t("fm_new_folder_prompt"), parent=self))
        if not name or not name.strip():
            return
        target = _join_path(self.remote_pane.current_path, name.strip())

        def _worker() -> None:
            try:
                self.client.fs_mkdir(target)
                self._safe_ui(lambda: self._navigate_remote(self.remote_pane.current_path))
            except Exception as exc:
                self._safe_ui(lambda e=str(exc): self._run_modal(lambda: messagebox.showerror("LanDesk", e, parent=self)))

        threading.Thread(target=_worker, daemon=True).start()

    def _delete_remote(self) -> None:
        paths = self.remote_pane.get_selected_paths()
        if not paths:
            return
        preview = "\n".join(Path(p).name for p in paths[:6])
        if len(paths) > 6:
            preview += f"\n... (+{len(paths) - 6})"
        if not self._run_modal(
            lambda: messagebox.askyesno(
                t("fm_delete_title"),
                t("fm_delete_confirm", count=len(paths), preview=preview),
                parent=self,
            )
        ):
            return

        def _worker() -> None:
            try:
                self.client.fs_delete(paths)
                self._safe_ui(lambda: self._navigate_remote(self.remote_pane.current_path))
            except Exception as exc:
                self._safe_ui(lambda e=str(exc): self._run_modal(lambda: messagebox.showerror("LanDesk", e, parent=self)))

        threading.Thread(target=_worker, daemon=True).start()

    # ------------------------------------------------------------------
    # Передача файлов и папок (→ и ←)
    # ------------------------------------------------------------------

    def _set_busy(self, busy: bool) -> None:
        self._transfer_busy = busy
        state = "disabled" if busy else "normal"
        self.send_btn.configure(state=state)
        self.recv_btn.configure(state=state)
        self.cancel_btn.configure(state="normal" if busy else "disabled")
        if not busy:
            self._cancel_event.clear()

    def _cancel_transfer(self) -> None:
        self._cancel_event.set()
        self.status_lbl.configure(text=t("fm_cancelled"), text_color=theme.WARNING)

    def _on_progress(self, done: int, total: int, name: str) -> None:
        ratio = max(0.0, min(1.0, done / max(1, total)))
        pct = int(ratio * 100)
        txt = t("fm_copying", name=name or "...", pct=pct, done=_format_size(done), total=_format_size(total))
        self._safe_ui(
            lambda: (
                self.progress.set(ratio),
                self.status_lbl.configure(text=txt, text_color=theme.TEXT_PRIMARY),
            )
        )

    def _send_to_remote(self) -> None:
        if self._transfer_busy:
            return
        src_paths = self.local_pane.get_selected_paths()
        dest_dir = self.remote_pane.current_path
        if not src_paths or not dest_dir:
            self.status_lbl.configure(text=t("fm_empty_sel"), text_color=theme.WARNING)
            return
        self._cancel_event.clear()
        self._set_busy(True)
        self.progress.set(0.0)

        def _worker() -> None:
            try:
                created = self.client.upload_paths(
                    src_paths,
                    dest_dir,
                    overwrite=True,
                    silent=True,
                    progress_cb=self._on_progress,
                    cancel_event=self._cancel_event,
                )
                self._safe_ui(
                    lambda: (
                        self.progress.set(1.0),
                        self.status_lbl.configure(text=t("fm_done", count=len(created)), text_color=theme.SUCCESS),
                        self._navigate_remote(dest_dir),
                    )
                )
            except Exception as exc:
                msg = t("fm_cancelled") if str(exc) == "cancelled" else t("fm_err", err=exc)
                color = theme.WARNING if str(exc) == "cancelled" else theme.DANGER
                self._safe_ui(lambda: self.status_lbl.configure(text=msg, text_color=color))
            finally:
                self._safe_ui(lambda: self._set_busy(False))

        threading.Thread(target=_worker, daemon=True).start()

    def _recv_from_remote(self) -> None:
        if self._transfer_busy:
            return
        src_paths = self.remote_pane.get_selected_paths()
        dest_dir = self.local_pane.current_path
        if not src_paths or not dest_dir:
            self.status_lbl.configure(text=t("fm_empty_sel"), text_color=theme.WARNING)
            return
        self._cancel_event.clear()
        self._set_busy(True)
        self.progress.set(0.0)

        def _worker() -> None:
            try:
                saved = self.client.download_paths(
                    src_paths,
                    dest_dir,
                    overwrite=True,
                    progress_cb=self._on_progress,
                    cancel_event=self._cancel_event,
                )
                self._safe_ui(
                    lambda: (
                        self.progress.set(1.0),
                        self.status_lbl.configure(text=t("fm_done", count=len(saved)), text_color=theme.SUCCESS),
                        self._navigate_local(dest_dir),
                    )
                )
            except Exception as exc:
                msg = t("fm_cancelled") if str(exc) == "cancelled" else t("fm_err", err=exc)
                color = theme.WARNING if str(exc) == "cancelled" else theme.DANGER
                self._safe_ui(lambda: self.status_lbl.configure(text=msg, text_color=color))
            finally:
                self._safe_ui(lambda: self._set_busy(False))

        threading.Thread(target=_worker, daemon=True).start()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._cancel_event.set()
        if self._on_close_cb:
            try:
                self._on_close_cb()
            except Exception:
                pass
        self.destroy()
