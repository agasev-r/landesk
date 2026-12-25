"""Локальная база данных SQLite для книги контактов и групп LanDesk."""

from __future__ import annotations

import json
import socket
import sqlite3
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from cryptography.fernet import InvalidToken

from . import DEFAULT_PORT
from .config import SecretBox, get_data_dir

DEFAULT_GROUP_NAME = "Загальні"
RESERVED_GROUP_ALL = "Усі"
_ALL_ALIASES = {"все", "усі", "all"}


@dataclass
class GroupInfo:
    id: int
    name: str
    contact_count: int = 0


@dataclass
class Contact:
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    name: str = ""
    host: str = ""
    port: int = DEFAULT_PORT
    password: str = ""
    group: str = DEFAULT_GROUP_NAME
    notes: str = ""
    last_connected: str = ""

    def display_address(self) -> str:
        if self.port and self.port != DEFAULT_PORT:
            return f"{self.host}:{self.port}"
        return self.host


@dataclass
class HistoryEntry:
    id: int = 0
    host: str = ""
    port: int = DEFAULT_PORT
    name: str = ""
    password: str = ""
    connected_at: str = ""
    connect_count: int = 1

    def display_address(self) -> str:
        if self.port and self.port != DEFAULT_PORT:
            return f"{self.host}:{self.port}"
        return self.host


class ContactManager:
    """Хранит контакты и группы в локальной SQLite БД (landesk.db) с шифрованием паролей."""

    def __init__(self, db_path: Optional[Path] = None, secret_box: Optional[SecretBox] = None):
        data_dir = get_data_dir() if db_path is None else Path(db_path).parent
        data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = Path(db_path) if db_path is not None else (data_dir / "landesk.db")
        self.path = self.db_path  # совместимость со старыми обращениями
        self.secret_box = secret_box if secret_box is not None else SecretBox(data_dir / "secret.key")

        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")

        self._init_schema()
        self._migrate_legacy_contacts_enc(data_dir / "contacts.enc")

    # ------------------------------------------------------------------
    # Инициализация и миграция
    # ------------------------------------------------------------------

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS groups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    created_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS contacts (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL DEFAULT 5980,
                    password_enc TEXT NOT NULL DEFAULT '',
                    group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    last_connected TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS connection_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL DEFAULT 5980,
                    name TEXT NOT NULL DEFAULT '',
                    password_enc TEXT NOT NULL DEFAULT '',
                    connected_at TEXT NOT NULL DEFAULT '',
                    connect_count INTEGER NOT NULL DEFAULT 1,
                    UNIQUE(host, port)
                );
                """
            )
            self._ensure_group_id(DEFAULT_GROUP_NAME)
            self._conn.commit()

    def _migrate_legacy_contacts_enc(self, legacy_path: Path) -> None:
        if not legacy_path.exists():
            return
        with self._lock:
            count_row = self._conn.execute("SELECT COUNT(*) FROM contacts").fetchone()
            if count_row and count_row[0] > 0:
                return
            try:
                encrypted = legacy_path.read_bytes()
                raw = self.secret_box.decrypt_bytes(encrypted)
                items = json.loads(raw.decode("utf-8"))
            except (OSError, InvalidToken, ValueError, json.JSONDecodeError):
                return

            if not isinstance(items, list):
                return

            now = datetime.now().strftime("%Y-%m-%d %H:%M")
            for item in items:
                if not isinstance(item, dict):
                    continue
                host = str(item.get("host") or "").strip()
                if not host:
                    continue
                try:
                    port = int(item.get("port") or DEFAULT_PORT)
                except (TypeError, ValueError):
                    port = DEFAULT_PORT
                cid = str(item.get("id") or uuid.uuid4().hex)
                name = str(item.get("name") or host).strip() or host
                password = str(item.get("password") or "")
                group_name = str(item.get("group") or DEFAULT_GROUP_NAME).strip() or DEFAULT_GROUP_NAME
                notes = str(item.get("notes") or "")
                last_connected = str(item.get("last_connected") or "")

                gid = self._ensure_group_id(group_name)
                pw_enc = self.secret_box.encrypt_str(password) if password else ""
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO contacts
                        (id, name, host, port, password_enc, group_id, notes, last_connected, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (cid, name, host, port, pw_enc, gid, notes, last_connected, now),
                )
            self._conn.commit()

        migrated = legacy_path.with_name(legacy_path.name + ".migrated")
        try:
            if not migrated.exists():
                legacy_path.replace(migrated)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Вспомогательные методы групп
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_group_name(name: str) -> str:
        clean = (name or "").strip()
        if not clean:
            raise ValueError("Назва групи не може бути порожньою.")
        if clean.lower() in _ALL_ALIASES:
            raise ValueError("Назва зарезервована для фільтра.")
        return clean

    def _find_group_row_ci(self, name: str, exclude_id: Optional[int] = None) -> Optional[sqlite3.Row]:
        target = name.strip().lower()
        rows = self._conn.execute("SELECT id, name FROM groups").fetchall()
        for r in rows:
            if exclude_id is not None and int(r["id"]) == int(exclude_id):
                continue
            if str(r["name"]).strip().lower() == target:
                return r
        return None

    def _ensure_group_id(self, name: str) -> int:
        clean = (name or "").strip() or DEFAULT_GROUP_NAME
        if clean.lower() in _ALL_ALIASES:
            clean = DEFAULT_GROUP_NAME
        existing = self._find_group_row_ci(clean)
        if existing is not None:
            return int(existing["id"])
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        cur = self._conn.execute(
            "INSERT INTO groups (name, created_at) VALUES (?, ?)",
            (clean, now),
        )
        return int(cur.lastrowid)

    def _row_to_contact(self, row: sqlite3.Row) -> Contact:
        pw_enc = str(row["password_enc"] or "")
        password = self.secret_box.decrypt_str(pw_enc) if pw_enc else ""
        group_name = str(row["group_name"] or DEFAULT_GROUP_NAME)
        return Contact(
            id=str(row["id"]),
            name=str(row["name"]),
            host=str(row["host"]),
            port=int(row["port"]),
            password=password,
            group=group_name,
            notes=str(row["notes"] or ""),
            last_connected=str(row["last_connected"] or ""),
        )

    # ------------------------------------------------------------------
    # CRUD групп
    # ------------------------------------------------------------------

    def list_group_infos(self) -> List[GroupInfo]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT g.id, g.name, COUNT(c.id) AS contact_count
                FROM groups g
                LEFT JOIN contacts c ON c.group_id = g.id
                GROUP BY g.id, g.name
                """
            ).fetchall()
        infos = [
            GroupInfo(id=int(r["id"]), name=str(r["name"]), contact_count=int(r["contact_count"]))
            for r in rows
        ]
        infos.sort(key=lambda g: (0 if g.name.lower() == DEFAULT_GROUP_NAME.lower() else 1, g.name.lower()))
        return infos

    def list_groups(self) -> List[str]:
        return [RESERVED_GROUP_ALL, *(g.name for g in self.list_group_infos())]

    def create_group(self, name: str) -> GroupInfo:
        clean = self._normalize_group_name(name)
        with self._lock:
            if self._find_group_row_ci(clean) is not None:
                raise ValueError(f"Группа «{clean}» уже существует.")
            now = datetime.now().strftime("%Y-%m-%d %H:%M")
            cur = self._conn.execute(
                "INSERT INTO groups (name, created_at) VALUES (?, ?)",
                (clean, now),
            )
            self._conn.commit()
            return GroupInfo(id=int(cur.lastrowid), name=clean, contact_count=0)

    def rename_group(self, group_id: int, new_name: str) -> GroupInfo:
        clean = self._normalize_group_name(new_name)
        with self._lock:
            row = self._conn.execute("SELECT id, name FROM groups WHERE id = ?", (int(group_id),)).fetchone()
            if row is None:
                raise ValueError("Группа не найдена.")
            if self._find_group_row_ci(clean, exclude_id=int(group_id)) is not None:
                raise ValueError(f"Группа «{clean}» уже существует.")
            self._conn.execute("UPDATE groups SET name = ? WHERE id = ?", (clean, int(group_id)))
            self._conn.commit()
            cnt = self._conn.execute(
                "SELECT COUNT(*) FROM contacts WHERE group_id = ?", (int(group_id),)
            ).fetchone()[0]
            return GroupInfo(id=int(group_id), name=clean, contact_count=int(cnt))

    def delete_group(self, group_id: int) -> None:
        with self._lock:
            all_rows = self._conn.execute("SELECT id, name FROM groups ORDER BY id").fetchall()
            target = next((r for r in all_rows if int(r["id"]) == int(group_id)), None)
            if target is None:
                raise ValueError("Группа не найдена.")
            if len(all_rows) <= 1:
                raise ValueError("Нельзя удалить последнюю оставшуюся группу.")

            # Переносим контакты в "Общие" (если удаляется не она) либо в первую оставшуюся группу
            remaining = [r for r in all_rows if int(r["id"]) != int(group_id)]
            fallback = next(
                (r for r in remaining if str(r["name"]).lower() == DEFAULT_GROUP_NAME.lower()),
                remaining[0],
            )
            self._conn.execute(
                "UPDATE contacts SET group_id = ? WHERE group_id = ?",
                (int(fallback["id"]), int(group_id)),
            )
            self._conn.execute("DELETE FROM groups WHERE id = ?", (int(group_id),))
            self._conn.commit()

    # ------------------------------------------------------------------
    # CRUD контактов
    # ------------------------------------------------------------------

    def list_all(self) -> List[Contact]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.*, g.name AS group_name
                FROM contacts c
                LEFT JOIN groups g ON g.id = c.group_id
                ORDER BY LOWER(c.name), LOWER(c.host)
                """
            ).fetchall()
            return [self._row_to_contact(r) for r in rows]

    def get(self, cid: str) -> Optional[Contact]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT c.*, g.name AS group_name
                FROM contacts c
                LEFT JOIN groups g ON g.id = c.group_id
                WHERE c.id = ?
                """,
                (cid,),
            ).fetchone()
            return self._row_to_contact(row) if row is not None else None

    def add(self, contact: Contact) -> Contact:
        if not contact.id:
            contact.id = uuid.uuid4().hex
        contact.host = contact.host.strip()
        contact.name = contact.name.strip() or contact.host
        contact.group = (contact.group or DEFAULT_GROUP_NAME).strip() or DEFAULT_GROUP_NAME
        pw_enc = self.secret_box.encrypt_str(contact.password) if contact.password else ""
        now = datetime.now().strftime("%Y-%m-%d %H:%M")

        with self._lock:
            gid = self._ensure_group_id(contact.group)
            # Подтягиваем каноническое имя группы (с сохранением регистра существующей)
            g_row = self._conn.execute("SELECT name FROM groups WHERE id = ?", (gid,)).fetchone()
            if g_row is not None:
                contact.group = str(g_row["name"])
            self._conn.execute(
                """
                INSERT INTO contacts
                    (id, name, host, port, password_enc, group_id, notes, last_connected, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    contact.id,
                    contact.name,
                    contact.host,
                    int(contact.port or DEFAULT_PORT),
                    pw_enc,
                    gid,
                    contact.notes,
                    contact.last_connected,
                    now,
                ),
            )
            self._conn.commit()
        return contact

    def update(self, contact: Contact) -> bool:
        contact.host = contact.host.strip()
        contact.name = contact.name.strip() or contact.host
        contact.group = (contact.group or DEFAULT_GROUP_NAME).strip() or DEFAULT_GROUP_NAME
        pw_enc = self.secret_box.encrypt_str(contact.password) if contact.password else ""

        with self._lock:
            existing = self._conn.execute("SELECT id FROM contacts WHERE id = ?", (contact.id,)).fetchone()
            if existing is None:
                return False
            gid = self._ensure_group_id(contact.group)
            g_row = self._conn.execute("SELECT name FROM groups WHERE id = ?", (gid,)).fetchone()
            if g_row is not None:
                contact.group = str(g_row["name"])
            self._conn.execute(
                """
                UPDATE contacts
                SET name = ?, host = ?, port = ?, password_enc = ?, group_id = ?, notes = ?, last_connected = ?
                WHERE id = ?
                """,
                (
                    contact.name,
                    contact.host,
                    int(contact.port or DEFAULT_PORT),
                    pw_enc,
                    gid,
                    contact.notes,
                    contact.last_connected,
                    contact.id,
                ),
            )
            self._conn.commit()
        return True

    def delete(self, cid: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM contacts WHERE id = ?", (cid,))
            self._conn.commit()
            return cur.rowcount > 0

    def find_by_host(self, host: str, port: int = DEFAULT_PORT) -> Optional[Contact]:
        host_norm = host.strip().lower()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.*, g.name AS group_name
                FROM contacts c
                LEFT JOIN groups g ON g.id = c.group_id
                WHERE c.port = ?
                """,
                (int(port),),
            ).fetchall()
            for r in rows:
                if str(r["host"]).strip().lower() == host_norm:
                    return self._row_to_contact(r)
        return None

    def search(self, query: str = "", group: str = RESERVED_GROUP_ALL) -> List[Contact]:
        q = query.strip().lower()
        g_filter = (group or "").strip().lower()
        result: List[Contact] = []
        for c in self.list_all():
            if g_filter and g_filter not in _ALL_ALIASES and c.group.strip().lower() != g_filter:
                continue
            if q:
                haystack = f"{c.name} {c.host} {c.port} {c.group} {c.notes}".lower()
                if q not in haystack:
                    continue
            result.append(c)
        result.sort(key=lambda c: (c.name.lower(), c.host.lower()))
        return result

    def mark_connected(self, cid: str) -> None:
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        with self._lock:
            self._conn.execute("UPDATE contacts SET last_connected = ? WHERE id = ?", (now, cid))
            self._conn.commit()

    # ------------------------------------------------------------------
    # История исходящих подключений
    # ------------------------------------------------------------------

    def _row_to_history(self, row: sqlite3.Row) -> HistoryEntry:
        pw_enc = str(row["password_enc"] or "")
        password = self.secret_box.decrypt_str(pw_enc) if pw_enc else ""
        return HistoryEntry(
            id=int(row["id"]),
            host=str(row["host"]),
            port=int(row["port"]),
            name=str(row["name"] or ""),
            password=password,
            connected_at=str(row["connected_at"] or ""),
            connect_count=int(row["connect_count"] or 1),
        )

    def record_history(
        self,
        host: str,
        port: int = DEFAULT_PORT,
        name: str = "",
        password: str = "",
        max_items: int = 50,
    ) -> HistoryEntry:
        clean_host = (host or "").strip()
        if not clean_host:
            raise ValueError("Host is required.")
        clean_port = int(port or DEFAULT_PORT)
        clean_name = (name or "").strip()
        now = datetime.now().strftime("%Y-%m-%d %H:%M")

        with self._lock:
            row = self._conn.execute(
                "SELECT id, name, password_enc, connect_count FROM connection_history WHERE LOWER(host) = LOWER(?) AND port = ?",
                (clean_host, clean_port),
            ).fetchone()
            if row is not None:
                hid = int(row["id"])
                new_name = clean_name if clean_name else str(row["name"] or "")
                new_pw_enc = self.secret_box.encrypt_str(password) if password else str(row["password_enc"] or "")
                new_cnt = int(row["connect_count"] or 0) + 1
                self._conn.execute(
                    """
                    UPDATE connection_history
                    SET host = ?, name = ?, password_enc = ?, connected_at = ?, connect_count = ?
                    WHERE id = ?
                    """,
                    (clean_host, new_name, new_pw_enc, now, new_cnt, hid),
                )
            else:
                pw_enc = self.secret_box.encrypt_str(password) if password else ""
                cur = self._conn.execute(
                    """
                    INSERT INTO connection_history (host, port, name, password_enc, connected_at, connect_count)
                    VALUES (?, ?, ?, ?, ?, 1)
                    """,
                    (clean_host, clean_port, clean_name, pw_enc, now),
                )
                hid = int(cur.lastrowid)

            if max_items > 0:
                self._conn.execute(
                    """
                    DELETE FROM connection_history
                    WHERE id NOT IN (
                        SELECT id FROM connection_history
                        ORDER BY connected_at DESC, id DESC
                        LIMIT ?
                    )
                    """,
                    (int(max_items),),
                )
            self._conn.commit()
            saved = self._conn.execute("SELECT * FROM connection_history WHERE id = ?", (hid,)).fetchone()
            return self._row_to_history(saved)

    def list_history(self, limit: int = 50, query: str = "") -> List[HistoryEntry]:
        q = (query or "").strip().lower()
        q_digits = "".join(ch for ch in q if ch.isdigit())
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM connection_history ORDER BY connected_at DESC, id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        entries = [self._row_to_history(r) for r in rows]
        if not q:
            return entries
        out: List[HistoryEntry] = []
        for e in entries:
            hay = f"{e.name} {e.host} {e.port} {e.connected_at}".lower()
            host_digits = "".join(ch for ch in e.host if ch.isdigit())
            if q in hay or (q_digits and q_digits in host_digits):
                out.append(e)
        return out

    def get_history(self, hid: int) -> Optional[HistoryEntry]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM connection_history WHERE id = ?", (int(hid),)).fetchone()
            return self._row_to_history(row) if row is not None else None

    def delete_history(self, hid: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM connection_history WHERE id = ?", (int(hid),))
            self._conn.commit()
            return cur.rowcount > 0

    def clear_history(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM connection_history")
            self._conn.commit()

    def export_json(self, path: Path | str, include_passwords: bool = True) -> None:
        target = Path(path)
        items = []
        for c in self.list_all():
            d = asdict(c)
            if not include_passwords:
                d["password"] = ""
            items.append(d)
        target.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")

    def import_json(self, path: Path | str) -> int:
        target = Path(path)
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("Неверный формат файла импорта: ожидается JSON-массив.")

        existing_keys = {(c.host.strip().lower(), c.port, c.name.strip().lower()) for c in self.list_all()}
        added = 0
        for item in data:
            if not isinstance(item, dict):
                continue
            host = str(item.get("host") or "").strip()
            if not host:
                continue
            try:
                port = int(item.get("port") or DEFAULT_PORT)
            except (TypeError, ValueError):
                port = DEFAULT_PORT
            name = str(item.get("name") or host).strip()
            key = (host.lower(), port, name.lower())
            if key in existing_keys:
                continue
            self.add(
                Contact(
                    id=uuid.uuid4().hex,
                    name=name,
                    host=host,
                    port=port,
                    password=str(item.get("password") or ""),
                    group=str(item.get("group") or DEFAULT_GROUP_NAME).strip() or DEFAULT_GROUP_NAME,
                    notes=str(item.get("notes") or ""),
                    last_connected=str(item.get("last_connected") or ""),
                )
            )
            existing_keys.add(key)
            added += 1
        return added

    @staticmethod
    def check_online(host: str, port: int = DEFAULT_PORT, timeout: float = 0.6) -> bool:
        """Быстрая TCP-проверка доступности хоста."""
        host = host.strip()
        if not host:
            return False
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((host, int(port)))
            return True
        except OSError:
            return False
        finally:
            try:
                sock.close()
            except OSError:
                pass
