"""Хмарний клієнт API та менеджер контактів LanDesk v2.0 (синхронізація з сервером)."""

from __future__ import annotations

import json
import threading
import urllib.parse
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import DEFAULT_PORT
from .contacts import (
    DEFAULT_GROUP_NAME,
    RESERVED_GROUP_ALL,
    Contact,
    ContactManager,
    GroupInfo,
    _ALL_ALIASES,
)
from .relay import _create_ssl_context


class CloudApiError(Exception):
    """Помилка запиту до хмарного API LanDesk."""

    def __init__(self, message: str, status: int = 0, payload: Optional[dict] = None) -> None:
        super().__init__(message)
        self.status = status
        self.payload = payload or {}


class CloudApiClient:
    """HTTPS JSON-клієнт для api.php із підтримкою вшитого certifi SSL."""

    def __init__(self, api_url: str, relay_token: str, timeout: float = 10.0) -> None:
        self.api_url = (api_url or "").strip()
        self.relay_token = relay_token or ""
        self.timeout = float(timeout)

    def call(
        self,
        action: str,
        payload: Optional[dict] = None,
        *,
        user_token: str = "",
        method: str = "POST",
    ) -> dict:
        import http.client

        parsed = urllib.parse.urlsplit(self.api_url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/api.php"
        target = f"{path}?{urllib.parse.urlencode({'action': action})}"

        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=_create_ssl_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout)

        headers = {
            "X-Relay-Token": self.relay_token,
            "Connection": "close",
        }
        if user_token:
            headers["X-User-Token"] = user_token
        body: Optional[bytes] = None
        if method.upper() == "POST":
            body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
            headers["Content-Length"] = str(len(body))

        try:
            conn.request(method.upper(), target, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        except Exception as exc:
            raise CloudApiError(f"Немає зв'язку з сервером: {exc}") from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            data = {}

        if status >= 400 or not data.get("ok"):
            err = str(data.get("error") or f"HTTP {status}")
            raise CloudApiError(err, status=status, payload=data)
        return data

    def get_captcha(self) -> Tuple[str, str]:
        data = self.call("captcha", method="GET")
        return str(data.get("question") or ""), str(data.get("token") or "")

    def register(
        self,
        username: str,
        email: str,
        password: str,
        captcha_token: str,
        captcha_answer: str,
    ) -> dict:
        return self.call(
            "register",
            {
                "username": username,
                "email": email,
                "password": password,
                "captcha_token": captcha_token,
                "captcha_answer": captcha_answer,
            },
        )

    def verify(self, login: str, code: str) -> dict:
        return self.call("verify", {"login": login, "code": code})

    def resend_code(self, login: str, captcha_token: str, captcha_answer: str) -> dict:
        return self.call(
            "resend_code",
            {"login": login, "captcha_token": captcha_token, "captcha_answer": captcha_answer},
        )

    def login(self, login: str, password: str) -> dict:
        return self.call("login", {"login": login, "password": password})

    def logout(self, user_token: str) -> None:
        try:
            self.call("logout", {}, user_token=user_token)
        except Exception:
            pass


class CloudContactManager:
    """Хмарна книга контактів і груп (сумісна за інтерфейсом із ContactManager)."""

    def __init__(
        self,
        api_client: CloudApiClient,
        user_token: str,
        username: str = "",
        email: str = "",
    ) -> None:
        self.api = api_client
        self.user_token = user_token
        self.username = username
        self.email = email
        self._lock = threading.RLock()
        self._groups: List[Dict[str, object]] = []
        self._contacts: List[Contact] = []

    def _apply_book_payload(self, data: dict) -> None:
        with self._lock:
            self._groups = [
                {"id": int(g["id"]), "name": str(g["name"])}
                for g in (data.get("groups") or [])
                if isinstance(g, dict) and g.get("name")
            ]
            parsed: List[Contact] = []
            for item in data.get("contacts") or []:
                if not isinstance(item, dict):
                    continue
                parsed.append(
                    Contact(
                        id=str(item.get("id") or uuid.uuid4().hex),
                        name=str(item.get("name") or item.get("host") or ""),
                        host=str(item.get("host") or ""),
                        port=int(item.get("port") or DEFAULT_PORT),
                        password=str(item.get("password") or ""),
                        group=str(item.get("group") or DEFAULT_GROUP_NAME),
                        notes=str(item.get("notes") or ""),
                        last_connected=str(item.get("last_connected") or ""),
                    )
                )
            self._contacts = parsed

    def sync(self) -> None:
        data = self.api.call("contacts_list", user_token=self.user_token, method="GET")
        self._apply_book_payload(data)

    def upload_local_contacts(self, local_mgr: ContactManager) -> int:
        items = [asdict(c) for c in local_mgr.list_all()]
        if not items:
            return 0
        data = self.api.call("contacts_bulk_upload", {"contacts": items}, user_token=self.user_token)
        self._apply_book_payload(data)
        return int(data.get("added") or 0)

    # ------------------------------------------------------------------
    # Групи (інтерфейс як у ContactManager)
    # ------------------------------------------------------------------

    def list_group_infos(self) -> List[GroupInfo]:
        with self._lock:
            counts: Dict[str, int] = {}
            for c in self._contacts:
                key = (c.group or DEFAULT_GROUP_NAME).strip().lower()
                counts[key] = counts.get(key, 0) + 1
            infos = [
                GroupInfo(
                    id=int(g["id"]),
                    name=str(g["name"]),
                    contact_count=counts.get(str(g["name"]).strip().lower(), 0),
                )
                for g in self._groups
            ]
        infos.sort(key=lambda g: (0 if g.name.lower() == DEFAULT_GROUP_NAME.lower() else 1, g.name.lower()))
        return infos

    def list_groups(self) -> List[str]:
        return [RESERVED_GROUP_ALL, *(g.name for g in self.list_group_infos())]

    def create_group(self, name: str) -> GroupInfo:
        clean = (name or "").strip()
        if not clean:
            raise ValueError("Назва групи не може бути порожньою.")
        if clean.lower() in _ALL_ALIASES:
            raise ValueError("Назва зарезервована для фільтра.")
        data = self.api.call("group_create", {"name": clean}, user_token=self.user_token)
        info = GroupInfo(id=int(data["id"]), name=str(data["name"]), contact_count=0)
        with self._lock:
            self._groups.append({"id": info.id, "name": info.name})
        return info

    def rename_group(self, group_id: int, new_name: str) -> GroupInfo:
        clean = (new_name or "").strip()
        if not clean:
            raise ValueError("Назва групи не може бути порожньою.")
        if clean.lower() in _ALL_ALIASES:
            raise ValueError("Назва зарезервована для фільтра.")
        data = self.api.call("group_rename", {"id": int(group_id), "name": clean}, user_token=self.user_token)
        renamed = str(data["name"])
        with self._lock:
            old_name = ""
            for g in self._groups:
                if int(g["id"]) == int(group_id):
                    old_name = str(g["name"])
                    g["name"] = renamed
                    break
            cnt = 0
            for c in self._contacts:
                if old_name and c.group.strip().lower() == old_name.strip().lower():
                    c.group = renamed
                if c.group.strip().lower() == renamed.strip().lower():
                    cnt += 1
        return GroupInfo(id=int(group_id), name=renamed, contact_count=cnt)

    def delete_group(self, group_id: int) -> None:
        self.api.call("group_delete", {"id": int(group_id)}, user_token=self.user_token)
        self.sync()

    # ------------------------------------------------------------------
    # Контакти (інтерфейс як у ContactManager)
    # ------------------------------------------------------------------

    def list_all(self) -> List[Contact]:
        with self._lock:
            return sorted(list(self._contacts), key=lambda c: (c.name.lower(), c.host.lower()))

    def get(self, cid: str) -> Optional[Contact]:
        with self._lock:
            return next((c for c in self._contacts if c.id == cid), None)

    def add(self, contact: Contact) -> Contact:
        if not contact.id:
            contact.id = uuid.uuid4().hex
        contact.host = contact.host.strip()
        contact.name = contact.name.strip() or contact.host
        contact.group = (contact.group or DEFAULT_GROUP_NAME).strip() or DEFAULT_GROUP_NAME
        data = self.api.call("contact_save", asdict(contact), user_token=self.user_token)
        contact.id = str(data.get("id") or contact.id)
        contact.group = str(data.get("group") or contact.group)
        with self._lock:
            self._contacts.append(contact)
            if not any(str(g["name"]).lower() == contact.group.lower() for g in self._groups):
                self.sync()
        return contact

    def update(self, contact: Contact) -> bool:
        contact.host = contact.host.strip()
        contact.name = contact.name.strip() or contact.host
        contact.group = (contact.group or DEFAULT_GROUP_NAME).strip() or DEFAULT_GROUP_NAME
        data = self.api.call("contact_save", asdict(contact), user_token=self.user_token)
        contact.group = str(data.get("group") or contact.group)
        with self._lock:
            for idx, cur in enumerate(self._contacts):
                if cur.id == contact.id:
                    self._contacts[idx] = contact
                    return True
            self._contacts.append(contact)
        return True

    def delete(self, cid: str) -> bool:
        data = self.api.call("contact_delete", {"id": cid}, user_token=self.user_token)
        with self._lock:
            self._contacts = [c for c in self._contacts if c.id != cid]
        return int(data.get("deleted") or 0) > 0

    def find_by_host(self, host: str, port: int = DEFAULT_PORT) -> Optional[Contact]:
        norm = host.strip().lower()
        with self._lock:
            return next(
                (c for c in self._contacts if c.host.strip().lower() == norm and int(c.port) == int(port)),
                None,
            )

    def search(self, query: str = "", group: str = RESERVED_GROUP_ALL) -> List[Contact]:
        q = query.strip().lower()
        g_filter = (group or "").strip().lower()
        result: List[Contact] = []
        for c in self.list_all():
            if g_filter and g_filter not in _ALL_ALIASES and c.group.strip().lower() != g_filter:
                continue
            if q:
                hay = f"{c.name} {c.host} {c.port} {c.group} {c.notes}".lower()
                if q not in hay:
                    continue
            result.append(c)
        return result

    def mark_connected(self, cid: str) -> None:
        try:
            data = self.api.call("contact_mark_connected", {"id": cid}, user_token=self.user_token)
            ts = str(data.get("last_connected") or "")
            with self._lock:
                for c in self._contacts:
                    if c.id == cid:
                        c.last_connected = ts
                        break
        except Exception:
            pass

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
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError("Невірний формат JSON.")
        data = self.api.call("contacts_bulk_upload", {"contacts": raw}, user_token=self.user_token)
        self._apply_book_payload(data)
        return int(data.get("added") or 0)
