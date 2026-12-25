"""Транспорт обхода NAT/CGNAT через собственный PHP Relay (HestiaCP)."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass, replace
from typing import Callable, Dict, List, Optional, Tuple

from . import __version__
from .network import MAX_FRAME_SIZE, ConnectionClosedError, ProtocolError, format_device_id, generate_device_id


class RelayError(Exception):
    """Ошибка подключения к PHP Relay-серверу."""


@dataclass
class RelayStatus:
    state: str = "offline"  # "offline" | "connecting" | "online" | "error"
    room_id: str = ""
    relay_url: str = ""
    message: str = ""


def generate_default_room_id() -> str:
    """Генерирует 9-значный числовой ID устройства."""
    return generate_device_id()


def check_relay_online(
    relay_url: str,
    token: str,
    room_ids: List[str],
    timeout: float = 3.0,
) -> Dict[str, bool]:
    """Проверяет онлайн-статус списка 9-значных ID на сервере PHP Relay."""
    cleaned = [r.strip() for r in room_ids if (r or "").strip()]
    if not cleaned or not (relay_url or "").strip():
        return {}
    try:
        scheme, host, port, path = _parse_relay_url(relay_url)
    except RelayError:
        return {}
    target = _build_target(path, action="check_online", rooms=",".join(cleaned[:200]))
    headers = {"X-Relay-Token": token or "", "Connection": "close"}
    try:
        status, data = _request_once(scheme, host, port, target, "GET", headers, timeout=timeout)
    except Exception:
        return {}
    if status != 200:
        return {}
    try:
        obj = json.loads(data.decode("utf-8", errors="replace"))
        online = obj.get("online")
        if isinstance(online, dict):
            return {str(k): bool(v) for k, v in online.items()}
    except Exception:
        pass
    return {}


def _parse_relay_url(relay_url: str) -> Tuple[str, str, int, str]:
    url = (relay_url or "").strip()
    if not url:
        raise RelayError("URL скрипта relay.php не указан.")
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise RelayError(f"Некорректный URL Relay: {relay_url}")
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/relay.php"
    return scheme, host, port, path


_SSL_CTX_CACHE: Optional[ssl.SSLContext] = None
_SSL_CTX_LOCK = threading.Lock()


def _create_ssl_context() -> ssl.SSLContext:
    """Создаёт SSLContext с системными корнями Windows + встроенным certifi (Let's Encrypt)."""
    global _SSL_CTX_CACHE
    with _SSL_CTX_LOCK:
        if _SSL_CTX_CACHE is not None:
            return _SSL_CTX_CACHE
        ctx = ssl.create_default_context()
        try:
            import certifi

            cafile = certifi.where()
            if cafile:
                ctx.load_verify_locations(cafile=cafile)
        except Exception:
            pass
        _SSL_CTX_CACHE = ctx
        return ctx


def _make_conn(scheme: str, host: str, port: int, timeout: float) -> http.client.HTTPConnection:
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=_create_ssl_context())
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _request_once(
    scheme: str,
    host: str,
    port: int,
    target: str,
    method: str,
    headers: dict,
    body: Optional[bytes] = None,
    timeout: float = 6.0,
) -> Tuple[int, bytes]:
    conn = _make_conn(scheme, host, port, timeout=timeout)
    try:
        conn.request(method, target, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _build_target(base_path: str, **params: object) -> str:
    qs = urllib.parse.urlencode({k: str(v) for k, v in params.items()})
    return f"{base_path}?{qs}"


def ping_relay(relay_url: str, token: str, timeout: float = 4.0) -> Tuple[bool, str]:
    """Проверяет доступность relay.php и правильность X-Relay-Token."""
    try:
        scheme, host, port, path = _parse_relay_url(relay_url)
    except RelayError as exc:
        return False, str(exc)

    target = _build_target(path, action="ping")
    headers = {"X-Relay-Token": token or "", "Connection": "close"}
    try:
        status, data = _request_once(scheme, host, port, target, "GET", headers, timeout=timeout)
    except Exception as exc:
        return False, f"Нет связи с сервером: {exc}"

    try:
        obj = json.loads(data.decode("utf-8", errors="replace"))
    except Exception:
        obj = {}

    if status == 200 and obj.get("ok"):
        svc = obj.get("service", "PHP Relay")
        ver = obj.get("version", "")
        return True, f"OK — {svc} {ver}".strip()

    err = obj.get("error") or f"HTTP {status}"
    return False, str(err)


class PhpRelayTransport:
    """Дуплексный бинарный фрейм-транспорт поверх HTTP/1.1 Keep-Alive (push/pull)."""

    def __init__(
        self,
        relay_url: str,
        token: str,
        session_id: str,
        is_server: bool,
        *,
        pull_wait: float = 2.0,
        timeout: float = 10.0,
    ) -> None:
        self._scheme, self._host, self._port, self._path = _parse_relay_url(relay_url)
        self._token = token or ""
        self.session_id = session_id
        self.is_server = is_server
        self._pull_wait = pull_wait
        self._timeout = timeout

        self._push_dir = "s2c" if is_server else "c2s"
        self._pull_dir = "c2s" if is_server else "s2c"

        self._push_lock = threading.Lock()
        self._pull_lock = threading.Lock()
        self._push_conn: Optional[http.client.HTTPConnection] = None
        self._pull_conn: Optional[http.client.HTTPConnection] = None

        self._recv_buf = bytearray()
        self._closed = False

    def _base_headers(self, content_type: Optional[str] = None, content_len: Optional[int] = None) -> dict:
        h = {
            "X-Relay-Token": self._token,
            "Connection": "keep-alive",
        }
        if content_type:
            h["Content-Type"] = content_type
        if content_len is not None:
            h["Content-Length"] = str(content_len)
        return h

    def _http_keepalive(
        self,
        is_push: bool,
        method: str,
        target: str,
        headers: dict,
        body: Optional[bytes] = None,
    ) -> Tuple[int, bytes]:
        for attempt in range(2):
            conn = self._push_conn if is_push else self._pull_conn
            if conn is None:
                conn = _make_conn(self._scheme, self._host, self._port, timeout=self._timeout)
                if is_push:
                    self._push_conn = conn
                else:
                    self._pull_conn = conn
            try:
                conn.request(method, target, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, data
            except (
                http.client.RemoteDisconnected,
                http.client.CannotSendRequest,
                http.client.ResponseNotReady,
                ConnectionResetError,
                BrokenPipeError,
                OSError,
            ) as exc:
                try:
                    conn.close()
                except Exception:
                    pass
                if is_push:
                    self._push_conn = None
                else:
                    self._pull_conn = None
                if attempt == 0 and not self._closed:
                    continue
                raise ConnectionClosedError(f"Relay-соединение прервано: {exc}") from exc
        raise ConnectionClosedError("Relay-соединение недоступно.")

    def send_raw_frame(self, data: bytes) -> None:
        if len(data) > MAX_FRAME_SIZE:
            raise ProtocolError(f"Размер фрейма превышает лимит: {len(data)}")
        framed = struct.pack("!I", len(data)) + data
        target = _build_target(self._path, action="push", sid=self.session_id, dir=self._push_dir)
        headers = self._base_headers("application/octet-stream", len(framed))

        with self._push_lock:
            if self._closed:
                raise ConnectionClosedError("Relay-канал закрыт.")
            status, _ = self._http_keepalive(True, "POST", target, headers, body=framed)
            if status == 410:
                self._closed = True
                raise ConnectionClosedError("Сессия Relay закрыта удалённой стороной.")
            if status not in (200, 204):
                raise ConnectionClosedError(f"Relay push вернул HTTP {status}.")

    def _pull_more(self) -> None:
        target = _build_target(
            self._path,
            action="pull",
            sid=self.session_id,
            dir=self._pull_dir,
            wait=f"{self._pull_wait:.1f}",
        )
        headers = self._base_headers()
        while not self._closed:
            status, data = self._http_keepalive(False, "GET", target, headers)
            if status == 200 and data:
                self._recv_buf.extend(data)
                return
            if status == 204:
                continue
            if status == 410:
                self._closed = True
                raise ConnectionClosedError("Сессия Relay закрыта удалённой стороной.")
            raise ConnectionClosedError(f"Relay pull вернул HTTP {status}.")
        raise ConnectionClosedError("Relay-канал закрыт.")

    def recv_raw_frame(self) -> bytes:
        with self._pull_lock:
            while len(self._recv_buf) < 4:
                if self._closed:
                    raise ConnectionClosedError("Relay-канал закрыт.")
                self._pull_more()
            (length,) = struct.unpack("!I", self._recv_buf[:4])
            if length > MAX_FRAME_SIZE:
                raise ProtocolError(f"Некорректная длина фрейма из Relay: {length}")
            needed = 4 + length
            while len(self._recv_buf) < needed:
                if self._closed:
                    raise ConnectionClosedError("Relay-канал закрыт.")
                self._pull_more()
            payload = bytes(self._recv_buf[4:needed])
            del self._recv_buf[:needed]
            return payload

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            target = _build_target(self._path, action="close", sid=self.session_id)
            headers = {"X-Relay-Token": self._token, "Connection": "close"}
            _request_once(self._scheme, self._host, self._port, target, "POST", headers, timeout=2.0)
        except Exception:
            pass
        for conn in (self._push_conn, self._pull_conn):
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        self._push_conn = None
        self._pull_conn = None


def relay_connect_session(
    relay_url: str,
    token: str,
    room_id: str,
    timeout: float = 6.0,
    caller_id: str = "",
) -> PhpRelayTransport:
    """Создаёт клиентскую сессию на PHP Relay и возвращает транспорт."""
    scheme, host, port, path = _parse_relay_url(relay_url)
    params = {"action": "client_connect", "room": room_id}
    if caller_id:
        params["caller"] = caller_id
    target = _build_target(path, **params)
    headers = {"X-Relay-Token": token or "", "Connection": "close"}
    try:
        status, data = _request_once(scheme, host, port, target, "POST", headers, timeout=timeout)
    except Exception as exc:
        raise RelayError(f"Не удалось связаться с Relay-сервером: {exc}") from exc

    try:
        obj = json.loads(data.decode("utf-8", errors="replace"))
    except Exception:
        obj = {}

    if status != 200 or not obj.get("ok") or not obj.get("sid"):
        err = obj.get("error") or f"HTTP {status}"
        raise RelayError(str(err))

    return PhpRelayTransport(relay_url, token, str(obj["sid"]), is_server=False)


class RelayHostAgent:
    """Фоновый агент хоста: держит комнату онлайн на PHP Relay и принимает входящие сессии."""

    def __init__(
        self,
        *,
        on_incoming_session: Callable[[PhpRelayTransport, str], None],
        on_status_changed: Optional[Callable[[RelayStatus], None]] = None,
        on_blocked: Optional[Callable[[], None]] = None,
        poll_wait: float = 20.0,
    ) -> None:
        self._on_incoming = on_incoming_session
        self._on_status = on_status_changed
        self._on_blocked = on_blocked
        self._poll_wait = float(poll_wait)

        self._lock = threading.Lock()
        self._status = RelayStatus()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._relay_url = ""
        self._token = ""
        self._room_id = ""
        self._hostname = socket.gethostname()
        self._local_ip = ""
        self._app_version = __version__

    @property
    def status(self) -> RelayStatus:
        with self._lock:
            return replace(self._status)

    @property
    def is_online(self) -> bool:
        with self._lock:
            return self._status.state == "online"

    @property
    def is_active(self) -> bool:
        with self._lock:
            return self._status.state in ("connecting", "online")

    def _set_status(self, st: RelayStatus) -> None:
        with self._lock:
            self._status = st
            snap = replace(st)
        if self._on_status:
            try:
                self._on_status(snap)
            except Exception:
                pass

    def start(
        self,
        relay_url: str,
        token: str,
        room_id: str,
        *,
        hostname: Optional[str] = None,
        local_ip: str = "",
        app_version: str = __version__,
    ) -> None:
        self.stop()
        relay_url = (relay_url or "").strip()
        room_id = (room_id or "").strip()
        if not relay_url:
            self._set_status(RelayStatus(state="error", room_id=room_id, message="Укажите URL relay.php в настройках"))
            return
        if not room_id:
            self._set_status(RelayStatus(state="error", relay_url=relay_url, message="Укажите 9-значный ID в настройках"))
            return

        try:
            _parse_relay_url(relay_url)
        except RelayError as exc:
            self._set_status(RelayStatus(state="error", room_id=room_id, relay_url=relay_url, message=str(exc)))
            return

        with self._lock:
            self._relay_url = relay_url
            self._token = token or ""
            self._room_id = room_id
            self._hostname = (hostname or socket.gethostname())[:128]
            self._local_ip = (local_ip or "")[:64]
            self._app_version = (app_version or __version__)[:32]
            self._stop_event.clear()

        self._set_status(
            RelayStatus(state="connecting", room_id=room_id, relay_url=relay_url, message="Подключение к серверу...")
        )
        self._thread = threading.Thread(target=self._poll_loop, name="LanDesk-RelayHost", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            t = self._thread
            self._thread = None
            url = self._relay_url
            token = self._token
            room = self._room_id
        if t is not None and t is not threading.current_thread():
            t.join(timeout=2.0)

        if url and room:
            try:
                scheme, host, port, path = _parse_relay_url(url)
                target = _build_target(path, action="host_offline", room=room)
                headers = {"X-Relay-Token": token, "Connection": "close"}
                _request_once(scheme, host, port, target, "POST", headers, timeout=1.5)
            except Exception:
                pass
        self._set_status(RelayStatus(state="offline", room_id=room, relay_url=url, message="Отключён"))

    def _poll_loop(self) -> None:
        scheme, host, port, path = _parse_relay_url(self._relay_url)
        conn: Optional[http.client.HTTPConnection] = None
        first_ok = False
        backoff = 1.0

        try:
            while not self._stop_event.is_set():
                target = _build_target(
                    path,
                    action="host_poll",
                    room=self._room_id,
                    wait=f"{self._poll_wait:.1f}",
                    hostname=self._hostname,
                    local_ip=self._local_ip,
                    ver=self._app_version,
                )
                headers = {"X-Relay-Token": self._token, "Connection": "keep-alive"}
                try:
                    if conn is None:
                        conn = _make_conn(scheme, host, port, timeout=max(8.0, self._poll_wait + 5.0))
                    conn.request("GET", target, headers=headers)
                    resp = conn.getresponse()
                    raw = resp.read()
                    status = resp.status
                except Exception as exc:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
                    if self._stop_event.is_set():
                        break
                    first_ok = False
                    self._set_status(
                        RelayStatus(
                            state="error",
                            room_id=self._room_id,
                            relay_url=self._relay_url,
                            message=f"Нет связи с Relay ({exc})",
                        )
                    )
                    self._stop_event.wait(timeout=backoff)
                    backoff = min(10.0, backoff * 1.5)
                    continue

                if status != 200:
                    try:
                        err = json.loads(raw.decode("utf-8", errors="replace")).get("error") or f"HTTP {status}"
                    except Exception:
                        err = f"HTTP {status}"
                    first_ok = False
                    self._set_status(
                        RelayStatus(
                            state="error",
                            room_id=self._room_id,
                            relay_url=self._relay_url,
                            message=f"Ошибка Relay: {err}",
                        )
                    )
                    if status == 403:
                        if self._on_blocked:
                            try:
                                self._on_blocked()
                            except Exception:
                                pass
                        # Периодически перепроверяем: если админ разблокирует ПК — вернёмся в онлайн
                        self._stop_event.wait(timeout=20.0)
                        continue
                    if status == 400:
                        break
                    self._stop_event.wait(timeout=backoff)
                    backoff = min(10.0, backoff * 1.5)
                    continue

                backoff = 1.0
                if not first_ok:
                    first_ok = True
                    self._set_status(
                        RelayStatus(
                            state="online",
                            room_id=self._room_id,
                            relay_url=self._relay_url,
                            message=f"Онлайн • ID {format_device_id(self._room_id)}",
                        )
                    )

                try:
                    data = json.loads(raw.decode("utf-8", errors="replace"))
                    sessions = data.get("sessions") or []
                except Exception:
                    sessions = []

                for item in sessions:
                    if not isinstance(item, dict):
                        continue
                    sid = str(item.get("sid") or "").strip()
                    if not sid:
                        continue
                    client_ip = str(item.get("client_ip") or "relay")
                    transport = PhpRelayTransport(
                        self._relay_url,
                        self._token,
                        sid,
                        is_server=True,
                        pull_wait=2.0,
                    )
                    threading.Thread(
                        target=self._on_incoming,
                        args=(transport, f"relay:{client_ip}"),
                        name=f"LanDesk-RelaySess-{sid[:6]}",
                        daemon=True,
                    ).start()
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
