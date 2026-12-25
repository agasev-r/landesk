"""Нативная служба Windows (LanDeskService) для серверов / RDS с выбором пользовательской сессии.

Архитектура:
  - Session 0 (LocalSystem): ServiceSessionBroker принимает TCP/Relay-подключения,
    проверяет пароль, перечисляет WTS-сессии и (если их >= 2) даёт клиенту выбрать
    пользователя как в AnyDesk.
  - Session N (выбранный пользователь / экран входа): отдельный процесс --session-worker
    захватывает рабочий стол именно этой сессии и передаёт кадры обратно через защищённый
    одноразовый loopback IPC-сокет.

Не импортирует tkinter/customtkinter.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import struct
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import APP_NAME, DEFAULT_RELAY_URL, __version__
from .config import AppConfig, SecretBox, generate_dynamic_pin, get_service_data_dir
from .network import (
    MAX_FRAME_SIZE,
    ConnectionClosedError,
    EncryptedChannel,
    MsgType,
    ProtocolError,
)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionClosedError("IPC peer disconnected")
        buf.extend(chunk)
    return bytes(buf)
from .relay import RelayHostAgent
from .server import ClientSessionInfo, HostServer, _ClientSession
from .wts_sessions import (
    SERVICE_NAME,
    WindowsSessionInfo,
    enumerate_windows_sessions,
    spawn_session_worker,
)

SERVICE_DISPLAY_NAME = "LanDesk Remote Desktop Service"
SERVICE_DESCRIPTION = "LanDesk unattended remote desktop service with multi-user session selection."
_IPC_HDR = struct.Struct("!BI")
_STATUS_FILE_NAME = "service_status.json"


class LocalFramePipe:
    """Лёгкий двусторонний фрейм-транспорт поверх одноразового loopback TCP-сокета (Session 0 <-> Session N)."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._closed = False

    def send(self, msg_type: int, payload: bytes = b"") -> None:
        if self._closed:
            raise ConnectionClosedError("IPC pipe closed")
        hdr = _IPC_HDR.pack(int(msg_type) & 0xFF, len(payload))
        with self._send_lock:
            try:
                self._sock.sendall(hdr + payload)
            except OSError as exc:
                raise ConnectionClosedError(str(exc)) from exc

    def send_json(self, msg_type: int, obj: dict) -> None:
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send(msg_type, data)

    def recv(self) -> Tuple[int, bytes]:
        if self._closed:
            raise ConnectionClosedError("IPC pipe closed")
        with self._recv_lock:
            try:
                hdr = _recv_exact(self._sock, _IPC_HDR.size)
                msg_type, length = _IPC_HDR.unpack(hdr)
                if length > MAX_FRAME_SIZE:
                    raise ProtocolError(f"IPC frame too large: {length}")
                payload = _recv_exact(self._sock, length) if length > 0 else b""
                return msg_type, payload
            except OSError as exc:
                raise ConnectionClosedError(str(exc)) from exc

    def recv_json(self) -> Tuple[int, dict]:
        msg_type, payload = self.recv()
        try:
            obj = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError(f"Invalid IPC JSON: {exc}") from exc
        return msg_type, obj

    def close(self) -> None:
        self._closed = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


def read_service_status(data_dir: Optional[Path] = None) -> Optional[dict]:
    """Читает несекретный статус запущенной службы LanDeskService."""
    target_dir = Path(data_dir) if data_dir is not None else get_service_data_dir()
    path = target_dir / _STATUS_FILE_NAME
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _default_worker_spawner(
    session_id: int,
    ipc_port: int,
    ipc_token: str,
    client_name: str,
    ip_label: str,
    data_dir: Path,
) -> Optional[int]:
    if getattr(sys, "frozen", False):
        exe_path = Path(sys.executable).resolve()
        args = [
            "--session-worker",
            "--ipc-port", str(ipc_port),
            "--ipc-token", ipc_token,
            "--session-id", str(session_id),
            "--client-name", client_name,
            "--ip-label", ip_label,
            "--data-dir", str(data_dir),
        ]
    else:
        exe_path = Path(sys.executable).resolve()
        script = Path(__file__).resolve().parent.parent / "main.py"
        args = [
            str(script),
            "--session-worker",
            "--ipc-port", str(ipc_port),
            "--ipc-token", ipc_token,
            "--session-id", str(session_id),
            "--client-name", client_name,
            "--ip-label", ip_label,
            "--data-dir", str(data_dir),
        ]
    return spawn_session_worker(session_id, exe_path, args)


class ServiceSessionBroker:
    """Брокер сессий Session 0: принимает клиентов и соединяет их с worker выбранного пользователя."""

    def __init__(
        self,
        *,
        data_dir: Optional[Path] = None,
        port_override: Optional[int] = None,
        start_relay: bool = True,
        sessions_provider: Optional[Callable[[], List[WindowsSessionInfo]]] = None,
        worker_spawner: Optional[Callable[[int, int, str, str, str], Optional[int]]] = None,
        use_hardware_id: Optional[bool] = None,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else get_service_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.secret_box = SecretBox(self.data_dir / "secret.key", machine_scope=True)
        use_hw = (data_dir is None) if use_hardware_id is None else bool(use_hardware_id)
        self.config = AppConfig.load(
            self.data_dir / "config.json",
            use_registry_id=False,
            use_hardware_id=use_hw,
        )
        if port_override is not None:
            self.config.port = int(port_override)
        self.start_relay = bool(start_relay)
        self._sessions_provider = sessions_provider or enumerate_windows_sessions
        self._worker_spawner = worker_spawner or (
            lambda sid, p, tok, cname, ip: _default_worker_spawner(sid, p, tok, cname, ip, self.data_dir)
        )

        self._lock = threading.Lock()
        self._dynamic_pin = generate_dynamic_pin()
        self._failed_attempts: Dict[str, List[float]] = {}
        self._lockouts: Dict[str, float] = {}
        self._stop_event = threading.Event()
        self._listen_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self.port: int = self.config.port
        self.relay_online: bool = False
        self.relay_agent = RelayHostAgent(
            on_incoming_session=self.handle_external_transport,
            on_status_changed=self._on_relay_status,
        )

    def _on_relay_status(self, st) -> None:
        self.relay_online = (getattr(st, "state", "") == "online")
        self._write_status()

    def get_dynamic_pin(self) -> str:
        with self._lock:
            return self._dynamic_pin

    def regenerate_dynamic_pin(self) -> str:
        with self._lock:
            self._dynamic_pin = generate_dynamic_pin()
            pin = self._dynamic_pin
        self._write_status()
        return pin

    def get_accepted_passwords(self) -> List[str]:
        accepted: List[str] = []
        custom = self.config.get_custom_password(self.secret_box)
        if self.config.allow_both_passwords:
            accepted.append(self.get_dynamic_pin())
            if custom:
                accepted.append(custom)
        elif self.config.password_mode == "custom":
            if custom:
                accepted.append(custom)
        else:
            accepted.append(self.get_dynamic_pin())
        return accepted

    def _is_locked_out(self, ip: str) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            until = self._lockouts.get(ip, 0.0)
            if until > now:
                return True, int(until - now) + 1
            if until:
                self._lockouts.pop(ip, None)
        return False, 0

    def _record_failed_attempt(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._failed_attempts.get(ip, []) if now - t < 60.0]
            hits.append(now)
            self._failed_attempts[ip] = hits
            if len(hits) >= 5:
                self._lockouts[ip] = now + 60.0
                self._failed_attempts.pop(ip, None)
                return True
        return False

    def _clear_failed_attempts(self, ip: str) -> None:
        with self._lock:
            self._failed_attempts.pop(ip, None)
            self._lockouts.pop(ip, None)

    def _write_status(self) -> None:
        path = self.data_dir / _STATUS_FILE_NAME
        payload = {
            "service_active": not self._stop_event.is_set(),
            "device_id": self.config.relay_room_id,
            "port": self.port,
            "pin": self.get_dynamic_pin() if (self.config.password_mode == "dynamic" or self.config.allow_both_passwords) else "",
            "online": self.relay_online,
            "version": __version__,
            "pid": os.getpid(),
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            tmp = path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(path)
        except OSError:
            pass

    def start(self) -> int:
        self._stop_event.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.config.port))
        sock.listen(16)
        sock.settimeout(0.5)
        self._listen_sock = sock
        self.port = int(sock.getsockname()[1])

        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="LanDeskService-Accept",
            daemon=True,
        )
        self._accept_thread.start()

        if self.start_relay:
            url = (self.config.relay_url or DEFAULT_RELAY_URL).strip()
            tok = self.config.get_relay_token(self.secret_box)
            room = self.config.relay_room_id.strip()
            if url and tok and room:
                threading.Thread(
                    target=lambda: self.relay_agent.start(
                        url, tok, room, hostname=socket.gethostname(), local_ip="", app_version=__version__
                    ),
                    daemon=True,
                ).start()

        self._write_status()
        return self.port

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self.relay_agent.stop()
        except Exception:
            pass
        if self._listen_sock is not None:
            try:
                self._listen_sock.close()
            except OSError:
                pass
            self._listen_sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        try:
            (self.data_dir / _STATUS_FILE_NAME).unlink(missing_ok=True)
        except OSError:
            pass

    def _accept_loop(self) -> None:
        sock = self._listen_sock
        if sock is None:
            return
        while not self._stop_event.is_set():
            try:
                client_sock, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_tcp,
                args=(client_sock, addr[0]),
                name=f"LanDeskService-Client-{addr[0]}",
                daemon=True,
            ).start()

    def handle_external_transport(self, transport: object, ip_label: str) -> None:
        channel = EncryptedChannel(transport, is_server=True)
        self._handle_channel(channel, ip_label, raw_sock=None)

    def _handle_tcp(self, client_sock: socket.socket, ip: str) -> None:
        client_sock.settimeout(10.0)
        channel = EncryptedChannel(client_sock, is_server=True)
        self._handle_channel(channel, ip, raw_sock=client_sock)

    def _handle_channel(
        self,
        channel: EncryptedChannel,
        ip: str,
        raw_sock: Optional[socket.socket] = None,
    ) -> None:
        try:
            channel.handshake()
            msg_type, req = channel.recv_json()
        except (ConnectionClosedError, ProtocolError, OSError):
            channel.close()
            return

        if msg_type != MsgType.AUTH_REQ or not isinstance(req, dict):
            channel.close()
            return

        locked, wait_sec = self._is_locked_out(ip)
        if locked:
            try:
                channel.send_json(
                    MsgType.AUTH_RESP,
                    {"ok": False, "reason": f"Слишком много неверных попыток. Повторите через {wait_sec} сек."},
                )
            except Exception:
                pass
            channel.close()
            return

        provided_pw = str(req.get("password") or "")
        client_name = str(req.get("client_name") or ip)[:64]
        supports_select = bool(req.get("supports_session_select"))
        force_select = bool(req.get("select_session"))
        accepted = self.get_accepted_passwords()
        if not accepted:
            try:
                channel.send_json(MsgType.AUTH_RESP, {"ok": False, "reason": "На хосте не задан свой пароль."})
            except Exception:
                pass
            channel.close()
            return

        provided_bytes = provided_pw.encode("utf-8")
        if not any(hmac.compare_digest(provided_bytes, p.encode("utf-8")) for p in accepted):
            locked_now = self._record_failed_attempt(ip)
            reason = (
                f"Неверный пароль. Доступ заблокирован на {60} сек."
                if locked_now
                else "Неверный пароль."
            )
            try:
                channel.send_json(MsgType.AUTH_RESP, {"ok": False, "reason": reason})
            except Exception:
                pass
            channel.close()
            return

        self._clear_failed_attempts(ip)

        sessions = self._sessions_provider()
        if not sessions:
            try:
                channel.send_json(MsgType.AUTH_RESP, {"ok": False, "reason": "На сервері немає активних Windows-сесій."})
            except Exception:
                pass
            channel.close()
            return

        target_sid = sessions[0].session_id
        if supports_select and (len(sessions) >= 2 or force_select):
            valid_ids = {s.session_id for s in sessions}
            try:
                channel.send_json(
                    MsgType.AUTH_RESP,
                    {
                        "select_session": True,
                        "host_name": socket.gethostname(),
                        "sessions": [s.to_dict() for s in sessions],
                    },
                )
                if raw_sock is not None:
                    raw_sock.settimeout(120.0)
                sel_type, sel_req = channel.recv_json()
            except Exception:
                channel.close()
                return
            if sel_type != MsgType.AUTH_REQ or not isinstance(sel_req, dict):
                channel.close()
                return
            try:
                chosen = int(sel_req.get("session_id"))
            except (TypeError, ValueError):
                chosen = -1
            if chosen not in valid_ids:
                try:
                    channel.send_json(MsgType.AUTH_RESP, {"ok": False, "reason": "Обрану сесію не знайдено."})
                except Exception:
                    pass
                channel.close()
                return
            target_sid = chosen

        # Одноразовый защищённый loopback IPC-канал до worker в выбранной сессии
        ipc_token = secrets.token_hex(32)
        ipc_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ipc_srv.bind(("127.0.0.1", 0))
        ipc_srv.listen(1)
        ipc_srv.settimeout(15.0)
        ipc_port = int(ipc_srv.getsockname()[1])
        worker_sock: Optional[socket.socket] = None
        try:
            pid = self._worker_spawner(target_sid, ipc_port, ipc_token, client_name, ip)
            if not pid:
                channel.send_json(MsgType.AUTH_RESP, {"ok": False, "reason": "Не вдалося запустити сесію користувача."})
                channel.close()
                return
            conn, _ = ipc_srv.accept()
            conn.settimeout(10.0)
            tok_line = _recv_exact(conn, len(ipc_token)).decode("ascii", errors="ignore")
            if not hmac.compare_digest(tok_line, ipc_token):
                conn.close()
                channel.close()
                return
            conn.settimeout(None)
            worker_sock = conn
        except Exception:
            if worker_sock is not None:
                try:
                    worker_sock.close()
                except OSError:
                    pass
            try:
                channel.send_json(MsgType.AUTH_RESP, {"ok": False, "reason": "Таймаут запуску сесії користувача."})
            except Exception:
                pass
            channel.close()
            return
        finally:
            try:
                ipc_srv.close()
            except OSError:
                pass

        if raw_sock is not None:
            raw_sock.settimeout(None)
        pipe = LocalFramePipe(worker_sock)

        try:
            self._bridge_streams(channel, pipe)
        finally:
            pipe.close()
            channel.close()
            if self.config.rotate_on_disconnect and (
                self.config.password_mode == "dynamic" or self.config.allow_both_passwords
            ):
                self.regenerate_dynamic_pin()

    @staticmethod
    def _bridge_streams(channel: EncryptedChannel, pipe: LocalFramePipe) -> None:
        done = threading.Event()

        def _c2w() -> None:
            try:
                while not done.is_set():
                    mtype, payload = channel.recv()
                    pipe.send(mtype, payload)
            except Exception:
                pass
            finally:
                done.set()
                pipe.close()
                channel.close()

        def _w2c() -> None:
            try:
                while not done.is_set():
                    mtype, payload = pipe.recv()
                    channel.send(mtype, payload)
            except Exception:
                pass
            finally:
                done.set()
                channel.close()
                pipe.close()

        t1 = threading.Thread(target=_c2w, daemon=True)
        t2 = threading.Thread(target=_w2c, daemon=True)
        t1.start()
        t2.start()
        done.wait()
        t1.join(timeout=1.5)
        t2.join(timeout=1.5)


def run_session_worker(
    *,
    ipc_port: int,
    ipc_token: str,
    session_id: int,
    data_dir: Optional[Path] = None,
    client_name: str = "",
    ip_label: str = "service",
    capture_factory=None,
    monitors_provider=None,
) -> int:
    """Запускает захват экрана/управление внутри выбранной Windows-сессии через IPC к службе."""
    d_dir = Path(data_dir) if data_dir is not None else get_service_data_dir()
    cfg = AppConfig.load(d_dir / "config.json", use_registry_id=False, use_hardware_id=(data_dir is None))
    box = SecretBox(d_dir / "secret.key", machine_scope=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10.0)
    sock.connect(("127.0.0.1", int(ipc_port)))
    sock.sendall(ipc_token.encode("ascii"))
    sock.settimeout(None)
    pipe = LocalFramePipe(sock)

    srv_kwargs = {}
    if capture_factory is not None:
        srv_kwargs["capture_factory"] = capture_factory
    if monitors_provider is not None:
        srv_kwargs["monitors_provider"] = monitors_provider
    host_server = HostServer(cfg, box, **srv_kwargs)

    try:
        monitors = host_server._get_monitors()
        pipe.send_json(
            MsgType.AUTH_RESP,
            {
                "ok": True,
                "host_name": socket.gethostname(),
                "session_id": int(session_id),
                "monitors": [m.to_dict() for m in monitors],
            },
        )
        info = ClientSessionInfo(
            session_id=uuid.uuid4().hex,
            ip=ip_label or "service",
            client_name=client_name or ip_label or "client",
            connected_at=datetime.now().strftime("%H:%M:%S"),
        )
        session = _ClientSession(host_server, pipe, info)  # type: ignore[arg-type]
        session.run()
    finally:
        pipe.close()
    return 0


def run_windows_service() -> int:
    """Регистрирует процесс в Windows Service Control Manager (без pywin32)."""
    if sys.platform != "win32":
        broker = ServiceSessionBroker()
        broker.start()
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            broker.stop()
        return 0

    import ctypes
    from ctypes import wintypes

    SERVICE_WIN32_OWN_PROCESS = 0x00000010
    SERVICE_STOP_PENDING = 0x00000003
    SERVICE_START_PENDING = 0x00000002
    SERVICE_RUNNING = 0x00000004
    SERVICE_STOPPED = 0x00000001
    SERVICE_ACCEPT_STOP = 0x00000001
    SERVICE_ACCEPT_SHUTDOWN = 0x00000004
    SERVICE_CONTROL_STOP = 0x00000001
    SERVICE_CONTROL_SHUTDOWN = 0x00000005

    class SERVICE_STATUS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
        ]

    SERVICE_MAIN_PROC = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))
    HANDLER_EX_PROC = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p)

    class SERVICE_TABLE_ENTRYW(ctypes.Structure):
        _fields_ = [
            ("lpServiceName", wintypes.LPWSTR),
            ("lpServiceProc", SERVICE_MAIN_PROC),
        ]

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
    adv.StartServiceCtrlDispatcherW.restype = wintypes.BOOL
    adv.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, HANDLER_EX_PROC, ctypes.c_void_p]
    adv.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
    adv.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
    adv.SetServiceStatus.restype = wintypes.BOOL

    stop_event = threading.Event()
    status_handle_ref = [wintypes.HANDLE()]
    broker_ref: List[Optional[ServiceSessionBroker]] = [None]

    def _set_status(state: int, accepted: int = 0, exit_code: int = 0) -> None:
        st = SERVICE_STATUS()
        st.dwServiceType = SERVICE_WIN32_OWN_PROCESS
        st.dwCurrentState = state
        st.dwControlsAccepted = accepted
        st.dwWin32ExitCode = exit_code
        st.dwWaitHint = 5000
        if status_handle_ref[0]:
            adv.SetServiceStatus(status_handle_ref[0], ctypes.byref(st))

    @HANDLER_EX_PROC
    def _ctrl_handler(control, _event_type, _event_data, _ctx):
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            _set_status(SERVICE_STOP_PENDING)
            stop_event.set()
            return 0
        return 0

    @SERVICE_MAIN_PROC
    def _service_main(_argc, _argv):
        h = adv.RegisterServiceCtrlHandlerExW(SERVICE_NAME, _ctrl_handler, None)
        status_handle_ref[0] = h
        _set_status(SERVICE_START_PENDING)
        try:
            broker = ServiceSessionBroker()
            broker_ref[0] = broker
            broker.start()
            _set_status(SERVICE_RUNNING, accepted=SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
            while not stop_event.is_set():
                stop_event.wait(0.5)
        except Exception:
            _set_status(SERVICE_STOPPED, exit_code=1)
            return
        finally:
            if broker_ref[0] is not None:
                try:
                    broker_ref[0].stop()
                except Exception:
                    pass
        _set_status(SERVICE_STOPPED)

    table = (SERVICE_TABLE_ENTRYW * 2)()
    table[0].lpServiceName = SERVICE_NAME
    table[0].lpServiceProc = _service_main
    table[1].lpServiceName = None
    table[1].lpServiceProc = ctypes.cast(0, SERVICE_MAIN_PROC)

    if not adv.StartServiceCtrlDispatcherW(table):
        # Fallback if launched directly in foreground for debugging
        broker = ServiceSessionBroker()
        broker.start()
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            broker.stop()
    return 0
