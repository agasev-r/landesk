"""Клиент удалённого рабочего стола LanDesk."""

from __future__ import annotations

import io
import json
import os
import re
import socket
import struct
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Deque, Dict, List, Optional, Tuple

from PIL import Image

from .capture import unpack_frame_full, unpack_frame_tiles
from .network import ConnectionClosedError, EncryptedChannel, MsgType, ProtocolError
from .relay import RelayError, relay_connect_session

_FILE_CHUNK_SIZE = 64 * 1024


def _safe_rel_path(rel: str) -> Path:
    parts = re.split(r"[\\/]+", str(rel or ""))
    clean: List[str] = []
    for part in parts:
        if not part or part in (".", ".."):
            continue
        if len(part) == 2 and part[1] == ":" and part[0].isalpha():
            continue
        safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", part).strip(" .")
        clean.append(safe or "file.bin")
    return Path(*clean) if clean else Path("file.bin")


def _unique_local_path(target: Path) -> Path:
    if not target.exists():
        return target
    stem = target.stem
    suffix = target.suffix
    idx = 1
    while True:
        cand = target.parent / f"{stem} ({idx}){suffix}"
        if not cand.exists():
            return cand
        idx += 1


def _join_remote_path(base_dir: str, name: str) -> str:
    b = (base_dir or "").rstrip("\\/")
    sep = "\\" if "\\" in b or (len(b) >= 2 and b[1] == ":") else "/"
    if not b:
        return name
    return f"{b}{sep}{name}"


@dataclass
class _DownloadState:
    dest_dir: Path
    overwrite: bool
    done_ev: threading.Event = field(default_factory=threading.Event)
    progress_cb: Optional[Callable[[int, int, str], None]] = None
    fh: Optional[object] = None
    current_path: Optional[Path] = None
    current_name: str = ""
    done_bytes: int = 0
    total_bytes: int = 0
    ok: bool = False
    error: str = ""
    top_names: List[str] = field(default_factory=list)


class AuthError(Exception):
    """Ошибка аутентификации или отклонение подключения сервером."""


class RemoteClient:
    """Управляет шифрованным подключением к удалённому хосту LanDesk."""

    def __init__(
        self,
        host: str,
        port: int,
        password: str,
        client_name: Optional[str] = None,
        *,
        relay_url: str = "",
        relay_token: str = "",
        relay_room: str = "",
        caller_id: str = "",
    ) -> None:
        self.host = host.strip()
        self.port = int(port)
        self.password = password
        self.client_name = client_name or socket.gethostname()
        self.relay_url = (relay_url or "").strip()
        self.relay_token = relay_token or ""
        self.relay_room = (relay_room or "").strip()
        self.caller_id = (caller_id or "").strip()

        self._channel: Optional[EncryptedChannel] = None
        self._recv_thread: Optional[threading.Thread] = None
        self._ping_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._connected = False

        self._frame_lock = threading.Lock()
        self._framebuffer: Optional[Image.Image] = None
        self._frame_version = 0
        self._frame_times: Deque[float] = deque(maxlen=60)

        self.host_name = ""
        self.monitors: List[dict] = []
        self.selected_session_id: Optional[int] = None
        self.latency_ms: float = 0.0
        self.disconnect_reason: str = ""

        # Колбэки (вызываются из фонового потока — UI должен маршалить через after)
        self.on_clipboard_received: Optional[Callable[[str], None]] = None
        self.on_file_ack: Optional[Callable[[dict], None]] = None
        self.on_disconnected: Optional[Callable[[str], None]] = None
        self.on_waiting_confirmation: Optional[Callable[[str, int], None]] = None
        self.on_select_session: Optional[Callable[[str, List[dict]], Optional[int]]] = None
        self.on_waiting_confirmation: Optional[Callable[[str, int], None]] = None
        self._connect_channel: Optional[EncryptedChannel] = None
        self._connect_aborted = False

        # RPC / файловые операции
        self._state_lock = threading.Lock()
        self._rpc_pending: Dict[str, Tuple[threading.Event, dict]] = {}
        self._upload_acks: Dict[str, Tuple[threading.Event, dict]] = {}
        self._dl_active: Dict[str, _DownloadState] = {}

    @property
    def is_connected(self) -> bool:
        return self._connected and not self._stop_event.is_set()

    @property
    def fps(self) -> float:
        with self._frame_lock:
            times = list(self._frame_times)
        if len(times) < 2:
            return 0.0
        span = times[-1] - times[0]
        if span <= 0.001:
            return 0.0
        return (len(times) - 1) / span

    def abort_connect(self) -> None:
        """Скасовує незавершене підключення або очікування підтвердження."""
        self._connect_aborted = True
        ch = self._connect_channel
        if ch is not None:
            try:
                ch.close()
            except Exception:
                pass

    def connect(self, timeout: float = 5.0) -> dict:
        sock: Optional[socket.socket] = None
        channel: Optional[EncryptedChannel] = None
        self._connect_aborted = False
        try:
            if self.relay_room:
                if not self.relay_url:
                    raise ConnectionError("URL PHP Relay-сервера не задан в настройках.")
                transport = relay_connect_session(
                    self.relay_url,
                    self.relay_token,
                    self.relay_room,
                    timeout=timeout,
                    caller_id=self.caller_id,
                )
                channel = EncryptedChannel(transport, is_server=False)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                sock.connect((self.host, self.port))
                channel = EncryptedChannel(sock, is_server=False)

            self._connect_channel = channel
            if self._connect_aborted:
                raise ConnectionError("Підключення скасовано.")

            channel.handshake()
            channel.send_json(
                MsgType.AUTH_REQ,
                {
                    "password": self.password,
                    "client_name": self.client_name,
                    "supports_session_select": self.on_select_session is not None,
                },
            )
            while True:
                msg_type, resp = channel.recv_json()
                if msg_type == MsgType.AUTH_RESP and isinstance(resp, dict) and resp.get("select_session") is True:
                    sessions = list(resp.get("sessions") or [])
                    hname = str(resp.get("host_name") or "")
                    if sock is not None:
                        sock.settimeout(120.0)
                    chosen = self.on_select_session(hname, sessions) if self.on_select_session is not None else None
                    if chosen is None or self._connect_aborted:
                        channel.close()
                        raise ConnectionError("Підключення скасовано.")
                    self.selected_session_id = int(chosen)
                    channel.send_json(MsgType.AUTH_REQ, {"session_id": int(chosen)})
                    continue
                if msg_type == MsgType.AUTH_RESP and isinstance(resp, dict) and resp.get("pending") is True:
                    wait_sec = max(10, min(120, int(resp.get("timeout") or 45)))
                    if sock is not None:
                        sock.settimeout(float(wait_sec) + 10.0)
                    if self.on_waiting_confirmation is not None:
                        try:
                            self.on_waiting_confirmation(str(resp.get("host_name") or ""), wait_sec)
                        except Exception:
                            pass
                    continue
                break
        except RelayError as exc:
            raise ConnectionError(str(exc)) from exc
        except OSError as exc:
            if channel is not None:
                channel.close()
            elif sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            target = f"relay:{self.relay_room}" if self.relay_room else f"{self.host}:{self.port}"
            raise ConnectionError(f"Не удалось подключиться к {target} ({exc})") from exc
        except (ConnectionClosedError, ProtocolError) as exc:
            if channel is not None:
                channel.close()
            elif sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise ConnectionError(f"Ошибка протокола: {exc}") from exc
        finally:
            self._connect_channel = None

        if msg_type != MsgType.AUTH_RESP or not isinstance(resp, dict):
            channel.close()
            raise AuthError("Некорректный ответ сервера при авторизации.")

        if not resp.get("ok"):
            reason = str(resp.get("reason") or "Подключение отклонено.")
            channel.close()
            raise AuthError(reason)

        if sock is not None:
            sock.settimeout(None)
        self._channel = channel
        self.host_name = str(resp.get("host_name") or (f"relay:{self.relay_room}" if self.relay_room else self.host))
        self.monitors = list(resp.get("monitors") or [])
        self._stop_event.clear()
        self._connected = True

        self._recv_thread = threading.Thread(target=self._recv_loop, name="LanDesk-ClientRecv", daemon=True)
        self._recv_thread.start()
        self._ping_thread = threading.Thread(target=self._ping_loop, name="LanDesk-ClientPing", daemon=True)
        self._ping_thread.start()
        return resp

    def _recv_loop(self) -> None:
        channel = self._channel
        if channel is None:
            return
        reason = ""
        try:
            while not self._stop_event.is_set():
                msg_type, payload = channel.recv()
                if msg_type == MsgType.FRAME_FULL:
                    self._apply_full_frame(payload)
                    try:
                        channel.send(MsgType.FRAME_ACK)
                    except (ConnectionClosedError, ProtocolError):
                        break
                elif msg_type == MsgType.FRAME_TILES:
                    self._apply_tiles_frame(payload)
                    try:
                        channel.send(MsgType.FRAME_ACK)
                    except (ConnectionClosedError, ProtocolError):
                        break
                elif msg_type == MsgType.PONG:
                    if len(payload) == 8:
                        (sent_ns,) = struct.unpack("!Q", payload)
                        rtt = (time.monotonic_ns() - sent_ns) / 1_000_000.0
                        if 0.0 <= rtt < 60_000.0:
                            self.latency_ms = rtt
                elif msg_type == MsgType.CLIPBOARD_SET:
                    text = payload.decode("utf-8", errors="replace")
                    if self.on_clipboard_received:
                        try:
                            self.on_clipboard_received(text)
                        except Exception:
                            pass
                elif msg_type == MsgType.FILE_END:
                    try:
                        info = json.loads(payload.decode("utf-8"))
                    except Exception:
                        info = {"ok": True}
                    req_id = str(info.get("req_id") or "")
                    if req_id:
                        with self._state_lock:
                            entry = self._upload_acks.pop(req_id, None)
                        if entry is not None:
                            ev, box = entry
                            box.update(info)
                            ev.set()
                            continue
                    if self.on_file_ack:
                        try:
                            self.on_file_ack(info)
                        except Exception:
                            pass
                elif msg_type == MsgType.FS_RESP:
                    try:
                        info = json.loads(payload.decode("utf-8"))
                    except Exception:
                        info = {"ok": False, "error": "Invalid FS_RESP"}
                    req_id = str(info.get("req_id") or "")
                    with self._state_lock:
                        entry = self._rpc_pending.pop(req_id, None)
                    if entry is not None:
                        ev, box = entry
                        box.update(info)
                        ev.set()
                elif msg_type == MsgType.FILE_DL_START:
                    self._handle_dl_start(payload)
                elif msg_type == MsgType.FILE_DL_CHUNK:
                    self._handle_dl_chunk(payload)
                elif msg_type == MsgType.FILE_DL_END:
                    self._handle_dl_end(payload)
                elif msg_type == MsgType.DISCONNECT:
                    try:
                        data = json.loads(payload.decode("utf-8"))
                        reason = str(data.get("reason") or "Соединение закрыто удалённым ПК.")
                    except Exception:
                        reason = "Соединение закрыто удалённым ПК."
                    break
        except (ConnectionClosedError, ProtocolError):
            if not self._stop_event.is_set():
                reason = "Связь с удалённым ПК потеряна."
        finally:
            was_stopped = self._stop_event.is_set()
            self._connected = False
            self._stop_event.set()
            self._fail_pending_ops("Соединение закрыто.")
            if not was_stopped:
                self.disconnect_reason = reason or "Отключено."
                if self.on_disconnected:
                    try:
                        self.on_disconnected(self.disconnect_reason)
                    except Exception:
                        pass

    def _ping_loop(self) -> None:
        while not self._stop_event.wait(timeout=2.0):
            channel = self._channel
            if channel is None:
                break
            try:
                payload = struct.pack("!Q", time.monotonic_ns())
                channel.send(MsgType.PING, payload)
            except (ConnectionClosedError, ProtocolError):
                break

    def _apply_full_frame(self, payload: bytes) -> None:
        _, _w, _h, jpeg_bytes = unpack_frame_full(payload)
        img = Image.open(io.BytesIO(jpeg_bytes))
        img.load()
        if img.mode != "RGB":
            img = img.convert("RGB")
        now = time.monotonic()
        with self._frame_lock:
            self._framebuffer = img
            self._frame_version += 1
            self._frame_times.append(now)

    def _apply_tiles_frame(self, payload: bytes) -> None:
        _, w, h, tiles = unpack_frame_tiles(payload)
        now = time.monotonic()
        with self._frame_lock:
            if self._framebuffer is None or self._framebuffer.size != (w, h):
                base = Image.new("RGB", (w, h))
            else:
                base = self._framebuffer.copy()
            for tx, ty, jbytes in tiles:
                tile_img = Image.open(io.BytesIO(jbytes))
                tile_img.load()
                if tile_img.mode != "RGB":
                    tile_img = tile_img.convert("RGB")
                base.paste(tile_img, (tx, ty))
            self._framebuffer = base
            self._frame_version += 1
            self._frame_times.append(now)

    def get_latest_frame(self, last_version: int = -1) -> Tuple[int, Optional[Image.Image]]:
        with self._frame_lock:
            if self._frame_version == last_version or self._framebuffer is None:
                return self._frame_version, None
            return self._frame_version, self._framebuffer.copy()

    # ------------------------------------------------------------------
    # Команды управления
    # ------------------------------------------------------------------

    def _send_json_safe(self, msg_type: MsgType, obj: dict) -> None:
        channel = self._channel
        if channel is None or not self.is_connected:
            return
        try:
            channel.send_json(msg_type, obj)
        except (ConnectionClosedError, ProtocolError):
            self._stop_event.set()

    def send_mouse(
        self,
        action: str,
        x: float,
        y: float,
        button: str = "left",
        delta: int = 0,
    ) -> None:
        payload: Dict[str, object] = {"action": action, "x": float(x), "y": float(y)}
        if action in ("down", "up"):
            payload["button"] = button
        elif action == "wheel":
            payload["delta"] = int(delta)
        self._send_json_safe(MsgType.MOUSE_EVENT, payload)

    def send_key(self, action: str, vk: int = 0, text: str = "") -> None:
        if action == "unicode":
            self._send_json_safe(MsgType.KEY_EVENT, {"action": "unicode", "text": text})
        else:
            self._send_json_safe(MsgType.KEY_EVENT, {"action": action, "vk": int(vk)})

    def send_combo(self, name: str) -> None:
        self._send_json_safe(MsgType.KEY_EVENT, {"action": "combo", "name": name})

    def set_stream_config(
        self,
        monitor: Optional[int] = None,
        quality: Optional[int] = None,
        scale: Optional[float] = None,
        fps: Optional[int] = None,
    ) -> None:
        cfg: Dict[str, object] = {}
        if monitor is not None:
            cfg["monitor"] = int(monitor)
        if quality is not None:
            cfg["quality"] = int(quality)
        if scale is not None:
            cfg["scale"] = float(scale)
        if fps is not None:
            cfg["fps"] = int(fps)
        if cfg:
            self._send_json_safe(MsgType.STREAM_CONFIG, cfg)

    def send_clipboard(self, text: str) -> None:
        channel = self._channel
        if channel is None or not self.is_connected:
            return
        try:
            channel.send(MsgType.CLIPBOARD_SET, (text or "").encode("utf-8"))
        except (ConnectionClosedError, ProtocolError):
            self._stop_event.set()

    def request_clipboard(self) -> None:
        channel = self._channel
        if channel is None or not self.is_connected:
            return
        try:
            channel.send(MsgType.CLIPBOARD_GET)
        except (ConnectionClosedError, ProtocolError):
            self._stop_event.set()

    def _fail_pending_ops(self, reason: str) -> None:
        with self._state_lock:
            rpc_list = list(self._rpc_pending.values())
            self._rpc_pending.clear()
            ack_list = list(self._upload_acks.values())
            self._upload_acks.clear()
            dl_list = list(self._dl_active.values())
            self._dl_active.clear()
        for ev, box in rpc_list:
            box.update({"ok": False, "error": reason})
            ev.set()
        for ev, box in ack_list:
            box.update({"ok": False, "error": reason})
            ev.set()
        for st in dl_list:
            if st.fh is not None:
                try:
                    st.fh.close()
                except Exception:
                    pass
                st.fh = None
            st.ok = False
            st.error = reason
            st.done_ev.set()

    def _handle_dl_start(self, payload: bytes) -> None:
        try:
            meta = json.loads(payload.decode("utf-8"))
            req_id = str(meta.get("req_id") or "")
            rel_path = str(meta.get("rel_path") or "")
            is_dir = bool(meta.get("is_dir", False))
            total_bytes = int(meta.get("total_bytes") or 0)
        except Exception:
            return
        with self._state_lock:
            st = self._dl_active.get(req_id)
        if st is None:
            return
        if total_bytes > 0:
            st.total_bytes = total_bytes
        if st.fh is not None:
            try:
                st.fh.close()
            except Exception:
                pass
            st.fh = None
        rel_p = _safe_rel_path(rel_path)
        target = st.dest_dir / rel_p
        st.current_name = rel_p.name
        if is_dir:
            try:
                target.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                st.error = str(exc)
            return
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if not st.overwrite and target.exists():
                target = _unique_local_path(target)
            st.current_path = target
            st.fh = open(target, "wb")
        except OSError as exc:
            st.error = str(exc)

    def _handle_dl_chunk(self, payload: bytes) -> None:
        if len(payload) < 2:
            return
        (rid_len,) = struct.unpack("!H", payload[:2])
        if len(payload) < 2 + rid_len:
            return
        req_id = payload[2 : 2 + rid_len].decode("utf-8", errors="replace")
        data = payload[2 + rid_len :]
        with self._state_lock:
            st = self._dl_active.get(req_id)
        if st is None or st.fh is None:
            return
        try:
            st.fh.write(data)
            st.done_bytes += len(data)
            if st.progress_cb:
                st.progress_cb(st.done_bytes, max(st.total_bytes, st.done_bytes), st.current_name)
        except OSError as exc:
            st.error = str(exc)
            try:
                st.fh.close()
            except Exception:
                pass
            st.fh = None

    def _handle_dl_end(self, payload: bytes) -> None:
        try:
            info = json.loads(payload.decode("utf-8"))
        except Exception:
            info = {"done_batch": True, "ok": False, "error": "Invalid FILE_DL_END"}
        req_id = str(info.get("req_id") or "")
        done_batch = bool(info.get("done_batch", False))
        with self._state_lock:
            st = self._dl_active.get(req_id)
        if st is None:
            return
        if st.fh is not None:
            try:
                st.fh.close()
            except Exception:
                pass
            st.fh = None
        if done_batch:
            st.ok = bool(info.get("ok", False))
            if not st.ok and not st.error:
                st.error = str(info.get("error") or "Download failed")
            if isinstance(info.get("top_names"), list):
                st.top_names = [str(x) for x in info["top_names"]]
            with self._state_lock:
                self._dl_active.pop(req_id, None)
            st.done_ev.set()

    def send_file(
        self,
        filepath: Path | str,
        progress_cb: Optional[Callable[[int, int], None]] = None,
    ) -> None:
        channel = self._channel
        if channel is None or not self.is_connected:
            raise ConnectionError("Нет активного соединения.")
        path = Path(filepath)
        total = path.stat().st_size
        channel.send_json(MsgType.FILE_START, {"name": path.name, "size": total})
        sent = 0
        with open(path, "rb") as f:
            while not self._stop_event.is_set():
                chunk = f.read(_FILE_CHUNK_SIZE)
                if not chunk:
                    break
                channel.send(MsgType.FILE_CHUNK, chunk)
                sent += len(chunk)
                if progress_cb:
                    progress_cb(sent, total)
        channel.send(MsgType.FILE_END)

    # ------------------------------------------------------------------
    # Удалённая файловая система и двусторонний обмен файлами/папками
    # ------------------------------------------------------------------

    def fs_request(self, op: str, timeout: float = 15.0, **params: object) -> dict:
        channel = self._channel
        if channel is None or not self.is_connected:
            raise ConnectionError("Немає активного з'єднання.")
        req_id = uuid.uuid4().hex
        ev = threading.Event()
        box: dict = {}
        with self._state_lock:
            self._rpc_pending[req_id] = (ev, box)
        try:
            channel.send_json(MsgType.FS_REQ, {"req_id": req_id, "op": op, **params})
        except (ConnectionClosedError, ProtocolError) as exc:
            with self._state_lock:
                self._rpc_pending.pop(req_id, None)
            self._stop_event.set()
            raise ConnectionError(str(exc)) from exc
        if not ev.wait(timeout=timeout):
            with self._state_lock:
                self._rpc_pending.pop(req_id, None)
            raise TimeoutError(f"Таймаут файлової операції ({op}).")
        return box

    def fs_drives(self) -> dict:
        resp = self.fs_request("drives")
        if not resp.get("ok"):
            raise RuntimeError(str(resp.get("error") or "Не вдалося отримати диски."))
        return resp

    def fs_list(self, path: str) -> dict:
        resp = self.fs_request("list", path=path)
        if not resp.get("ok"):
            raise RuntimeError(str(resp.get("error") or "Не вдалося відкрити папку."))
        return resp

    def fs_mkdir(self, path: str) -> dict:
        resp = self.fs_request("mkdir", path=path)
        if not resp.get("ok"):
            raise RuntimeError(str(resp.get("error") or "Не вдалося створити папку."))
        return resp

    def fs_delete(self, paths: List[str]) -> dict:
        resp = self.fs_request("delete", paths=list(paths))
        if not resp.get("ok"):
            raise RuntimeError(str(resp.get("error") or "Не вдалося видалити."))
        return resp

    def fs_rename(self, path: str, new_name: str) -> dict:
        resp = self.fs_request("rename", path=path, new_name=new_name)
        if not resp.get("ok"):
            raise RuntimeError(str(resp.get("error") or "Не вдалося перейменувати."))
        return resp

    def fs_clip_inspect(self, timeout: float = 15.0) -> dict:
        resp = self.fs_request("clip_inspect", timeout=timeout)
        if not resp.get("ok"):
            raise RuntimeError(str(resp.get("error") or "Не вдалося перевірити буфер."))
        return resp

    def fs_clip_set_files(self, paths: List[str]) -> bool:
        resp = self.fs_request("clip_set_files", paths=list(paths))
        return bool(resp.get("ok"))

    def upload_paths(
        self,
        local_paths: List[Path | str],
        remote_dest_dir: str,
        *,
        overwrite: bool = True,
        silent: bool = True,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[str]:
        channel = self._channel
        if channel is None or not self.is_connected:
            raise ConnectionError("Немає активного з'єднання.")

        items: List[Tuple[Path, str, int, bool]] = []
        top_remote: List[str] = []
        total_bytes = 0
        for raw in local_paths:
            p = Path(raw)
            if not p.exists():
                continue
            base_name = p.name
            top_remote.append(_join_remote_path(remote_dest_dir, base_name))
            if p.is_file():
                sz = int(p.stat().st_size)
                items.append((p, base_name, sz, False))
                total_bytes += sz
            elif p.is_dir():
                has_any = False
                for root, dirs, files in os.walk(p):
                    root_p = Path(root)
                    rel_dir = root_p.relative_to(p)
                    prefix = base_name if str(rel_dir) == "." else f"{base_name}/{rel_dir.as_posix()}"
                    if not dirs and not files:
                        items.append((root_p, prefix, 0, True))
                        has_any = True
                    for fname in files:
                        fp = root_p / fname
                        try:
                            sz = int(fp.stat().st_size)
                        except OSError:
                            continue
                        items.append((fp, f"{prefix}/{fname}", sz, False))
                        total_bytes += sz
                        has_any = True
                if not has_any:
                    items.append((p, base_name, 0, True))

        done_bytes = 0
        for fp, rel_path, size, is_dir in items:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("cancelled")
            if is_dir:
                remote_dir = _join_remote_path(remote_dest_dir, rel_path.replace("/", "\\") if "\\" in remote_dest_dir else rel_path)
                self.fs_mkdir(remote_dir)
                continue

            req_id = uuid.uuid4().hex
            ev = threading.Event()
            ack_box: dict = {}
            with self._state_lock:
                self._upload_acks[req_id] = (ev, ack_box)
            try:
                channel.send_json(
                    MsgType.FILE_START,
                    {
                        "name": fp.name,
                        "size": size,
                        "dest_dir": remote_dest_dir,
                        "rel_path": rel_path,
                        "overwrite": overwrite,
                        "silent": silent,
                        "req_id": req_id,
                    },
                )
                with open(fp, "rb") as f:
                    while not self._stop_event.is_set():
                        if cancel_event is not None and cancel_event.is_set():
                            raise RuntimeError("cancelled")
                        chunk = f.read(_FILE_CHUNK_SIZE)
                        if not chunk:
                            break
                        channel.send(MsgType.FILE_CHUNK, chunk)
                        done_bytes += len(chunk)
                        if progress_cb:
                            progress_cb(done_bytes, max(total_bytes, done_bytes), fp.name)
                channel.send(MsgType.FILE_END)
            except Exception:
                with self._state_lock:
                    self._upload_acks.pop(req_id, None)
                raise

            if not ev.wait(timeout=30.0):
                with self._state_lock:
                    self._upload_acks.pop(req_id, None)
                raise TimeoutError(f"Таймаут підтвердження файлу: {fp.name}")
            if not ack_box.get("ok"):
                raise RuntimeError(str(ack_box.get("error") or f"Помилка збереження {fp.name}"))

        if progress_cb and total_bytes == 0:
            progress_cb(1, 1, "")
        return top_remote

    def download_paths(
        self,
        remote_paths: List[str],
        local_dest_dir: Path | str,
        *,
        overwrite: bool = True,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        timeout: float = 300.0,
    ) -> List[Path]:
        channel = self._channel
        if channel is None or not self.is_connected:
            raise ConnectionError("Немає активного з'єднання.")
        dest_dir = Path(local_dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        req_id = uuid.uuid4().hex
        st = _DownloadState(dest_dir=dest_dir, overwrite=overwrite, progress_cb=progress_cb)
        rpc_ev = threading.Event()
        rpc_box: dict = {}
        with self._state_lock:
            self._dl_active[req_id] = st
            self._rpc_pending[req_id] = (rpc_ev, rpc_box)
        try:
            channel.send_json(MsgType.FS_REQ, {"req_id": req_id, "op": "download", "paths": list(remote_paths)})
        except Exception as exc:
            with self._state_lock:
                self._dl_active.pop(req_id, None)
                self._rpc_pending.pop(req_id, None)
            raise ConnectionError(str(exc)) from exc

        if not rpc_ev.wait(timeout=15.0) or not rpc_box.get("ok"):
            with self._state_lock:
                self._dl_active.pop(req_id, None)
                self._rpc_pending.pop(req_id, None)
            raise RuntimeError(str(rpc_box.get("error") or "Не вдалося почати завантаження."))

        deadline = time.monotonic() + timeout
        cancel_sent = False
        while not st.done_ev.wait(timeout=0.1):
            if cancel_event is not None and cancel_event.is_set() and not cancel_sent:
                cancel_sent = True
                try:
                    self.fs_request("download_cancel", target_req_id=req_id, timeout=5.0)
                except Exception:
                    pass
            if time.monotonic() > deadline:
                with self._state_lock:
                    self._dl_active.pop(req_id, None)
                raise TimeoutError("Таймаут завантаження файлів.")

        if not st.ok:
            raise RuntimeError(st.error or "Помилка завантаження.")
        if progress_cb and st.total_bytes == 0:
            progress_cb(1, 1, "")
        return [dest_dir / _safe_rel_path(name) for name in st.top_names]

    def disconnect(self) -> None:
        self._stop_event.set()
        self._connected = False
        channel = self._channel
        self._channel = None
        if channel is not None:
            try:
                channel.send_json(MsgType.DISCONNECT, {"reason": "Клиент отключился."})
            except Exception:
                pass
            channel.close()
        if self._recv_thread is not None and self._recv_thread is not threading.current_thread():
            self._recv_thread.join(timeout=1.5)
        if self._ping_thread is not None and self._ping_thread is not threading.current_thread():
            self._ping_thread.join(timeout=1.0)
