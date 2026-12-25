"""Сервер удалённого рабочего стола LanDesk (приём входящих подключений)."""

from __future__ import annotations

import ctypes
import hmac
import json
import os
import re
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .capture import MonitorInfo, ScreenCapturer, TileDiffer, list_monitors
from .config import AppConfig, SecretBox, generate_dynamic_pin
from .input_ctrl import (
    InputController,
    get_clipboard_files,
    get_clipboard_text,
    set_clipboard_files,
    set_clipboard_text,
)
from .network import ConnectionClosedError, EncryptedChannel, MsgType, ProtocolError

QUALITY_PRESETS: Dict[str, Tuple[int, float, int]] = {
    "fast": (45, 0.75, 20),
    "balanced": (65, 1.0, 20),
    "high": (85, 1.0, 25),
}

_MAX_FAILED_ATTEMPTS = 5
_FAILED_WINDOW_SEC = 60.0
_LOCKOUT_DURATION_SEC = 30.0
_MAX_IN_FLIGHT = 2
_ACK_TIMEOUT_SEC = 1.0


@dataclass
class ClientSessionInfo:
    session_id: str
    ip: str
    client_name: str
    connected_at: str


def _sanitize_filename(name: str) -> str:
    base = Path(name or "file.bin").name
    base = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).strip(" .")
    return base or "file.bin"


def _unique_dest_path(directory: Path, filename: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    safe = _sanitize_filename(filename)
    candidate = directory / safe
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    idx = 1
    while True:
        cand = directory / f"{stem} ({idx}){suffix}"
        if not cand.exists():
            return cand
        idx += 1


def _safe_rel_path(rel: str) -> Path:
    """Нормализует относительный путь передачи файлов, исключая traversal (..)."""
    parts = re.split(r"[\\/]+", str(rel or ""))
    clean: List[str] = []
    for part in parts:
        if not part or part in (".", ".."):
            continue
        if len(part) == 2 and part[1] == ":" and part[0].isalpha():
            continue
        clean.append(_sanitize_filename(part))
    if not clean:
        return Path("file.bin")
    return Path(*clean)


def _list_drives() -> List[str]:
    if sys.platform != "win32":
        return ["/"]
    drives: List[str] = []
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.GetLogicalDrives.restype = ctypes.c_uint32
        mask = int(kernel32.GetLogicalDrives())
        for i in range(26):
            if mask & (1 << i):
                drives.append(f"{chr(65 + i)}:\\")
    except Exception:
        pass
    return drives or ["C:\\"]


def _get_shortcuts() -> Dict[str, str]:
    home = Path.home()
    temp_clip = Path(tempfile.gettempdir()) / "LanDesk_Clip"
    try:
        temp_clip.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return {
        "home": str(home),
        "desktop": str(home / "Desktop") if (home / "Desktop").exists() else str(home),
        "downloads": str(home / "Downloads") if (home / "Downloads").exists() else str(home),
        "documents": str(home / "Documents") if (home / "Documents").exists() else str(home),
        "temp_clip": str(temp_clip),
    }


def _expand_paths_manifest(paths: List[str]) -> Tuple[List[dict], List[str], int, int]:
    """Разворачивает список файлов и папок в плоский manifest для передачи."""
    items: List[dict] = []
    top_paths: List[str] = []
    total_bytes = 0
    file_count = 0

    for raw in paths or []:
        p = Path(str(raw))
        if not p.exists():
            continue
        top_paths.append(str(p))
        base_name = p.name or _sanitize_filename(str(p))
        if p.is_file():
            try:
                sz = int(p.stat().st_size)
            except OSError:
                sz = 0
            items.append({"rel_path": base_name, "abs_path": str(p), "size": sz, "is_dir": False})
            total_bytes += sz
            file_count += 1
        elif p.is_dir():
            has_entries = False
            for root, dirs, files in os.walk(p):
                root_p = Path(root)
                rel_dir = root_p.relative_to(p)
                prefix = base_name if str(rel_dir) == "." else f"{base_name}/{rel_dir.as_posix()}"
                if not dirs and not files:
                    items.append({"rel_path": prefix, "abs_path": str(root_p), "size": 0, "is_dir": True})
                    has_entries = True
                for fname in files:
                    fp = root_p / fname
                    try:
                        sz = int(fp.stat().st_size)
                    except OSError:
                        continue
                    rel_file = f"{prefix}/{fname}"
                    items.append({"rel_path": rel_file, "abs_path": str(fp), "size": sz, "is_dir": False})
                    total_bytes += sz
                    file_count += 1
                    has_entries = True
            if not has_entries:
                items.append({"rel_path": base_name, "abs_path": str(p), "size": 0, "is_dir": True})
    return items, top_paths, total_bytes, file_count


_DL_CHUNK_SIZE = 64 * 1024


class _ClientSession:
    def __init__(
        self,
        server: "HostServer",
        channel: EncryptedChannel,
        info: ClientSessionInfo,
    ) -> None:
        self.server = server
        self.channel = channel
        self.info = info
        self.stop_event = threading.Event()
        self.ack_event = threading.Event()
        self.lock = threading.Lock()

        preset_q, preset_scale, preset_fps = QUALITY_PRESETS.get(
            server.config.default_quality, QUALITY_PRESETS["balanced"]
        )
        self.monitor_idx = 0
        self.quality = preset_q
        self.scale = preset_scale
        self.fps = server.config.default_fps or preset_fps

        self.in_flight = 0
        self.last_send_time = 0.0
        self.differ = TileDiffer()
        self._monitors: List[MonitorInfo] = server._get_monitors()

        # Активный приём файла
        self._recv_file_handle = None
        self._recv_file_path: Optional[Path] = None
        self._recv_file_expected = 0
        self._recv_file_written = 0
        self._recv_file_req_id = ""
        self._recv_file_silent = False
        self._dl_cancels: Dict[str, threading.Event] = {}

    def _get_current_monitor(self) -> MonitorInfo:
        if not self._monitors:
            self._monitors = self.server._get_monitors()
        idx = self.monitor_idx
        if 0 <= idx < len(self._monitors):
            return self._monitors[idx]
        return self._monitors[0]

    def _close_recv_file(self, remove_partial: bool = False) -> None:
        if self._recv_file_handle is not None:
            try:
                self._recv_file_handle.close()
            except OSError:
                pass
            self._recv_file_handle = None
        if remove_partial and self._recv_file_path is not None:
            try:
                self._recv_file_path.unlink(missing_ok=True)
            except OSError:
                pass
        self._recv_file_path = None
        self._recv_file_expected = 0
        self._recv_file_written = 0
        self._recv_file_req_id = ""
        self._recv_file_silent = False

    def run(self) -> None:
        stream_thread = threading.Thread(
            target=self._stream_loop,
            name=f"LanDesk-Stream-{self.info.session_id[:6]}",
            daemon=True,
        )
        stream_thread.start()
        try:
            self._control_loop()
        finally:
            self.stop_event.set()
            self.ack_event.set()
            for ev in list(self._dl_cancels.values()):
                ev.set()
            self._close_recv_file(remove_partial=True)
            self.channel.close()
            stream_thread.join(timeout=2.0)

    def _stream_loop(self) -> None:
        capturer = self.server._capture_factory()
        try:
            while not self.stop_event.is_set():
                t0 = time.monotonic()
                with self.lock:
                    fps = max(1, min(60, int(self.fps)))
                    quality = max(10, min(95, int(self.quality)))
                    scale = float(self.scale)
                    mon_idx = self.monitor_idx
                    in_flight = self.in_flight
                    last_send = self.last_send_time

                # Ограничение очереди неподтверждённых кадров (anti-lag)
                if in_flight >= _MAX_IN_FLIGHT:
                    if time.monotonic() - last_send < _ACK_TIMEOUT_SEC:
                        self.ack_event.wait(timeout=0.05)
                        self.ack_event.clear()
                        continue
                    with self.lock:
                        self.in_flight = 0

                monitor = self._get_current_monitor()
                try:
                    img = capturer.capture(monitor, scale=scale, draw_cursor=True)
                    encoded = self.differ.encode_diff(img, mon_idx, quality=quality)
                except Exception:
                    time.sleep(0.1)
                    continue

                if encoded is not None:
                    msg_type, payload = encoded
                    try:
                        self.channel.send(msg_type, payload)
                    except (ConnectionClosedError, ProtocolError):
                        self.stop_event.set()
                        break
                    with self.lock:
                        self.in_flight += 1
                        self.last_send_time = time.monotonic()

                elapsed = time.monotonic() - t0
                interval = 1.0 / fps
                sleep_time = interval - elapsed
                if sleep_time > 0:
                    self.stop_event.wait(timeout=sleep_time)
        finally:
            try:
                capturer.close()
            except Exception:
                pass

    def _control_loop(self) -> None:
        input_ctrl = self.server._input_controller
        while not self.stop_event.is_set():
            try:
                msg_type, payload = self.channel.recv()
            except (ConnectionClosedError, ProtocolError):
                break

            if msg_type == MsgType.FRAME_ACK:
                with self.lock:
                    if self.in_flight > 0:
                        self.in_flight -= 1
                self.ack_event.set()
            elif msg_type == MsgType.PING:
                try:
                    self.channel.send(MsgType.PONG, payload)
                except (ConnectionClosedError, ProtocolError):
                    break
            elif msg_type == MsgType.DISCONNECT:
                break
            elif msg_type == MsgType.MOUSE_EVENT:
                if not self.server.config.allow_input:
                    continue
                try:
                    import json

                    event = json.loads(payload.decode("utf-8"))
                    input_ctrl.handle_mouse(event, self._get_current_monitor())
                except Exception:
                    pass
            elif msg_type == MsgType.KEY_EVENT:
                if not self.server.config.allow_input:
                    continue
                try:
                    import json

                    event = json.loads(payload.decode("utf-8"))
                    input_ctrl.handle_key(event)
                except Exception:
                    pass
            elif msg_type == MsgType.STREAM_CONFIG:
                try:
                    import json

                    cfg = json.loads(payload.decode("utf-8"))
                    self._monitors = self.server._get_monitors()
                    with self.lock:
                        if "monitor" in cfg:
                            new_mon = int(cfg["monitor"])
                            if 0 <= new_mon < len(self._monitors) and new_mon != self.monitor_idx:
                                self.monitor_idx = new_mon
                                self.differ.reset()
                        if "quality" in cfg:
                            self.quality = max(10, min(95, int(cfg["quality"])))
                        if "scale" in cfg:
                            new_scale = max(0.25, min(1.0, float(cfg["scale"])))
                            if abs(new_scale - self.scale) > 0.01:
                                self.scale = new_scale
                                self.differ.reset()
                        if "fps" in cfg:
                            self.fps = max(1, min(60, int(cfg["fps"])))
                except Exception:
                    pass
            elif msg_type == MsgType.CLIPBOARD_SET:
                try:
                    text = payload.decode("utf-8")
                    self.server._clipboard_setter(text)
                except Exception:
                    pass
            elif msg_type == MsgType.CLIPBOARD_GET:
                try:
                    text = self.server._clipboard_getter()
                    self.channel.send(MsgType.CLIPBOARD_SET, (text or "").encode("utf-8"))
                except (ConnectionClosedError, ProtocolError):
                    break
                except Exception:
                    pass
            elif msg_type == MsgType.FILE_START:
                self._handle_file_start(payload)
            elif msg_type == MsgType.FILE_CHUNK:
                self._handle_file_chunk(payload)
            elif msg_type == MsgType.FILE_END:
                self._handle_file_end()
            elif msg_type == MsgType.FS_REQ:
                self._handle_fs_req(payload)

    def _handle_file_start(self, payload: bytes) -> None:
        self._close_recv_file(remove_partial=True)
        req_id = ""
        try:
            meta = json.loads(payload.decode("utf-8"))
            filename = str(meta.get("name") or "file.bin")
            size = int(meta.get("size") or 0)
            dest_dir_raw = str(meta.get("dest_dir") or "").strip()
            rel_raw = str(meta.get("rel_path") or "").strip()
            overwrite = bool(meta.get("overwrite", False))
            silent = bool(meta.get("silent", False))
            req_id = str(meta.get("req_id") or "")

            if dest_dir_raw:
                base_dir = Path(dest_dir_raw)
                rel_p = _safe_rel_path(rel_raw or filename)
                target = base_dir / rel_p
                target.parent.mkdir(parents=True, exist_ok=True)
                if not overwrite and target.exists():
                    target = _unique_dest_path(target.parent, target.name)
                dest = target
            else:
                dest = _unique_dest_path(self.server.downloads_dir, filename)

            self._recv_file_handle = open(dest, "wb")
            self._recv_file_path = dest
            self._recv_file_expected = max(0, size)
            self._recv_file_written = 0
            self._recv_file_req_id = req_id
            self._recv_file_silent = silent
        except Exception as exc:
            self._close_recv_file(remove_partial=True)
            if req_id:
                try:
                    self.channel.send_json(MsgType.FILE_END, {"ok": False, "req_id": req_id, "error": str(exc)})
                except (ConnectionClosedError, ProtocolError):
                    pass

    def _handle_file_chunk(self, payload: bytes) -> None:
        if self._recv_file_handle is None:
            return
        try:
            self._recv_file_handle.write(payload)
            self._recv_file_written += len(payload)
        except OSError:
            self._close_recv_file(remove_partial=True)

    def _handle_file_end(self) -> None:
        saved_path = self._recv_file_path
        expected = self._recv_file_expected
        written = self._recv_file_written
        req_id = self._recv_file_req_id
        silent = self._recv_file_silent
        self._close_recv_file(remove_partial=False)
        if saved_path is None:
            return
        if expected > 0 and written != expected:
            try:
                saved_path.unlink(missing_ok=True)
            except OSError:
                pass
            if req_id:
                try:
                    self.channel.send_json(
                        MsgType.FILE_END,
                        {"ok": False, "req_id": req_id, "error": "Неповний файл."},
                    )
                except (ConnectionClosedError, ProtocolError):
                    pass
            return
        try:
            resp = {"ok": True, "name": saved_path.name, "path": str(saved_path), "size": written}
            if req_id:
                resp["req_id"] = req_id
            self.channel.send_json(MsgType.FILE_END, resp)
        except (ConnectionClosedError, ProtocolError):
            pass
        if not silent and self.server.on_file_received:
            try:
                self.server.on_file_received(saved_path)
            except Exception:
                pass

    def _send_fs_resp(self, req_id: str, obj: dict) -> None:
        payload = {"req_id": req_id, **obj}
        try:
            self.channel.send_json(MsgType.FS_RESP, payload)
        except (ConnectionClosedError, ProtocolError):
            self.stop_event.set()

    def _handle_fs_req(self, payload: bytes) -> None:
        req_id = ""
        try:
            req = json.loads(payload.decode("utf-8"))
            req_id = str(req.get("req_id") or "")
            op = str(req.get("op") or "")
        except Exception as exc:
            self._send_fs_resp(req_id, {"ok": False, "error": str(exc)})
            return

        try:
            if op == "drives":
                self._send_fs_resp(req_id, {"ok": True, "drives": _list_drives(), "shortcuts": _get_shortcuts()})
            elif op == "list":
                raw_path = str(req.get("path") or "").strip()
                p = Path(raw_path) if raw_path else Path.home()
                if not p.exists() or not p.is_dir():
                    self._send_fs_resp(req_id, {"ok": False, "error": f"Папку не знайдено: {p}"})
                    return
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
                self._send_fs_resp(req_id, {"ok": True, "path": str(p), "parent": parent, "entries": entries})
            elif op == "mkdir":
                raw_path = str(req.get("path") or "").strip()
                if not raw_path:
                    raise ValueError("Шлях не вказано.")
                Path(raw_path).mkdir(parents=True, exist_ok=True)
                self._send_fs_resp(req_id, {"ok": True, "path": raw_path})
            elif op == "delete":
                paths = req.get("paths") or []
                deleted = 0
                for raw in paths:
                    p = Path(str(raw))
                    if not p.exists():
                        continue
                    if p.is_dir():
                        shutil.rmtree(p)
                    else:
                        p.unlink()
                    deleted += 1
                self._send_fs_resp(req_id, {"ok": True, "deleted": deleted})
            elif op == "rename":
                raw_path = str(req.get("path") or "").strip()
                new_name = _sanitize_filename(str(req.get("new_name") or ""))
                p = Path(raw_path)
                if not p.exists():
                    raise FileNotFoundError(f"Не знайдено: {p}")
                target = p.parent / new_name
                p.rename(target)
                self._send_fs_resp(req_id, {"ok": True, "path": str(target)})
            elif op == "clip_inspect":
                files = list(self.server._clipboard_files_getter() or [])
                if files:
                    manifest, top_paths, total_bytes, file_count = _expand_paths_manifest(files)
                    if top_paths:
                        public_items = [
                            {"rel_path": it["rel_path"], "size": it["size"], "is_dir": it["is_dir"]}
                            for it in manifest
                        ]
                        self._send_fs_resp(
                            req_id,
                            {
                                "ok": True,
                                "kind": "files",
                                "top_paths": top_paths,
                                "items": public_items,
                                "total_bytes": total_bytes,
                                "file_count": file_count,
                            },
                        )
                        return
                text = self.server._clipboard_getter() or ""
                if text:
                    self._send_fs_resp(req_id, {"ok": True, "kind": "text", "text": text})
                else:
                    self._send_fs_resp(req_id, {"ok": True, "kind": "empty"})
            elif op == "clip_set_files":
                paths = [str(x) for x in (req.get("paths") or []) if str(x).strip()]
                ok = bool(self.server._clipboard_files_setter(paths))
                self._send_fs_resp(req_id, {"ok": ok})
            elif op == "download":
                paths = [str(x) for x in (req.get("paths") or []) if str(x).strip()]
                cancel_ev = threading.Event()
                self._dl_cancels[req_id] = cancel_ev
                self._send_fs_resp(req_id, {"ok": True, "started": True})
                threading.Thread(
                    target=self._stream_download_batch,
                    args=(req_id, paths, cancel_ev),
                    name=f"LanDesk-DL-{req_id[:6]}",
                    daemon=True,
                ).start()
            elif op == "download_cancel":
                target_id = str(req.get("target_req_id") or req_id)
                ev = self._dl_cancels.get(target_id)
                if ev is not None:
                    ev.set()
                self._send_fs_resp(req_id, {"ok": True})
            else:
                self._send_fs_resp(req_id, {"ok": False, "error": f"Невідома операція: {op}"})
        except Exception as exc:
            self._send_fs_resp(req_id, {"ok": False, "error": str(exc)})

    def _stream_download_batch(self, req_id: str, paths: List[str], cancel_ev: threading.Event) -> None:
        rid_b = req_id.encode("utf-8")
        rid_hdr = struct.pack("!H", len(rid_b)) + rid_b
        sent_files = 0
        total_sent = 0
        try:
            manifest, top_paths, total_bytes, _file_count = _expand_paths_manifest(paths)
            for item in manifest:
                if self.stop_event.is_set() or cancel_ev.is_set():
                    self.channel.send_json(
                        MsgType.FILE_DL_END,
                        {"req_id": req_id, "done_batch": True, "ok": False, "error": "cancelled"},
                    )
                    return
                rel_path = item["rel_path"]
                abs_path = Path(item["abs_path"])
                is_dir = bool(item["is_dir"])
                size = int(item["size"])
                self.channel.send_json(
                    MsgType.FILE_DL_START,
                    {
                        "req_id": req_id,
                        "rel_path": rel_path,
                        "size": size,
                        "is_dir": is_dir,
                        "total_bytes": total_bytes,
                    },
                )
                if is_dir:
                    self.channel.send_json(
                        MsgType.FILE_DL_END,
                        {"req_id": req_id, "done_batch": False, "ok": True, "rel_path": rel_path},
                    )
                    continue
                with open(abs_path, "rb") as f:
                    while not self.stop_event.is_set() and not cancel_ev.is_set():
                        chunk = f.read(_DL_CHUNK_SIZE)
                        if not chunk:
                            break
                        self.channel.send(MsgType.FILE_DL_CHUNK, rid_hdr + chunk)
                        total_sent += len(chunk)
                if self.stop_event.is_set() or cancel_ev.is_set():
                    self.channel.send_json(
                        MsgType.FILE_DL_END,
                        {"req_id": req_id, "done_batch": True, "ok": False, "error": "cancelled"},
                    )
                    return
                sent_files += 1
                self.channel.send_json(
                    MsgType.FILE_DL_END,
                    {"req_id": req_id, "done_batch": False, "ok": True, "rel_path": rel_path, "size": size},
                )
            self.channel.send_json(
                MsgType.FILE_DL_END,
                {
                    "req_id": req_id,
                    "done_batch": True,
                    "ok": True,
                    "files": sent_files,
                    "total_bytes": total_sent,
                    "top_names": [Path(p).name or _sanitize_filename(p) for p in top_paths],
                },
            )
        except (ConnectionClosedError, ProtocolError):
            self.stop_event.set()
        except Exception as exc:
            try:
                self.channel.send_json(
                    MsgType.FILE_DL_END,
                    {"req_id": req_id, "done_batch": True, "ok": False, "error": str(exc)},
                )
            except (ConnectionClosedError, ProtocolError):
                pass
        finally:
            self._dl_cancels.pop(req_id, None)


class HostServer:
    """TCP-сервер удалённого доступа с шифрованием, PIN/паролем и защитой от перебора."""

    def __init__(
        self,
        config: AppConfig,
        secret_box: SecretBox,
        *,
        capture_factory: Optional[Callable[[], ScreenCapturer]] = None,
        input_controller: Optional[InputController] = None,
        monitors_provider: Optional[Callable[[], List[MonitorInfo]]] = None,
        clipboard_getter: Optional[Callable[[], str]] = None,
        clipboard_setter: Optional[Callable[[str], bool]] = None,
        clipboard_files_getter: Optional[Callable[[], List[str]]] = None,
        clipboard_files_setter: Optional[Callable[[List[str]], bool]] = None,
        downloads_dir: Optional[Path] = None,
    ) -> None:
        self.config = config
        self.secret_box = secret_box
        self._capture_factory = capture_factory or ScreenCapturer
        self._input_controller = input_controller or InputController()
        self._get_monitors = monitors_provider or list_monitors
        self._clipboard_getter = clipboard_getter or get_clipboard_text
        self._clipboard_setter = clipboard_setter or set_clipboard_text
        self._clipboard_files_getter = clipboard_files_getter or get_clipboard_files
        self._clipboard_files_setter = clipboard_files_setter or set_clipboard_files
        self.downloads_dir = (
            Path(downloads_dir) if downloads_dir is not None else (Path.home() / "Downloads" / "LanDesk")
        )

        self._lock = threading.Lock()
        self._dynamic_pin = generate_dynamic_pin()
        self._sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._running = False
        self._bound_port = config.port

        self._sessions: Dict[str, _ClientSession] = {}
        self._failed_attempts: Dict[str, List[float]] = {}
        self._lockouts: Dict[str, float] = {}

        # Колбэки для UI
        self.on_confirm_connection: Optional[Callable[[str, str], bool]] = None
        self.on_client_connected: Optional[Callable[[ClientSessionInfo], None]] = None
        self.on_client_disconnected: Optional[Callable[[ClientSessionInfo], None]] = None
        self.on_password_changed: Optional[Callable[[str], None]] = None
        self.on_file_received: Optional[Callable[[Path], None]] = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def port(self) -> int:
        return self._bound_port

    def get_dynamic_pin(self) -> str:
        with self._lock:
            return self._dynamic_pin

    def regenerate_dynamic_pin(self) -> str:
        with self._lock:
            new_pin = generate_dynamic_pin()
            if new_pin == self._dynamic_pin:
                new_pin = generate_dynamic_pin()
            self._dynamic_pin = new_pin
        if self.on_password_changed:
            try:
                self.on_password_changed(new_pin)
            except Exception:
                pass
        return new_pin

    def get_active_password(self) -> str:
        if self.config.password_mode == "custom":
            custom = self.config.get_custom_password(self.secret_box)
            if custom:
                return custom
            if self.config.allow_both_passwords:
                return self.get_dynamic_pin()
            return ""
        return self.get_dynamic_pin()

    def get_accepted_passwords(self) -> List[str]:
        """Повертає список паролів, за якими дозволено вхід (PIN та/або власний пароль)."""
        if self.config.allow_both_passwords:
            dyn = self.get_dynamic_pin()
            custom = self.config.get_custom_password(self.secret_box)
            result: List[str] = []
            for p in (dyn, custom):
                if p and p not in result:
                    result.append(p)
            return result
        active = self.get_active_password()
        return [active] if active else []

    def get_sessions(self) -> List[ClientSessionInfo]:
        with self._lock:
            return [s.info for s in self._sessions.values()]

    def start(self, port: Optional[int] = None) -> int:
        if self._running:
            return self._bound_port
        target_port = self.config.port if port is None else int(port)

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", target_port))
        sock.listen(16)
        sock.settimeout(0.5)

        self._sock = sock
        self._bound_port = sock.getsockname()[1]
        self._running = True
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="LanDesk-Accept",
            daemon=True,
        )
        self._accept_thread.start()
        return self._bound_port

    def stop(self) -> None:
        self._running = False
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        self.disconnect_all()
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None

    def restart(self, new_port: int) -> int:
        self.stop()
        self.config.port = int(new_port)
        return self.start(self.config.port)

    def disconnect_session(self, session_id: str) -> None:
        with self._lock:
            sess = self._sessions.get(session_id)
        if sess is not None:
            sess.stop_event.set()
            sess.ack_event.set()
            try:
                sess.channel.send_json(MsgType.DISCONNECT, {"reason": "Сессия завершена оператором хоста."})
            except Exception:
                pass
            sess.channel.close()

    def disconnect_all(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for sess in sessions:
            sess.stop_event.set()
            sess.ack_event.set()
            try:
                sess.channel.send_json(MsgType.DISCONNECT, {"reason": "Сервер остановлен."})
            except Exception:
                pass
            sess.channel.close()

    # ------------------------------------------------------------------
    # Rate limiting
    # ------------------------------------------------------------------

    def _is_locked_out(self, ip: str) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            until = self._lockouts.get(ip, 0.0)
            if until > now:
                return True, max(1, int(until - now))
            if ip in self._lockouts:
                del self._lockouts[ip]
            return False, 0

    def _record_failed_attempt(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            attempts = [t for t in self._failed_attempts.get(ip, []) if now - t < _FAILED_WINDOW_SEC]
            attempts.append(now)
            self._failed_attempts[ip] = attempts
            if len(attempts) >= _MAX_FAILED_ATTEMPTS:
                self._lockouts[ip] = now + _LOCKOUT_DURATION_SEC
                self._failed_attempts[ip] = []
                return True
            return False

    def _clear_failed_attempts(self, ip: str) -> None:
        with self._lock:
            self._failed_attempts.pop(ip, None)
            self._lockouts.pop(ip, None)

    # ------------------------------------------------------------------
    # Приём подключений
    # ------------------------------------------------------------------

    def _accept_loop(self) -> None:
        while self._running:
            sock = self._sock
            if sock is None:
                break
            try:
                client_sock, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            t = threading.Thread(
                target=self._handle_connection,
                args=(client_sock, addr[0]),
                name=f"LanDesk-Client-{addr[0]}",
                daemon=True,
            )
            t.start()

    def handle_external_transport(self, transport: object, ip_label: str) -> None:
        """Принимает входящее соединение от внешнего транспорта (например, PHP Relay)."""
        channel = EncryptedChannel(transport, is_server=True)
        self._handle_channel(channel, ip_label, raw_sock=None)

    def _handle_connection(self, client_sock: socket.socket, ip: str) -> None:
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
            # Тихое завершение, если это просто проверка онлайн-статуса (TCP connect+close)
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
        accepted = self.get_accepted_passwords()

        if not accepted:
            try:
                channel.send_json(
                    MsgType.AUTH_RESP,
                    {"ok": False, "reason": "На хосте не задан свой пароль."},
                )
            except Exception:
                pass
            channel.close()
            return

        provided_bytes = provided_pw.encode("utf-8")
        if not any(hmac.compare_digest(provided_bytes, p.encode("utf-8")) for p in accepted):
            locked_now = self._record_failed_attempt(ip)
            reason = (
                f"Неверный пароль. Доступ заблокирован на {int(_LOCKOUT_DURATION_SEC)} сек."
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

        # Запрос ручного подтверждения, если включён в настройках
        if self.config.require_confirmation and self.on_confirm_connection is not None:
            host_name = socket.gethostname()
            try:
                channel.send_json(
                    MsgType.AUTH_RESP,
                    {
                        "pending": True,
                        "timeout": 45,
                        "host_name": host_name,
                    },
                )
            except Exception:
                channel.close()
                return
            try:
                allowed = bool(self.on_confirm_connection(ip, client_name))
            except Exception:
                allowed = False
            if not allowed:
                try:
                    channel.send_json(
                        MsgType.AUTH_RESP,
                        {"ok": False, "reason": "Пользователь отклонил подключение."},
                    )
                except Exception:
                    pass
                channel.close()
                return

        monitors = self._get_monitors()
        host_name = socket.gethostname()
        try:
            channel.send_json(
                MsgType.AUTH_RESP,
                {
                    "ok": True,
                    "host_name": host_name,
                    "monitors": [m.to_dict() for m in monitors],
                },
            )
        except (ConnectionClosedError, ProtocolError):
            channel.close()
            return

        if raw_sock is not None:
            raw_sock.settimeout(None)
        info = ClientSessionInfo(
            session_id=uuid.uuid4().hex,
            ip=ip,
            client_name=client_name,
            connected_at=datetime.now().strftime("%H:%M:%S"),
        )
        session = _ClientSession(self, channel, info)
        with self._lock:
            self._sessions[info.session_id] = session

        if self.on_client_connected:
            try:
                self.on_client_connected(info)
            except Exception:
                pass

        try:
            session.run()
        finally:
            with self._lock:
                self._sessions.pop(info.session_id, None)
            if self.on_client_disconnected:
                try:
                    self.on_client_disconnected(info)
                except Exception:
                    pass
            if self.config.rotate_on_disconnect and (
                self.config.password_mode == "dynamic" or self.config.allow_both_passwords
            ):
                self.regenerate_dynamic_pin()
