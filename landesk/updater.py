"""Автоперевірка та безпечне оновлення клієнтів LanDesk / LanDeskClient / LanRelay з desk.hostnet.space."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Tuple

from . import APP_NAME, LANRELAY_SITE_URL, SITE_URL, __version__
from .installer import safe_replace_exe
from .relay import _create_ssl_context
from .wts_sessions import SERVICE_NAME, is_service_installed, is_service_running, is_user_admin

VERSIONS_URL = f"{SITE_URL.rstrip('/')}/downloads/versions.json"
LANRELAY_VERSIONS_URL = f"{LANRELAY_SITE_URL.rstrip('/')}/downloads/versions.json"


def get_versions_url(app_key: str) -> str:
    """Возвращает URL файла versions.json для указанного продукта."""
    if app_key == "lanrelay":
        return LANRELAY_VERSIONS_URL
    return VERSIONS_URL


_APP_TO_UNINSTALL_KEY = {
    "landesk": rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{APP_NAME}",
    "landesk_client": rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{APP_NAME}",
    "lanrelay": r"Software\Microsoft\Windows\CurrentVersion\Uninstall\LanRelay",
}

_APP_TO_SERVICES = {
    "landesk": (SERVICE_NAME,),
    "landesk_client": (SERVICE_NAME,),
    "lanrelay": ("LanRelayService",),
}


@dataclass
class UpdateInfo:
    app_key: str
    version: str
    file: str
    url: str
    sha256: str = ""
    size: int = 0
    changelog_uk: str = ""
    changelog_en: str = ""

    def changelog(self, lang: str = "uk") -> str:
        if lang == "en":
            return (self.changelog_en or self.changelog_uk or "").strip()
        return (self.changelog_uk or self.changelog_en or "").strip()


def parse_version(ver: str) -> Tuple[int, ...]:
    """Парсит версию вида 'v2.2.0' или '2.10.1' в кортеж целых чисел."""
    clean = str(ver or "").strip().lstrip("vV")
    parts = []
    for seg in clean.split("."):
        digits = ""
        for ch in seg:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits:
            parts.append(int(digits))
        else:
            break
    return tuple(parts) if parts else (0,)


def is_newer_version(remote: str, current: str) -> bool:
    """Возвращает True, если remote строго новее current."""
    r = list(parse_version(remote))
    c = list(parse_version(current))
    max_len = max(len(r), len(c))
    r.extend([0] * (max_len - len(r)))
    c.extend([0] * (max_len - len(c)))
    return tuple(r) > tuple(c)


def check_for_update(
    app_key: str,
    current_version: str = __version__,
    versions_url: Optional[str] = None,
    timeout: float = 6.0,
) -> Optional[UpdateInfo]:
    """Загружает versions.json и возвращает UpdateInfo, если доступна более новая версия."""
    url = (versions_url if versions_url is not None else get_versions_url(app_key)).strip()
    if not url:
        return None
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"LanDesk-Updater/{current_version}", "Cache-Control": "no-cache"},
    )
    ctx = _create_ssl_context() if url.lower().startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            raw = resp.read(256 * 1024)
    except Exception:
        return None

    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None

    apps = data.get("apps") if isinstance(data.get("apps"), dict) else data
    entry = apps.get(app_key)
    if not isinstance(entry, dict):
        return None

    remote_ver = str(entry.get("version") or data.get("latest_version") or "").strip()
    if not remote_ver or not is_newer_version(remote_ver, current_version):
        return None

    fname = str(entry.get("file") or "").strip()
    dl_url = str(entry.get("url") or "").strip()
    if not dl_url and fname:
        base_dir = url.rsplit("/", 1)[0]
        dl_url = f"{base_dir}/{urllib.parse.quote(fname)}"
    if not dl_url:
        return None

    try:
        size_val = int(entry.get("size") or 0)
    except (TypeError, ValueError):
        size_val = 0

    return UpdateInfo(
        app_key=app_key,
        version=remote_ver,
        file=fname or dl_url.rsplit("/", 1)[-1],
        url=dl_url,
        sha256=str(entry.get("sha256") or "").strip().lower(),
        size=max(0, size_val),
        changelog_uk=str(entry.get("changelog_uk") or data.get("changelog_uk") or ""),
        changelog_en=str(entry.get("changelog_en") or data.get("changelog_en") or ""),
    )


def download_update(
    info: UpdateInfo,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    dest_dir: Optional[Path] = None,
    timeout: float = 120.0,
) -> Path:
    """Скачивает обновление во временную папку и проверяет SHA-256 (при наличии хэша в versions.json)."""
    target_dir = Path(dest_dir) if dest_dir is not None else (Path(tempfile.gettempdir()) / "LanDeskUpdate")
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(info.file or "update.exe").name
    tmp_path = target_dir / f"{safe_name}.new"
    final_path = target_dir / safe_name

    req = urllib.request.Request(
        info.url,
        headers={"User-Agent": f"LanDesk-Updater/{__version__}"},
    )
    ctx = _create_ssl_context() if info.url.lower().startswith("https://") else None
    hasher = hashlib.sha256()
    downloaded = 0

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            total = int(resp.headers.get("Content-Length") or info.size or 0)
            with open(tmp_path, "wb") as out:
                while True:
                    chunk = resp.read(64 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                    hasher.update(chunk)
                    downloaded += len(chunk)
                    if progress_cb is not None:
                        try:
                            progress_cb(downloaded, total)
                        except Exception:
                            pass
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    digest = hasher.hexdigest().lower()
    if info.sha256 and digest != info.sha256.lower():
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise ValueError(f"SHA-256 mismatch: expected {info.sha256[:12]}…, got {digest[:12]}…")

    if final_path.exists():
        try:
            final_path.unlink(missing_ok=True)
        except OSError:
            pass
    tmp_path.replace(final_path)
    return final_path


def _update_registry_version(app_key: str, version: str) -> None:
    if sys.platform != "win32" or not version:
        return
    reg_path = _APP_TO_UNINSTALL_KEY.get(app_key)
    if not reg_path:
        return
    try:
        import winreg

        roots = [winreg.HKEY_CURRENT_USER]
        if is_user_admin():
            roots.append(winreg.HKEY_LOCAL_MACHINE)
        for root in roots:
            try:
                with winreg.OpenKey(root, reg_path, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, version)
            except OSError:
                pass
    except Exception:
        pass


def apply_update_in_place(
    src_exe: Path,
    target_exe: Path,
    *,
    app_key: str = "landesk",
    new_version: str = __version__,
    restart_gui: bool = True,
) -> None:
    """Останавливает активные службы, заменяет target_exe через safe_replace_exe, перезапускает службы и GUI."""
    src_exe = Path(src_exe).resolve()
    target_exe = Path(target_exe).resolve()
    services = _APP_TO_SERVICES.get(app_key, (SERVICE_NAME, "LanRelayService"))
    running_svcs = []
    if sys.platform == "win32" and is_user_admin():
        for svc in services:
            try:
                if is_service_installed(svc) and is_service_running(svc):
                    running_svcs.append(svc)
            except Exception:
                pass

    safe_replace_exe(src_exe, target_exe, stop_services=tuple(running_svcs))

    if sys.platform == "win32" and is_user_admin() and running_svcs:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        for svc in running_svcs:
            try:
                subprocess.run(
                    ["sc.exe", "start", svc],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=creationflags,
                )
            except Exception:
                pass

    _update_registry_version(app_key, new_version)

    if restart_gui and target_exe.exists():
        flags = 0
        if sys.platform == "win32":
            flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        try:
            subprocess.Popen(
                [str(target_exe), "--no-startup-prompt"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                creationflags=flags,
                close_fds=True,
            )
        except Exception:
            pass


def _requires_admin_for_target(target_exe: Path, app_key: str) -> bool:
    if sys.platform != "win32":
        return False
    pf = os.environ.get("ProgramFiles") or r"C:\Program Files"
    try:
        if str(target_exe.resolve()).lower().startswith(str(Path(pf).resolve()).lower()):
            return True
    except OSError:
        pass
    for svc in _APP_TO_SERVICES.get(app_key, ()):
        try:
            if is_service_installed(svc) and is_service_running(svc):
                return True
        except Exception:
            pass
    return False


def apply_downloaded_update(
    downloaded_exe: Path,
    *,
    app_key: str = "landesk",
    target_exe: Optional[Path] = None,
    new_version: str = "",
) -> bool:
    """Применяет скачанный EXE с автоматическим запросом UAC, если цель в Program Files или запущена служба."""
    dl = Path(downloaded_exe).resolve()
    if target_exe is None:
        if getattr(sys, "frozen", False):
            target = Path(sys.executable).resolve()
        else:
            return False
    else:
        target = Path(target_exe).resolve()

    if _requires_admin_for_target(target, app_key) and not is_user_admin():
        from .installer import run_elevated_and_wait

        params = subprocess.list2cmdline(["--apply-update", str(target), "--restart-gui"])
        ok, _rc = run_elevated_and_wait(str(dl), params)
        return bool(ok)

    if sys.platform == "win32" and getattr(sys, "frozen", False) and dl != target:
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        subprocess.Popen(
            [str(dl), "--apply-update", str(target), "--restart-gui"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=flags,
            close_fds=True,
        )
        return True

    apply_update_in_place(dl, target, app_key=app_key, new_version=new_version or __version__, restart_gui=True)
    return True
