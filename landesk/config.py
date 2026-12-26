"""Конфигурация приложения и шифрованное локальное хранилище секретов."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import os
import secrets
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional

from cryptography.fernet import Fernet, InvalidToken

from . import APP_NAME, DEFAULT_API_URL, DEFAULT_PORT, DEFAULT_RELAY_URL
from .hardware_id import derive_hardware_device_id

_DPAPI_MAGIC = b"DPAPI1:"
_RAW_MAGIC = b"RAW001:"

_BUILTIN_RELAY_MASK = b"LanDesk-HostNet-2026"
_BUILTIN_RELAY_DATA = (
    b"}\x04\x0b ]\x15R\x18p\x0bF\x16\x7f\x01D\x15SV\x01PuQVqR\x10_\x1ex^\x12\x17"
)


def get_builtin_relay_token() -> str:
    """Возвращает встроенный ключ подключения к серверу desk.hostnet.space."""
    mask = _BUILTIN_RELAY_MASK
    mlen = len(mask)
    return bytes(b ^ mask[i % mlen] for i, b in enumerate(_BUILTIN_RELAY_DATA)).decode("ascii")


def _get_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _is_writable_dir(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".write_test"
        probe.write_bytes(b"ok")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def get_data_dir() -> Path:
    """Возвращает каталог данных (portable ./data или %LOCALAPPDATA%\\LanDesk)."""
    portable_dir = _get_app_dir() / "data"
    if _is_writable_dir(portable_dir):
        return portable_dir

    local_appdata = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    fallback = Path(local_appdata) / APP_NAME
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def get_lanrelay_data_dir() -> Path:
    """Возвращает отдельный каталог данных LanRelay (portable ./lanrelay_data или %LOCALAPPDATA%\\LanRelay)."""
    portable_dir = _get_app_dir() / "lanrelay_data"
    if _is_writable_dir(portable_dir):
        return portable_dir

    local_appdata = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    fallback = Path(local_appdata) / "LanRelay"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def generate_dynamic_pin() -> str:
    """Генерирует криптографически стойкий 4-значный динамический PIN-код."""
    return f"{secrets.randbelow(10000):04d}"


def generate_device_id() -> str:
    """Генерирует 9-значный числовой ID устройства в стиле AnyDesk."""
    return f"{secrets.randbelow(900_000_000) + 100_000_000:09d}"


_DEVICE_ID_REG_KEY = rf"Software\{APP_NAME}"
LANRELAY_REG_KEY = r"Software\LanRelay"
_DEVICE_ID_REG_VAL = "DeviceID"


def read_registry_device_id(key_path: str = _DEVICE_ID_REG_KEY) -> str:
    """Читает закреплённый 9-значный ID устройства из HKCU (чтобы не менялся при установке)."""
    if sys.platform != "win32":
        return ""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, _DEVICE_ID_REG_VAL)
            digits = "".join(ch for ch in str(val or "") if ch.isdigit())
            return digits if len(digits) == 9 else ""
    except OSError:
        return ""


def write_registry_device_id(id9: str, key_path: str = _DEVICE_ID_REG_KEY) -> None:
    """Сохраняет 9-значный ID устройства в HKCU."""
    if sys.platform != "win32":
        return
    digits = "".join(ch for ch in str(id9 or "") if ch.isdigit())
    if len(digits) != 9:
        return
    try:
        import winreg

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            winreg.SetValueEx(key, _DEVICE_ID_REG_VAL, 0, winreg.REG_SZ, digits)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Windows DPAPI wrapper (crypt32) для защиты ключа Fernet
# ---------------------------------------------------------------------------

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def get_service_data_dir() -> Path:
    """Возвращает общий каталог данных службы Windows (C:\\ProgramData\\LanDesk)."""
    if sys.platform == "win32":
        programdata = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
        return Path(programdata) / APP_NAME
    return Path("/var/lib") / APP_NAME.lower()


def _dpapi_protect(data: bytes, *, machine_scope: bool = False) -> Optional[bytes]:
    if sys.platform != "win32":
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32

        buf = ctypes.create_string_buffer(data, len(data))
        in_blob = _DATA_BLOB(len(data), buf)
        out_blob = _DATA_BLOB()

        flags = 0x01  # CRYPTPROTECT_UI_FORBIDDEN
        if machine_scope:
            flags |= 0x04  # CRYPTPROTECT_LOCAL_MACHINE

        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            APP_NAME,
            None,
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
        if not ok:
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def _dpapi_unprotect(data: bytes) -> Optional[bytes]:
    if sys.platform != "win32":
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32

        buf = ctypes.create_string_buffer(data, len(data))
        in_blob = _DATA_BLOB(len(data), buf)
        out_blob = _DATA_BLOB()

        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            0x01,  # CRYPTPROTECT_UI_FORBIDDEN
            ctypes.byref(out_blob),
        )
        if not ok:
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


class SecretBox:
    """Шифрование строк и байтов на основе Fernet с ключом под защитой DPAPI."""

    def __init__(self, key_path: Optional[Path] = None, *, machine_scope: bool = False):
        self.key_path = Path(key_path) if key_path is not None else (get_data_dir() / "secret.key")
        self._machine_scope = bool(machine_scope)
        self._fernet = Fernet(self._load_or_create_key())

    def _load_or_create_key(self) -> bytes:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        if self.key_path.exists():
            raw = self.key_path.read_bytes()
            if raw.startswith(_DPAPI_MAGIC):
                unprotected = _dpapi_unprotect(raw[len(_DPAPI_MAGIC):])
                if unprotected:
                    return unprotected
            elif raw.startswith(_RAW_MAGIC):
                return raw[len(_RAW_MAGIC):]
            else:
                # Попытка совместимости с "голым" ключом Fernet
                return raw.strip()

        key = Fernet.generate_key()
        protected = _dpapi_protect(key, machine_scope=self._machine_scope)
        if protected is not None:
            self.key_path.write_bytes(_DPAPI_MAGIC + protected)
        else:
            self.key_path.write_bytes(_RAW_MAGIC + key)
        return key

    def encrypt_bytes(self, data: bytes) -> bytes:
        return self._fernet.encrypt(data)

    def decrypt_bytes(self, token: bytes) -> bytes:
        return self._fernet.decrypt(token)

    def encrypt_str(self, text: str) -> str:
        if not text:
            return ""
        return self._fernet.encrypt(text.encode("utf-8")).decode("ascii")

    def decrypt_str(self, token: str) -> str:
        if not token:
            return ""
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError):
            return ""


@dataclass
class AppConfig:
    port: int = DEFAULT_PORT
    password_mode: str = "dynamic"  # "dynamic" | "custom"
    custom_password_enc: str = ""
    rotate_on_disconnect: bool = True
    allow_both_passwords: bool = True
    require_confirmation: bool = False
    allow_input: bool = True
    default_quality: str = "balanced"  # "fast" | "balanced" | "high"
    default_fps: int = 20
    minimize_to_tray: bool = True
    appearance: str = "light"  # "light" | "dark"
    language: str = "uk"  # "uk" | "en"
    theme_version: int = 2
    autostart: bool = False
    autostart_mode: str = "mini"  # "mini" | "tray" | "normal"
    mini_always_on_top: bool = True
    last_window_mode: str = "normal"  # "normal" | "mini"
    ui_mode: str = "user"  # "user" | "admin"
    mini_pos_x: Optional[int] = None
    mini_pos_y: Optional[int] = None
    relay_url: str = DEFAULT_RELAY_URL
    api_url: str = DEFAULT_API_URL
    relay_token_enc: str = ""
    relay_room_id: str = ""
    id_source: str = "hardware"  # "hardware" | "custom"
    relay_auto_connect: bool = True
    cloud_token_enc: str = ""
    cloud_username: str = ""
    cloud_email: str = ""
    lanrelay_enabled: bool = False
    lanrelay_auto_connect: bool = True
    lanrelay_is_gateway: bool = True
    lanrelay_exit_mode: str = "auto"  # "auto" | "off" | "<peer_ip>"
    lanrelay_local_routes: List[dict] = field(default_factory=list)
    lanrelay_udp_host: str = "relay.hostnet.space"
    lanrelay_udp_port: int = 5981
    lanrelay_fw_enabled: bool = True
    lanrelay_fw_default_in: str = "allow"
    lanrelay_fw_allow_icmp: bool = True
    lanrelay_fw_rules: List[dict] = field(default_factory=list)
    skip_startup_prompt: bool = False

    def get_custom_password(self, box: SecretBox) -> str:
        if not self.custom_password_enc:
            return ""
        return box.decrypt_str(self.custom_password_enc)

    def set_custom_password(self, password: str, box: SecretBox) -> None:
        self.custom_password_enc = box.encrypt_str(password)

    def get_relay_token(self, box: SecretBox) -> str:
        if self.relay_token_enc:
            tok = box.decrypt_str(self.relay_token_enc)
            if tok:
                return tok
        return get_builtin_relay_token()

    def set_relay_token(self, token: str, box: SecretBox) -> None:
        self.relay_token_enc = box.encrypt_str(token)

    def get_cloud_token(self, box: SecretBox) -> str:
        if not self.cloud_token_enc:
            return ""
        return box.decrypt_str(self.cloud_token_enc)

    def set_cloud_token(self, token: str, box: SecretBox) -> None:
        self.cloud_token_enc = box.encrypt_str(token) if token else ""

    def save(
        self,
        path: Optional[Path] = None,
        *,
        sync_registry_id: bool = False,
        registry_key: str = _DEVICE_ID_REG_KEY,
    ) -> Path:
        target = Path(path) if path is not None else (get_data_dir() / "config.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(asdict(self), ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(target)
        if sync_registry_id and self.relay_room_id:
            write_registry_device_id(self.relay_room_id, key_path=registry_key)
        return target

    @classmethod
    def load(
        cls,
        path: Optional[Path] = None,
        *,
        use_registry_id: bool = False,
        use_hardware_id: Optional[bool] = None,
        registry_key: str = _DEVICE_ID_REG_KEY,
        hw_namespace: str = "LanDesk",
    ) -> "AppConfig":
        use_hw = use_registry_id if use_hardware_id is None else bool(use_hardware_id)
        target = Path(path) if path is not None else (get_data_dir() / "config.json")

        def _assign_default_id(cfg_obj: "AppConfig") -> None:
            hw_id = derive_hardware_device_id(namespace=hw_namespace) if use_hw else ""
            if hw_id:
                cfg_obj.relay_room_id = hw_id
                cfg_obj.id_source = "hardware"
            else:
                reg_id = read_registry_device_id(key_path=registry_key) if use_registry_id else ""
                cfg_obj.relay_room_id = reg_id or generate_device_id()
            if use_registry_id:
                write_registry_device_id(cfg_obj.relay_room_id, key_path=registry_key)

        if not target.exists():
            cfg = cls()
            _assign_default_id(cfg)
            return cfg
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cfg = cls()
            _assign_default_id(cfg)
            return cfg
        if not isinstance(data, dict):
            cfg = cls()
            _assign_default_id(cfg)
            return cfg

        defaults = asdict(cls())
        raw_theme_ver = data.get("theme_version", 1)
        filtered = {k: data.get(k, v) for k, v in defaults.items()}
        cfg = cls(**filtered)
        if cfg.id_source not in ("hardware", "custom"):
            cfg.id_source = "hardware"
        # Миграция старых конфигов v1 на новый светлый дизайн
        if not isinstance(raw_theme_ver, int) or raw_theme_ver < 2:
            cfg.appearance = "light"
            cfg.theme_version = 2
        # Валидация базовых значений
        if not isinstance(cfg.port, int) or not (1 <= cfg.port <= 65535):
            cfg.port = DEFAULT_PORT
        if cfg.password_mode not in ("dynamic", "custom"):
            cfg.password_mode = "dynamic"
        if cfg.default_quality not in ("fast", "balanced", "high"):
            cfg.default_quality = "balanced"
        if not isinstance(cfg.default_fps, int) or not (1 <= cfg.default_fps <= 60):
            cfg.default_fps = 20
        if cfg.appearance not in ("dark", "light"):
            cfg.appearance = "light"
        if cfg.language not in ("uk", "en"):
            cfg.language = "uk"
        if cfg.autostart_mode not in ("mini", "tray", "normal"):
            cfg.autostart_mode = "mini"
        if cfg.last_window_mode not in ("normal", "mini"):
            cfg.last_window_mode = "normal"
        if cfg.ui_mode not in ("user", "admin"):
            cfg.ui_mode = "user"
        if cfg.lanrelay_fw_default_in not in ("allow", "deny"):
            cfg.lanrelay_fw_default_in = "allow"
        if not isinstance(cfg.lanrelay_fw_rules, list):
            cfg.lanrelay_fw_rules = []
        if not isinstance(cfg.lanrelay_local_routes, list):
            cfg.lanrelay_local_routes = []
        cfg.lanrelay_exit_mode = str(cfg.lanrelay_exit_mode or "auto").strip() or "auto"
        cfg.lanrelay_auto_connect = bool(cfg.lanrelay_auto_connect)
        cfg.skip_startup_prompt = bool(cfg.skip_startup_prompt)
        relay_url_clean = (cfg.relay_url or "").strip()
        if not relay_url_clean or relay_url_clean.lower() in (
            "https://desk.hostnet.space/relay.php",
            "http://desk.hostnet.space/relay.php",
        ):
            cfg.relay_url = DEFAULT_RELAY_URL
        if not cfg.api_url:
            cfg.api_url = DEFAULT_API_URL
        cfg.relay_auto_connect = True

        # Привязка 9-значного ID к железу (если пользователь не задал свой custom ID вручную)
        digits = "".join(ch for ch in str(cfg.relay_room_id or "") if ch.isdigit())
        has_valid_saved = len(digits) == 9 and digits == str(cfg.relay_room_id).strip()
        if use_hw and cfg.id_source != "custom":
            hw_id = derive_hardware_device_id(namespace=hw_namespace)
            if hw_id:
                cfg.relay_room_id = hw_id
                cfg.id_source = "hardware"
            elif has_valid_saved:
                cfg.relay_room_id = digits
            else:
                reg_id = read_registry_device_id(key_path=registry_key) if use_registry_id else ""
                cfg.relay_room_id = reg_id or generate_device_id()
        elif has_valid_saved:
            cfg.relay_room_id = digits
        else:
            _assign_default_id(cfg)
            return cfg

        if use_registry_id:
            write_registry_device_id(cfg.relay_room_id, key_path=registry_key)
        return cfg
