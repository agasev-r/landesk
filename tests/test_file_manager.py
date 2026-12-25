"""Тесты буфера обмена файлов (CF_HDROP) и двухпанельного файлового менеджера."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from PIL import Image

from landesk.capture import MonitorInfo
from landesk.client import RemoteClient
from landesk.config import AppConfig, SecretBox
from landesk.input_ctrl import (
    get_clipboard_files,
    get_clipboard_payload,
    get_clipboard_text,
    set_clipboard_files,
    set_clipboard_text,
)
from landesk.server import HostServer


class _DummyCapturer:
    def capture(self, monitor: MonitorInfo, scale: float = 1.0, draw_cursor: bool = True) -> Image.Image:
        return Image.new("RGB", (128, 96), (240, 240, 245))

    def close(self) -> None:
        pass


class _DummyInput:
    def handle_mouse(self, event: dict, monitor: MonitorInfo) -> None:
        pass

    def handle_key(self, event: dict) -> None:
        pass


@pytest.mark.skipif(sys.platform != "win32", reason="Windows CF_HDROP only")
def test_win32_clipboard_files_roundtrip(tmp_path: Path):
    prev_files = get_clipboard_files()
    prev_text = get_clipboard_text() if not prev_files else ""
    try:
        f1 = tmp_path / "документ_1.txt"
        f2 = tmp_path / "report.bin"
        f1.write_text("Привіт світ!", encoding="utf-8")
        f2.write_bytes(b"\x00\x01\x02\x03\xfe\xff")

        assert set_clipboard_files([str(f1), str(f2)]) is True
        got = get_clipboard_files()
        assert {str(Path(p).resolve()) for p in got} == {str(f1.resolve()), str(f2.resolve())}

        kind, payload = get_clipboard_payload()
        assert kind == "files"
        assert len(payload) == 2
    finally:
        if prev_files:
            set_clipboard_files(prev_files)
        elif prev_text:
            set_clipboard_text(prev_text)


def _make_fs_server(tmp_path: Path):
    box = SecretBox(tmp_path / "secret.key")
    cfg = AppConfig(port=0, password_mode="dynamic", default_fps=5)
    clip_state = {"text": "", "files": []}
    server = HostServer(
        cfg,
        box,
        capture_factory=_DummyCapturer,
        input_controller=_DummyInput(),
        monitors_provider=lambda: [MonitorInfo(0, "Mon 1", 0, 0, 128, 96, True)],
        clipboard_getter=lambda: clip_state["text"],
        clipboard_setter=lambda t: clip_state.__setitem__("text", t) or True,
        clipboard_files_getter=lambda: list(clip_state["files"]),
        clipboard_files_setter=lambda ps: clip_state.__setitem__("files", list(ps)) or True,
        downloads_dir=tmp_path / "downloads",
    )
    port = server.start(0)
    return server, port, clip_state


def test_remote_fs_crud_and_bidirectional_folder_transfer(tmp_path: Path):
    server, port, clip_state = _make_fs_server(tmp_path)
    remote_root = tmp_path / "remote_root"
    local_root = tmp_path / "local_root"
    local_dl = tmp_path / "local_downloads"
    remote_root.mkdir()
    local_root.mkdir()
    local_dl.mkdir()

    try:
        client = RemoteClient("127.0.0.1", port, server.get_dynamic_pin())
        assert client.connect(timeout=3.0)["ok"] is True

        # 1. Drives & shortcuts
        drives_info = client.fs_drives()
        assert drives_info["drives"]
        assert "home" in drives_info["shortcuts"]
        assert "temp_clip" in drives_info["shortcuts"]

        # 2. mkdir, list, rename, delete
        new_dir = remote_root / "sub_a"
        client.fs_mkdir(str(new_dir))
        assert new_dir.is_dir()

        listing = client.fs_list(str(remote_root))
        assert [e["name"] for e in listing["entries"]] == ["sub_a"]

        client.fs_rename(str(new_dir), "sub_renamed")
        renamed = remote_root / "sub_renamed"
        assert renamed.is_dir()

        # 3. Upload local multi-file + nested folder + empty folder -> remote
        proj = local_root / "my_project"
        (proj / "nested").mkdir(parents=True)
        (proj / "empty_sub").mkdir(parents=True)
        (proj / "root.txt").write_text("Кореневий файл", encoding="utf-8")
        big_bytes = bytes(range(256)) * 550  # ~140 KB (multi-chunk)
        (proj / "nested" / "data.bin").write_bytes(big_bytes)
        single_file = local_root / "single.log"
        single_file.write_text("log-line", encoding="utf-8")

        created_remote = client.upload_paths([proj, single_file], str(renamed), overwrite=True, silent=True)
        assert len(created_remote) == 2
        assert (renamed / "my_project" / "root.txt").read_text(encoding="utf-8") == "Кореневий файл"
        assert (renamed / "my_project" / "nested" / "data.bin").read_bytes() == big_bytes
        assert (renamed / "my_project" / "empty_sub").is_dir()
        assert (renamed / "single.log").read_text(encoding="utf-8") == "log-line"

        # 4. Download remote folder + file -> local
        downloaded = client.download_paths(
            [str(renamed / "my_project"), str(renamed / "single.log")],
            local_dl,
            overwrite=True,
        )
        assert len(downloaded) == 2
        assert (local_dl / "my_project" / "root.txt").read_text(encoding="utf-8") == "Кореневий файл"
        assert (local_dl / "my_project" / "nested" / "data.bin").read_bytes() == big_bytes
        assert (local_dl / "my_project" / "empty_sub").is_dir()
        assert (local_dl / "single.log").read_text(encoding="utf-8") == "log-line"

        # 5. Clipboard file sync RPCs: remote -> local
        clip_state["files"] = [str(renamed / "my_project")]
        inspect_res = client.fs_clip_inspect()
        assert inspect_res["kind"] == "files"
        assert inspect_res["file_count"] == 2
        assert inspect_res["total_bytes"] == len("Кореневий файл".encode("utf-8")) + len(big_bytes)

        clip_dl = tmp_path / "clip_dl"
        pulled = client.download_paths(inspect_res["top_paths"], clip_dl)
        assert (pulled[0] / "nested" / "data.bin").read_bytes() == big_bytes

        # 6. Clipboard file sync RPCs: local -> remote
        remote_clip_dir = tmp_path / "remote_clip"
        remote_clip_dir.mkdir()
        pushed_paths = client.upload_paths([single_file], str(remote_clip_dir), silent=True)
        assert client.fs_clip_set_files(pushed_paths) is True
        assert clip_state["files"] == pushed_paths

        # 7. Delete remote directory
        del_res = client.fs_delete([str(renamed)])
        assert del_res["deleted"] == 1
        assert not renamed.exists()

        client.disconnect()
    finally:
        server.stop()
