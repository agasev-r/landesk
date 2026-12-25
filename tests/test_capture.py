"""Тесты захвата экрана, tile-diff кодирования и структур ввода Windows."""

from __future__ import annotations

import ctypes
import io
import sys

from PIL import Image, ImageChops, ImageDraw

from landesk.capture import (
    ScreenCapturer,
    TileDiffer,
    list_monitors,
    unpack_frame_full,
    unpack_frame_tiles,
)
from landesk.input_ctrl import INPUT
from landesk.network import MsgType


def test_input_struct_size_on_64bit_windows():
    if sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(INPUT) == 40


def test_list_monitors_and_screen_capturer():
    monitors = list_monitors()
    assert len(monitors) >= 1
    m0 = monitors[0]
    assert m0.width > 0 and m0.height > 0

    capturer = ScreenCapturer()
    try:
        img = capturer.capture(m0, scale=0.5, draw_cursor=True)
        assert isinstance(img, Image.Image)
        assert img.mode == "RGB"
        assert img.width > 0 and img.height > 0
    finally:
        capturer.close()


def test_tile_differ_full_noop_partial_reconstruction():
    differ = TileDiffer(tile_size=128)
    w, h = 512, 384
    base = Image.new("RGB", (w, h), (20, 30, 40))

    # 1. Первый кадр -> FRAME_FULL
    res1 = differ.encode_diff(base, monitor_idx=0, quality=85)
    assert res1 is not None
    mt1, payload1 = res1
    assert mt1 == MsgType.FRAME_FULL
    _, rw, rh, jbytes = unpack_frame_full(payload1)
    assert (rw, rh) == (w, h)
    reconstructed = Image.open(io.BytesIO(jbytes)).convert("RGB")

    # 2. Идентичный кадр -> None
    assert differ.encode_diff(base, monitor_idx=0, quality=85) is None

    # 3. Небольшое изменение в одном тайле -> FRAME_TILES
    modified = base.copy()
    draw = ImageDraw.Draw(modified)
    draw.rectangle([10, 10, 60, 60], fill=(240, 60, 50))
    res3 = differ.encode_diff(modified, monitor_idx=0, quality=90)
    assert res3 is not None
    mt3, payload3 = res3
    assert mt3 == MsgType.FRAME_TILES
    _, tw, th, tiles = unpack_frame_tiles(payload3)
    assert (tw, th) == (w, h)
    assert 1 <= len(tiles) <= 2

    for tx, ty, tbytes in tiles:
        timg = Image.open(io.BytesIO(tbytes)).convert("RGB")
        reconstructed.paste(timg, (tx, ty))

    # Проверяем, что изменённый участок действительно красный после реконструкции
    r, g, b = reconstructed.getpixel((30, 30))
    assert r > 200 and g < 90 and b < 90
    diff_bg = ImageChops.difference(
        reconstructed.crop((256, 200, 350, 300)),
        modified.crop((256, 200, 350, 300)),
    )
    assert max(diff_bg.getextrema()[0][1], diff_bg.getextrema()[1][1], diff_bg.getextrema()[2][1]) < 15
