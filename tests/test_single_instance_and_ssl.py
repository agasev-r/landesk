"""Тесты защиты от повторного запуска (SingleInstanceGuard) и SSL-контекста с certifi."""

from __future__ import annotations

import sys
import threading
import uuid

import pytest

from landesk.relay import _create_ssl_context
from landesk.single_instance import SingleInstanceGuard


@pytest.mark.skipif(sys.platform != "win32", reason="Windows mutex/event only")
def test_single_instance_guard_blocks_second_and_wakes_first():
    uid = uuid.uuid4().hex
    mutex = f"Local\\LanDesk_TestMutex_{uid}"
    event = f"Local\\LanDesk_TestEvent_{uid}"

    g1 = SingleInstanceGuard(mutex_name=mutex, wake_event_name=event)
    g2 = SingleInstanceGuard(mutex_name=mutex, wake_event_name=event)
    g3 = SingleInstanceGuard(mutex_name=mutex, wake_event_name=event)
    woke = threading.Event()
    try:
        assert g1.acquire() is True
        g1.start_wake_listener(woke.set)

        # Повторный запуск должен вернуть False и разбудить первый экземпляр
        assert g2.acquire() is False
        assert woke.wait(timeout=2.0) is True

        # После освобождения первый слот снова свободен
        g1.release()
        assert g3.acquire() is True
    finally:
        g3.release()
        g2.release()
        g1.release()


def test_ssl_context_loads_certifi_roots():
    ctx = _create_ssl_context()
    certs = ctx.get_ca_certs()
    assert len(certs) > 50
