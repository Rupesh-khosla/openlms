"""Phase 1a: interface counter storage — filter, prune, poll wiring."""
from __future__ import annotations

from datetime import timedelta

from openlms.db import Device, InterfaceCounter, SessionLocal, utcnow
from openlms.drivers.base import InterfaceCounterInfo
from openlms.services.poller import _record_counters, _prune_counters

import pytest


@pytest.fixture(autouse=True)
def _clean_counters_devices():
    """Remove counter-test rows/devices before AND after each test so the
    session DB never leaks fixtures into webapp/topology count assertions."""
    def _wipe():
        with SessionLocal() as s:
            s.query(InterfaceCounter).delete(synchronize_session=False)
            s.query(Device).filter(Device.mgmt_ip.like("10.99.%")).delete(
                synchronize_session=False)
            s.commit()
    _wipe()
    yield
    _wipe()


def _clean() -> None:
    with SessionLocal() as s:
        s.query(InterfaceCounter).delete(synchronize_session=False)
        s.commit()


def _add_device(name: str, ip: str) -> Device:
    with SessionLocal() as s:
        dev = Device(name=name, platform="ios", mgmt_ip=ip)
        s.add(dev)
        s.commit()
        s.refresh(dev)
        return dev


def test_record_counters_filters_boring_rows(database):
    _clean()
    dev = _add_device("counter-dev", "10.99.0.91")
    rows = [
        InterfaceCounterInfo(name="Gi1/0/1", errors_total=0, crc_errors=0,
                             in_util_pct=1.0, out_util_pct=2.0),
        InterfaceCounterInfo(name="Gi1/0/24", errors_total=4822, crc_errors=4822,
                             in_util_pct=3.0, out_util_pct=4.0),
        InterfaceCounterInfo(name="Gi1/0/2", errors_total=0, crc_errors=0,
                             in_util_pct=57.0, out_util_pct=12.0),
        InterfaceCounterInfo(name="Gi1/0/3", errors_total=0, crc_errors=0,
                             in_util_pct=4.0, out_util_pct=9.0),
    ]
    with SessionLocal() as s:
        _record_counters(s, dev.id, rows)
        s.commit()
    with SessionLocal() as s:
        stored = {r.interface_name: r for r in s.query(InterfaceCounter).all()}
    # boring row (low util, no errors) dropped; interesting ones kept
    assert set(stored) == {"Gi1/0/24", "Gi1/0/2"}
    assert stored["Gi1/0/24"].crc_errors == 4822
    assert stored["Gi1/0/2"].in_util_pct == 57.0


def test_record_counters_empty_is_noop(database):
    _clean()
    dev = _add_device("noop-dev", "10.99.0.92")
    with SessionLocal() as s:
        _record_counters(s, dev.id, [])
        s.commit()
    with SessionLocal() as s:
        assert s.query(InterfaceCounter).count() == 0


def test_prune_counters_drops_old_rows(database):
    _clean()
    dev = _add_device("prune-dev", "10.99.0.93")
    old = utcnow() - timedelta(days=10)
    fresh = utcnow() - timedelta(hours=1)
    with SessionLocal() as s:
        for i, ts in enumerate((old, old, fresh)):
            s.add(InterfaceCounter(
                device_id=dev.id, interface_name=f"Gi1/0/{i}",
                errors_total=5, crc_errors=5, recorded_at=ts,
            ))
        s.commit()
    _prune_counters()  # default retention 7 days
    with SessionLocal() as s:
        kept = s.query(InterfaceCounter).all()
    assert len(kept) == 1
    assert kept[0].interface_name == "Gi1/0/2"


def test_poll_device_persists_counters(database):
    from openlms.services.poller import poll_device
    _clean()
    with SessionLocal() as s:
        dev = Device(name="poll-cnt", platform="ios", mgmt_ip="10.99.0.94")
        s.add(dev)
        s.commit()
        dev_id = dev.id
    poll_device(dev_id)
    with SessionLocal() as s:
        stored = {r.interface_name for r in s.query(InterfaceCounter).all()}
    # MockDriver returns Gi1/0/24 (CRC) + Gi1/0/2 (util) as interesting
    assert stored == {"Gi1/0/24", "Gi1/0/2"}
