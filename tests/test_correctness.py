"""Correctness/data-integrity regressions: driver cleanup, config-version
uniqueness and async settings handlers."""
from __future__ import annotations

import pytest
from sqlalchemy.exc import IntegrityError

from openlms.db import Alert, ConfigVersion, Device, SessionLocal
from openlms.drivers import InventoryInfo
from openlms.services import backup, discovery


class _FakeDriver:
    """Minimal driver double that records whether close() was called."""

    def __init__(self, running: str = "hostname fake\ninterface Gi0/1\n"):
        self.closed = False
        self.running = running

    def reachable(self) -> bool:
        return True

    def get_inventory(self) -> InventoryInfo:
        return InventoryInfo(
            hostname="fake-sw", model="WS-C2960X", serial="FOC123",
            os_version="15.2", os_image="c2960x.bin", uptime="1 day",
        )

    def get_interfaces(self):
        return []

    def get_neighbors(self):
        return []

    def get_running_config(self) -> str:
        return self.running

    def get_startup_config(self) -> str:
        return self.running

    def close(self) -> None:
        self.closed = True


def _make_device(ip: str = "198.51.100.20") -> int:
    with SessionLocal() as session:
        device = Device(name="correctness-test", mgmt_ip=ip, state="managed")
        session.add(device)
        session.commit()
        return device.id


def _cleanup(device_id: int) -> None:
    with SessionLocal() as session:
        session.query(Alert).filter(
            Alert.fingerprint.in_([f"cfgv:{device_id}", f"down:{device_id}"])
        ).delete(synchronize_session=False)
        session.query(ConfigVersion).filter_by(device_id=device_id).delete()
        device = session.get(Device, device_id)
        if device:
            session.delete(device)
        session.commit()


# --------------------------------------------------------------------------- #
# driver lifecycle
# --------------------------------------------------------------------------- #

def test_sync_device_inventory_closes_driver(database, monkeypatch):
    device_id = _make_device()
    fake = _FakeDriver()
    try:
        monkeypatch.setattr(discovery, "get_driver", lambda *a, **kw: fake)
        result = discovery.sync_device_inventory(device_id)
        assert result["status"] == "ok", result
        assert fake.closed is True
    finally:
        _cleanup(device_id)


def test_sync_device_inventory_closes_driver_on_error(database, monkeypatch):
    device_id = _make_device("198.51.100.21")
    fake = _FakeDriver()

    def _boom():
        raise RuntimeError("connection dropped")

    fake.get_inventory = _boom  # type: ignore[assignment]
    try:
        monkeypatch.setattr(discovery, "get_driver", lambda *a, **kw: fake)
        monkeypatch.setattr(discovery.time, "sleep", lambda _seconds: None)
        result = discovery.sync_device_inventory(device_id)
        assert result["status"] == "error"
        assert fake.closed is True
    finally:
        _cleanup(device_id)


def test_discover_from_seed_closes_driver(database, monkeypatch):
    device_id = _make_device("198.51.100.22")
    fake = _FakeDriver()
    try:
        monkeypatch.setattr(discovery, "get_driver", lambda *a, **kw: fake)
        discovery.discover_from_seed(device_id, max_depth=1)
        assert fake.closed is True
    finally:
        _cleanup(device_id)


def test_backup_device_closes_driver(database, monkeypatch):
    device_id = _make_device("198.51.100.23")
    fake = _FakeDriver()
    try:
        monkeypatch.setattr(backup, "get_driver", lambda *a, **kw: fake)
        result = backup.backup_device(device_id)
        assert result["status"] == "ok", result
        assert result["version"] == 1
        assert fake.closed is True
    finally:
        _cleanup(device_id)


# --------------------------------------------------------------------------- #
# config version integrity
# --------------------------------------------------------------------------- #

def test_config_versions_are_unique_per_device(database):
    device_id = _make_device("198.51.100.24")
    try:
        with SessionLocal() as session:
            session.add(ConfigVersion(
                device_id=device_id, version=1, running_text="hostname a\n", size=11))
            session.commit()
        with SessionLocal() as session:
            session.add(ConfigVersion(
                device_id=device_id, version=1, running_text="hostname b\n", size=11))
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()
    finally:
        _cleanup(device_id)


def test_backup_device_retries_a_version_race(database, monkeypatch):
    device_id = _make_device("198.51.100.25")
    with SessionLocal() as session:
        session.add(ConfigVersion(
            device_id=device_id, version=1, running_text="hostname old\n", size=13))
        session.commit()

    fake = _FakeDriver("hostname new\ninterface Gi0/2\n")
    # First two allocations collide with the existing version; the third
    # succeeds with the fresh maximum.
    allocations = iter([1, 1, 2])
    try:
        monkeypatch.setattr(backup, "get_driver", lambda *a, **kw: fake)
        monkeypatch.setattr(backup, "_next_version", lambda session, dev: next(allocations))
        result = backup.backup_device(device_id)
        assert result["status"] == "ok", result
        assert result["version"] == 2
        with SessionLocal() as session:
            versions = sorted(
                v.version for v in session.query(ConfigVersion)
                .filter_by(device_id=device_id).all()
            )
        assert versions == [1, 2]
        assert fake.closed is True
    finally:
        _cleanup(device_id)


# --------------------------------------------------------------------------- #
# async settings handlers
# --------------------------------------------------------------------------- #

def test_api_update_setting_uses_async_body(client):
    try:
        resp = client.put("/api/settings/ping.interval", json={"value": "2.0"})
        assert resp.status_code == 200, resp.text
        assert resp.json()["updated"] is True
        assert resp.json()["value"] == "2.0"
    finally:
        client.put("/api/settings/ping.interval", json={"value": "1.0"})


def test_ui_bulk_settings_update_uses_async_form(client):
    from openlms.services.settings import get_setting
    try:
        resp = client.post(
            "/admin/settings/update",
            data={"setting_ping.interval": "3.0"},
            follow_redirects=False,
        )
        assert resp.status_code == 303
        assert get_setting("ping.interval") == "3.0"
    finally:
        client.post(
            "/admin/settings/update",
            data={"setting_ping.interval": "1.0"},
            follow_redirects=False,
        )
