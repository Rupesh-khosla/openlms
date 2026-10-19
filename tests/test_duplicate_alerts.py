"""Duplicate-IP alert integration tests: raise, dedup, clear, job wiring."""
from __future__ import annotations

import pytest

from openlms.db import Alert, Device, SessionLocal
from openlms.services import ipam, tracking


@pytest.fixture(autouse=True)
def _clean_dup_alerts():
    """The test DB is session-scoped; wipe duplicate-IP alerts around each test
    so lifecycle assertions never see leftovers from a previous test."""
    def _wipe() -> None:
        with SessionLocal() as session:
            session.query(Alert).filter(Alert.kind == "ipam_duplicate_ip").delete()
            session.commit()
    _wipe()
    yield
    _wipe()


def _prime() -> None:
    if hasattr(tracking.collect_all, "_pos"):
        del tracking.collect_all._pos
    tracking.collect_all()
    ipam.invalidate_cache()


def _add_arp(device_name: str, ip: str, mac: str) -> None:
    from openlms.db import ArpEntry
    with SessionLocal() as session:
        device = session.query(Device).filter_by(name=device_name).first()
        assert device is not None, f"device {device_name} not found"
        session.add(ArpEntry(device_id=device.id, ip=ip, mac=mac,
                             interface="inside", age_minutes=0))
        session.commit()
    ipam.invalidate_cache()


def _del_arp(mac: str) -> None:
    from openlms.db import ArpEntry
    with SessionLocal() as session:
        session.query(ArpEntry).filter(ArpEntry.mac == mac).delete()
        session.commit()
    ipam.invalidate_cache()


def _dup_alerts() -> list[Alert]:
    with SessionLocal() as session:
        return session.query(Alert).filter_by(kind="ipam_duplicate_ip")\
            .order_by(Alert.opened_at.desc()).all()


def test_duplicate_raises_critical_alert(seeded):
    _prime()
    _add_arp("fw-asa-01", "10.10.0.102", "dead.beef.1234")
    _add_arp("dist-sw-01", "10.10.0.102", "dead.beef.5678")
    try:
        result = ipam.check_duplicate_alerts()
        assert result["duplicates"] == 1
        assert result["raised"] == 1
        alerts = _dup_alerts()
        assert len(alerts) == 1
        a = alerts[0]
        assert a.severity == "critical"
        assert a.status == "active"
        assert a.fingerprint == "ipam_dup:10.10.0.102"
        assert "10.10.0.102" in a.message
        assert "dead.beef.1234" in (a.detail or "")
        assert a.device_id is not None  # attached to a claiming device
    finally:
        _del_arp("dead.beef.1234")
        _del_arp("dead.beef.5678")


def test_duplicate_dedup_no_new_alert(seeded):
    _prime()
    _add_arp("fw-asa-01", "10.10.0.102", "dead.beef.1234")
    _add_arp("dist-sw-01", "10.10.0.102", "dead.beef.5678")
    try:
        ipam.check_duplicate_alerts()
        ipam.check_duplicate_alerts()  # second run: same conflict
        result = ipam.check_duplicate_alerts()  # third run
        assert result["duplicates"] == 1
        assert result["raised"] == 0
        assert len(_dup_alerts()) == 1  # still one alert, not three
    finally:
        _del_arp("dead.beef.1234")
        _del_arp("dead.beef.5678")


def test_duplicate_clears_when_resolved(seeded):
    _prime()
    _add_arp("fw-asa-01", "10.10.0.102", "dead.beef.1234")
    _add_arp("dist-sw-01", "10.10.0.102", "dead.beef.5678")
    ipam.check_duplicate_alerts()
    assert len([a for a in _dup_alerts() if a.status == "active"]) == 1
    # resolve the conflict
    _del_arp("dead.beef.1234")
    _del_arp("dead.beef.5678")
    result = ipam.check_duplicate_alerts()
    assert result["cleared"] == 1
    alerts = _dup_alerts()
    assert len(alerts) == 1
    assert alerts[0].status == "cleared"
    assert alerts[0].cleared_at is not None


def test_clear_survives_acknowledged_state(seeded):
    """An acknowledged duplicate alert still clears when the conflict resolves."""
    _prime()
    _add_arp("fw-asa-01", "10.10.0.102", "dead.beef.1234")
    _add_arp("dist-sw-01", "10.10.0.102", "dead.beef.5678")
    ipam.check_duplicate_alerts()
    with SessionLocal() as session:
        alert = session.query(Alert).filter_by(fingerprint="ipam_dup:10.10.0.102").first()
        alert.status = "acknowledged"
        session.commit()
    _del_arp("dead.beef.1234")
    _del_arp("dead.beef.5678")
    ipam.check_duplicate_alerts()
    assert _dup_alerts()[0].status == "cleared"


def test_clean_fleet_no_alerts(seeded):
    _prime()
    result = ipam.check_duplicate_alerts()
    # return shape includes total_conflicts (info/virtual excluded from duplicates)
    assert result["duplicates"] == 0
    assert result["raised"] == 0
    assert result["cleared"] == 0
    assert _dup_alerts() == []


def test_job_kind_wired(seeded):
    from openlms.services.jobs import execute_job
    _prime()
    _add_arp("fw-asa-01", "10.30.0.55", "dead.beef.9999")
    _add_arp("dist-sw-01", "10.30.0.55", "dead.beef.8888")
    try:
        result = execute_job("duplicate_ip_check", {})
        assert result["duplicates"] == 1 and result["raised"] == 1
        assert _dup_alerts()[0].fingerprint == "ipam_dup:10.30.0.55"
    finally:
        _del_arp("dead.beef.9999")
        _del_arp("dead.beef.8888")


def test_default_job_seeded(database):
    from openlms.db import Job
    with SessionLocal() as session:
        job = session.query(Job).filter_by(kind="duplicate_ip_check").first()
        assert job is not None
        assert job.enabled is True
        assert "every:" in (job.schedule or "")


def test_alert_api_lifecycle(seeded, client):
    _prime()
    _add_arp("fw-asa-01", "10.10.0.102", "dead.beef.1234")
    _add_arp("dist-sw-01", "10.10.0.102", "dead.beef.5678")
    try:
        ipam.check_duplicate_alerts()
        alerts = client.get("/api/alerts?status=active").json()
        dup = [a for a in alerts if a["kind"] == "ipam_duplicate_ip"]
        assert len(dup) == 1
        # acknowledge via API
        resp = client.post(f"/api/alerts/{dup[0]['id']}/ack", json={"acknowledged_by": "admin"})
        assert resp.status_code == 200
        assert resp.json()["status"] == "acknowledged"
        # resolve conflict -> cleared on next check
        _del_arp("dead.beef.1234")
        _del_arp("dead.beef.5678")
        ipam.check_duplicate_alerts()
        alerts = client.get("/api/alerts").json()
        dup = [a for a in alerts if a["kind"] == "ipam_duplicate_ip"]
        assert dup[0]["status"] == "cleared"
    finally:
        _del_arp("dead.beef.1234")
        _del_arp("dead.beef.5678")
