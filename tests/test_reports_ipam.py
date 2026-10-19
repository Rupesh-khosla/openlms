"""IPAM reports tests: subnet utilization + duplicate IPs, JSON and CSV export."""
from __future__ import annotations

from openlms.db import Device, SessionLocal
from openlms.services import ipam, reports, tracking


def _prime_data() -> None:
    if hasattr(tracking.collect_all, "_pos"):
        del tracking.collect_all._pos
    tracking.collect_all()
    ipam.invalidate_cache()


def test_subnet_utilization_report(seeded):
    _prime_data()
    result = reports.generate("subnet_utilization")
    rows = result["rows"]
    assert rows, "expected subnet utilization rows"
    # new columns present
    for key in ("subnet", "mask", "source", "known_ips", "free_ips",
                "reserved", "capacity", "utilization_pct", "status",
                "gateway", "gateway_source", "devices"):
        assert key in rows[0], f"missing column {key}"
    # capacity math consistent
    for row in rows:
        assert row["capacity"] >= 1
        assert row["known_ips"] >= 0
        assert row["free_ips"] >= 0


def test_subnet_utilization_report_includes_routed(seeded):
    from openlms.services import routing
    tracking.collect_all()
    routing.collect_all()
    ipam.invalidate_cache()
    result = reports.generate("subnet_utilization")
    rows = {r["subnet"]: r for r in result["rows"]}
    # simulator seeds an OSPF routed-only prefix
    assert "172.16.99.0/24" in rows, f"expected 172.16.99.0/24, got {list(rows)[:20]}"
    assert rows["172.16.99.0/24"]["source"] in ("routes", "reservations", "arp_fallback")
    assert rows["172.16.99.0/24"]["known_ips"] == 0


def _add_arp(device_name: str, ip: str, mac: str) -> None:
    from openlms.db import ArpEntry
    with SessionLocal() as session:
        device = session.query(Device).filter_by(name=device_name).first()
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


def test_duplicate_ips_report(seeded):
    _prime_data()
    _add_arp("fw-asa-01", "10.10.0.102", "dead.beef.1234")
    _add_arp("dist-sw-01", "10.10.0.102", "dead.beef.5678")
    try:
        result = reports.generate("duplicate_ips")
        row = next(r for r in result["rows"] if r["ip"] == "10.10.0.102")
        assert row["mac_count"] >= 2
        assert "dead.beef.1234" in row["macs"]
        assert "fw-asa-01" in row["claims"]
        assert row["severity"] == "critical"
        assert row["kind"] in ("conflict", "conflict_same_device", "stale_conflict")
    finally:
        _del_arp("dead.beef.1234")
        _del_arp("dead.beef.5678")


def test_duplicate_ips_report_empty_clean_fleet(seeded):
    _prime_data()
    result = reports.generate("duplicate_ips")
    # clean fleet: no warning/critical; info virtual_gateway may appear but report includes all
    serious = [r for r in result["rows"] if r["severity"] in ("critical", "warning")]
    assert serious == []
    # if only info rows, csv may be non-empty; critical/warning empty is the assertion
    if not result["rows"]:
        assert result["csv"] == ""


def test_ipam_reports_csv_export(seeded, client):
    _prime_data()
    resp = client.get("/api/reports/subnet_utilization?format=csv")
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    assert "subnet,mask,source" in resp.text
    # with a conflict present, header + row export
    _add_arp("fw-asa-01", "10.10.0.102", "dead.beef.1234")
    _add_arp("dist-sw-01", "10.10.0.102", "dead.beef.5678")
    try:
        resp = client.get("/api/reports/duplicate_ips?format=csv")
        assert resp.status_code == 200
        lines = resp.text.strip().splitlines()
        assert lines[0].startswith("ip,mac_count")
        assert any("10.10.0.102" in line for line in lines)
    finally:
        _del_arp("dead.beef.1234")
        _del_arp("dead.beef.5678")


def test_ipam_reports_json_api(seeded, client):
    _prime_data()
    data = client.get("/api/reports/subnet_utilization").json()
    assert data["type"] == "subnet_utilization"
    assert data["count"] >= 1
    data = client.get("/api/reports/duplicate_ips").json()
    assert data["type"] == "duplicate_ips"


def test_ipam_reports_ui_tabs(seeded, client):
    _prime_data()
    r = client.get("/reports?type=subnet_utilization")
    assert r.status_code == 200
    assert b"subnet" in r.content
    r = client.get("/reports?type=duplicate_ips")
    assert r.status_code == 200
    assert b"ip" in r.content.lower()
