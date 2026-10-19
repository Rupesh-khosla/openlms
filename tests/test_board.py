"""NOC status board (dashboard replacement) tests."""
from __future__ import annotations

import json
import re
from datetime import timedelta


def test_classify_tier():
    from openlms.services.board import classify_tier

    assert classify_tier("PHHCEDGE-B16") == "Edge"
    assert classify_tier("PHHC-EDGE-CR-1-B") == "Edge"
    assert classify_tier("PHCEDGE-CR5-6-7A") == "Edge"
    assert classify_tier("PHHCEGE-CR48-49") == "Edge"
    assert classify_tier("PHHCEDG-B29") == "Edge"
    assert classify_tier("edge-rtr-01") == "Edge"
    assert classify_tier("PHHCCORE-NIC") == "Core"
    assert classify_tier("PHHCEDGE_NCC_CORE") == "Core"
    assert classify_tier("core-sw-01") == "Core"
    assert classify_tier("PHHCDIST-NIC1") == "Distribution"
    assert classify_tier("PHHCDGE-CRIMINAL-BRA") == "Distribution"
    assert classify_tier("dist-sw-01") == "Distribution"
    assert classify_tier("Central_copy2") == "Router"
    assert classify_tier(None) == "Router"


def test_icon_type_and_tag_label():
    from openlms.db import Device
    from openlms.services.board import icon_type, tag_label

    assert icon_type(Device(name="fw1", mgmt_ip="1.1.1.1", platform="asa")) == "f"
    assert icon_type(Device(name="r1", mgmt_ip="1.1.1.2", platform="ios", role="router")) == "r"
    assert icon_type(Device(name="PHHCEDGE-B16", mgmt_ip="1.1.1.3", platform="ios")) == "s"
    assert tag_label("Edge", "s") == "edge-switch"
    assert tag_label("Router", "f") == "firewall"
    assert tag_label("Core", "r") == "router"
    assert tag_label("Core", "s") == "core-switch"


def _board_payload(html: str) -> dict:
    m = re.search(
        r'<script type="application/json" id="noc-data">(.*?)</script>',
        html,
        re.S,
    )
    assert m, "noc-data payload missing from dashboard HTML"
    return json.loads(m.group(1))


def test_dashboard_renders_board_with_real_data(seeded, client):
    r = client.get("/")
    assert r.status_code == 200
    html = r.text
    assert "OpenLMS" in html  # base shell retained
    assert ".noc-board" in html
    assert 'id="noc-data"' in html

    payload = _board_payload(html)
    devices = payload["devices"]
    assert devices, "board payload has no devices"
    names = [d["name"] for d in devices]
    assert "core-sw-01" in names

    totals = payload["totals"]
    assert totals["total"] == len(devices)
    assert totals["up"] + totals["down"] + totals["unknown"] == totals["total"]

    tiers = payload["tiers"]
    assert sum(t["total"] for t in tiers.values()) == totals["total"]
    for t in tiers.values():
        assert t["up"] + t["down"] + t["unknown"] == t["total"]

    core = next(d for d in devices if d["name"] == "core-sw-01")
    assert core["tier"] == "Core"
    assert core["ip"] == "10.10.0.2"

    # old dashboard panels are gone
    assert "Recent config changes" not in html
    assert "devices_needing_backup" not in html


def test_device_metrics_api_returns_series(seeded, client):
    from openlms.db import Device, Metric, SessionLocal, utcnow

    with SessionLocal() as s:
        dev = s.query(Device).filter_by(name="core-sw-01").first()
        assert dev is not None
        did = dev.id
        # Snapshot pre-existing metrics so we can restore them: the session DB
        # is shared across tests and leftover rows perturb later RCA assertions.
        saved = [
            {
                "device_id": m.device_id,
                "cpu": m.cpu,
                "mem_used": m.mem_used,
                "mem_total": m.mem_total,
                "temp_c": m.temp_c,
                "recorded_at": m.recorded_at,
            }
            for m in s.query(Metric).filter_by(device_id=did)
        ]
        s.query(Metric).filter_by(device_id=did).delete()
        base = utcnow() - timedelta(hours=2)
        for i in range(5):
            s.add(
                Metric(
                    device_id=did,
                    cpu=10.0 + i * 5,
                    mem_used=500.0,
                    mem_total=1000.0,
                    recorded_at=base + timedelta(minutes=30 * i),
                )
            )
        s.commit()

    try:
        r = client.get(f"/api/devices/{did}/metrics?hours=24")
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["device_id"] == did
        assert data["hours"] == 24
        assert len(data["cpu"]) >= 2
        assert data["cpu"][0][1] == 10.0
        assert all(0 <= v <= 100 for _, v in data["mem"])
        assert abs(data["mem"][0][1] - 50.0) < 0.01

        assert client.get("/api/devices/999999/metrics").status_code == 404
    finally:
        with SessionLocal() as s:
            s.query(Metric).filter_by(device_id=did).delete()
            for row in saved:
                s.add(Metric(**row))
            s.commit()


def test_device_metrics_api_requires_auth(client):
    client.cookies.clear()
    r = client.get("/api/devices/1/metrics", follow_redirects=False)
    assert r.status_code in (303, 401)
