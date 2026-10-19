"""User Tracking web/API tests."""
from __future__ import annotations

from openlms.db import Device, SessionLocal
from openlms.services import tracking


def _seed_tracking() -> None:
    # Reset position counter to ensure all devices are collected
    if hasattr(tracking.collect_all, "_pos"):
        del tracking.collect_all._pos
    tracking.collect_all()


def test_tracking_endpoints_api(seeded, client):
    _seed_tracking()
    rows = client.get("/api/tracking/endpoints").json()
    assert rows
    pc01 = next(r for r in rows if r["mac"] == "0050.56aa.0102")
    assert pc01["device"] == "acc-sw-01"
    assert pc01["port"] == "Fa0/1"


def test_tracking_search_api(seeded, client):
    _seed_tracking()
    result = client.get("/api/tracking/search?q=10.10.0.104").json()
    assert result["entries"]
    row = result["entries"][0]
    assert row["mac"] == "0050.56aa.0104"  # phone-03


def test_tracking_moves_api(seeded, client):
    moves = client.get("/api/tracking/moves").json()
    # moves may be empty if no actual device moves have occurred
    assert isinstance(moves, list)


def test_tracking_port_api(seeded, client):
    _seed_tracking()
    r = client.get("/api/tracking/port/acc-sw-01/Fa0/1")
    assert r.status_code == 200
    view = r.json()
    assert view["endpoints"]
    assert view["endpoints"][0]["mac"] == "0050.56aa.0102"
    assert client.get("/api/tracking/port/nope/Fa0/1").status_code == 404


def test_tracking_collect_api(seeded, client):
    r = client.post("/api/tracking/collect")
    assert r.status_code == 200
    body = r.json()
    assert len(body) >= 5  # switches + router collected


def test_tracking_ui_page(seeded, client):
    _seed_tracking()
    r = client.get("/tracking")
    assert r.status_code == 200
    assert b"0050.56aa" in r.content or b"User Tracking" in r.content
    # search page with query
    r = client.get("/tracking?q=0050.56aa.0102")
    assert r.status_code == 200
    assert b"Fa0/1" in r.content


def test_tracking_port_ui_page(seeded, client):
    _seed_tracking()
    r = client.get("/tracking/port/acc-sw-01/Fa0/1")
    assert r.status_code == 200
    assert b"0050.56aa.0102" in r.content
