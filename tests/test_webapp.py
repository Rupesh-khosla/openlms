"""Web app + REST API tests."""
from __future__ import annotations

from openlms.db import Device, SessionLocal


def _device_id(name: str) -> int:
    with SessionLocal() as session:
        return session.query(Device).filter_by(name=name).first().id


def test_unauthenticated_redirects(client):
    client.cookies.clear()
    r = client.get("/", follow_redirects=False)
    assert r.status_code in (303, 401)


def test_login_logout_flow(client):
    r = client.post("/api/auth/login",
                    json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401
    r = client.post("/api/auth/login",
                    json={"username": "admin", "password": "admin123"})
    assert r.status_code == 200
    me = client.get("/api/auth/me").json()
    assert me["role"] == "admin"
    r = client.post("/api/auth/logout")
    assert r.status_code == 200


def test_devices_api(seeded, client):
    from openlms.services import poller
    devices = client.get("/api/devices").json()
    assert len(devices) == 8
    names = {d["name"] for d in devices}
    assert "core-sw-01" in names
    dev_id = _device_id("core-sw-01")
    # Ensure the device is polled to get interfaces
    poller.poll_device(dev_id)
    detail = client.get(f"/api/devices/{dev_id}").json()
    assert detail["interfaces"], "interfaces should be synced"
    assert detail["neighbors"], "neighbors should be synced"


def test_device_add_and_delete(client):
    payload = {"name": "lab-sw-99", "mgmt_ip": "10.99.0.1", "platform": "ios"}
    r = client.post("/api/devices", json=payload)
    assert r.status_code == 200
    created = r.json()
    assert created["name"] == "lab-sw-99"
    r = client.delete(f"/api/devices/{created['id']}")
    assert r.status_code == 200
    assert client.get("/api/devices").json()  # still reachable
    names = [d["name"] for d in client.get("/api/devices").json()]
    assert "lab-sw-99" not in names


def test_alerts_ack_flow(fleet, client):
    from openlms.services.syslog import ingest_line
    # Use a known device IP from the seeded fleet (core-sw-01)
    ingest_line("seq: 123: *Mar  1 10:20:30.456: %LINK-3-UPDOWN: Interface Gi0/5, changed state to down", source_ip="10.10.0.2")
    alerts = client.get("/api/alerts?status=active").json()
    assert any(a["kind"] == "interface_down" for a in alerts)
    target = next(a for a in alerts if a["kind"] == "interface_down")
    r = client.post(f"/api/alerts/{target['id']}/ack",
                    json={"acknowledged_by": "tester"})
    assert r.status_code == 200
    assert r.json()["status"] == "acknowledged"


def test_topology_graph_api(seeded, client):
    g = client.get("/api/topology/graph").json()
    assert len(g["nodes"]) == 8
    assert len(g["links"]) >= 6
    events = client.get("/api/topology/events").json()
    assert isinstance(events, list)


def test_stp_api(seeded, client):
    rows = client.get("/api/stp").json()
    assert rows, "STP instances should exist after seeding"
    root_rows = [r for r in rows if r["is_root"]]
    assert root_rows, "at least one root instance expected"


def test_compliance_api(seeded, client):
    run = client.post("/api/compliance/run").json()
    assert run["checked"] > 0
    results = client.get("/api/compliance/results").json()
    assert results
    assert all(isinstance(r["compliant"], bool) for r in results)


def test_reports_api(seeded, client):
    r = client.get("/api/reports/inventory")
    assert r.status_code == 200
    assert r.json()["count"] == 8
    r = client.get("/api/reports/inventory?format=csv")
    assert r.status_code == 200
    assert "core-sw-01" in r.text
    assert r.headers["content-type"].startswith("text/csv")


def test_jobs_api_and_run(seeded, client):
    jobs = client.get("/api/jobs").json()
    assert jobs, "default jobs should be seeded"
    backup_job = next(j for j in jobs if j["kind"] == "backup")
    r = client.post(f"/api/jobs/{backup_job['id']}/run")
    assert r.status_code == 200
    assert r.json()["status"] == "success"
    runs = client.get(f"/api/jobs/{backup_job['id']}/runs").json()
    assert runs and runs[0]["status"] == "success"


def test_ui_pages_render(seeded, client):
    for path in ("/", "/devices", "/configs", "/topology", "/alerts",
                 "/syslog", "/compliance", "/reports", "/jobs", "/admin"):
        r = client.get(path)
        assert r.status_code == 200, f"{path} failed: {r.status_code}"
        assert b"OpenLMS" in r.content or b"openlms" in r.content.lower()


def test_devices_page_is_inventory_first(seeded, client):
    r = client.get("/devices")
    assert r.status_code == 200
    # Config history moved off this page; add/scan lives in a dialog.
    assert "Config history" not in r.text
    assert "Add or scan devices" in r.text
    assert 'id="device-add-dialog"' in r.text
    assert 'id="classify-result"' in r.text


def test_devices_inventory_paginates(seeded, client):
    import math

    prefix = "page-test-"
    with SessionLocal() as session:
        for i in range(55):
            session.add(Device(
                name=f"{prefix}{i:02d}", mgmt_ip=f"198.51.100.{i + 1}",
                platform="ios", source="manual",
            ))
        session.commit()
        total = session.query(Device).count()

    try:
        r1 = client.get("/devices?per_page=50&page=1&sort=name&order=asc")
        assert r1.status_code == 200
        assert r1.text.count('data-device-id="') == min(total, 50)
        assert f"Showing 1–{min(total, 50)} of {total}" in r1.text
        assert "Page 1 of" in r1.text
        assert 'aria-label="Device inventory pages"' in r1.text

        pages = math.ceil(total / 50)
        r2 = client.get("/devices?per_page=50&page=2&sort=name&order=asc")
        assert r2.status_code == 200
        assert r2.text.count('data-device-id="') == total - 50
        assert f"Page 2 of {pages}" in r2.text

        # 100 rows per page collapses a small inventory onto one page, but the
        # size control stays reachable so the user can switch back to 50.
        r100 = client.get("/devices?per_page=100&page=1&sort=name&order=asc")
        assert r100.status_code == 200
        assert r100.text.count('data-device-id="') == min(total, 100)
        assert 'aria-label="Device inventory pages"' in r100.text
        assert "Page 1 of 1" in r100.text
        assert 'rel="next"' not in r100.text
        assert '<option value="50"' in r100.text

        # Out-of-range pages clamp to the last page instead of rendering empty.
        rmax = client.get("/devices?per_page=50&page=999&sort=name&order=asc")
        assert rmax.status_code == 200
        assert f"Page {pages} of {pages}" in rmax.text
        assert rmax.text.count('data-device-id="') == total - (pages - 1) * 50

        # Unknown page sizes and page numbers fall back instead of erroring.
        rbad = client.get("/devices?per_page=999&page=0&sort=bogus&order=sideways")
        assert rbad.status_code == 200
        assert "Page 1 of" in rbad.text
        assert '<option value="50" selected' in rbad.text
    finally:
        with SessionLocal() as session:
            session.query(Device).filter(
                Device.name.like(f"{prefix}%")
            ).delete(synchronize_session=False)
            session.commit()


def test_devices_inventory_search(seeded, client):
    prefix = "inv-search-"
    with SessionLocal() as session:
        session.add_all([
            Device(name=f"{prefix}alpha", mgmt_ip="198.51.100.71", platform="ios",
                   model="C2960X-24TS-L", serial="FOCSRCH0001", site="NorthDC", source="manual"),
            Device(name=f"{prefix}beta", mgmt_ip="198.51.100.72", platform="ios",
                   model="C9200L-24T-4X", serial="FOCSRCH0002", site="SouthDC", source="manual"),
        ])
        session.commit()
    try:
        # Case-insensitive substring across name, IP, model, serial, and site.
        for term, expect, hide in (
            ("INV-SEARCH-ALPHA", prefix + "alpha", prefix + "beta"),
            ("198.51.100.72", prefix + "beta", prefix + "alpha"),
            ("c9200l-24t", prefix + "beta", prefix + "alpha"),
            ("focsrch0001", prefix + "alpha", prefix + "beta"),
            ("southdc", prefix + "beta", prefix + "alpha"),
        ):
            r = client.get("/devices", params={"q": term})
            assert r.status_code == 200, term
            assert r.text.count('data-device-id="') == 1, term
            assert expect in r.text and hide not in r.text, term
            assert 'aria-label="Search devices"' in r.text
            assert f'value="{term}"' in r.text
            assert "of 1 device matching" in r.text
            # Filter survives a sort-header click.
            assert f"q={term.lower()}" in r.text.lower()

        # LIKE wildcards are literal, not patterns that match the whole table.
        r = client.get("/devices", params={"q": "%"})
        assert r.status_code == 200
        assert r.text.count('data-device-id="') == 0
        assert "No devices match “%”." in r.text
        assert "clear the search" in r.text

        # Clearing the search returns the unfiltered inventory.
        r = client.get("/devices")
        assert r.status_code == 200
        assert prefix + "alpha" in r.text and prefix + "beta" in r.text
        assert "matching" not in r.text
    finally:
        with SessionLocal() as session:
            session.query(Device).filter(
                Device.name.like(f"{prefix}%")
            ).delete(synchronize_session=False)
            session.commit()


def test_devices_inventory_search_paginates(seeded, client):
    prefix = "inv-search-pg-"
    marker = "inv-search-pg"
    with SessionLocal() as session:
        for i in range(55):
            session.add(Device(
                name=f"{prefix}{i:02d}", mgmt_ip=f"198.51.100.{101 + i}",
                platform="ios", source="manual",
            ))
        session.commit()
    try:
        r1 = client.get("/devices", params={"q": marker, "per_page": 50, "page": 1})
        assert r1.status_code == 200
        assert r1.text.count('data-device-id="') == 50
        assert "Showing 1–50 of 55 devices matching" in r1.text
        assert 'rel="next"' in r1.text
        assert f"q={marker}" in r1.text
        assert f'name="q" value="{marker}"' in r1.text

        r2 = client.get("/devices", params={"q": marker, "per_page": 50, "page": 2})
        assert r2.status_code == 200
        assert r2.text.count('data-device-id="') == 5
        assert "Page 2 of 2" in r2.text
        assert 'rel="prev"' in r2.text
        assert f"q={marker}" in r2.text
    finally:
        with SessionLocal() as session:
            session.query(Device).filter(
                Device.name.like(f"{prefix}%")
            ).delete(synchronize_session=False)
            session.commit()


def test_devices_inventory_gmail_search_operators(seeded, client):
    from datetime import timedelta

    from openlms.db import utcnow

    prefix = "inv-gs-"
    now = utcnow()
    with SessionLocal() as session:
        session.add_all([
            Device(
                name=f"{prefix}core", mgmt_ip="198.51.100.81", platform="ios-xe",
                model="C9200L-24T-4G", serial="FOCGS0001",
                os_version="17.3.4", role="core", site="North DC",
                location="Rack A", state="managed", status="up",
                source="manual", consecutive_failures=0,
                last_backup=now - timedelta(days=1),
            ),
            Device(
                name=f"{prefix}edge", mgmt_ip="198.51.100.82", platform="ios",
                model="C2960X-24TS-L", serial=None, os_version="15.2(7)E3",
                role="edge", site="South DC", location="Rack B",
                state="managed", status="down", source="range_scan",
                consecutive_failures=4, last_backup=None,
            ),
            Device(
                name=f"{prefix}fw", mgmt_ip="198.51.100.83", platform="asa",
                model=None, serial="FOCGS0003", os_version=None,
                role="firewall", site=None, location=None, state="managed",
                status="up", source="manual", consecutive_failures=0,
                last_backup=now - timedelta(days=40),
            ),
        ])
        session.commit()

    def get(q):
        r = client.get("/devices", params={"q": q})
        assert r.status_code == 200, q
        return r

    def count(r):
        return r.text.count('data-device-id="')

    try:
        # Field filter, plus the query is kept raw in the box and encoded in
        # sort/header links so the operator survives navigation.
        r = get("model:C9200L")
        assert count(r) == 1
        assert prefix + "core" in r.text and prefix + "edge" not in r.text
        assert "of 1 device matching" in r.text
        assert 'value="model:C9200L"' in r.text
        assert "q=model%3ac9200l" in r.text.lower()
        assert 'class="gs-warnings"' not in r.text

        # OR inside a group.
        r = get(f"{prefix} (role:firewall OR role:core)")
        assert count(r) == 2
        assert prefix + "core" in r.text and prefix + "fw" in r.text
        assert prefix + "edge" not in r.text

        # Negated quoted field value; a device with NULL site is kept because
        # it does not match "South DC".
        r = get(f'{prefix} -site:"South DC"')
        assert count(r) == 2
        assert prefix + "core" in r.text and prefix + "fw" in r.text

        # Negated group combining status and site.
        r = get(f'{prefix} -(status:down OR site:"South DC")')
        assert count(r) == 2
        assert prefix + "edge" not in r.text

        # Quoted phrase.
        r = get(f'{prefix} "North DC"')
        assert count(r) == 1
        assert prefix + "core" in r.text

        # is: / has: predicates.
        r = get(f"{prefix} is:down")
        assert count(r) == 1 and prefix + "edge" in r.text
        r = get(f"{prefix} is:failing")
        assert count(r) == 1 and prefix + "edge" in r.text
        r = get(f"{prefix} has:serial")
        assert count(r) == 2
        assert prefix + "core" in r.text and prefix + "fw" in r.text
        r = get(f"{prefix} -has:serial")
        assert count(r) == 1 and prefix + "edge" in r.text

        # Date operators on last_backup.
        r = get(f"{prefix} newer_than:7d")
        assert count(r) == 1 and prefix + "core" in r.text
        r = get(f"{prefix} older_than:30d")
        assert count(r) == 1 and prefix + "fw" in r.text
        r = get(f"{prefix} after:2000-01-01")
        assert count(r) == 2
        assert prefix + "edge" not in r.text
        r = get(f"{prefix} before:2000-01-01")
        assert count(r) == 0
        assert "No devices match" in r.text

        # Unknown keyword:value is literal text (Gmail behaviour): no warning,
        # just no matches. LIKE wildcards stay literal too.
        r = get(f"{prefix} bogus:value")
        assert count(r) == 0
        assert 'class="gs-warnings"' not in r.text
        r = get(f"{prefix} %")
        assert count(r) == 0

        # Invalid recognised filters show a note and match no devices.
        r = get(f"{prefix} is:bogus")
        assert count(r) == 0
        assert 'class="gs-warnings"' in r.text
        assert "Unknown is: filter" in r.text
        assert "No devices match" in r.text
        r = get(f"{prefix} after:2026-13-40")
        assert count(r) == 0
        assert "Invalid date in after" in r.text
        r = get(f"{prefix} has:nope")
        assert count(r) == 0
        assert "Unknown has: filter" in r.text

        # Malformed syntax warns but recovers and still shows matches.
        r = get(f"({prefix}core")
        assert count(r) == 1
        assert "Missing closing parenthesis" in r.text
        r = get(f"{prefix} name:")
        assert count(r) == 0
        assert "Missing value after" in r.text
    finally:
        with SessionLocal() as session:
            session.query(Device).filter(
                Device.name.like(f"{prefix}%")
            ).delete(synchronize_session=False)
            session.commit()


def test_alerts_page_tiles_and_filters(seeded, client):
    from openlms.services.syslog import ingest_line
    ingest_line(
        "seq: 1: *Mar 1 10:00:00: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
        source_ip="10.10.0.2",
    )
    r = client.get("/alerts")
    assert r.status_code == 200
    assert b"tile-value" in r.content
    assert b"Active" in r.content and b"Critical" in r.content
    # The page opens on the working set, not on the cleared archive.
    assert b"Active alerts" in r.content
    r = client.get("/alerts?status=active")
    assert r.status_code == 200
    r = client.get("/alerts?severity=critical")
    assert r.status_code == 200
    r = client.get("/alerts?q=nonexistent-xyz-abc")
    assert r.status_code == 200
    assert "No alerts match".encode() in r.content
    assert b"nonexistent-xyz-abc" in r.content


def test_alerts_defaults_to_active_and_search_spans_states(seeded, client):
    from openlms.db import SessionLocal
    from openlms.services import alerts as alertsvc

    dev_id = _device_id("core-sw-01")
    token = "cleared-probe-zz"
    with SessionLocal() as session:
        alert = alertsvc.raise_alert(
            session, dev_id, "interface_down", "warning",
            f"{token} old link failure", fingerprint=token, notify=False,
        )
        session.commit()
        alertsvc.clear_alert(session, token)
        session.commit()

    default = client.get("/alerts")
    assert default.status_code == 200
    assert token.encode() not in default.content

    found = client.get(f"/alerts?q={token}")
    assert found.status_code == 200
    assert token.encode() in found.content
    assert b"Search results for" in found.content


def test_alert_search_puts_open_rows_before_cleared_history(seeded, client):
    """A search across states must not bury open work under cleared rows."""
    from openlms.db import SessionLocal
    from openlms.services import alerts as alertsvc

    dev_id = _device_id("core-sw-01")
    term = "order-probe-zz"
    with SessionLocal() as session:
        alertsvc.raise_alert(
            session, dev_id, "interface_down", "warning",
            f"active {term}", fingerprint=f"{term}:active", notify=False,
        )
        session.commit()
        alertsvc.raise_alert(
            session, dev_id, "interface_down", "warning",
            f"cleared {term}", fingerprint=f"{term}:cleared", notify=False,
        )
        session.commit()
        alertsvc.clear_alert(session, f"{term}:cleared")
        session.commit()

    body = client.get(f"/alerts?q={term}").text
    assert f"active {term}" in body and f"cleared {term}" in body
    assert body.index(f"active {term}") < body.index(f"cleared {term}")


def test_alerts_paginates_and_clamps_page(seeded, client):
    from openlms.db import SessionLocal
    from openlms.services import alerts as alertsvc

    dev_id = _device_id("core-sw-01")
    token = "pager-probe-zz"
    with SessionLocal() as session:
        for i in range(55):
            alertsvc.raise_alert(
                session, dev_id, "interface_down", "warning",
                f"{token} row {i}", fingerprint=f"{token}:{i}", notify=False,
            )
        session.commit()

    first = client.get(f"/alerts?q={token}")
    assert first.status_code == 200
    assert "Showing 1\u201350 of 55".encode() in first.content
    assert b"Page 1 of 2" in first.content
    assert first.content.count(b'class="alert-main') == 50

    second = client.get(f"/alerts?q={token}&page=2")
    assert second.status_code == 200
    assert "Showing 51\u201355 of 55".encode() in second.content
    assert b"Page 2 of 2" in second.content
    assert second.content.count(b'class="alert-main') == 5

    clamped = client.get(f"/alerts?q={token}&page=99")
    assert clamped.status_code == 200
    assert b"Page 2 of 2" in clamped.content


def test_alert_columns_and_message_follow_scope(seeded, client):
    """Status appears only in mixed results; Actions only where actionable."""
    from openlms.db import SessionLocal
    from openlms.services import alerts as alertsvc

    dev_id = _device_id("core-sw-01")
    with SessionLocal() as session:
        alertsvc.raise_alert(
            session, dev_id, "interface_down", "warning",
            "core-sw-01: interface Gi9/9 down",
            fingerprint="columns:active", notify=False,
        )
        session.commit()
        alertsvc.raise_alert(
            session, dev_id, "interface_down", "warning",
            "core-sw-01: interface Gi9/8 down",
            fingerprint="columns:cleared", notify=False,
        )
        session.commit()
        alertsvc.clear_alert(session, "columns:cleared")
        session.commit()

    active = client.get("/alerts").text
    assert ">Status</th>" not in active
    assert 'class="actions">Actions</th>' in active
    # The device column already names the device; do not repeat it in Alert.
    assert "core-sw-01: interface Gi9/9 down" not in active
    assert "interface Gi9/9 down" in active

    cleared = client.get("/alerts?status=cleared").text
    assert "interface Gi9/8 down" in cleared
    assert ">Status</th>" not in cleared
    assert ">Actions</th>" not in cleared

    mixed = client.get("/alerts?q=Gi9").text
    assert ">Status</th>" in mixed
    assert ">Actions</th>" in mixed


def test_alerts_device_id_deep_link(seeded, client):
    from openlms.services.syslog import ingest_line
    ingest_line(
        "seq: 2: *Mar 1 10:01:00: %LINK-3-UPDOWN: Interface Gi0/2, changed state to down",
        source_ip="10.10.0.2",
    )
    dev_id = _device_id("core-sw-01")
    r = client.get(f"/alerts?device_id={dev_id}")
    assert r.status_code == 200
    assert b"Interface down" in r.content or b"interface_down" in r.content


def test_alerts_api_filters(seeded, client):
    from openlms.services.syslog import ingest_line
    ingest_line(
        "seq: 3: *Mar 1 10:02:00: %LINK-3-UPDOWN: Interface Gi0/3, changed state to down",
        source_ip="10.10.0.2",
    )
    all_rows = client.get("/api/alerts").json()
    assert isinstance(all_rows, list)
    active = client.get("/api/alerts?status=active").json()
    assert all(a["status"] == "active" for a in active)
    assert all("acknowledged_by" in a for a in all_rows)
    assert all("finding_status" in a for a in all_rows)
    dev_id = _device_id("core-sw-01")
    by_dev = client.get(f"/api/alerts?device_id={dev_id}").json()
    assert all(a["device_id"] == dev_id for a in by_dev)
    q = client.get("/api/alerts?q=interface").json()
    assert any("interface" in (a["kind"] or "") or "interface" in (a["message"] or "").lower()
               for a in q)


def test_syslog_page_and_api_filters(seeded, client):
    from openlms.services.syslog import ingest_line
    ingest_line(
        "seq: 4: *Mar 1 10:03:00: %LINK-3-UPDOWN: Interface Gi0/4, changed state to down",
        source_ip="10.10.0.2",
    )
    r = client.get("/syslog")
    assert r.status_code == 200
    assert b"tile-value" in r.content
    assert b"sev-badge" in r.content
    assert b"Disk archive" in r.content
    from openlms import config
    assert f"udp/{config.SYSLOG_PORT}".encode() in r.content
    # page-local light-theme style block should be gone
    assert b".sev-critical { background: #dc2626" not in r.content

    r = client.get("/syslog?severity=critical")
    assert r.status_code == 200
    r = client.get("/syslog?severity=warning")
    assert r.status_code == 200
    r = client.get("/syslog?q=no-such-log-xyz")
    assert r.status_code == 200
    assert b"No syslog matches these filters." in r.content

    rows = client.get("/api/syslog?limit=50").json()
    assert isinstance(rows, list) and rows
    assert all("device_name" in m for m in rows)
    crit = client.get("/api/syslog?severity=critical").json()
    assert all(m["severity"] is None or m["severity"] <= 2 for m in crit)
    warn = client.get("/api/syslog?severity=warning").json()
    assert all(m["severity"] is None or (3 <= m["severity"] <= 4) for m in warn)
    dev_id = _device_id("core-sw-01")
    by_dev = client.get(f"/api/syslog?device_id={dev_id}").json()
    assert all(m["device_id"] == dev_id for m in by_dev)
    q = client.get("/api/syslog?q=LINK").json()
    assert any("LINK" in (m.get("message") or "") for m in q)


def test_syslog_ingest_api(seeded, client):
    # one line, no explicit device (test client IP matches no mgmt_ip)
    r = client.post(
        "/api/syslog/ingest",
        content="<189>1 2026-09-09T10:30:00Z switch1 %LINK-3-UPDOWN: "
                "Interface Gi0/9, changed state to down",
        headers={"Content-Type": "text/plain"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["ingested"] == 1

    # explicit device attribution + multi-line body
    dev_id = _device_id("core-sw-01")
    r = client.post(
        f"/api/syslog/ingest?device_id={dev_id}",
        content="%LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/10, "
                "changed state to down\n"
                "%SYS-5-CONFIG_I: Configured from console by tester\n",
        headers={"Content-Type": "text/plain"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["ingested"] == 2
    rows = client.get(f"/api/syslog?device_id={dev_id}&limit=200").json()
    ids = {m["id"] for m in rows}
    assert set(r.json()["ids"]) <= ids

    # empty body -> 400, unknown device -> 404
    assert client.post("/api/syslog/ingest", content="",
                       headers={"Content-Type": "text/plain"}).status_code == 400
    assert client.post(
        "/api/syslog/ingest?device_id=999999", content="x",
        headers={"Content-Type": "text/plain"},
    ).status_code == 404


def test_device_detail_page(seeded, client):
    dev_id = _device_id("core-sw-01")
    r = client.get(f"/devices/{dev_id}")
    assert r.status_code == 200
    assert b"core-sw-01" in r.content


def test_device_detail_discloses_one_section_at_a_time(seeded, client):
    dev_id = _device_id("core-sw-01")
    overview = client.get(f"/devices/{dev_id}")
    assert overview.status_code == 200
    assert 'class="tabs device-tabs"' in overview.text
    assert "Needs attention" in overview.text
    assert "Recent syslog" in overview.text
    # The STP table belongs to its own tab, not the default overview.
    assert "Root cost" not in overview.text

    stp = client.get(f"/devices/{dev_id}?tab=spanning-tree")
    assert stp.status_code == 200
    assert "Root cost" in stp.text
    assert "Needs attention" not in stp.text

    # Unknown tabs fall back to the overview instead of rendering nothing.
    fallback = client.get(f"/devices/{dev_id}?tab=not-a-tab")
    assert fallback.status_code == 200
    assert "Needs attention" in fallback.text
    assert "Root cost" not in fallback.text


def test_device_detail_syslog_is_device_scoped(seeded, client):
    from openlms.services.syslog import ingest_line
    dev_id = _device_id("core-sw-01")
    ingest_line("%SYS-2-CRITMARK: core critical marker", source_ip="10.10.0.2")
    ingest_line("%SYS-6-INFOMARK: core info marker", source_ip="10.10.0.2")
    ingest_line("%SYS-2-CRITMARK: other critical marker", source_ip="10.10.0.11")

    r = client.get(f"/devices/{dev_id}?tab=syslog")
    assert r.status_code == 200
    assert "core critical marker" in r.text
    assert "core info marker" in r.text
    assert "other critical marker" not in r.text
    assert f"/syslog?device_id={dev_id}" in r.text

    r = client.get(f"/devices/{dev_id}?tab=syslog&sev=critical")
    assert r.status_code == 200
    assert "core critical marker" in r.text
    assert "core info marker" not in r.text
    assert "other critical marker" not in r.text


def test_device_detail_never_echoes_credentials(seeded, client):
    from openlms.db import Device, SessionLocal
    from openlms.security import decrypt_secret
    with SessionLocal() as session:
        device = session.query(Device).filter_by(name="core-sw-01").first()
        assert device.credential is not None
        dev_id = device.id
        token = device.credential.password_encrypted
        original = decrypt_secret(token)

    r = client.get(f"/devices/{dev_id}")
    assert r.status_code == 200
    assert token not in r.text
    assert original not in r.text
    assert "Leave blank to keep current" in r.text

    r = client.post(
        f"/devices/{dev_id}/credentials",
        data={"username": "netops", "password": "",
              "enable_password": "", "driver": "telnet"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "Credentials saved." in r.text

    with SessionLocal() as session:
        device = session.get(Device, dev_id)
        assert device.credential.username == "netops"
        assert decrypt_secret(device.credential.password_encrypted) == original


def test_device_detail_credentials_are_admin_operator_only(seeded, client):
    from openlms.db import Device, SessionLocal, User
    from openlms.security import hash_password
    dev_id = _device_id("core-sw-01")
    with SessionLocal() as session:
        user = session.query(User).filter_by(username="_cred_viewer").first()
        if user is None:
            session.add(User(username="_cred_viewer",
                             password_hash=hash_password("Passw0rd!1"),
                             role="viewer"))
            session.commit()
        before = session.get(Device, dev_id).credential.username
    try:
        client.cookies.clear()
        r = client.post("/api/auth/login",
                        json={"username": "_cred_viewer",
                              "password": "Passw0rd!1"})
        assert r.status_code == 200, r.text

        page = client.get(f"/devices/{dev_id}")
        assert page.status_code == 200
        assert "Credentials are managed by an administrator." in page.text
        assert "Update credentials" not in page.text
        assert f'action="/devices/{dev_id}/credentials"' not in page.text

        # The endpoint itself is gated, not just the form.
        r = client.post(
            f"/devices/{dev_id}/credentials",
            data={"username": "hijack", "password": "hijack",
                  "enable_password": "", "driver": "telnet"},
            follow_redirects=False,
        )
        assert r.status_code == 303
        with SessionLocal() as session:
            assert session.get(Device, dev_id).credential.username == before
    finally:
        with SessionLocal() as session:
            user = session.query(User).filter_by(username="_cred_viewer").first()
            if user is not None:
                session.delete(user)
                session.commit()


def _meta_interval(html: bytes) -> str:
    import re
    m = re.search(rb'name="auto-refresh-interval"\s+content="([^"]*)"', html)
    assert m, "auto-refresh-interval meta tag missing"
    return m.group(1).decode()


def test_auto_refresh_meta_default(client):
    from openlms.services import settings as settings_svc
    settings_svc.set_setting("ui.auto_refresh_seconds", "30")
    r = client.get("/")
    assert r.status_code == 200
    assert _meta_interval(r.content) == "30"
    r = client.get("/alerts")
    assert _meta_interval(r.content) == "30"


def test_auto_refresh_meta_respects_setting(client):
    from openlms.services import settings as settings_svc
    settings_svc.set_setting("ui.auto_refresh_seconds", "0")
    try:
        r = client.get("/")
        assert _meta_interval(r.content) == "0"
        settings_svc.set_setting("ui.auto_refresh_seconds", "10")
        r = client.get("/devices")
        assert _meta_interval(r.content) == "10"
    finally:
        settings_svc.set_setting("ui.auto_refresh_seconds", "30")


def test_auto_refresh_setting_in_registry():
    from openlms.services import settings as settings_svc
    reg = settings_svc.get_registry()
    assert "ui.auto_refresh_seconds" in reg
    meta = reg["ui.auto_refresh_seconds"]
    assert meta["type"] == "number"
    assert meta["group"] == "UI"
    assert meta["default"] == "30"
    # login page must not include openlms.js (no auto-refresh there)
    # registry must be listed in admin settings groups
    groups = settings_svc.get_settings_by_group()
    assert "UI" in groups
    assert any(s["key"] == "ui.auto_refresh_seconds" for s in groups["UI"])


def test_auto_refresh_js_wired(client):
    js = client.get("/static/openlms.js")
    assert js.status_code == 200
    body = js.content
    assert b"auto-refresh-interval" in body
    assert b"softRefresh" in body
    assert b"openlms:refreshed" in body


def test_auto_refresh_keeps_live_sidebar_and_account_nodes(client):
    """Regression: the 30s soft refresh must not strand captured nodes.

    Replacing the sidebar every tick detached the cached #account-btn, whose
    zero-size rect parked the menu below the viewport until a reload. The
    sidebar swap is now conditional and the account menu re-resolves both
    nodes on every interaction.
    """
    body = client.get("/static/openlms.js").content.decode("utf-8")
    assert "_sidebarMarkup" in body
    assert "!== _sidebarMarkup(curSide)" in body
    assert "function _accountDialogEl()" in body
    assert "function _accountBtnEl()" in body
    # No module-scope capture of the nodes that the refresh replaces.
    assert 'var _accountBtn = document.getElementById("account-btn")' not in body
    assert 'var _accountDialog = document.getElementById("account-dialog")' not in body


def test_topology_page_opts_out_of_soft_refresh_and_has_no_map(client):
    """The long STP table opts out of the 30s swap; the map moved to /."""
    page = client.get("/topology")
    assert page.status_code == 200
    body = page.text
    assert '<meta name="soft-refresh" content="off">' in body
    assert "Layer-2 map" not in body
    assert 'id="topo-graph"' not in body
    assert "/static/vendor/d3.v7.min.js" not in body
    js = client.get("/static/openlms.js").content.decode("utf-8")
    assert "_softRefreshDisabled" in js
    # Other pages still get the normal auto-refresh behaviour.
    assert '<meta name="soft-refresh" content="on">' in client.get("/").text


def test_dashboard_has_layer2_map_popout(client):
    """The dashboard header opens the map in a native dialog, D3 lazy-loaded."""
    page = client.get("/")
    assert page.status_code == 200
    body = page.text
    assert 'id="mp"' in body
    assert 'aria-haspopup="dialog"' in body
    assert 'aria-controls="map-modal"' in body
    assert 'id="map-modal"' in body
    assert 'data-d3-src="/static/vendor/d3.v7.min.js' in body
    assert "/static/topology-map.js" in body
    assert 'id="map-status"' in body
    assert 'aria-label="Close map"' in body
    # The old inline topology map is not part of the board.
    assert 'id="topo-graph"' not in body

    module = client.get("/static/topology-map.js")
    assert module.status_code == 200
    src = module.text
    for marker in (
        "OpenLMSMap",
        "/api/topology/graph",
        "showModal",
        "prefers-reduced-motion",
        "data-map-action",
        "#mp",
    ):
        assert marker in src, f"topology-map.js is missing {marker!r}"


def test_alerts_stream_resumes_at_rendered_sequence(client):
    """SSE must not replay the buffer, and only real alerts may notify.

    ``job_complete`` events also carry a ``kind``; the old ``|| data.kind``
    test turned them into phantom alert rows. Rows are never injected under
    the operator any more — the page offers a refresh banner instead.
    """
    page = client.get("/alerts")
    assert page.status_code == 200
    assert 'name="event-seq"' in page.text
    assert 'name="soft-refresh" content="off"' in page.text

    js = client.get("/static/openlms.js").text
    assert 'meta[name="event-seq"]' in js
    assert 'data.type === "alert"' in js
    assert 'data.type === "alert" ||' not in js
    assert "prependAlertRow" not in js
    assert "noteAlertEvent" in js


def test_asset_hard_refresh_wired(client):
    page = client.get("/")
    assert page.status_code == 200
    body = page.content
    assert b'name="app-revision"' in body
    assert b"/static/openlms.css?v=" in body
    assert b"/static/openlms.js?v=" in body
    js = client.get("/static/openlms.js")
    assert b"app-revision" in js.content
    assert b"_pendingHardReload" in js.content


def test_compute_app_revision_changes_with_assets(tmp_path):
    from openlms.webapp.routes_ui import compute_app_revision

    static = tmp_path / "static"
    static.mkdir()
    (static / "a.css").write_text("body{}")
    base = tmp_path / "base.html"
    base.write_text("<html></html>")

    rev1 = compute_app_revision(static, base)
    assert rev1 == compute_app_revision(static, base)
    assert len(rev1) == 12

    (static / "a.css").write_text("body{color:red}")
    rev2 = compute_app_revision(static, base)
    assert rev2 != rev1

    base.write_text("<html><!-- changed --></html>")
    rev3 = compute_app_revision(static, base)
    assert rev3 != rev2
