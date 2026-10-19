"""Data-driven tier classification (services/classify.py + board.tier_for)."""
from __future__ import annotations


def test_classify_device_model_and_degree_rules():
    from openlms.db import Device
    from openlms.services.classify import classify_device

    def role_of(model=None, platform=None, degree=0):
        dev = Device(name="x", mgmt_ip="10.0.0.1", model=model, platform=platform)
        role, reason = classify_device(dev, degree)
        assert reason, "classifier must explain every decision"
        return role

    # firewalls: platform wins, model keywords work without word boundaries
    assert role_of(platform="asa") == "firewall"
    assert role_of(model="ASA5506-X") == "firewall"
    assert role_of(model="Firepower-4110") == "firewall"

    # core chassis — full family, not just the base number
    assert role_of(model="C4500X-32") == "core"
    assert role_of(model="WS-C4500X-32") == "core"      # WS- prefix stripped
    assert role_of(model="C4507R-E") == "core"          # modular variant
    assert role_of(model="WS-C6503-E") == "core"
    assert role_of(model="C9410Y") == "core"

    # distribution-class stack by model
    assert role_of(model="C3750X-48") == "distribution"
    assert role_of(model="WS-C3750G-24PS") == "distribution"

    # routers: family match, keyword match, and digits-after-keyword models
    assert role_of(model="C2901/K9") == "router"
    assert role_of(model="C891-K9") == "router"
    assert role_of(model="ISR4451-X/K9") == "router"    # \b would miss this
    assert role_of(model="ASR-1001-X") == "router"

    # CDP aggregation degree beats the access model
    assert role_of(model="WS-C2960X-48FPD-L", degree=15) == "distribution"
    # ...but a lightly-connected access switch stays edge
    assert role_of(model="WS-C2960X-48FPD-L", degree=2) == "edge"
    assert role_of(model="C9200L-24T") == "edge"
    # no signal at all defaults to edge
    assert role_of(model=None, degree=0) == "edge"


def test_tier_for_prefers_role_over_name():
    from openlms.db import Device
    from openlms.services.board import tier_for

    def dev(name, role=None):
        return Device(name=name, mgmt_ip="10.0.0.1", role=role)

    # classified role beats a misleading hostname
    assert tier_for(dev("PHHCEDGE-MISC", role="core")) == "Core"
    assert tier_for(dev("edge-rtr-01", role="router")) == "Router"
    assert tier_for(dev("PHHCCORE-SW", role="edge")) == "Edge"
    # NULL role falls back to name patterns (legacy behaviour)
    assert tier_for(dev("core-sw-01")) == "Core"
    assert tier_for(dev("PHHCDIST-NIC1")) == "Distribution"
    assert tier_for(dev(None)) == "Router"
    # legacy generic values fall through to the name too
    assert tier_for(dev("core-sw-01", role="switch")) == "Core"
    assert tier_for(dev("unknown-sw", role="server")) == "Router"
    # firewall is filed under the Router tier (board contract)
    assert tier_for(dev("fw-asa-01", role="firewall")) == "Router"


def test_classify_all_fills_null_and_force_keeps_manual():
    from openlms.db import Device, SessionLocal
    from openlms.services.classify import classify_all

    with SessionLocal() as s:
        # snapshot every row: the session DB is shared across the suite
        snapshot = [(d.id, d.role, d.role_source) for d in s.query(Device).all()]
        auto_dev = Device(name="zz-cl-auto", mgmt_ip="10.250.0.1", model="C4500X-32")
        man_dev = Device(name="zz-cl-manual", mgmt_ip="10.250.0.2",
                         model="WS-C2960X-48FPDL", role="core", role_source="manual")
        s.add_all([auto_dev, man_dev])
        s.commit()
        auto_id, man_id = auto_dev.id, man_dev.id

    try:
        # NULL fill: the new device is classified, the manual one is untouched
        result = classify_all()
        assert result["skipped_manual"] >= 1
        names = [d["name"] for d in result["devices"]]
        assert "zz-cl-auto" in names
        with SessionLocal() as s:
            a = s.get(Device, auto_id)
            m = s.get(Device, man_id)
            assert (a.role, a.role_source) == ("core", "auto")
            # manual override survives even though its model says edge
            assert (m.role, m.role_source) == ("core", "manual")

        # force re-derives auto roles but never manual ones
        forced = classify_all(force=True)
        assert forced["force"] is True
        assert forced["skipped_manual"] >= 1
        with SessionLocal() as s:
            a = s.get(Device, auto_id)
            m = s.get(Device, man_id)
            assert (a.role, a.role_source) == ("core", "auto")
            assert (m.role, m.role_source) == ("core", "manual")
    finally:
        with SessionLocal() as s:
            for did, role, source in snapshot:
                row = s.get(Device, did)
                if row is not None:
                    row.role = role
                    row.role_source = source
            for did in (auto_id, man_id):
                row = s.get(Device, did)
                if row is not None:
                    s.delete(row)
            s.commit()


def test_role_endpoint_override_refill_and_classify_button(seeded, client):
    from openlms.db import Device, SessionLocal

    with SessionLocal() as s:
        dev = s.query(Device).filter_by(name="core-sw-01").first()
        assert dev is not None
        did = dev.id
        snapshot = [(d.id, d.role, d.role_source) for d in s.query(Device).all()]

    try:
        # detail page renders the role select partial
        r = client.get(f"/devices/{did}")
        assert r.status_code == 200
        assert 'id="role-field"' in r.text

        # devices page carries the force-classify button
        r = client.get("/devices")
        assert r.status_code == 200
        assert 'id="classify-result"' in r.text

        # bogus role is rejected
        assert client.post(f"/devices/{did}/role", data={"role": "banana"}).status_code == 400

        # manual override saved and rendered
        r = client.post(f"/devices/{did}/role", data={"role": "distribution"})
        assert r.status_code == 200, r.text
        assert ">manual<" in r.text
        with SessionLocal() as s:
            row = s.get(Device, did)
            assert (row.role, row.role_source) == ("distribution", "manual")

        # force classify keeps the manual override
        r = client.post("/devices/classify")
        assert r.status_code == 200, r.text
        assert "classified=" in r.text and "manual_kept=" in r.text
        with SessionLocal() as s:
            row = s.get(Device, did)
            assert (row.role, row.role_source) == ("distribution", "manual")

        # blank clears the override and auto-refills from data
        r = client.post(f"/devices/{did}/role", data={"role": ""})
        assert r.status_code == 200, r.text
        with SessionLocal() as s:
            row = s.get(Device, did)
            assert row.role_source == "auto"
            assert row.role in {"core", "distribution", "edge", "router", "firewall"}
    finally:
        with SessionLocal() as s:
            for did_, role, source in snapshot:
                row = s.get(Device, did_)
                if row is not None:
                    row.role = role
                    row.role_source = source
            s.commit()


def test_classify_endpoints_forbidden_for_viewer(seeded, client):
    from openlms.db import Device, SessionLocal, User
    from openlms.security import hash_password

    with SessionLocal() as s:
        dev = s.query(Device).first()
        assert dev is not None
        did = dev.id
        if not s.query(User).filter_by(username="_cls_viewer").first():
            s.add(User(username="_cls_viewer",
                       password_hash=hash_password("Passw0rd!1"), role="viewer"))
            s.commit()

    try:
        client.cookies.clear()
        r = client.post("/api/auth/login",
                        json={"username": "_cls_viewer", "password": "Passw0rd!1"})
        assert r.status_code == 200, r.text

        assert client.post("/devices/classify").status_code == 403
        assert client.post(f"/devices/{did}/role", data={"role": "edge"}).status_code == 403
    finally:
        with SessionLocal() as s:
            user = s.query(User).filter_by(username="_cls_viewer").first()
            if user is not None:
                s.delete(user)
            s.commit()
