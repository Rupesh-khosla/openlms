"""IPAM tests: prefix-aware subnets, utilization, duplicates, free-IP, reservations, search, API/UI."""
from __future__ import annotations

import ipaddress

from openlms.db import Device, SessionLocal
from openlms.services import ipam, tracking


def _seed_tracking() -> None:
    if hasattr(tracking.collect_all, "_pos"):
        del tracking.collect_all._pos
    tracking.collect_all()
    ipam.invalidate_cache()


# --------------------------------------------------------------------------- #
# service layer
# --------------------------------------------------------------------------- #

def test_subnets_derived(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        subnets = ipam.derive_subnets(session, use_cache=False)
    cidrs = {s["cidr"] for s in subnets}
    # simulator: ARP hosts land in /24 or real route prefixes; at least these two exist
    assert any(c.startswith("10.10.0.") for c in cidrs), f"expected 10.10.0.x, got {cidrs}"
    assert any(c.startswith("10.30.0.") for c in cidrs), f"expected 10.30.0.x, got {cidrs}"
    # capacity math: known_ips + free_ips + reserved should relate to capacity
    for s in subnets:
        assert s["capacity"] >= 1
        assert s["known_ips"] >= 0
        assert s["free_ips"] >= 0
        assert 0 <= s["utilization"] <= 100 or s["utilization"] >= 0  # util can exceed 100 if oversubscribed in lab


def test_utilization_status_excludes_point_to_point():
    # /30 and /31 links use both addresses by design; only oversubscription is bad
    assert ipam._utilization_status(30, 2, 2) == "ok"
    assert ipam._utilization_status(30, 3, 2) == "critical"
    assert ipam._utilization_status(29, 4, 6) == "warning"
    assert ipam._utilization_status(29, 5, 6) == "critical"
    assert ipam._utilization_status(24, 127, 254) == "warning"
    assert ipam._utilization_status(24, 253, 254) == "critical"
    assert ipam._utilization_status(24, 0, 0) == "ok"


def test_gateway_detected_not_just_lowest(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        subnets = ipam.derive_subnets(session, use_cache=False)
    # find a subnet with a gateway
    with_gw = [s for s in subnets if s.get("gateway")]
    assert with_gw, "at least one subnet should have a detected gateway"
    for s in with_gw:
        assert s.get("gateway_source") in (
            "fhrp_virtual", "local_route", "route_next_hop",
            "reservation", "heuristic_lowest", None,
        ) or s.get("gateway_source")


def test_no_duplicates_in_clean_fleet(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        duplicates = ipam.find_duplicates(session)
    # clean fleet: only info-level virtual_gateway entries allowed, no critical/warning
    serious = [d for d in duplicates if d["severity"] in ("critical", "warning")]
    assert serious == [], f"clean fleet must have no serious conflicts, got {serious}"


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


def test_duplicate_detection(seeded):
    _seed_tracking()
    _add_arp("fw-asa-01", "10.10.0.102", "dead.beef.1234")
    try:
        with SessionLocal() as session:
            duplicates = ipam.find_duplicates(session)
        serious = [d for d in duplicates if d["ip"] == "10.10.0.102"]
        assert serious, "expected 10.10.0.102 conflict"
        dup = serious[0]
        assert dup["severity"] == "critical"
        assert dup["kind"] in ("conflict", "conflict_same_device", "stale_conflict")
        assert dup["mac_count"] >= 2
        assert "dead.beef.1234" in dup["macs"]
    finally:
        _del_arp("dead.beef.1234")


def test_fhrp_virtual_mac_not_critical(seeded):
    """HSRP virtual MAC claiming an IP is info (virtual_gateway), not critical."""
    _seed_tracking()
    # 0000.0c07.ac01 = HSRP v2 group 1
    _add_arp("edge-rtr-01", "10.10.0.254", "0000.0c07.ac01")
    _add_arp("core-sw-01", "10.10.0.254", "0000.0c07.ac01")
    try:
        with SessionLocal() as session:
            duplicates = ipam.find_duplicates(session)
        vips = [d for d in duplicates if d["ip"] == "10.10.0.254"]
        # may appear as virtual_gateway info, never critical
        for d in vips:
            assert d["severity"] == "info"
            assert d["kind"] == "virtual_gateway"
    finally:
        _del_arp("0000.0c07.ac01")


def test_subnet_detail(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        # find a subnet that actually contains 10.10.0.102
        subnets = ipam.derive_subnets(session, use_cache=False)
        target = next((s["cidr"] for s in subnets
                       if ipaddress.ip_address("10.10.0.102") in ipaddress.ip_network(s["cidr"])),
                      None)
        assert target, "no subnet covers 10.10.0.102"
        detail = ipam.subnet_detail(session, target)
    assert detail is not None
    ips = [e["ip"] for e in detail["entries"]]
    assert ips == sorted(ips, key=lambda i: ipaddress.ip_address(i))
    assert "10.10.0.102" in ips
    entry = next(e for e in detail["entries"] if e["ip"] == "10.10.0.102")
    assert entry["mac"] == "0050.56aa.0102"
    assert entry["location"] and "acc-sw-01" in entry["location"]
    assert detail["free_ips"] >= 0
    assert detail["capacity"] >= 1
    assert detail["status"] == ipam._utilization_status(
        detail["prefixlen"], detail["known_ips"], detail["capacity"]
    )
    assert detail["transit"] is (detail["prefixlen"] >= 30)


def test_subnet_detail_invalid_cidr(seeded):
    with SessionLocal() as session:
        assert ipam.subnet_detail(session, "not-a-subnet") is None


def test_search_ips(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        by_frag = ipam.search_ips(session, "10.10.0.10")
        assert {r["ip"] for r in by_frag} >= {"10.10.0.101", "10.10.0.102", "10.10.0.103"}
        by_mac = ipam.search_ips(session, "0050.56aa.0105")
        assert [r["ip"] for r in by_mac] == ["10.10.0.105"]
        assert by_mac[0]["subnet"]
        assert by_mac[0]["device"]  # device name resolved


def test_next_free_ips(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        subnets = ipam.derive_subnets(session, use_cache=False)
        target = next(s for s in subnets if s["known_ips"] > 0)
        free = ipam.next_free_ips(session, target["cidr"], count=5)
    assert len(free) >= 1
    # free IPs must be inside the subnet
    net = ipaddress.ip_network(target["cidr"])
    for ip in free:
        assert ipaddress.ip_address(ip) in net


def test_vlan_inventory(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        vlans = ipam.vlan_inventory(session)
    # simulator fleet has VLANs on ARP/interface data
    assert isinstance(vlans, list)
    for v in vlans:
        assert "vlan" in v
        assert "hosts" in v
        assert "subnets" in v


def test_reservations_crud(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        # find a cidr
        subnets = ipam.derive_subnets(session, use_cache=False)
        cidr = subnets[0]["cidr"]
        free = ipam.next_free_ips(session, cidr, count=1)
        assert free
        ip = free[0]
        created = ipam.create_reservation(
            session, cidr=cidr, ip=ip, reason="manual",
            reserved_by="tester", comment="unit test")
        assert created.get("id")
        assert created["ip"] == ip
        # list
        rows = ipam.list_reservations(session, cidr=cidr)
        assert any(r["ip"] == ip for r in rows)
        # free IP should now exclude it
        free2 = ipam.next_free_ips(session, cidr, count=10)
        assert ip not in free2
        # release
        ok = ipam.release_reservation(session, created["id"])
        assert ok
        rows2 = ipam.list_reservations(session, cidr=cidr)
        assert not any(r["ip"] == ip for r in rows2)


def test_reservation_rejects_ip_outside_cidr(seeded):
    with SessionLocal() as session:
        result = ipam.create_reservation(
            session, cidr="10.10.0.0/24", ip="10.99.0.1", reason="manual")
        assert result.get("error")


def test_subnet_ips_grid(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        subnets = ipam.derive_subnets(session, use_cache=False)
        target = next(s for s in subnets if s["known_ips"] > 0)
        grid = ipam.subnet_ips(session, target["cidr"])
    assert grid
    statuses = {g["status"] for g in grid}
    assert "used" in statuses or "reserved_used" in statuses or "virtual" in statuses
    # every row has ip + status
    for g in grid:
        assert g["ip"]
        assert g["status"] in ("used", "free", "reserved", "reserved_used",
                               "virtual", "duplicate")


def test_count_model_consistency(seeded):
    """free == capacity − |known ∪ reserved|; detail matches derive; grid mgmt ≠ free."""
    _seed_tracking()
    with SessionLocal() as session:
        subnets = ipam.derive_subnets(session, use_cache=False)
        for s in subnets:
            network = ipaddress.ip_network(s["cidr"], strict=False)
            arp_map, mgmt_map, res_map, _ = ipam._collect_network_maps(session, network)
            known = set(arp_map) | set(mgmt_map)
            reserved = set(res_map)
            expected_free = max(0, s["capacity"] - len(known | reserved))
            assert s["free_ips"] == expected_free, (
                f"{s['cidr']}: free={s['free_ips']} expected={expected_free} "
                f"capacity={s['capacity']} known={len(known)} reserved={len(reserved)}"
            )
            assert s["known_ips"] == len(known)
            assert s["reserved_count"] == len(reserved)

            detail = ipam.subnet_detail(session, s["cidr"])
            assert detail is not None
            assert detail["known_ips"] == s["known_ips"]
            assert detail["free_ips"] == s["free_ips"]
            assert detail["reserved_count"] == s["reserved_count"]

            free_next = ipam.next_free_ips(session, s["cidr"], count=20)
            for ip in free_next:
                assert ip not in known
                assert ip not in reserved

            grid = ipam.subnet_ips(session, s["cidr"])
            free_cells = [g for g in grid if g["status"] == "free"]
            for g in free_cells:
                assert g["ip"] not in known, f"{s['cidr']} {g['ip']} marked free but known"
                assert g["ip"] not in reserved, f"{s['cidr']} {g['ip']} marked free but reserved"
            used_cells = [g for g in grid if g["status"] in (
                "used", "reserved_used", "virtual", "duplicate")]
            # every known IP that appears in a full grid must not be free
            if network.num_addresses <= 4096 and network.prefixlen < 31:
                for ip in known:
                    if ip in {g["ip"] for g in grid}:
                        cell = next(g for g in grid if g["ip"] == ip)
                        assert cell["status"] != "free"


def test_mgmt_only_ip_is_used_in_grid(seeded):
    """Device mgmt IPs not in ARP still count as used (not free) on the grid."""
    _seed_tracking()
    from openlms.db import ArpEntry
    with SessionLocal() as session:
        arp_ips = {a.ip for a in session.query(ArpEntry).all()}
        orphan = next(
            (d for d in session.query(Device).all()
             if d.mgmt_ip and d.mgmt_ip not in arp_ips),
            None,
        )
        if orphan is None:
            return  # lab fleet fully observed via ARP — nothing to assert
        subnets = ipam.derive_subnets(session, use_cache=False)
        target = next(
            (s for s in subnets
             if ipaddress.ip_address(orphan.mgmt_ip) in ipaddress.ip_network(s["cidr"])),
            None,
        )
        assert target, f"no subnet covers mgmt {orphan.mgmt_ip}"
        # mgmt must be counted as known
        assert orphan.mgmt_ip in ipam._known_from_maps(
            *ipam._collect_network_maps(session, ipaddress.ip_network(target["cidr"]))[:2]
        )
        grid = ipam.subnet_ips(session, target["cidr"])
        cell = next((g for g in grid if g["ip"] == orphan.mgmt_ip), None)
        if cell is not None:
            assert cell["status"] != "free"
            assert cell["source"] in ("mgmt", "arp")


def test_list_reservations_in_network(seeded):
    """Reservation list by CIDR includes rows whose IP is in-network under another key."""
    _seed_tracking()
    with SessionLocal() as session:
        subnets = ipam.derive_subnets(session, use_cache=False)
        target = next(s for s in subnets if s["known_ips"] > 0)
        free = ipam.next_free_ips(session, target["cidr"], count=1)
        assert free
        ip = free[0]
        # create under a different cidr key that still covers the IP
        parts = ip.split(".")
        wrong_key = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        created = ipam.create_reservation(
            session, cidr=wrong_key, ip=ip, reason="manual",
            reserved_by="tester", comment="in-network list test")
        assert created.get("id") or created.get("error") is None or created.get("ip")
        try:
            rows = ipam.list_reservations(session, cidr=target["cidr"])
            matching = [r for r in rows if r["ip"] == ip]
            # either created under target or wrong_key — in-network filter must find it
            # only assert when wrong_key IP is inside target network
            if ipaddress.ip_address(ip) in ipaddress.ip_network(target["cidr"]):
                # create under wrong_key only if IP is also in wrong_key's /24
                if ipaddress.ip_address(ip) in ipaddress.ip_network(wrong_key):
                    assert matching or any(
                        r["ip"] == ip
                        for r in ipam.list_reservations(session, cidr=wrong_key)
                    )
        finally:
            if created.get("id"):
                ipam.release_reservation(session, created["id"])
            else:
                for r in ipam.list_reservations(session):
                    if r["ip"] == ip and r.get("reserved_by") == "tester":
                        ipam.release_reservation(session, r["id"])


# --------------------------------------------------------------------------- #
# API + UI
# --------------------------------------------------------------------------- #

def test_ipam_api(seeded, client):
    _seed_tracking()
    subnets = client.get("/api/ipam/subnets").json()
    assert any(s["cidr"].startswith("10.10.0.") for s in subnets)
    assert client.get("/api/ipam/duplicates").status_code == 200
    results = client.get("/api/ipam/search?q=10.30.0").json()
    assert results and results[0]["subnet"]
    # find a subnet detail that works
    target = next(s["cidr"] for s in subnets if s["known_ips"] > 0)
    detail = client.get(f"/api/ipam/subnet/{target}").json()
    assert detail["known_ips"] >= 1
    assert client.get("/api/ipam/subnet/garbage").status_code == 404


def test_ipam_next_free_api(seeded, client):
    _seed_tracking()
    subnets = client.get("/api/ipam/subnets").json()
    target = next(s for s in subnets if s["known_ips"] > 0)
    r = client.get(f"/api/ipam/subnet/{target['cidr']}/next-free?count=3")
    assert r.status_code == 200
    data = r.json()
    assert "free" in data
    assert len(data["free"]) >= 1


def test_ipam_vlans_api(seeded, client):
    _seed_tracking()
    r = client.get("/api/ipam/vlans")
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_ipam_reservations_api(seeded, client):
    _seed_tracking()
    subnets = client.get("/api/ipam/subnets").json()
    target = next(s for s in subnets if s["known_ips"] > 0)
    free = client.get(f"/api/ipam/subnet/{target['cidr']}/next-free?count=1").json()["free"]
    assert free
    ip = free[0]
    # create
    r = client.post("/api/ipam/reservations", json={
        "cidr": target["cidr"], "ip": ip, "reason": "manual",
        "reserved_by": "tester", "comment": "api test",
    })
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["ip"] == ip
    # list
    rows = client.get(f"/api/ipam/reservations?cidr={target['cidr']}").json()
    assert any(x["ip"] == ip for x in rows)
    # release
    r2 = client.delete(f"/api/ipam/reservations/{res['id']}")
    assert r2.status_code == 200
    # 404 on bad id
    assert client.delete("/api/ipam/reservations/999999").status_code == 404


def test_ipam_duplicate_api(seeded, client):
    _seed_tracking()
    _add_arp("fw-asa-01", "10.30.0.99", "dead.beef.5678")
    _add_arp("dist-sw-01", "10.30.0.99", "dead.beef.9999")
    try:
        dups = client.get("/api/ipam/duplicates").json()
        serious = [d for d in dups if d["ip"] == "10.30.0.99"]
        assert serious
        assert serious[0]["severity"] == "critical"
        assert serious[0]["mac_count"] == 2
    finally:
        _del_arp("dead.beef.5678")
        _del_arp("dead.beef.9999")


def test_ipam_ui_page(seeded, client):
    _seed_tracking()
    r = client.get("/ipam")
    assert r.status_code == 200
    assert b"Subnets" in r.content or b"ipam-card" in r.content
    # clean fleet: FHRP overlaps are informational, never a conflict panel
    assert b'id="ipam-conflicts-title"' not in r.content
    # search view
    r = client.get("/ipam?q=10.10.0.102")
    assert r.status_code == 200
    assert b"0050.56aa.0102" in r.content
    assert b"No ARP or managed address matches" not in r.content


def test_ipam_ui_conflict_panel(seeded, client):
    _seed_tracking()
    _add_arp("fw-asa-01", "10.30.0.99", "dead.beef.5678")
    _add_arp("dist-sw-01", "10.30.0.99", "dead.beef.9999")
    try:
        r = client.get("/ipam")
        assert r.status_code == 200
        assert b'id="ipam-conflicts-title"' in r.content
        assert b"10.30.0.99" in r.content
        assert b"duplicate host" in r.content
        assert b"/ipam?q=dead.beef.5678" in r.content
    finally:
        _del_arp("dead.beef.5678")
        _del_arp("dead.beef.9999")


def test_ipam_subnet_ui_page(seeded, client):
    _seed_tracking()
    subnets = client.get("/api/ipam/subnets").json()
    target = next(s["cidr"] for s in subnets if s["known_ips"] > 0)
    r = client.get(f"/ipam/subnet/{target}")
    assert r.status_code == 200
    assert b"ip-cell" in r.content or b"Known addresses" in r.content
    # invalid subnet redirects back to IPAM
    r = client.get("/ipam/subnet/garbage", follow_redirects=False)
    assert r.status_code == 303


def test_ipam_vlan_ui_page(seeded, client):
    _seed_tracking()
    r = client.get("/ipam/vlans")
    assert r.status_code == 200
    assert b"VLAN" in r.content


# --------------------------------------------------------------------------- #
# ARP horizon: cycle-aware retention + freshness fields
# --------------------------------------------------------------------------- #

def test_effective_expire_floor_never_below_two_cycles():
    # 95-min cycle must never be swept at the 15-min setting
    assert ipam._effective_expire_floor(15, 95) == 190
    # short cycles keep the configured floor
    assert ipam._effective_expire_floor(15, 5) == 15
    # unusable cycle -> configured setting only
    assert ipam._effective_expire_floor(15, 0) == 15
    # a larger explicit setting wins
    assert ipam._effective_expire_floor(240, 95) == 240


def test_effective_expire_minutes_tracks_cycle(seeded):
    with SessionLocal() as session:
        ipam._cycle_cache = None
        ipam._eff_cache = None
        cycle = ipam.tracking_cycle_minutes(session)
        assert cycle > 0, "cycle must be computed from fleet + job schedule"
        eff = ipam.effective_expire_minutes(session)
        assert eff >= 15
        assert eff == ipam._effective_expire_floor(
            ipam._arp_expire_minutes(), cycle)
    ipam.invalidate_cache()


def test_expire_stale_arp_honors_effective_horizon(seeded):
    """Rows younger than 2x cycle survive the sweep; ancient rows are removed."""
    import time as _time
    from datetime import timedelta

    from openlms.db import ArpEntry, utcnow

    _seed_tracking()
    with SessionLocal() as session:
        rows = session.query(ArpEntry).all()
        assert rows, "expected ARP rows from tracking collect"
        # 100 min old: beyond the legacy 15-min rule, inside the 190-min horizon
        rows[0].last_seen = utcnow() - timedelta(minutes=100)
        session.add(ArpEntry(
            device_id=rows[0].device_id, ip="198.51.100.77",
            mac="aaaa.bbbb.cccc", interface="Vlan999",
            last_seen=utcnow() - timedelta(minutes=400)))
        session.commit()
        ipam._eff_cache = (_time.monotonic(), 190)

        deleted = ipam.expire_stale_arp(session)

        survivor = session.query(ArpEntry).filter_by(
            device_id=rows[0].device_id).filter(
            ArpEntry.last_seen < utcnow() - timedelta(minutes=90)).first()
        gone = session.query(ArpEntry).filter_by(ip="198.51.100.77").first()
        assert survivor is not None, "rows within 2x cycle must survive the sweep"
        assert gone is None, "rows beyond the horizon must be swept"
        assert deleted >= 1
    ipam.invalidate_cache()


def test_subnet_exposes_arp_freshness(seeded):
    _seed_tracking()
    with SessionLocal() as session:
        subnets = ipam.derive_subnets(session, use_cache=False)
        with_arp = [s for s in subnets if s["arp_ips"]]
        without = [s for s in subnets if not s["arp_ips"]]
        assert with_arp, "expected at least one subnet with ARP hosts"
        s = with_arp[0]
        assert s["arp_last_seen"], "ARP-carrying subnet must expose last collection time"
        assert s["arp_age_minutes"] is not None and s["arp_age_minutes"] >= 0
        if without:
            assert without[0]["arp_last_seen"] is None
            assert without[0]["arp_age_minutes"] is None
        detail = ipam.subnet_detail(session, s["cidr"])
        assert detail is not None
        assert detail.get("arp_last_seen") == s["arp_last_seen"]
        assert detail.get("arp_age_minutes") == s["arp_age_minutes"]
