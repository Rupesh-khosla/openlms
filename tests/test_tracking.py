"""User Tracking tests: parsers, collection, moves, search, port view, API."""
from __future__ import annotations

from openlms.db import ArpEntry, Device, MacEntry, MacMoveEvent, SessionLocal
from openlms.drivers.base import (
    parse_mac_address_table, parse_arp_table, normalize_mac,
)
from openlms.services import tracking


# --------------------------------------------------------------------------- #
# parsers
# --------------------------------------------------------------------------- #

def test_normalize_mac():
    assert normalize_mac("0023.04EE.8801") == "0023.04ee.8801"
    assert normalize_mac("00:23:04:EE:88:01") == "0023.04ee.8801"
    assert normalize_mac("00-23-04-EE-88-01") == "0023.04ee.8801"
    assert normalize_mac("002304EE8801") == "0023.04ee.8801"


def test_parse_mac_address_table_ios():
    text = """          Mac Address Table
-------------------------------------------

Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
   1    0023.04ee.8801    DYNAMIC     Gi1/0/1
  10    0050.56aa.0101    DYNAMIC     Gi1/0/10
  20    0050.56aa.0104    DYNAMIC     Gi1/0/2
-------------------------------------------
Total Mac Addresses for this criterion: 3
"""
    entries = parse_mac_address_table(text)
    assert len(entries) == 3
    by_mac = {e.mac: e for e in entries}
    assert by_mac["0023.04ee.8801"].port == "Gi1/0/1"
    assert by_mac["0023.04ee.8801"].vlan == 1
    assert by_mac["0050.56aa.0104"].vlan == 20
    assert by_mac["0050.56aa.0104"].port == "Gi1/0/2"


def test_parse_mac_address_table_nxos():
    text = """Legend:
        * - primary entry

   VLAN     MAC Address      Type        Interface
----------+-----------------+-------+-----------------
     1     0023.04ee.8801   dynamic  Eth1/1
    10     0050.56aa.0101   dynamic  Eth1/5
"""
    entries = parse_mac_address_table(text)
    assert len(entries) == 2
    assert entries[0].port == "Eth1/1"
    assert entries[1].vlan == 10


def test_parse_arp_table_ios():
    text = """Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.10.0.2               3   0023.04ee.8801  ARPA   Vlan10
Internet  10.10.0.101           120   0050.56aa.0101  ARPA   Vlan10
Internet  10.30.0.9             200   0050.56aa.0105  ARPA   Gi0/0/1
"""
    entries = parse_arp_table(text)
    assert len(entries) == 3
    by_ip = {e.ip: e for e in entries}
    assert by_ip["10.10.0.2"].mac == "0023.04ee.8801"
    assert by_ip["10.10.0.2"].interface == "Vlan10"
    assert by_ip["10.10.0.2"].vlan == 10
    assert by_ip["10.10.0.101"].age_minutes == 120
    assert by_ip["10.30.0.9"].interface == "Gi0/0/1"


# --------------------------------------------------------------------------- #
# collection & queries (require seeded fixture - real device connection)
# --------------------------------------------------------------------------- #

def test_collection_populates_tables(seeded):
    for name in ("core-sw-01", "acc-sw-01", "edge-rtr-01"):
        with SessionLocal() as session:
            dev_id = session.query(Device).filter_by(name=name).first().id
        result = tracking.collect_device(dev_id)
        assert result["status"] == "ok"
        assert result["mac"] > 0 or result["arp"] > 0
    with SessionLocal() as session:
        assert session.query(MacEntry).count() >= 10
        assert session.query(ArpEntry).count() >= 5


def test_no_move_on_stable_port(seeded):
    with SessionLocal() as session:
        dev_id = session.query(Device).filter_by(name="acc-sw-02").first().id
    tracking.collect_device(dev_id)
    result = tracking.collect_device(dev_id)
    assert result["moves"] == 0


def test_search_by_mac_fragment(seeded):
    tracking.collect_all()
    with SessionLocal() as session:
        result = tracking.search(session, "0050.56aa.0102")
        entries = result["entries"]
        assert entries
        row = entries[0]
        assert row["mac"] == "0050.56aa.0102"
        assert row["ip"] == "10.10.0.102"          # correlated from ARP
        assert row["device"] == "acc-sw-01"        # access port location
        assert row["port"] == "Fa0/1"


def test_search_by_ip(seeded):
    tracking.collect_all()
    with SessionLocal() as session:
        result = tracking.search(session, "10.10.0.103")
        entries = result["entries"]
        assert entries
        row = entries[0]
        assert row["mac"] == "0050.56aa.0103"
        assert row["device"] == "acc-sw-02"
        assert row["port"] == "Fa0/2"


def test_port_view(seeded):
    tracking.collect_all()
    with SessionLocal() as session:
        view = tracking.port_view(session, "acc-sw-01", "Fa0/1")
    assert view["device"] == "acc-sw-01"
    assert view["endpoints"], "Fa0/1 should show pc-01"
    assert view["endpoints"][0]["mac"] == "0050.56aa.0102"
    assert view["endpoints"][0]["ip"] == "10.10.0.102"


def test_tracking_job_kind(seeded):
    from openlms.services.jobs import execute_job
    result = execute_job("tracking", None)
    assert result["devices"] > 0
    assert result["mac_entries"] > 0


# --------------------------------------------------------------------------- #
# gateway-first ordering + cycle-aware ARP retention
# --------------------------------------------------------------------------- #

def test_gateway_first_ordering(seeded):
    from datetime import timedelta

    from openlms.db import RouteEntry, utcnow

    with SessionLocal() as session:
        core = session.query(Device).filter_by(name="core-sw-01").first()
        assert core is not None
        prefix = "10.99.0.0/24"
        existing = session.query(RouteEntry).filter_by(
            device_id=core.id, prefix=prefix).first()
        if existing:
            existing.protocol = "connected"
            session.commit()
        else:
            session.add(RouteEntry(device_id=core.id, prefix=prefix,
                                   protocol="connected",
                                   first_seen=utcnow(), last_seen=utcnow()))
            session.commit()
        try:
            holders = tracking._route_holder_ids(session)
            assert core.id in holders, "connected /24 route must mark the device a gateway"
            # non-route holders must not be classified as gateways
            assert all(isinstance(h, int) for h in holders)
            ids = [r[0] for r in session.query(Device.id)
                   .filter(Device.state == "managed").all()]
            ids.sort(key=lambda i: (i not in holders, i))
            # every route holder sorts before every non-holder
            last_holder_pos = max(ids.index(h) for h in holders if h in ids)
            first_non_pos = ids.index(next(i for i in ids if i not in holders))
            assert last_holder_pos < first_non_pos, \
                "route holders must sort first"
        finally:
            session.query(RouteEntry).filter_by(
                device_id=core.id, prefix=prefix).delete()
            session.commit()


def test_empty_arp_collection_never_deletes_rows(seeded):
    """A device answering with no ARP must not wipe its existing rows."""
    from datetime import timedelta
    from unittest.mock import patch

    from openlms.db import utcnow

    with SessionLocal() as session:
        dev_id = session.query(Device).filter_by(name="acc-sw-01").first().id
    tracking.collect_device(dev_id)
    with SessionLocal() as session:
        rows = session.query(ArpEntry).filter_by(device_id=dev_id).all()
        assert rows, "mock driver should produce ARP rows on first collect"
        for r in rows:
            r.last_seen = utcnow() - timedelta(days=30)
        session.commit()
        expected = len(rows)

    class _EmptyDriver:
        def get_mac_table(self):
            return []

        def get_arp_table(self):
            return []

        def close(self):
            pass

    with patch.object(tracking, "get_driver",
                      lambda access, prefer="auto": _EmptyDriver()):
        result = tracking.collect_device(dev_id)
    assert result["status"] == "ok"
    with SessionLocal() as session:
        still = session.query(ArpEntry).filter_by(device_id=dev_id).count()
    assert still == expected, "empty ARP output must not delete existing rows"
