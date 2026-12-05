"""STP parser + is_root signature corrector tests.

Parser fixtures are REAL device output captured live from the fleet
(dev26/dev148 root device, dev29 non-root, dev54 missing instance).
"""
from __future__ import annotations

from openlms.drivers.base import parse_stp_summary

# --- live-captured fixtures ------------------------------------------------- #

ROOT_OUTPUT = """VLAN0019
  Spanning tree enabled protocol rstp
  Root ID    Priority    24595
             Address     6073.5c43.df58
             This bridge is the root
             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec

  Bridge ID  Priority    24595  (priority 24576 sys-id-ext 19)
             Address     6073.5c43.df58
             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec
             Aging Time  300 sec

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Te1/13              Desg FWD 2         128.13   P2p
Te1/14              Desg FWD 2         128.14   P2p
Te1/16              Desg FWD 2         128.16   P2p
"""

NONROOT_OUTPUT = """VLAN0019
  Spanning tree enabled protocol rstp
  Root ID    Priority    24595
             Address     6073.5c43.df58
             Cost        2
             Port        86 (TenGigabitEthernet2/1/2)
             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec

  Bridge ID  Priority    32787  (priority 32768 sys-id-ext 19)
             Address     4403.a78b.9480
             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec
             Aging Time  300 sec

Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Gi2/0/3             Desg FWD 4         128.59   P2p
Te2/1/2             Root FWD 2         128.86   P2p
"""

MISSING_OUTPUT = "Spanning tree instance(s) for vlan 19 does not exist."

MAC_IDENTITY_ROOT_OUTPUT = """VLAN0005
  Root ID    Priority    4096
             Address     0011.2233.4455
             Cost        0
  Bridge ID  Priority    4096  (priority 4096 sys-id-ext 5)
             Address     0011.2233.4455
"""


# --- parser ----------------------------------------------------------------- #

def test_parse_root_device():
    res = parse_stp_summary(ROOT_OUTPUT, stp_mode="rapid-pvst")
    assert len(res) == 1
    info = res[0]
    assert info.vlan == 19
    assert info.stp_mode == "rapid-pvst"
    assert info.is_root is True
    assert info.root_mac == "6073.5c43.df58"
    assert info.own_mac == "6073.5c43.df58"
    assert info.root_priority == 24595
    assert info.local_priority == 24595
    # a root prints no cost/port — must stay None (signature!)
    assert info.root_cost is None
    assert info.root_port is None


def test_parse_non_root_device():
    res = parse_stp_summary(NONROOT_OUTPUT, stp_mode="rapid-pvst")
    assert len(res) == 1
    info = res[0]
    assert info.is_root is False
    assert info.root_mac == "6073.5c43.df58"
    assert info.own_mac == "4403.a78b.9480"
    assert info.root_priority == 24595
    assert info.local_priority == 32787
    assert info.root_cost == 2
    assert info.root_port == "TenGigabitEthernet2/1/2"


def test_parse_missing_instance():
    assert parse_stp_summary(MISSING_OUTPUT) == []


def test_parse_root_by_mac_identity_without_hint():
    """No 'This bridge is the root' text — MAC identity alone marks root."""
    res = parse_stp_summary(MAC_IDENTITY_ROOT_OUTPUT, stp_mode="rapid-pvst")
    assert len(res) == 1
    info = res[0]
    assert info.is_root is True
    assert info.own_mac == info.root_mac == "0011.2233.4455"
    # cost was printed here, so root_cost=6-style signature repairs won't
    # touch it (clear rule is root_cost > 0), and is_root survives
    assert info.root_cost == 0


# --- collect: parser truth lands in the DB --------------------------------- #

def test_collect_stp_writes_parser_is_root(seeded):
    from openlms.db import Device, SessionLocal, StpHistory, StpInstance
    from openlms.services import topology

    with SessionLocal() as session:
        did = session.query(Device).filter_by(name="core-sw-01").first().id
        # sabotage the stored flag — collect must overwrite it with parser truth
        row = session.query(StpInstance).filter_by(device_id=did, vlan=1).first()
        row.is_root = False
        row.root_cost = 6
        session.commit()

    result = topology.collect_stp(did)
    assert result["status"] == "ok"
    assert result["vlans"] == 3

    with SessionLocal() as session:
        row = session.query(StpInstance).filter_by(device_id=did, vlan=1).first()
        assert row.is_root is True
        assert row.root_cost is None          # parser: root has no cost
        assert row.root_port is None
        v10 = session.query(StpInstance).filter_by(device_id=did, vlan=10).first()
        assert v10.is_root is False
        assert v10.root_cost == 4
        hist = (session.query(StpHistory)
                .filter_by(device_id=did, vlan=1)
                .order_by(StpHistory.id.desc()).first())
        assert hist.is_root is True           # history records parser truth too


# --- reconcile: signature corrector ---------------------------------------- #

def _mk_row(session, did, vlan, *, cost, port, mac="aabb.cc00.0001", is_root):
    from openlms.db import StpInstance
    session.add(StpInstance(
        device_id=did, vlan=vlan, root_mac=mac, root_priority=32768 + vlan,
        root_cost=cost, local_priority=32768 + vlan, root_port=port,
        is_root=is_root, topology_changes=0,
    ))


def _mk_prior_event(session, did, vlan):
    from openlms.db import TopologyEvent, utcnow
    session.add(TopologyEvent(
        device_id=did, kind="stp_root_change", vlan=vlan,
        summary="prior event so this VLAN is past baseline",
        detail="prior", severity="critical", occurred_at=utcnow(),
    ))


def _cleanup(session, did, vlans):
    from openlms.db import Alert, StpInstance, TopologyEvent
    session.query(StpInstance).filter(
        StpInstance.device_id == did, StpInstance.vlan.in_(vlans)
    ).delete(synchronize_session=False)
    session.query(TopologyEvent).filter(
        TopologyEvent.kind == "stp_root_change", TopologyEvent.vlan.in_(vlans)
    ).delete(synchronize_session=False)
    for v in vlans:
        session.query(Alert).filter(Alert.fingerprint == f"stproot:{did}:{v}").delete(
            synchronize_session=False
        )
    session.commit()


def test_reconcile_clears_stale_root(seeded):
    """root_cost > 0 + is_root=True is contradictory: cleared, event raised."""
    from openlms.db import Device, SessionLocal, TopologyEvent
    from openlms.services import topology

    with SessionLocal() as session:
        did = session.query(Device).filter_by(name="core-sw-01").first().id
        _mk_row(session, did, 77, cost=6, port=None, is_root=True)
        _mk_prior_event(session, did, 77)
        session.commit()
    try:
        with SessionLocal() as session:
            events = topology.reconcile_stp_roots(session)
            session.commit()
            assert len(events) == 1
            assert events[0]["is_root"] is False
        with SessionLocal() as session:
            from openlms.db import StpInstance
            row = session.query(StpInstance).filter_by(device_id=did, vlan=77).first()
            assert row.is_root is False
            lost = (session.query(TopologyEvent)
                    .filter(TopologyEvent.vlan == 77,
                            TopologyEvent.summary.like("Root bridge lost%"))
                    .first())
            assert lost is not None
    finally:
        with SessionLocal() as session:
            _cleanup(session, did, [77])


def test_reconcile_sets_real_root(seeded):
    """cost NULL + port NULL + MAC = root signature: set, event raised."""
    from openlms.db import Device, SessionLocal, StpInstance, TopologyEvent
    from openlms.services import topology

    with SessionLocal() as session:
        did = session.query(Device).filter_by(name="core-sw-01").first().id
        _mk_row(session, did, 78, cost=None, port=None, is_root=False)
        _mk_prior_event(session, did, 78)
        session.commit()
    try:
        with SessionLocal() as session:
            events = topology.reconcile_stp_roots(session)
            session.commit()
            assert len(events) == 1
            assert events[0]["is_root"] is True
            row = session.query(StpInstance).filter_by(device_id=did, vlan=78).first()
            assert row.is_root is True
            elected = (session.query(TopologyEvent)
                       .filter(TopologyEvent.vlan == 78,
                               TopologyEvent.summary.like("Root bridge elected%"))
                       .first())
            assert elected is not None
    finally:
        with SessionLocal() as session:
            _cleanup(session, did, [78])


def test_reconcile_baseline_is_silent(seeded):
    """First-ever root flip for a VLAN: state set, no event, no alert."""
    from openlms.db import Alert, Device, SessionLocal, StpInstance, TopologyEvent
    from openlms.services import topology

    with SessionLocal() as session:
        did = session.query(Device).filter_by(name="core-sw-01").first().id
        _mk_row(session, did, 79, cost=None, port=None, is_root=False)
        session.commit()
    try:
        with SessionLocal() as session:
            events = topology.reconcile_stp_roots(session)
            session.commit()
            assert events == []
            row = session.query(StpInstance).filter_by(device_id=did, vlan=79).first()
            assert row.is_root is True
            assert session.query(TopologyEvent).filter_by(vlan=79).count() == 0
            assert session.query(Alert).filter(
                Alert.fingerprint == f"stproot:{did}:79").count() == 0
    finally:
        with SessionLocal() as session:
            _cleanup(session, did, [79])


def test_reconcile_ambiguous_signature_untouched(seeded):
    """cost NULL but a root port is present — neither rule applies: leave alone."""
    from openlms.db import Device, SessionLocal, StpInstance, TopologyEvent
    from openlms.services import topology

    with SessionLocal() as session:
        did = session.query(Device).filter_by(name="core-sw-01").first().id
        _mk_row(session, did, 80, cost=None, port="Gi1/0/1", is_root=False)
        _mk_prior_event(session, did, 80)
        session.commit()
    try:
        with SessionLocal() as session:
            events = topology.reconcile_stp_roots(session)
            session.commit()
            assert events == []
            row = session.query(StpInstance).filter_by(device_id=did, vlan=80).first()
            assert row.is_root is False
            assert session.query(TopologyEvent).filter_by(vlan=80).count() == 1  # only prior
    finally:
        with SessionLocal() as session:
            _cleanup(session, did, [80])


def test_reconcile_keeps_consistent_seed_rows(seeded):
    """Seeded demo rows are signature-consistent: reconcile is a no-op."""
    from openlms.db import Device, SessionLocal, StpInstance
    from openlms.services import topology

    with SessionLocal() as session:
        did = session.query(Device).filter_by(name="core-sw-01").first().id
        before = [(r.vlan, r.is_root) for r in
                  session.query(StpInstance).filter_by(device_id=did).all()]
        events = topology.reconcile_stp_roots(session)
        session.commit()
        after = [(r.vlan, r.is_root) for r in
                 session.query(StpInstance).filter_by(device_id=did).all()]
        assert events == []
        assert sorted(before) == sorted(after)


# --- UI --------------------------------------------------------------------- #

def test_topology_page_stp_table_columns(client, seeded):
    r = client.get("/topology?vlan=1")
    assert r.status_code == 200
    html = r.text
    assert "Root cost" in html
    assert "Root port" in html
    assert "Updated" in html
    assert "✔ root" in html
    assert "0023.04ee.8801" in html


def test_device_detail_stp_table_columns(client, seeded):
    from openlms.db import Device, SessionLocal
    with SessionLocal() as session:
        did = session.query(Device).filter_by(name="core-sw-01").first().id
    r = client.get(f"/devices/{did}?tab=spanning-tree")
    assert r.status_code == 200
    assert "Root cost" in r.text
    assert "Updated" in r.text
    assert "✔" in r.text
