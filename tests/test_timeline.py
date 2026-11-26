"""Timeline enrichment: MAC→device resolution, same-second grouping, rendering."""
from __future__ import annotations

from datetime import timedelta

from openlms.db import SessionLocal, Device, TopologyEvent, utcnow
from openlms.services.topology import describe_events

OLD_MAC = "34a8.4e2b.cc00"          # not in inventory → stays a bare MAC
NEW_MAC = "0023.04ee.8801"          # seeded root MAC (StpInstance.is_root) → resolves
MARKER = "34a8.4e2b.cc00"           # marker used to clean up page-test events


def _describe(events) -> list[dict]:
    with SessionLocal() as s:
        return describe_events(s, events)


def _root_change(vlan: int, occurred_at=None, device_id: int | None = None,
                 new_mac: str = NEW_MAC) -> TopologyEvent:
    return TopologyEvent(
        device_id=device_id, kind="stp_root_change", vlan=vlan,
        summary=f"Root bridge changed on VLAN {vlan}: {OLD_MAC} -> {new_mac}",
        detail="root priority 4096 -> 32768; observed on core-sw-01",
        severity="critical", occurred_at=occurred_at or utcnow(),
    )


def _demo_device_names() -> set[str]:
    with SessionLocal() as s:
        return {d.name for d in s.query(Device).all()}


def _core_sw_id() -> int:
    with SessionLocal() as s:
        return s.query(Device).filter_by(name="core-sw-01").first().id


def test_resolves_new_root_mac_to_device_name(database):
    rows = _describe([_root_change(19)])
    assert len(rows) == 1
    row = rows[0]
    assert row["parsed"] is True
    assert row["kind_label"] == "STP root change"
    assert row["old_root"]["mac"] == OLD_MAC
    assert row["old_root"]["name"] is None          # unknown MAC stays raw
    assert row["new_root"]["name"] in _demo_device_names()
    assert f"({row['new_root']['name']})" in row["short"]
    assert OLD_MAC in row["short"]                   # unresolved MAC kept verbatim
    assert row["priority_delta"] == ("4096", "32768")
    assert "priority 4096 \u2192 32768" in row["short"]


def test_observer_device_attached(database):
    ev = _root_change(19, device_id=_core_sw_id())
    row = _describe([ev])[0]
    assert row["device_id"] == ev.device_id
    assert row["device"] == "core-sw-01"


def test_unparseable_summary_falls_back_to_raw(database):
    ev = TopologyEvent(device_id=None, kind="stp_tcn", vlan=None,
                       summary="some unknown format", detail=None,
                       severity="warning", occurred_at=utcnow())
    row = _describe([ev])[0]
    assert row["parsed"] is False
    assert row["short"] == "some unknown format"
    assert row["kind_label"] == "STP topology-change burst"
    assert row["device"] is None


def test_parses_elected_lost_format(database):
    ev = TopologyEvent(
        device_id=None, kind="stp_root_change", vlan=1,
        summary=f"Root bridge elected on VLAN 1: {NEW_MAC} (priority 32768)",
        detail="Device 3 is now root for VLAN 1",
        severity="critical", occurred_at=utcnow())
    row = _describe([ev])[0]
    assert row["parsed"] is True
    assert row["new_root"]["name"] in _demo_device_names()
    assert row["priority_delta"] == (None, "32768")
    assert "elected" in row["short"]


def test_resolves_past_root_via_stp_history(database):
    """A MAC that was a root before (but no longer is) still resolves."""
    hist_mac = "aabb.cc00.dead"
    from openlms.db import StpHistory
    dev_id = _core_sw_id()
    with SessionLocal() as s:
        s.add(StpHistory(device_id=dev_id, vlan=997, root_mac=hist_mac,
                         root_priority=32768, local_priority=32768, is_root=True,
                         recorded_at=utcnow()))
        s.commit()
    try:
        ev = _root_change(997, new_mac=hist_mac)
        row = _describe([ev])[0]
        assert row["new_root"]["name"] == "core-sw-01"
        assert f"{hist_mac} (core-sw-01)" in row["short"]
    finally:
        with SessionLocal() as s:
            s.query(StpHistory).filter_by(vlan=997).delete(synchronize_session=False)
            s.commit()


def test_equal_priority_renders_single_value(database):
    ev = _root_change(21)
    ev.detail = "root priority 32787 -> 32787; observed on core-sw-01"
    row = _describe([ev])[0]
    assert row["priority_delta"] == ("32787", "32787")
    assert "\u00b7 priority 32787" in row["short"]
    assert "32787 \u2192 32787" not in row["short"]


def test_groups_same_second_burst(database):
    t = utcnow()
    dev = _core_sw_id()
    vlans = [1, 2, 3, 4, 5, 7, 8, 9, 10, 14, 15, 16, 17, 19]
    evs = [_root_change(v, occurred_at=t, device_id=dev) for v in vlans]
    rows = _describe(evs)
    assert len(rows) == 1
    g = rows[0]
    assert g["group"] is True
    assert g["count"] == 14
    assert g["vlans"] == sorted(vlans)
    assert g["group_summary"] == (
        f"Root bridge changed on 14 VLANs ({', '.join(str(v) for v in sorted(vlans))})")
    assert g["short"] == g["group_summary"]
    assert len(g["members"]) == 14


def test_different_second_or_kind_stays_separate(database):
    dev = _core_sw_id()
    t = utcnow()
    evs = [
        _root_change(10, occurred_at=t, device_id=dev),
        _root_change(11, occurred_at=t, device_id=dev),
        _root_change(12, occurred_at=t + timedelta(seconds=1), device_id=dev),
        TopologyEvent(device_id=dev, kind="stp_tcn", vlan=10, summary="tc burst",
                      severity="warning", occurred_at=t),
    ]
    rows = _describe(evs)
    assert len(rows) == 3  # 1 group of 2 + other-second singleton + other-kind singleton
    groups = [r for r in rows if r["group"]]
    assert len(groups) == 1 and groups[0]["count"] == 2


def _seed_page_events() -> None:
    with SessionLocal() as s:
        dev = s.query(Device).filter_by(name="core-sw-01").first()
        t = utcnow()
        vlans = [71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84]
        for v in vlans:
            s.add(_root_change(v, occurred_at=t, device_id=dev.id))
        s.commit()


def _cleanup_page_events() -> None:
    with SessionLocal() as s:
        s.query(TopologyEvent).filter(
            TopologyEvent.summary.contains(MARKER)).delete(synchronize_session=False)
        s.commit()


def test_topology_page_renders_enriched_timeline(client, database):
    _seed_page_events()
    try:
        r = client.get("/topology")
        assert r.status_code == 200
        html = r.text
        # friendly label instead of raw kind
        assert "STP root change" in html
        # observer device rendered as a link
        assert 'observed on <a href="/devices/' in html
        assert "core-sw-01" in html
        # resolved root identity (name follows MAC in parens) + raw old MAC kept
        assert f"{NEW_MAC} (" in html
        assert MARKER in html
        assert "priority 4096 \u2192 32768" in html
        # same-second burst collapsed into one expandable group
        assert "Root bridge changed on 14 VLANs" in html
        assert "show detail" in html
    finally:
        _cleanup_page_events()


def _capture_sql(session):
    """Collect statements executed through this session's engine."""
    from sqlalchemy import event

    statements: list[str] = []
    bind = session.get_bind()

    def capture(conn, cursor, statement, params, context, executemany):
        statements.append(statement.lower())

    event.listen(bind, "before_cursor_execute", capture)
    return statements, lambda: event.remove(bind, "before_cursor_execute", capture)


def test_root_names_do_not_scan_history_without_requested_macs(database):
    """Current-root naming must stay off the multi-million-row history table."""
    from openlms.db import SessionLocal, StpHistory
    from openlms.services.topology import root_mac_names

    hist_mac = "aabb.cc00.beef"
    dev_id = _core_sw_id()
    with SessionLocal() as s:
        s.add(StpHistory(device_id=dev_id, vlan=996, root_mac=hist_mac,
                         root_priority=32768, local_priority=32768, is_root=True,
                         recorded_at=utcnow()))
        s.commit()
    try:
        with SessionLocal() as s:
            names = {d.id: d.name for d in s.query(Device.id, Device.name)}
            statements, stop = _capture_sql(s)
            try:
                current = root_mac_names(s, names)
                assert not any("stp_history" in stmt for stmt in statements), (
                    "root_mac_names scanned stp_history without a targeted MAC set")
                statements.clear()
                # A MAC already resolved as a current root is not looked up
                # in history.
                root_mac_names(s, names, macs={NEW_MAC})
                assert not any("stp_history" in stmt for stmt in statements)
                statements.clear()
                targeted = root_mac_names(s, names, macs={hist_mac})
            finally:
                stop()
            key = hist_mac.replace(".", "")
            assert key not in current                   # not a current root
            assert targeted[key] == "core-sw-01"        # resolved on demand
            assert any("stp_history" in stmt and "root_mac = ?" in stmt
                       for stmt in statements)
    finally:
        with SessionLocal() as s:
            s.query(StpHistory).filter_by(vlan=996).delete(synchronize_session=False)
            s.commit()


def test_timeline_without_root_macs_never_touches_history(database):
    """A page of TCN/neighbor events must not scan STP history either."""
    from openlms.db import SessionLocal
    from openlms.services.topology import describe_events

    ev = TopologyEvent(device_id=None, kind="stp_tcn", vlan=10,
                       summary="Topology-change burst on VLAN 10 (sw1): +12 changes",
                       detail=None, severity="warning", occurred_at=utcnow())
    with SessionLocal() as s:
        statements, stop = _capture_sql(s)
        try:
            rows = describe_events(s, [ev])
        finally:
            stop()
    assert rows[0]["kind_label"] == "STP topology-change burst"
    assert not any("stp_history" in stmt for stmt in statements)
