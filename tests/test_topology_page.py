"""Spanning-tree page: VLAN aggregation, drill-down, and root-change scope."""
from __future__ import annotations

from datetime import timedelta

from openlms.db import Device, SessionLocal, StpInstance, TopologyEvent, utcnow


def _device_ids(*names: str) -> list[int]:
    with SessionLocal() as session:
        return [session.query(Device).filter_by(name=name).one().id for name in names]


def _cleanup_vlan(vlan: int) -> None:
    with SessionLocal() as session:
        session.query(StpInstance).filter_by(vlan=vlan).delete(synchronize_session=False)
        session.commit()


def _cleanup_events(marker: str) -> None:
    with SessionLocal() as session:
        session.query(TopologyEvent).filter(
            TopologyEvent.summary.contains(marker)
        ).delete(synchronize_session=False)
        session.commit()


def test_topology_summary_is_one_row_per_vlan(client, seeded):
    html = client.get("/topology").text
    assert "Root bridges by VLAN" in html
    assert "Seen by" in html
    # The seeded fleet reports VLANs 1, 10 and 20; each gets one summary link,
    # no matter how many devices report it.
    for vlan in (1, 10, 20):
        assert html.count(f'href="/topology?vlan={vlan}#vlan-detail"') == 1
    # Per-device columns belong to the drill-down, not the summary.
    assert "Root cost" not in html
    assert "Local priority" not in html


def test_topology_vlan_detail_groups_devices(client, seeded):
    response = client.get("/topology?vlan=10")
    html = response.text
    assert response.status_code == 200
    assert 'id="vlan-detail"' in html
    assert "VLAN 10" in html
    assert "Root cost" in html
    assert "Root port" in html
    assert "Local priority" in html
    assert "Updated" in html
    assert "0023.04ee.8801" in html
    assert 'class="stp-row-selected"' in html


def test_topology_summary_exposes_split_vlan(client, seeded):
    vlan = 3999
    core, access = _device_ids("core-sw-01", "acc-sw-01")
    with SessionLocal() as session:
        session.add_all([
            StpInstance(
                device_id=core, vlan=vlan, root_mac="aaaa.bbbb.0001",
                root_priority=4096, root_cost=0, local_priority=4096,
                root_port=None, is_root=True, topology_changes=0,
                updated_at=utcnow(),
            ),
            StpInstance(
                device_id=access, vlan=vlan, root_mac="aaaa.bbbb.0002",
                root_priority=8192, root_cost=4, local_priority=8192,
                root_port="Gi1/0/1", is_root=False, topology_changes=1,
                updated_at=utcnow(),
            ),
        ])
        session.commit()
    try:
        html = client.get("/topology").text
        assert f'href="/topology?vlan={vlan}#vlan-detail"' in html
        assert "+1 other root" in html
        assert "1 / 2" in html
        assert "1 VLAN reports more than one root." in html

        detail = client.get(f"/topology?vlan={vlan}").text
        assert "2 devices reported" in detail
        assert "2 root bridges" in detail
        assert "aaaa.bbbb.0001" in detail
        assert "aaaa.bbbb.0002" in detail
    finally:
        _cleanup_vlan(vlan)


def test_topology_unknown_vlan_shows_empty_detail(client, seeded):
    html = client.get("/topology?vlan=3998").text
    assert "No devices have reported STP for this VLAN." in html


def test_topology_invalid_vlan_redirects(client, seeded):
    response = client.get("/topology?vlan=not-a-number", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/topology"


def test_topology_root_changes_exclude_neighbor_noise(client, seeded):
    marker = "TEST-NEIGHBOR-NOISE-3999"
    with SessionLocal() as session:
        session.add(TopologyEvent(
            device_id=None, kind="neighbor_added", summary=marker,
            severity="info", occurred_at=utcnow(),
        ))
        session.commit()
    try:
        html = client.get("/topology").text
        assert marker not in html
        assert "Neighbor added" not in html
        assert "not shown here" in html
    finally:
        _cleanup_events(marker)


def test_topology_root_changes_can_show_all(client, seeded):
    marker = "TEST-ROOT-SHOWALL"
    device_id = _device_ids("core-sw-01")[0]
    now = utcnow()
    with SessionLocal() as session:
        for i in range(9):
            session.add(TopologyEvent(
                device_id=device_id, kind="stp_root_change", vlan=3900 + i,
                summary=(f"{marker} VLAN {3900 + i}: "
                         f"0000.0000.0001 -> 0000.0000.0002"),
                detail=None, severity="critical",
                occurred_at=now - timedelta(minutes=i),
            ))
        session.commit()
    try:
        summary = client.get("/topology").text
        assert "Show all" in summary
        assert "#root-changes" in summary

        all_changes = client.get("/topology?changes=all").text
        for i in range(9):
            assert f"{marker} VLAN {3900 + i}" in all_changes
        assert "Show latest only" in all_changes
    finally:
        _cleanup_events(marker)
