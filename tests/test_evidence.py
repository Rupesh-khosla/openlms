"""Phase 1b-1d: evidence layer — peer evidence, config certainty, counter spikes."""
from __future__ import annotations

from datetime import timedelta

import pytest

from openlms.db import (
    Alert, ConfigVersion, Device, Interface, InterfaceCounter,
    Neighbor, SessionLocal, SyslogMessage, utcnow,
)
from openlms.rca.evidence import collect_evidence

DEVICE_IP = "10.98.0.10"
PEER_IP = "10.98.0.11"


def _mk_device(s, name: str, ip: str) -> Device:
    d = Device(name=name, platform="ios", mgmt_ip=ip)
    s.add(d)
    s.flush()
    return d


def _mk_alert(s, device: Device, kind: str = "interface_down") -> Alert:
    a = Alert(
        device_id=device.id,
        kind=kind,
        severity="critical",
        message=f"testev {kind}",
        fingerprint=f"testev:{kind}:{device.id}",
        status="active",
        opened_at=utcnow(),
        finding_status="pending",
    )
    s.add(a)
    s.flush()
    return a


@pytest.fixture(autouse=True)
def _clean():
    def _wipe():
        with SessionLocal() as s:
            s.query(Alert).filter(Alert.fingerprint.like("testev:%")).delete(
                synchronize_session=False)
            for model in (ConfigVersion, InterfaceCounter, Neighbor,
                          SyslogMessage, Interface):
                s.query(model).delete(synchronize_session=False)
            s.query(Device).filter(Device.mgmt_ip.like("10.98.%")).delete(
                synchronize_session=False)
            s.commit()
    _wipe()
    yield
    _wipe()


# --------------------------------------------------------------------------- #
# 1c: config-change certainty
# --------------------------------------------------------------------------- #
def test_config_windowed_change_is_certainty_windowed(database):
    with SessionLocal() as s:
        dev = _mk_device(s, "cfg-dev", DEVICE_IP)
        alert = _mk_alert(s, dev)
        now = utcnow()
        s.add(ConfigVersion(device_id=dev.id, version=1, running_text="hostname a\n",
                            recorded_at=now - timedelta(minutes=25)))
        s.add(ConfigVersion(device_id=dev.id, version=2,
                            running_text="hostname a\ninterface Gi1/0/1\n shutdown\n",
                            changed_lines=1, source="manual",
                            recorded_at=now - timedelta(minutes=5)))
        s.commit()
        alert_id = alert.id
        s.expunge_all()
    with SessionLocal() as s:
        alert = s.get(Alert, alert_id)
        bundle = collect_evidence(alert, s)
    assert bundle.config_certainty == "windowed"
    assert bundle.config_diff is not None
    assert "interface Gi1/0/1" in bundle.config_diff
    assert bundle.config_versions and len(bundle.config_versions) >= 1


def test_config_stale_change_flagged_none_no_diff(database):
    """No fallback: an old change must NEVER yield a windowed-looking diff."""
    with SessionLocal() as s:
        dev = _mk_device(s, "cfg-old", "10.98.0.12")
        alert = _mk_alert(s, dev, kind="high_cpu")
        old = utcnow() - timedelta(days=4)
        s.add(ConfigVersion(device_id=dev.id, version=1, running_text="hostname a\n",
                            recorded_at=old))
        s.add(ConfigVersion(device_id=dev.id, version=2,
                            running_text="hostname b\n", changed_lines=1,
                            recorded_at=old + timedelta(hours=1)))
        s.commit()
        alert_id = alert.id
        s.expunge_all()
    with SessionLocal() as s:
        alert = s.get(Alert, alert_id)
        bundle = collect_evidence(alert, s)
    assert bundle.config_certainty == "none"
    assert bundle.config_diff is None
    assert bundle.config_versions == []
    assert any("config_change_window_empty_last_change_v2" in n
               for n in bundle.notes)
    # quality must not count an out-of-window diff
    assert bundle.quality_score() < 0.15 or not bundle.config_diff


# --------------------------------------------------------------------------- #
# 1d: counter spikes
# --------------------------------------------------------------------------- #
def test_counter_spike_delta_detected(database):
    with SessionLocal() as s:
        dev = _mk_device(s, "cnt-dev", "10.98.0.13")
        alert = _mk_alert(s, dev, kind="interface_error")
        now = utcnow()
        s.add(InterfaceCounter(device_id=dev.id, interface_name="Gi1/0/8",
                               errors_total=100, crc_errors=60,
                               recorded_at=now - timedelta(minutes=10)))
        s.add(InterfaceCounter(device_id=dev.id, interface_name="Gi1/0/8",
                               errors_total=500, crc_errors=480,
                               recorded_at=now - timedelta(minutes=2)))
        s.add(InterfaceCounter(device_id=dev.id, interface_name="Gi1/0/9",
                               errors_total=10, crc_errors=0,
                               recorded_at=now - timedelta(minutes=10)))
        s.add(InterfaceCounter(device_id=dev.id, interface_name="Gi1/0/9",
                               errors_total=10, crc_errors=0,  # flat: no spike
                               recorded_at=now - timedelta(minutes=2)))
        s.commit()
        alert_id = alert.id
        s.expunge_all()
    with SessionLocal() as s:
        alert = s.get(Alert, alert_id)
        bundle = collect_evidence(alert, s)
    spikes = {sp["interface"]: sp for sp in bundle.counter_spikes}
    assert "Gi1/0/8" in spikes
    assert spikes["Gi1/0/8"]["errors_delta"] == 400
    assert spikes["Gi1/0/8"]["crc_delta"] == 420
    assert spikes["Gi1/0/8"]["samples"] == 2
    # flat interface (no delta, low util) is not a spike
    assert "Gi1/0/9" not in spikes


def test_counter_utilization_spike_detected(database):
    with SessionLocal() as s:
        dev = _mk_device(s, "cnt-util", "10.98.0.14")
        alert = _mk_alert(s, dev, kind="interface_util")
        now = utcnow()
        s.add(InterfaceCounter(device_id=dev.id, interface_name="Gi1/0/2",
                               errors_total=0, crc_errors=0,
                               in_util_pct=88.0, out_util_pct=41.0,
                               recorded_at=now - timedelta(minutes=4)))
        s.commit()
        alert_id = alert.id
        s.expunge_all()
    with SessionLocal() as s:
        alert = s.get(Alert, alert_id)
        bundle = collect_evidence(alert, s)
    assert len(bundle.counter_spikes) == 1
    sp = bundle.counter_spikes[0]
    assert sp["interface"] == "Gi1/0/2"
    assert sp["in_util_pct_max"] == 88.0
    assert sp["errors_delta"] == 0


# --------------------------------------------------------------------------- #
# 1b: peer / cross-device evidence
# --------------------------------------------------------------------------- #
def test_peer_evidence_resolved_with_syslog_alert_and_ifstate(database):
    with SessionLocal() as s:
        dev = _mk_device(s, "agg-dev", DEVICE_IP)
        peer = _mk_device(s, "core-peer", PEER_IP)
        alert = _mk_alert(s, dev, kind="device_down")
        now = utcnow()
        s.add(Neighbor(device_id=dev.id, local_port="Gi1/0/1",
                       neighbor_name=peer.name, neighbor_ip=peer.mgmt_ip,
                       neighbor_port="Gi0/24"))
        s.add(Interface(device_id=peer.id, name="Gi0/24",
                        admin_status="up", oper_status="down"))
        s.add(SyslogMessage(device_id=peer.id, severity=3,
                            mnemonic="LINK-3-UPDOWN",
                            message="Interface Gi0/24, changed state to down",
                            received_at=now - timedelta(minutes=3)))
        s.add(Alert(device_id=peer.id, kind="interface_down", severity="warning",
                    message="peer link down", fingerprint="testev:peer:1",
                    status="active", opened_at=now - timedelta(minutes=4),
                    finding_status="pending"))
        s.commit()
        alert_id = alert.id
        s.expunge_all()
    with SessionLocal() as s:
        alert = s.get(Alert, alert_id)
        bundle = collect_evidence(alert, s)
    assert len(bundle.peer_evidence) == 1
    p = bundle.peer_evidence[0]
    assert p["resolved_device_id"] is not None
    assert p["neighbor_port"] == "Gi0/24"
    assert any("LINK-3-UPDOWN" in (x.get("mnemonic") or "")
               for x in p["syslog"])
    assert any(x["kind"] == "interface_down" for x in p["alerts"])
    assert p["interface_state"] and p["interface_state"]["oper_status"] == "down"


def test_peer_evidence_unresolved_flagged(database):
    with SessionLocal() as s:
        dev = _mk_device(s, "lonely-dev", "10.98.0.15")
        alert = _mk_alert(s, dev)
        s.add(Neighbor(device_id=dev.id, local_port="Gi1/0/2",
                       neighbor_name="unknown-box.example.com",
                       neighbor_ip="10.98.255.1", neighbor_port="Gi0/1"))
        s.commit()
        alert_id = alert.id
        s.expunge_all()
    with SessionLocal() as s:
        alert = s.get(Alert, alert_id)
        bundle = collect_evidence(alert, s)
    assert len(bundle.peer_evidence) == 1
    p = bundle.peer_evidence[0]
    assert p["resolved_device_id"] is None
    assert p.get("note") == "peer_device_not_in_inventory"


def test_context_dict_carries_new_fields(database):
    with SessionLocal() as s:
        dev = _mk_device(s, "ctx-dev", "10.98.0.16")
        alert = _mk_alert(s, dev)
        s.commit()
        alert_id = alert.id
        s.expunge_all()
    with SessionLocal() as s:
        alert = s.get(Alert, alert_id)
        bundle = collect_evidence(alert, s)
        ctx = bundle.to_context_dict()
    assert "config_certainty" in ctx
    assert "peer_evidence" in ctx
    assert "counter_spikes" in ctx
    assert ctx["config_certainty"] in ("none", "windowed")
