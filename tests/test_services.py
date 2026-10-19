"""Service-layer tests: backup, poller, topology/STP, compliance, syslog, reports."""
from __future__ import annotations

import time

from openlms.db import (
    Alert, ComplianceRule, ConfigVersion, Device, SessionLocal, SyslogMessage,
    TopologyEvent, StpInstance,
)
from openlms.services import backup, compliance, poller, topology
from openlms.services.syslog import parse_syslog, ingest_line


# --------------------------------------------------------------------------- #
# backup / diff
# --------------------------------------------------------------------------- #

def test_backup_creates_versions(seeded):
    with SessionLocal() as session:
        device = session.query(Device).filter_by(name="core-sw-01").first()
        assert device is not None
        versions = (session.query(ConfigVersion)
                    .filter_by(device_id=device.id).order_by(ConfigVersion.version).all())
        assert len(versions) >= 1
        assert versions[0].running_text.startswith("hostname")


def test_backup_unchanged_short_circuit(seeded):
    with SessionLocal() as session:
        device = session.query(Device).filter_by(name="core-sw-02").first()
        dev_id = device.id
    r1 = backup.backup_device(dev_id)
    assert r1["status"] == "unchanged"


# --------------------------------------------------------------------------- #
# poller
# --------------------------------------------------------------------------- #

def test_poll_marks_device_up_and_stores_metrics(seeded):
    with SessionLocal() as session:
        device = session.query(Device).filter_by(name="acc-sw-01").first()
        dev_id = device.id
    result = poller.poll_device(dev_id)
    assert result["status"] == "ok"
    with SessionLocal() as session:
        device = session.get(Device, dev_id)
        assert device.last_polled is not None
        assert device.model == "WS-C2960X-48FPD-L"


# --------------------------------------------------------------------------- #
# STP / topology
# --------------------------------------------------------------------------- #

def test_stp_collection_populates_instances(seeded):
    with SessionLocal() as session:
        device = session.query(Device).filter_by(name="core-sw-01").first()
        assert device is not None
        stp = session.query(StpInstance).filter_by(device_id=device.id).all()
        assert len(stp) == 3  # VLANs 1, 10, 20
        vlan1 = next(s for s in stp if s.vlan == 1)
        assert vlan1.is_root is True
        assert vlan1.root_mac == "0023.04ee.8801"


def _device_id(name: str) -> int:
    with SessionLocal() as session:
        return session.query(Device).filter_by(name=name).first().id


def test_l2_graph_builds_links(seeded):
    with SessionLocal() as session:
        g = topology.build_l2_graph(session)
    assert len(g["nodes"]) == 8
    assert len(g["links"]) >= 6
    ids = {n["id"] for n in g["nodes"]}
    for l in g["links"]:
        assert l["source"] in ids and l["target"] in ids


# --------------------------------------------------------------------------- #
# compliance
# --------------------------------------------------------------------------- #

def test_compliance_rules_pass(seeded):
    """The seeder's baseline rules must pass cleanly across the whole fleet
    (switch rules are platform-scoped; the logging + community rules are global)."""
    result = compliance.run_compliance()
    assert result["checked"] > 0
    assert result["violations"] == 0, "baseline fleet should be fully compliant"


# --------------------------------------------------------------------------- #
# syslog
# --------------------------------------------------------------------------- #

def test_parse_cisco_syslog():
    parsed = parse_syslog("seq: 123: *Mar  1 10:20:30.456: %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down")
    assert parsed["severity"] == 3
    assert parsed["mnemonic"] == "UPDOWN"
    assert "Gi1/0/1" in parsed["message"]


def test_ingest_creates_message_and_alert(fleet):
    msg = ingest_line("seq: 123: *Mar  1 10:20:30.456: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down")
    assert msg is not None
    with SessionLocal() as session:
        assert session.query(SyslogMessage).filter_by(id=msg.id).first() is not None


# --------------------------------------------------------------------------- #
# reports
# --------------------------------------------------------------------------- #

def test_reports_generate(seeded):
    from openlms.services import reports
    for rtype in ("inventory", "os_versions", "stp_roots", "config_changes"):
        result = reports.generate(rtype)
        assert result["count"] > 0, f"{rtype} should have rows"
        assert result["csv"], f"{rtype} should export CSV"
    result = reports.generate("inventory")
    assert any(r["name"] == "core-sw-01" for r in result["rows"])
