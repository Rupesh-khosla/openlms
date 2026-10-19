"""Tests for RCA engine v2: topology, correlator, hypothesis, engine, memory."""
from __future__ import annotations

import pytest

from openlms.db import Alert, Device, Neighbor, SessionLocal, utcnow
from openlms.rca.correlator import EventCorrelator, correlate_alert
from openlms.rca.engine import RCAEngine, ENGINE_VERSION
from openlms.rca.hypothesis import HypothesisRanker, rank_hypotheses
from openlms.rca.memory import clear as clear_memory, confidence_boost, remember, similar, size
from openlms.rca.models import Finding
from openlms.rca.rules import rule_engine
from openlms.rca.topology_graph import (
    TopologyGraph,
    build_topology_graph,
    get_topology_graph,
    invalidate_topology_cache,
)


def _mk_alert(session, message: str, kind: str = "interface_down",
              fingerprint: str | None = None) -> Alert:
    device = session.query(Device).first()
    alert = Alert(
        device_id=device.id if device else None,
        kind=kind,
        severity="critical",
        message=message[:250],
        fingerprint=fingerprint or f"testeng:{kind}:{abs(hash(message))}",
        status="active",
        opened_at=utcnow(),
        finding_status="pending",
    )
    session.add(alert)
    session.flush()
    return alert


def _clear():
    with SessionLocal() as session:
        session.query(Alert).filter(Alert.fingerprint.like("testeng:%")).delete()
        session.commit()


@pytest.fixture(autouse=True)
def _clean():
    _clear()
    clear_memory()
    yield
    _clear()


# --------------------------------------------------------------------------- #
# Topology graph
# --------------------------------------------------------------------------- #
def test_topology_graph_builds(seeded):
    invalidate_topology_cache()
    with SessionLocal() as session:
        g = build_topology_graph(session)
    assert g.device_count >= 1
    assert g.built_at is not None
    # spatial context works even with no neighbors
    if g.device_count:
        nid = next(iter(g.nodes))
        ctx = g.spatial_context(nid)
        assert ctx["device_id"] == nid
        assert "neighbors" in ctx


def test_topology_graph_neighbors_and_blast(seeded):
    with SessionLocal() as session:
        devices = session.query(Device).limit(2).all()
        if len(devices) < 2:
            pytest.skip("need 2 devices")
        a, b = devices[0], devices[1]
        # ensure name match path works
        session.add(Neighbor(
            device_id=a.id,
            local_port="Gi0/1",
            neighbor_name=b.name,
            neighbor_ip=b.mgmt_ip,
            neighbor_port="Gi0/2",
        ))
        session.commit()
        g = build_topology_graph(session)
        assert b.id in g.neighbors_of(a.id)
        assert a.id in g.neighbors_of(b.id)
        blast = g.blast_radius(a.id, 2)
        assert any(x["device_id"] == b.id for x in blast)
        cands = g.reverse_candidates([a.id], max_hops=2)
        assert cands
        assert cands[0]["device_id"] in (a.id, b.id)


def test_topology_cache_get():
    invalidate_topology_cache()
    g1 = get_topology_graph(force=True)
    g2 = get_topology_graph()
    assert g1 is g2  # cached


# --------------------------------------------------------------------------- #
# Correlator
# --------------------------------------------------------------------------- #
def test_correlator_returns_result(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(session, "interface down on uplink", kind="interface_down")
        session.flush()
        res = correlate_alert(alert, session, topology=None)
        assert res is not None
        assert res.temporal.size >= 1
        assert alert.kind in res.temporal.kinds or res.temporal.size >= 1
        d = res.to_dict()
        assert "temporal" in d and "sources" in d
        assert res.earliest_signal is not None


def test_correlator_detects_storm(seeded):
    from datetime import timedelta
    with SessionLocal() as session:
        device = session.query(Device).first()
        base = utcnow()
        for i in range(5):
            session.add(Alert(
                device_id=device.id if device else None,
                kind="interface_down",
                severity="critical",
                message=f"storm {i}",
                fingerprint=f"testeng:storm:{i}",
                status="active",
                opened_at=base - timedelta(minutes=i),
                finding_status="pending",
            ))
        session.flush()
        seed = (
            session.query(Alert)
            .filter(Alert.fingerprint == "testeng:storm:0")
            .first()
        )
        res = correlate_alert(seed, session, topology=None)
        assert res.temporal.size >= 3
        # 5 alerts within ~4 min → storm
        assert res.temporal.is_storm is True
        assert "alert_storm" in res.sources


# --------------------------------------------------------------------------- #
# Hypothesis ranker
# --------------------------------------------------------------------------- #
def test_hypothesis_ranker_interface_down(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(session, "Gi1/0/4 down", kind="interface_down")
        session.flush()
        hyps = rank_hypotheses(alert, session, evidence=None, correlation=None, topology=None, rule_finding=None)
        assert hyps
        assert all(0.0 <= h.confidence <= 1.0 for h in hyps)
        # sorted desc by confidence
        confs = [h.confidence for h in hyps]
        assert confs == sorted(confs, reverse=True)
        top = hyps[0]
        assert top.root_cause
        assert top.title
        assert top.solution or top.how


def test_hypothesis_rule_signal_boosts(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(session, "device down", kind="device_down")
        session.flush()
        # Fake a rule finding signal
        rf = Finding(
            alert_id=alert.id,
            alert_kind="device_down",
            root_cause="device_down",
            summary="device unreachable",
            details={},
            confidence=0.7,
            timeline=[],
            affected_devices=[],
            recommendation="power cycle",
            rule_name="device_down_v1",
        )
        hyps = rank_hypotheses(alert, session, rule_finding=rf)
        assert hyps
        matched = [h for h in hyps if h.root_cause == rf.root_cause]
        assert matched
        assert matched[0].rule_signal == "device_down_v1"
        # rule-matched should rank high
        assert hyps[0].root_cause == "device_down" or hyps[0].confidence >= matched[0].confidence - 0.01


# --------------------------------------------------------------------------- #
# Memory
# --------------------------------------------------------------------------- #
def test_memory_remember_and_similar():
    clear_memory()
    remember({"root_cause": "physical_layer_down", "summary": "iface down",
              "recommendation": "check cable", "confidence": 0.8}, "interface_down", "sw1")
    hits = similar("interface_down", root_cause="physical_layer_down")
    assert hits
    assert hits[0].recommendation == "check cable"
    boost, notes = confidence_boost("interface_down", "physical_layer_down")
    assert boost > 0
    assert notes
    clear_memory()
    boost2, _ = confidence_boost("interface_down", "physical_layer_down")
    assert boost2 == 0.0 or size() == 0


# --------------------------------------------------------------------------- #
# Engine end-to-end via rule_engine
# --------------------------------------------------------------------------- #
def test_engine_produces_v2_finding(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="STP root change on VLAN 10: 0023.04ee.8801 -> 0023.04ee.8802",
            kind="stp_root_change",
        )
        session.flush()
        finding = rule_engine.execute(alert, session)
        assert finding is not None
        d = finding.to_dict()
        assert d["details"].get("engine") == ENGINE_VERSION
        assert d["details"].get("hypotheses"), "expected ranked hypotheses"
        assert d["conclusion"] is not None
        assert d["conclusion"]["problem"]
        assert d["conclusion"]["how"]
        assert "topology_context" in d["details"] or "correlation" in d["details"]
        assert 0.0 <= finding.confidence <= 1.0
        # hypotheses ranked
        confs = [h["confidence"] for h in d["details"]["hypotheses"]]
        assert confs == sorted(confs, reverse=True)


def test_engine_interface_down_with_blast(seeded):
    invalidate_topology_cache()
    with SessionLocal() as session:
        # wire two devices as neighbors if possible
        devices = session.query(Device).limit(2).all()
        if len(devices) == 2:
            session.add(Neighbor(
                device_id=devices[0].id,
                local_port="Gi0/1",
                neighbor_name=devices[1].name,
                neighbor_ip=devices[1].mgmt_ip,
                neighbor_port="Gi0/2",
            ))
            session.commit()
        invalidate_topology_cache()
        alert = _mk_alert(session, "interface Gi1/0/4 down", kind="interface_down")
        session.flush()
        finding = rule_engine.execute(alert, session)
        assert finding is not None
        d = finding.to_dict()
        assert d["details"].get("engine") == ENGINE_VERSION
        assert d["conclusion"]
        # correlation or hypotheses present
        assert d["details"].get("hypotheses")


def test_engine_analysis_direct(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(session, "high memory", kind="high_mem")
        session.flush()
        eng = RCAEngine()
        finding = eng.analyze(alert, session, rule_finding=None)
        assert finding is not None
        assert finding.conclusion is not None
        assert finding.details.get("engine") == ENGINE_VERSION
