"""Phase 2: verified causal chains, proof items, verdicts, confidence words."""
from __future__ import annotations

from datetime import timedelta

import pytest

from openlms.db import Alert, Device, SessionLocal, utcnow
from openlms.rca.chain import build_chain
from openlms.rca.correlator import ChangePoint, CorrelationResult, TemporalCluster
from openlms.rca.evidence import EvidenceBundle
from openlms.rca.hypothesis import (
    Hypothesis,
    ProofItem,
    confidence_label_for,
    verdict_for,
)


def _bundle(device_id: int, opened_at, **kw) -> EvidenceBundle:
    b = EvidenceBundle(
        alert_id=1, alert_kind="interface_down",
        device_id=device_id, opened_at=opened_at,
    )
    for k, v in kw.items():
        setattr(b, k, v)
    return b


def _correlation(change_points=None) -> CorrelationResult:
    return CorrelationResult(
        temporal=TemporalCluster(),
        change_points=change_points or [],
    )


class _FakeAlert:
    def __init__(self, kind, device_id, opened_at):
        self.id = 1
        self.kind = kind
        self.device_id = device_id
        self.opened_at = opened_at


# --------------------------------------------------------------------------- #
# confidence words + verdicts
# --------------------------------------------------------------------------- #
def test_confidence_label_words():
    assert confidence_label_for(0.90) == "very high"
    assert confidence_label_for(0.75) == "high"
    assert confidence_label_for(0.55) == "moderate"
    assert confidence_label_for(0.35) == "low"
    assert confidence_label_for(0.10) == "speculative"


def test_verdict_rules():
    hard = [ProofItem("cfg changed", "evidence.config")]
    weak = [ProofItem("some label", "engine")]
    h = Hypothesis(root_cause="x", title="t", confidence=0.80,
                   proof=hard + [ProofItem("second", "engine")])
    assert verdict_for(h) == "confirmed"
    h2 = Hypothesis(root_cause="x", title="t", confidence=0.80, proof=weak)
    assert verdict_for(h2) == "probable"  # high conf but no hard proof
    h3 = Hypothesis(root_cause="x", title="t", confidence=0.60,
                    proof=[ProofItem("p", "evidence.syslog")])
    assert verdict_for(h3) == "probable"
    h4 = Hypothesis(root_cause="x", title="t", confidence=0.40, proof=[])
    assert verdict_for(h4) == "possible"
    h5 = Hypothesis(root_cause="x", title="t", confidence=0.20, proof=[])
    assert verdict_for(h5) == "unproven"
    h6 = Hypothesis(root_cause="indeterminate", title="t", confidence=0.9,
                    proof=hard * 3)
    assert verdict_for(h6) == "unproven"


# --------------------------------------------------------------------------- #
# chain building
# --------------------------------------------------------------------------- #
def test_chain_config_flap_alert_verified():
    """config change → interface flap → alert: two links, all checks pass."""
    now = utcnow()
    alert = _FakeAlert("interface_down", 1, now)
    evidence = _bundle(1, now, config_certainty="windowed",
                       interface_flaps=[{
                           "interface": "Gi1/0/1",
                           "last_flap": (now - timedelta(minutes=5)).isoformat(),
                           "seconds_before_alert": 300,
                           "oper_status": "down",
                       }])
    corr = _correlation([ChangePoint(
        kind="config_change", at=now - timedelta(minutes=10),
        summary="Config v2 changed_lines=1 source=manual",
        device_id=1, minutes_before=10.0, weight=0.8,
    )])
    chain = build_chain(alert, evidence=evidence, correlation=corr, topology=None)
    assert chain.events, "events extracted"
    assert len(chain.links) >= 2
    assert chain.verified, [l.to_dict() for l in chain.links if not l.verified]
    kinds = {e.kind for e in chain.events}
    assert "config_change" in kinds and "interface_flap" in kinds
    assert "verified" in chain.summary()
    d = chain.to_dict()
    assert d["verified"] is True
    assert d["events"] and d["links"]


def test_chain_temporal_violation_fails_link():
    """A cause timestamped AFTER the effect cannot verify."""
    now = utcnow()
    alert = _FakeAlert("interface_down", 1, now)
    evidence = _bundle(1, now, syslog=[{
        "at": (now + timedelta(minutes=5)).isoformat(),  # after alert!
        "severity": 3, "mnemonic": "LINK-3-UPDOWN",
        "message": "Interface Gi1/0/1, changed state to down",
    }])
    chain = build_chain(alert, evidence=evidence, topology=None)
    link_downs = [l for l in chain.links if l.cause.startswith("syslog")]
    assert link_downs, "link candidate generated"
    assert not any(l.verified for l in link_downs)
    assert not chain.verified
    failed = link_downs[0].failed_checks
    assert any(c.check == "temporal" for c in failed)


def test_chain_peer_state_check():
    now = utcnow()
    alert = _FakeAlert("device_down", 1, now)
    evidence = _bundle(1, now, peer_evidence=[{
        "local_port": "Gi1/0/1",
        "neighbor_name": "core-sw",
        "neighbor_ip": "10.0.0.2",
        "neighbor_port": "Gi0/24",
        "resolved_device_id": 2,
        "syslog": [{"at": (now - timedelta(minutes=4)).isoformat(),
                    "severity": 3, "mnemonic": "LINK-3-UPDOWN",
                    "message": "Interface Gi0/24, changed state to down"}],
        "alerts": [],
        "interface_state": {"name": "Gi0/24", "admin_status": "up",
                            "oper_status": "down", "last_flap": None},
    }])
    chain = build_chain(alert, evidence=evidence, topology=None)
    peer_links = [l for l in chain.links if l.cause.startswith("peer")]
    assert peer_links
    link = peer_links[0]
    state = next(c for c in link.checks if c.check == "state_consistency")
    assert state.ok is True
    assert link.verified
    assert chain.verified


def test_chain_peer_state_contradiction_fails():
    now = utcnow()
    alert = _FakeAlert("device_down", 1, now)
    evidence = _bundle(1, now, peer_evidence=[{
        "local_port": "Gi1/0/1", "neighbor_name": "core-sw",
        "neighbor_ip": "10.0.0.2", "neighbor_port": "Gi0/24",
        "resolved_device_id": 2,
        "syslog": [{"at": (now - timedelta(minutes=4)).isoformat(),
                    "severity": 3, "mnemonic": "LINK-3-UPDOWN",
                    "message": "changed state to down"}],
        "alerts": [],
        "interface_state": {"name": "Gi0/24", "admin_status": "up",
                            "oper_status": "up", "last_flap": None},
    }])
    chain = build_chain(alert, evidence=evidence, topology=None)
    peer_links = [l for l in chain.links if l.cause.startswith("peer")]
    assert peer_links
    # syslog says down but live state says up → contradiction fails the check
    state = next(c for c in peer_links[0].checks if c.check == "state_consistency")
    assert state.ok is False
    assert not peer_links[0].verified


def test_chain_counter_spike_link():
    now = utcnow()
    alert = _FakeAlert("interface_error", 1, now)
    evidence = _bundle(1, now, config_certainty="none", counter_spikes=[{
        "interface": "Gi1/0/8", "errors_delta": 400, "crc_delta": 420,
        "in_util_pct_max": 3.0, "out_util_pct_max": 4.0, "samples": 2,
        "first_at": (now - timedelta(minutes=10)).isoformat(),
        "last_at": (now - timedelta(minutes=2)).isoformat(),
    }])
    chain = build_chain(alert, evidence=evidence, topology=None)
    spike_links = [l for l in chain.links if l.cause.startswith("counters")]
    assert spike_links
    assert spike_links[0].verified  # state check: spikes recorded


def test_chain_empty_is_unverified_no_notes():
    now = utcnow()
    alert = _FakeAlert("something_odd", 1, now)
    evidence = _bundle(1, now)
    chain = build_chain(alert, evidence=evidence, correlation=_correlation(), topology=None)
    assert chain.links == []
    assert chain.verified is False
    assert "no_causal_link_candidates" in chain.notes
    assert chain.summary() == ""


# --------------------------------------------------------------------------- #
# engine integration
# --------------------------------------------------------------------------- #
def _mk_alert(session, kind: str) -> Alert:
    device = session.query(Device).first()
    a = Alert(
        device_id=device.id if device else None,
        kind=kind, severity="critical",
        message=f"phase2 {kind}",
        fingerprint=f"phase2:{kind}:{abs(hash(kind))}",
        status="active", opened_at=utcnow(), finding_status="pending",
    )
    session.add(a)
    session.flush()
    return a


@pytest.fixture(autouse=True)
def _clear():
    def _wipe():
        with SessionLocal() as s:
            s.query(Alert).filter(Alert.fingerprint.like("phase2:%")).delete(
                synchronize_session=False)
            s.commit()
    _wipe()
    yield
    _wipe()


def test_engine_finding_carries_proof_verdict_chain(seeded):
    from openlms.rca.engine import rca_engine
    with SessionLocal() as s:
        alert = _mk_alert(s, "interface_down")
        s.commit()
        finding = rca_engine.analyze(alert, s)
    assert finding is not None
    d = finding.details
    assert d.get("engine") == "3.0-proof-backed-causal-chain"
    assert "verdict" in d and d["verdict"] in ("confirmed", "probable", "possible", "unproven")
    assert "confidence_label" in d
    assert "proof" in d and isinstance(d["proof"], list)
    assert "alternatives" in d and isinstance(d["alternatives"], list)
    assert "causal_chain" in d
    assert "events" in d["causal_chain"] and "links" in d["causal_chain"]
    # hypotheses carry the new fields
    for h in d["hypotheses"]:
        assert "verdict" in h and "confidence_label" in h and "proof" in h
    # conclusion confidence basis mentions verdict + engine
    basis = " | ".join(finding.conclusion.confidence_basis)
    assert "verdict=" in basis
    assert "engine=3.0" in basis
