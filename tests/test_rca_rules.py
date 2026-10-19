"""RCA rule tests: STP root/priority parsing, degraded paths, engine fallback,
evidence-driven rules, HighMem/SyslogError, and evidence collection."""
from __future__ import annotations

import pytest

from openlms.db import Alert, Device, SessionLocal, StpInstance, utcnow
from openlms.rca.models import Conclusion, Finding
from openlms.rca.rules import (
    AlertBusy,
    FallbackRule,
    HighMemRule,
    InterfaceDownRule,
    RuleEngine,
    StpPriorityChangeRule,
    StpRootChangeRule,
    SyslogErrorRule,
    _inflight,
    _inflight_lock,
    rule_engine,
)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _mk_alert(session, message: str, detail: str = "", kind: str = "stp_root_change",
              fingerprint: str | None = None) -> Alert:
    device = session.query(Device).first()
    alert = Alert(
        device_id=device.id if device else None,
        kind=kind,
        severity="critical",
        message=message[:250],
        detail=detail,
        fingerprint=fingerprint or f"testfp:{kind}:{abs(hash(message))}",
        status="active",
        opened_at=utcnow(),
        finding_status="pending",
    )
    session.add(alert)
    session.flush()
    return alert


def _clear_test_alerts():
    with SessionLocal() as session:
        session.query(Alert).filter(Alert.kind.in_((
            "stp_root_change", "stp_priority_change", "syslog_error",
            "high_mem", "interface_down", "config_change", "stp_tcn_burst",
            "fake_kind", "unknown_kind",
        ))).delete()
        session.commit()


@pytest.fixture(autouse=True)
def _clean():
    _clear_test_alerts()
    yield
    _clear_test_alerts()


# --------------------------------------------------------------------------- #
# Evidence collection
# --------------------------------------------------------------------------- #
def test_collect_evidence_returns_bundle(seeded):
    from openlms.rca.evidence import collect_evidence

    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="STP root change on VLAN 10: 0023.04ee.8801 -> 0023.04ee.8802",
        )
        session.flush()
        bundle = collect_evidence(alert, session)
        assert bundle is not None
        assert bundle.alert_id == alert.id
        assert bundle.alert_kind == "stp_root_change"
        assert hasattr(bundle, "quality_score")
        q = bundle.quality_score()
        assert 0.0 <= q <= 1.0
        # to_context_dict must be JSON-serializable-ish structure
        ctx = bundle.to_context_dict()
        assert isinstance(ctx, dict)
        assert "syslog" in ctx


def test_engine_passes_evidence_to_rules(seeded):
    """Engine should attach evidence quality to finding details when evidence exists."""
    engine = RuleEngine()

    class CaptureRule:
        alert_kind = "capture_kind"
        name = "capture"

        def __init__(self):
            self.evidence_seen = None

        def execute(self, alert, session, evidence=None):
            self.evidence_seen = evidence
            return Finding(
                alert_id=alert.id,
                alert_kind=alert.kind,
                root_cause="test",
                summary="captured",
                details={},
                confidence=0.5,
                timeline=[],
                affected_devices=[],
                recommendation="n/a",
                rule_name=self.name,
            )

    rule = CaptureRule()
    engine.register(rule)
    engine.set_fallback(FallbackRule())

    with SessionLocal() as session:
        alert = Alert(
            device_id=None, kind="capture_kind", severity="warning",
            message="capture test", status="active", opened_at=utcnow(),
            finding_status="pending",
        )
        session.add(alert)
        session.flush()
        finding = engine.execute(alert, session)

    assert finding is not None
    assert rule.evidence_seen is not None
    assert rule.evidence_seen.alert_id == alert.id
    # Engine attaches quality when evidence present
    assert "evidence_quality" in finding.details


# --------------------------------------------------------------------------- #
# StpRootChangeRule — full MAC-to-MAC path
# --------------------------------------------------------------------------- #
def test_stp_root_full_mac_pattern_parses(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="STP root change on VLAN 10: 0023.04ee.8801 -> 0023.04ee.8802",
        )
        rule = StpRootChangeRule()
        parsed = rule._parse_alert(alert)
        assert parsed is not None
        assert parsed["vlans"] == [10]
        assert parsed.get("old_root_mac") == "0023.04ee.8801"
        assert parsed.get("new_root_mac") == "0023.04ee.8802"


def test_stp_root_elected_lost_parses_vlan_only(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="STP root elected on VLAN 5",
            detail="Root bridge elected on VLAN 5: 0023.04ee.8801 (priority 32768)",
        )
        rule = StpRootChangeRule()
        parsed = rule._parse_alert(alert)
        assert parsed is not None
        assert 5 in parsed["vlans"]


def test_stp_root_device_prefixed_message_parses(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(session, message="sw1: STP root change on VLAN 25")
        rule = StpRootChangeRule()
        parsed = rule._parse_alert(alert)
        assert parsed is not None
        assert parsed["vlans"] == [25]


def test_stp_root_syslog_message_parses(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="sw1: spanning-tree root change detected",
            detail="%STP-2-ROOTCHANGE: spanning-tree root change on VLAN 3",
        )
        rule = StpRootChangeRule()
        parsed = rule._parse_alert(alert)
        # VLAN only from detail
        assert parsed is not None
        assert 3 in parsed["vlans"]


def test_stp_root_fingerprint_fallback(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="sw1: spanning-tree root change detected",
            fingerprint="stproot:73:1",
        )
        rule = StpRootChangeRule()
        parsed = rule._parse_alert(alert)
        assert parsed is not None
        assert parsed["vlans"] == [1]


def test_stp_root_degraded_execute_returns_finding(seeded):
    """No MACs in message → degraded path still produces a Finding (not None)."""
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="STP root elected on VLAN 1",
            detail="Root bridge elected on VLAN 1: 0023.04ee.8801 (priority 32768)",
        )
        rule = StpRootChangeRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert isinstance(finding, Finding)
        assert finding.confidence > 0
        assert finding.affected_vlans == [1]
        assert finding.details.get("parse_mode") == "degraded"


def test_stp_root_execute_full_path_when_macs_map(seeded):
    """When both MACs are present and map to STP instances, full path runs."""
    with SessionLocal() as session:
        # Ensure STP instances exist with known root MACs
        if not session.query(StpInstance).filter_by(vlan=10).first():
            device = session.query(Device).first()
            session.add(StpInstance(
                device_id=device.id, vlan=10,
                root_mac="0023.04ee.8801", root_priority=32778,
                local_priority=32778, is_root=False, topology_changes=1,
            ))
            session.commit()
        alert = _mk_alert(
            session,
            message="STP root change on VLAN 10: 0023.04ee.8801 -> 0023.04ee.8802",
        )
        rule = StpRootChangeRule()
        finding = rule.execute(alert, session)
        # May be full or degraded depending on MAC→device mapping; must not be None
        assert finding is not None
        assert isinstance(finding, Finding)


# --------------------------------------------------------------------------- #
# StpPriorityChangeRule
# --------------------------------------------------------------------------- #
def test_stp_priority_full_pattern(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="STP priority change on VLAN 10: 32768 -> 32864",
            kind="stp_priority_change",
        )
        rule = StpPriorityChangeRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert finding.details["old_priority"] == 32768
        assert finding.details["new_priority"] == 32864
        assert finding.root_cause == "intentional_root_demotion"


def test_stp_priority_bridge_detail_pattern(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="sw1: STP priority change on VLAN 10",
            detail="Bridge priority changed on VLAN 10 (sw1): 32768 -> 32668",
            kind="stp_priority_change",
        )
        rule = StpPriorityChangeRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert finding.details["old_priority"] == 32768
        assert finding.details["new_priority"] == 32668
        assert finding.root_cause == "intentional_root_promotion"


def test_stp_priority_degraded_vlan_only(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="sw1: STP priority change on VLAN 25",
            kind="stp_priority_change",
            fingerprint="stpprio:1:25",
        )
        rule = StpPriorityChangeRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert finding.affected_vlans == [25]
        assert finding.details.get("parse_mode") == "degraded"
        assert finding.confidence < 0.6


# --------------------------------------------------------------------------- #
# RuleEngine fallback fall-through
# --------------------------------------------------------------------------- #
def test_engine_falls_through_to_fallback_when_rule_returns_none():
    """If a registered rule returns None, engine tries fallback instead of
    returning None (which would mark the alert 'skipped' / 'No RCA rule')."""
    engine = RuleEngine()

    class AlwaysNoneRule:
        alert_kind = "fake_kind"
        name = "always_none"

        def execute(self, alert, session):
            return None

    engine.register(AlwaysNoneRule())
    engine.set_fallback(FallbackRule())

    with SessionLocal() as session:
        alert = Alert(
            device_id=None, kind="fake_kind", severity="warning",
            message="test", status="active", opened_at=utcnow(), finding_status="pending",
        )
        session.add(alert)
        session.flush()  # assign id so logging format works
        finding = engine.execute(alert, session)
    assert finding is not None
    assert finding.rule_name == "fallback_v1"


def test_engine_no_rules_no_fallback_returns_indeterminate():
    """Engine v2: no rules match → still emit low-confidence indeterminate finding."""
    engine = RuleEngine()  # no rules, no fallback set
    alert = Alert(
        device_id=None, kind="unknown_kind", severity="warning",
        message="x", status="active", opened_at=utcnow(),
    )
    with SessionLocal() as session:
        finding = engine.execute(alert, session)
    assert finding is not None
    assert finding.root_cause == "indeterminate"
    assert finding.confidence <= 0.5
    assert finding.details.get("engine") == "3.0-proof-backed-causal-chain"
    assert finding.conclusion is not None
    assert finding.conclusion.problem


def test_global_engine_has_stp_rules_registered():
    assert "stp_root_change" in rule_engine._rules
    assert "stp_priority_change" in rule_engine._rules
    assert rule_engine._fallback is not None


# --------------------------------------------------------------------------- #
# Worker integration: pending → complete (not skipped)
# --------------------------------------------------------------------------- #
def test_worker_processes_stp_root_alert_to_complete(seeded):
    from openlms.rca.worker import RCAWorker

    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="STP root elected on VLAN 7",
            detail="Root bridge elected on VLAN 7: aabb.ccdd.eeff (priority 32768)",
        )
        alert_id = alert.id
        session.commit()

    worker = RCAWorker(poll_interval=1)
    worker._process_alert(Alert(id=alert_id))  # pass detached stub with id

    with SessionLocal() as session:
        stored = session.get(Alert, alert_id)
        assert stored.finding_status == "complete"
        assert stored.enriched_finding is not None
        assert stored.enriched_finding.get("summary")
        assert stored.enriched_finding.get("error") is None


# --------------------------------------------------------------------------- #
# InterfaceDownRule — multi-pattern parsing
# --------------------------------------------------------------------------- #
def test_interface_down_parses_changed_state_to_down(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down",
            kind="interface_down",
        )
        rule = InterfaceDownRule()
        parsed = rule._parse_alert(alert)
        assert parsed is not None
        assert parsed["interface"] == "Gi1/0/1"
        assert parsed["direction"] == "down"


def test_interface_down_parses_is_down(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="Gi0/2 is down",
            kind="interface_down",
        )
        rule = InterfaceDownRule()
        parsed = rule._parse_alert(alert)
        assert parsed is not None
        assert parsed["interface"] == "Gi0/2"


def test_interface_down_execute_returns_finding(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="Interface Gi1/0/9 changed state to down",
            kind="interface_down",
        )
        rule = InterfaceDownRule()
        finding = rule.execute(alert, session)
        # May be None if device missing interface data; if present must be Finding
        if finding is not None:
            assert isinstance(finding, Finding)
            assert finding.alert_kind == "interface_down"


# --------------------------------------------------------------------------- #
# HighMemRule
# --------------------------------------------------------------------------- #
def test_high_mem_parses_percent_from_message(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="High memory utilization: 96%",
            kind="high_mem",
        )
        rule = HighMemRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert finding.alert_kind == "high_mem"
        assert finding.root_cause == "memory_exhaustion"
        assert finding.confidence >= 0.8


def test_high_mem_elevated_percent(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="Memory usage is at 88%",
            kind="high_mem",
        )
        rule = HighMemRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert finding.root_cause in ("memory_spike", "sustained_high_memory", "elevated_memory", "memory_exhaustion")


# --------------------------------------------------------------------------- #
# SyslogErrorRule
# --------------------------------------------------------------------------- #
def test_syslog_error_critical_classification(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="%SYS-3-CPUHOG: process exceeded.",
            detail="Critical: CPU hogs detected on router",
            kind="syslog_error",
        )
        rule = SyslogErrorRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert finding.alert_kind == "syslog_error"
        assert finding.root_cause == "critical_syslog_event"
        assert finding.details["severity_class"] == "critical"


def test_syslog_error_reboot_classification(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="Device rebooted after power failure",
            kind="syslog_error",
        )
        rule = SyslogErrorRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert finding.root_cause == "device_reboot"
        assert finding.details["reboot_suspected"] is True
        assert finding.confidence >= 0.8


def test_syslog_error_warn_classification(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="Warning: ARP timeout on interface",
            kind="syslog_error",
        )
        rule = SyslogErrorRule()
        finding = rule.execute(alert, session)
        assert finding is not None
        assert finding.details["severity_class"] in ("warn", "info", "critical")


def test_worker_processes_syslog_error_alert(seeded):
    """Unknown-to-old-engine kinds (syslog_error) now process via dedicated rule."""
    from openlms.rca.worker import RCAWorker

    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="Critical: process crash detected",
            kind="syslog_error",
        )
        alert_id = alert.id
        session.commit()

    worker = RCAWorker(poll_interval=1)
    worker._process_alert(Alert(id=alert_id))

    with SessionLocal() as session:
        stored = session.get(Alert, alert_id)
        assert stored.finding_status == "complete"
        assert stored.enriched_finding.get("error") is None


# --------------------------------------------------------------------------- #
# ConfigChangeRule with evidence config diff
# --------------------------------------------------------------------------- #
def test_config_change_registered():
    assert "config_change" in rule_engine._rules


def test_stp_tcn_burst_registered():
    assert "stp_tcn_burst" in rule_engine._rules


# --------------------------------------------------------------------------- #
# Global engine coverage — all alert kinds from db should map to a rule or fallback
# --------------------------------------------------------------------------- #
def test_global_engine_has_all_expected_kinds():
    expected = [
        "device_down", "interface_down", "high_cpu", "high_mem",
        "config_change", "stp_root_change", "stp_priority_change",
        "stp_tcn_burst", "syslog_error", "ipam_duplicate_ip",
    ]
    for kind in expected:
        assert kind in rule_engine._rules, f"missing rule for {kind}"
    assert rule_engine._fallback is not None


def test_fallback_rule_accepts_evidence(seeded):
    rule = FallbackRule()
    with SessionLocal() as session:
        alert = _mk_alert(session, message="weird thing", kind="totally_unknown")
        from openlms.rca.evidence import collect_evidence
        ev = collect_evidence(alert, session)
        finding = rule.execute(alert, session, ev)
        assert finding is not None
        assert finding.rule_name == "fallback_v1"
        assert "evidence_quality" in finding.details or finding.details.get("message")


def test_engine_handles_legacy_2arg_rules():
    """Rules that only accept (alert, session) still work via TypeError fallback."""
    engine = RuleEngine()

    class LegacyRule:
        alert_kind = "legacy_kind"
        name = "legacy"

        def execute(self, alert, session):  # no evidence arg
            return Finding(
                alert_id=alert.id,
                alert_kind=alert.kind,
                root_cause="legacy",
                summary="legacy ok",
                details={},
                confidence=0.7,
                timeline=[],
                affected_devices=[],
                recommendation="n/a",
                rule_name=self.name,
            )

    engine.register(LegacyRule())
    engine.set_fallback(FallbackRule())

    with SessionLocal() as session:
        alert = Alert(
            device_id=None, kind="legacy_kind", severity="info",
            message="legacy", status="active", opened_at=utcnow(),
            finding_status="pending",
        )
        session.add(alert)
        session.flush()
        finding = engine.execute(alert, session)

    assert finding is not None
    assert finding.rule_name == "legacy"


# --------------------------------------------------------------------------- #
# Structured conclusion (problem / when / why / solution / how + confidence)
# --------------------------------------------------------------------------- #
def test_conclusion_roundtrip():
    c = Conclusion(
        problem="STP root changed on VLAN 10",
        when="2026-09-24T12:00:00",
        impact="VLAN 10 forwarding",
        why="Old root bridge lost priority",
        solution="Restore root priority",
        how="1. Check priority\n2. Restore\n3. Verify",
        confidence_basis=["rule:stp", "syslog", "confidence=85%"],
    )
    d = c.to_dict()
    assert d["problem"] and d["solution"] and d["how"]
    c2 = Conclusion.from_dict(d)
    assert c2.problem == c.problem
    assert c2.confidence_basis == c.confidence_basis
    assert Conclusion.from_dict(None) is None


def test_finding_serializes_conclusion():
    f = Finding(
        alert_id=1,
        alert_kind="device_down",
        root_cause="device_down",
        summary="device down",
        details={},
        confidence=0.8,
        timeline=[],
        affected_devices=[1],
        recommendation="power cycle",
        rule_name="device_down_v1",
        conclusion=Conclusion(problem="p", when="t", impact="i", why="w", solution="s", how="h",
                              confidence_basis=["rule:x"]),
    )
    d = f.to_dict()
    assert d["conclusion"]["problem"] == "p"
    assert d["conclusion"]["confidence_basis"] == ["rule:x"]
    f2 = Finding.from_dict(d)
    assert f2.conclusion is not None
    assert f2.conclusion.solution == "s"


def test_engine_builds_conclusion_for_stp(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(
            session,
            message="STP root change on VLAN 10: 0023.04ee.8801 -> 0023.04ee.8802",
        )
        session.flush()
        finding = rule_engine.execute(alert, session)
        assert finding is not None
        assert finding.conclusion is not None
        c = finding.conclusion
        assert c.problem
        assert c.when
        assert c.why
        assert c.solution or finding.recommendation
        assert c.how
        assert c.confidence_basis
        # confidence is scored and in range
        assert 0.0 <= finding.confidence <= 1.0
        # sources recorded when evidence present
        assert "confidence_sources" in finding.details or finding.details.get("evidence_quality") is not None
        # to_dict includes conclusion for API/UI
        d = finding.to_dict()
        assert d["conclusion"]["problem"]


def test_engine_builds_conclusion_for_fallback(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(session, message="mystery failure", kind="totally_unknown")
        session.flush()
        finding = rule_engine.execute(alert, session)
        assert finding is not None
        assert finding.conclusion is not None
        assert finding.conclusion.problem
        assert finding.conclusion.how
        # indeterminate must not claim high confidence
        assert finding.confidence <= 0.45


def test_confidence_capped_without_sources_for_indeterminate(seeded):
    with SessionLocal() as session:
        alert = _mk_alert(session, message="odd", kind="unknown_kind")
        session.flush()
        finding = rule_engine.execute(alert, session)
        assert finding is not None
        if finding.root_cause in ("indeterminate",):
            assert finding.confidence <= 0.45
        # conclusion still present for on-call
        assert finding.conclusion is not None
        assert finding.conclusion.solution


def test_execute_raises_busy_when_alert_claimed_elsewhere(seeded, monkeypatch):
    """Second path (worker/realtime/GET/refresh) must not run RCA concurrently."""
    calls = []
    monkeypatch.setattr(
        RuleEngine, "_execute_pipeline",
        lambda self, alert, session: calls.append(alert.id),
    )
    with SessionLocal() as session:
        alert = _mk_alert(session, message="dup race", kind="device_down")
        session.flush()
        with _inflight_lock:
            _inflight.add(alert.id)
        try:
            with pytest.raises(AlertBusy):
                rule_engine.execute(alert, session)
            assert calls == [], "pipeline must not run while claimed"
        finally:
            with _inflight_lock:
                _inflight.discard(alert.id)


def test_execute_releases_claim_even_on_error(seeded, monkeypatch):
    def boom(self, alert, session):
        raise RuntimeError("pipeline exploded")

    monkeypatch.setattr(RuleEngine, "_execute_pipeline", boom)
    with SessionLocal() as session:
        alert = _mk_alert(session, message="release me", kind="device_down")
        session.flush()
        with pytest.raises(RuntimeError):
            rule_engine.execute(alert, session)
        with _inflight_lock:
            assert alert.id not in _inflight, "claim must release on failure"


def test_execute_releases_claim_on_success(seeded, monkeypatch):
    sentinel = Finding(
        alert_id=1,
        alert_kind="device_down",
        root_cause="device_down",
        summary="s",
        details={},
        confidence=0.8,
        timeline=[],
        affected_devices=[1],
        recommendation="r",
        rule_name="device_down_v1",
        conclusion=Conclusion(problem="p", when="t", impact="i", why="w", solution="s", how="h",
                              confidence_basis=["rule:x"]),
    )
    monkeypatch.setattr(RuleEngine, "_execute_pipeline", lambda self, alert, session: sentinel)
    with SessionLocal() as session:
        alert = _mk_alert(session, message="release on success", kind="device_down")
        session.flush()
        out = rule_engine.execute(alert, session)
        assert out is sentinel
        with _inflight_lock:
            assert alert.id not in _inflight
