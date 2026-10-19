"""Phase 5 golden tests: stable RCA finding shape end-to-end (engine + API)."""
from __future__ import annotations

import pytest

from openlms.db import Alert, Device, SessionLocal, utcnow
from openlms.rca.engine import ENGINE_VERSION
from openlms.rca.memory import clear as clear_memory
from openlms.rca.rules import rule_engine

FPR = "rca5:"


def _mk_alert(session, fp: str, message: str, kind: str = "interface_down",
              device_id: int | None = None) -> Alert:
    alert = Alert(
        device_id=device_id,
        kind=kind,
        severity="critical",
        message=message[:250],
        fingerprint=f"{FPR}{fp}",
        status="active",
        opened_at=utcnow(),
        finding_status="pending",
    )
    session.add(alert)
    session.flush()
    return alert


def _clear():
    with SessionLocal() as session:
        session.query(Alert).filter(Alert.fingerprint.like(f"{FPR}%")).delete()
        session.commit()


@pytest.fixture(autouse=True)
def _clean():
    _clear()
    clear_memory()
    yield
    _clear()
    clear_memory()


def _run_rca(fp: str, message: str, kind: str = "interface_down"):
    with SessionLocal() as session:
        dev = session.query(Device).first()
        alert = _mk_alert(session, fp, message, kind=kind,
                          device_id=dev.id if dev else None)
        session.commit()
        finding = rule_engine.execute(alert, session)
        assert finding is not None, "engine returned no finding"
        alert.enriched_finding = finding.to_dict()
        alert.finding_status = "complete"
        session.commit()
        return finding, alert.id


def _assert_golden_shape(finding):
    """The proof-backed contract every v3 finding must satisfy."""
    d = finding.details
    # engine identity
    assert d.get("engine") == ENGINE_VERSION
    # verdict + confidence words agree with the number
    assert d.get("verdict") in {"confirmed", "probable", "possible", "unproven"}
    assert d.get("confidence_label") in {
        "very high", "high", "moderate", "low", "speculative",
    }
    # proof list: every item is a claim with a source
    proof = d.get("proof") or []
    assert proof, "no proof items"
    for p in proof:
        assert p.get("claim"), p
        assert p.get("source"), p
    # causal chain serialised with verification state
    chain = d.get("causal_chain")
    assert chain is not None
    assert isinstance(chain.get("verified"), bool)
    # device runbook: matched, concrete steps, verification commands
    rb = d.get("runbook")
    assert rb is not None
    assert rb.get("matched") is True
    assert rb.get("steps"), rb
    assert rb.get("verification"), rb
    # operational conclusion is fully populated
    c = finding.conclusion
    assert c is not None
    assert c.problem
    assert c.why
    assert c.how
    assert c.solution
    assert c.confidence_basis, "confidence_basis empty"
    # alternatives carry why-not reasons
    alts = d.get("alternatives") or []
    assert alts, "no alternatives recorded"
    assert all(a.get("why_not") for a in alts), alts


def test_golden_interface_down_finding(seeded):
    finding, alert_id = _run_rca("gold-if", "interface Gi1/0/4 down")
    _assert_golden_shape(finding)
    assert finding.root_cause != "indeterminate"


def test_golden_deterministic_across_runs(seeded):
    # same alert twice — a second alert in the window would itself become
    # correlated evidence and legitimately change the outcome
    with SessionLocal() as session:
        dev = session.query(Device).first()
        alert = _mk_alert(session, "gold-det", "interface Gi1/0/4 down",
                          device_id=dev.id if dev else None)
        session.commit()
        f1 = rule_engine.execute(alert, session)
        assert f1 is not None
        clear_memory()
        alert.finding_status = "pending"
        alert.enriched_finding = None
        session.commit()
        f2 = rule_engine.execute(alert, session)
        assert f2 is not None
    assert f1.root_cause == f2.root_cause
    assert f1.confidence == f2.confidence
    assert f1.details["verdict"] == f2.details["verdict"]


def test_golden_device_down_finding(seeded):
    finding, _ = _run_rca("gold-dev", "device unreachable", kind="device_down")
    _assert_golden_shape(finding)


def test_golden_api_shape(client, seeded):
    """The API the RCA panel consumes must expose the Phase 2/3 keys."""
    finding, alert_id = _run_rca("gold-api", "interface Gi1/0/4 down")

    r = client.get(f"/api/alerts/{alert_id}/rca")
    assert r.status_code == 200
    body = r.json()
    assert body["finding_status"] == "complete"
    f = body["finding"]
    assert f["root_cause"] == finding.root_cause
    d = f["details"]
    for key in ("engine", "verdict", "confidence_label", "proof",
                "causal_chain", "runbook", "alternatives", "selected_hypothesis"):
        assert key in d, f"missing {key}"
    assert f["conclusion"]["how"], "conclusion.how empty"
    assert f["conclusion"]["confidence_basis"]


def test_golden_precedents_surface_in_api(client, seeded):
    from openlms.db import RcaCase
    from openlms.rca.cases import _fingerprint

    finding, alert_id = _run_rca("gold-prec", "interface Gi1/0/4 down")
    rc = finding.details["selected_hypothesis"]
    with SessionLocal() as session:
        dev = session.query(Device).first()
        session.add(RcaCase(
            fingerprint=_fingerprint("interface_down", rc, dev.platform),
            alert_kind="interface_down",
            root_cause=rc,
            device_platform=dev.platform,
            device_name=dev.name,
            summary="golden prior incident",
            resolution="fixed",
            confidence=0.9,
            occurrences=2,
            confirmed=True,
            first_seen_at=utcnow(),
            last_seen_at=utcnow(),
        ))
        session.commit()

    # re-run so the finding picks the precedent up
    with SessionLocal() as session:
        alert = session.query(Alert).filter(Alert.fingerprint == f"{FPR}gold-prec").first()
        alert.finding_status = "pending"
        alert.enriched_finding = None
        session.commit()
        finding2 = rule_engine.execute(alert, session)
        assert finding2 is not None
        alert.enriched_finding = finding2.to_dict()
        alert.finding_status = "complete"
        session.commit()

    r = client.get(f"/api/alerts/{alert_id}/rca")
    f = r.json()["finding"]
    assert "precedents" in f["details"]
    assert any(p["source"] == "rca_cases" for p in f["details"]["proof"])
    assert f["details"]["precedents"][0]["confirmed"] is True
