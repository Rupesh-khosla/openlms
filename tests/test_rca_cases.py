"""Tests for Phase 3: precedent cases (record/match/confirm) + device runbooks."""
from __future__ import annotations

import pytest

from openlms.db import Alert, Device, RcaCase, SessionLocal, utcnow
from openlms.rca.cases import (
    confirm_case, find_precedents, list_cases, match_precedents, record_case,
)
from openlms.rca.runbooks import get_runbook, known_root_causes
from openlms.services.alerts import clear_alert

FPR = "rca3:"  # unique prefix for this suite


def _mk_alert(session, fp: str, kind="interface_down", status="active",
              finding_status="complete", finding=None, device_id=None) -> Alert:
    alert = Alert(
        device_id=device_id,
        kind=kind,
        severity="critical",
        message="test alert",
        fingerprint=f"{FPR}{fp}",
        status=status,
        opened_at=utcnow(),
        finding_status=finding_status,
        enriched_finding=finding,
    )
    session.add(alert)
    session.flush()
    return alert


def _finding(root_cause="physical_layer_down", conf=0.72) -> dict:
    return {
        "root_cause": root_cause,
        "summary": "link failed due to CRC errors",
        "recommendation": "replace optic on Gi1/0/24",
        "confidence": conf,
    }


def _clear_cases():
    with SessionLocal() as session:
        # case fingerprints derive from kind+root_cause (not the alert
        # fingerprint), so wipe the table outright between tests
        session.query(RcaCase).delete()
        session.query(Alert).filter(Alert.fingerprint.like(f"{FPR}%")).delete()
        session.commit()


@pytest.fixture(autouse=True)
def _clean():
    _clear_cases()
    yield
    _clear_cases()


# --------------------------------------------------------------------------- #
# record_case
# --------------------------------------------------------------------------- #
def test_record_case_creates_and_increments(database):
    with SessionLocal() as session:
        alert = _mk_alert(session, "inc1", finding=_finding())
        case1 = record_case(session, alert)
        assert case1 is not None
        assert case1.occurrences == 1
        assert case1.confirmed is False
        assert case1.alert_kind == "interface_down"
        assert case1.root_cause == "physical_layer_down"
        session.commit()

        # same kind+cause+platform → upsert, occurrences bumps
        alert2 = _mk_alert(session, "inc2", finding=_finding(conf=0.80))
        case2 = record_case(session, alert2)
        session.commit()
        assert case2 is not None
        assert case2.id == case1.id
        assert case2.occurrences == 2
        assert case2.confidence == pytest.approx(0.80)


def test_record_case_skips_indeterminate_and_pending(database):
    with SessionLocal() as session:
        a1 = _mk_alert(session, "ind", finding=_finding(root_cause="indeterminate"))
        assert record_case(session, a1) is None

        a2 = _mk_alert(session, "pend", finding_status="pending", finding=None)
        assert record_case(session, a2) is None

        a3 = _mk_alert(session, "fail", finding_status="failed", finding={"error": "x"})
        assert record_case(session, a3) is None
        session.commit()
        assert list_cases(session) == []


# --------------------------------------------------------------------------- #
# matching
# --------------------------------------------------------------------------- #
def test_find_precedents_confirmed_ranks_first(database):
    with SessionLocal() as session:
        a1 = _mk_alert(session, "m1", finding=_finding())
        case = record_case(session, a1)
        # second distinct root cause on same kind
        a2 = _mk_alert(session, "m2", kind="device_down",
                       finding=_finding(root_cause="device_unreachable"))
        record_case(session, a2)
        session.commit()

        # platform filter: same platform as the alert's device (may be None)
        rows = find_precedents(session, "interface_down", "physical_layer_down")
        assert len(rows) == 1
        assert rows[0].root_cause == "physical_layer_down"

        # no match for different root cause
        assert find_precedents(session, "interface_down", "cpu_saturation_process") == []

        # confirm → still returned, now flagged
        confirm_case(session, case.id, note="optic swapped, fixed")
        session.commit()
        rows = find_precedents(session, "interface_down", "physical_layer_down")
        assert rows[0].confirmed is True
        assert rows[0].confirm_note == "optic swapped, fixed"

        # match_precedents returns JSON-ready dicts
        dicts = match_precedents(session, "device_down", "device_unreachable")
        assert dicts and dicts[0]["root_cause"] == "device_unreachable"
        assert "occurrences" in dicts[0]


def test_confirm_case_404_semantics(database):
    with SessionLocal() as session:
        assert confirm_case(session, 999999) is None


# --------------------------------------------------------------------------- #
# clear-alert hook (populate-on-clear)
# --------------------------------------------------------------------------- #
def test_clear_alert_records_precedent(database):
    with SessionLocal() as session:
        alert = _mk_alert(session, "clr", finding=_finding())
        fp = alert.fingerprint
        session.commit()

        ok = clear_alert(session, fp, detail="operator restored link")
        assert ok
        session.commit()

        rows = session.query(RcaCase).all()
        assert len(rows) == 1
        assert rows[0].root_cause == "physical_layer_down"
        assert rows[0].occurrences == 1


def test_clear_alert_skips_unproven_findings(database):
    with SessionLocal() as session:
        a = _mk_alert(session, "clr2", finding_status="pending")
        ok = clear_alert(session, a.fingerprint)
        assert ok
        session.commit()
        rows = session.query(RcaCase).all()
        assert rows == []


# --------------------------------------------------------------------------- #
# runbooks
# --------------------------------------------------------------------------- #
def test_runbook_covers_all_root_causes():
    rcs = known_root_causes()
    # every hypothesis root cause the engine can select must have a runbook
    expected = {
        "device_unreachable", "upstream_uplink_failure", "physical_layer_down",
        "peer_side_down", "config_caused_down", "root_bridge_failure",
        "priority_misconfiguration", "topology_flap_induced_election",
        "priority_change_unverified", "cpu_saturation_process",
        "memory_exhaustion", "config_misconfiguration", "critical_syslog_event",
        "topology_change_burst", "duplicate_ip_address", "indeterminate",
    }
    assert expected <= set(rcs)


def test_runbook_substitutes_and_falls_back():
    rb = get_runbook("physical_layer_down", platform="cisco_ios", context={
        "device": "acc-sw-01", "interface": "Gi1/0/24",
    })
    assert rb["matched"] is True
    assert any("Gi1/0/24" in s for s in rb["steps"])
    assert any("acc-sw-01" in s or "{device}" not in s for s in rb["steps"])
    # device only appears where a placeholder expected it
    joined = " ".join(rb["steps"])
    assert "{device}" not in joined
    assert rb["verification"]

    # platform override swaps command phrasing
    rb_nx = get_runbook("physical_layer_down", platform="nx-os", context={
        "device": "nx-sw", "interface": "Eth1/1",
    })
    assert any("transceiver detail" in s for s in rb_nx["steps"])

    # unknown root cause → indeterminate runbook, matched=False
    rb_unknown = get_runbook("some_future_cause", platform="cisco_ios")
    assert rb_unknown["matched"] is False
    assert rb_unknown["title"] == "Structured manual investigation"

    # missing context → placeholder stays visible instead of exploding
    rb_empty = get_runbook("peer_side_down")
    assert "{peer_port}" in " ".join(rb_empty["steps"]) or "<peer-port>" in " ".join(rb_empty["steps"])


# --------------------------------------------------------------------------- #
# engine integration
# --------------------------------------------------------------------------- #
def test_engine_includes_runbook_and_precedents(seeded):
    from openlms.rca.rules import rule_engine

    with SessionLocal() as session:
        dev = session.query(Device).filter(Device.name.like("acc%")).first() \
            or session.query(Device).first()
        alert = _mk_alert(session, "eng", device_id=dev.id, finding=None,
                          finding_status="pending")
        alert.message = "interface Gi1/0/4 down"
        session.commit()

        # run 1: learn the engine's chosen root cause for this alert
        finding = rule_engine.execute(alert, session)
        assert finding is not None
        rc = finding.details.get("selected_hypothesis")
        assert rc, finding.details.keys()
        # runbook always attached
        assert "runbook" in finding.details
        rb = finding.details["runbook"]
        assert rb["matched"] is True
        assert rb["steps"]

        # seed a precedent for exactly that root cause + platform
        platform = dev.platform
        from openlms.rca.cases import _fingerprint
        session.add(RcaCase(
            fingerprint=_fingerprint("interface_down", rc, platform)[:255],
            alert_kind="interface_down",
            root_cause=rc,
            device_platform=platform,
            device_name=dev.name,
            summary="prior identical incident",
            resolution="fixed by reseating cable",
            confidence=0.9,
            occurrences=3,
            confirmed=True,
            first_seen_at=utcnow(),
            last_seen_at=utcnow(),
        ))
        session.commit()

        # run 2: re-run RCA with the precedent in place
        alert.finding_status = "pending"
        alert.enriched_finding = None
        session.commit()
        finding2 = rule_engine.execute(alert, session)
        assert finding2 is not None
        assert "precedents" in finding2.details
        assert finding2.details["precedents"][0]["occurrences"] == 3
        # precedent proof surfaces in proof list
        assert any(p["source"] == "rca_cases" for p in finding2.details["proof"])
        # conclusion now carries numbered runbook steps
        assert finding2.conclusion.how.startswith("1. ")
        assert "Verify:" in finding2.conclusion.how


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_rca_cases_api_list_and_confirm(client, database):
    with SessionLocal() as session:
        alert = _mk_alert(session, "api", finding=_finding())
        record_case(session, alert)
        session.commit()
        case_id = session.query(RcaCase).filter(
            RcaCase.alert_kind == "interface_down",
            RcaCase.root_cause == "physical_layer_down",
        ).first().id

    r = client.get("/api/rca/cases")
    assert r.status_code == 200
    payload = r.json()
    assert payload["total"] >= 1
    mine = [c for c in payload["cases"] if c["id"] == case_id]
    assert mine and mine[0]["confirmed"] is False

    r = client.post(f"/api/rca/cases/{case_id}/confirm", json={"note": "verified fix"})
    assert r.status_code == 200, r.text
    assert r.json()["confirmed"] is True
    assert r.json()["confirm_note"] == "verified fix"

    # confirmed filter returns it
    r = client.get("/api/rca/cases", params={"confirmed": "true"})
    assert r.status_code == 200
    assert any(c["id"] == case_id for c in r.json()["cases"])

    # 404 for unknown id
    r = client.post("/api/rca/cases/999999/confirm", json={"note": ""})
    assert r.status_code == 404
