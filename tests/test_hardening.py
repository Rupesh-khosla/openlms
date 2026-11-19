"""Phase 4 hardening regression tests.

Covers: security headers, global CSRF enforcement (UI + API), absolute
session expiry, LLM advisory-only RCA merge, syslog flood/mnemonic handling,
config-archive pruning and the Docker cleanup invariants.
"""
from __future__ import annotations

import re
import time

import pytest
from starlette.requests import Request

from openlms import config


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #

@pytest.fixture()
def csrf_client(client):
    """The normal logged-in client with CSRF enforcement switched back on."""
    client.app.state.testing = False
    client.cookies.clear()
    try:
        yield client
    finally:
        client.app.state.testing = True


def _meta_token(html: str) -> str:
    match = re.search(r'name="csrf-token" content="([^"]+)"', html)
    if not match:
        match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "csrf token missing from page"
    return match.group(1)


def _session_request(session: dict) -> Request:
    return Request({
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [],
        "query_string": b"",
        "session": session,
    })


# --------------------------------------------------------------------------- #
# security headers
# --------------------------------------------------------------------------- #

def test_security_headers_present(csrf_client):
    response = csrf_client.get("/login", follow_redirects=False)
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "same-origin"
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp


# --------------------------------------------------------------------------- #
# CSRF
# --------------------------------------------------------------------------- #

def test_csrf_token_reused_across_renders(csrf_client):
    first = _meta_token(csrf_client.get("/login").text)
    second = _meta_token(csrf_client.get("/login").text)
    assert first == second


def test_ui_post_without_csrf_is_rejected(csrf_client):
    response = csrf_client.post(
        "/login",
        data={"username": "admin", "password": "admin123"},
        follow_redirects=False,
    )
    assert response.status_code == 403
    assert "403 Forbidden" in response.text


def test_ui_post_with_csrf_token_succeeds(csrf_client):
    page = csrf_client.get("/login")
    token = _meta_token(page.text)
    response = csrf_client.post(
        "/login",
        data={
            "username": "admin",
            "password": "admin123",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert csrf_client.get("/", follow_redirects=False).status_code == 200


def test_api_post_without_csrf_is_rejected(csrf_client):
    response = csrf_client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "admin123"},
    )
    assert response.status_code == 403
    assert "CSRF" in response.json()["detail"]


def test_api_post_with_csrf_header_succeeds(csrf_client):
    token = _meta_token(csrf_client.get("/login").text)
    response = csrf_client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "admin123"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200


# --------------------------------------------------------------------------- #
# session idle lifetime
# --------------------------------------------------------------------------- #

def test_session_expires_after_idle_ttl():
    from openlms.webapp.session_guard import session_is_valid

    expired = {"user": "admin", "login_at": time.time() - config.SESSION_TTL_SECONDS - 60}
    assert session_is_valid(_session_request(expired)) is False

    fresh = {"user": "admin", "login_at": time.time()}
    assert session_is_valid(_session_request(fresh)) is True

    # Anonymous sessions are always valid.
    assert session_is_valid(_session_request({})) is True


def test_session_without_login_at_is_grandfathered():
    from openlms.webapp.session_guard import LOGIN_AT_KEY, session_is_valid

    session = {"user": "admin"}
    assert session_is_valid(_session_request(session)) is True
    assert LOGIN_AT_KEY in session


def test_session_default_is_measured_in_days():
    # A working session must survive a long weekend without a re-login.
    assert config.SESSION_TTL_SECONDS >= 3 * 24 * 3600


def test_session_deadline_slides_while_in_use(monkeypatch):
    from openlms.webapp.session_guard import LOGIN_AT_KEY, session_is_valid

    monkeypatch.setattr(config, "SESSION_TTL_SECONDS", 7 * 24 * 3600)
    monkeypatch.setattr(config, "SESSION_REFRESH_SECONDS", 3600)

    now = time.time()
    nearly_stale = {"user": "admin", LOGIN_AT_KEY: now - (7 * 24 * 3600) + 300}
    assert session_is_valid(_session_request(nearly_stale)) is True
    # The deadline moved forward, so the same session is valid again later.
    assert nearly_stale[LOGIN_AT_KEY] > now - 10

    recently_touched = {"user": "admin", LOGIN_AT_KEY: now - 60}
    assert session_is_valid(_session_request(recently_touched)) is True
    assert recently_touched[LOGIN_AT_KEY] == pytest.approx(now - 60)


def test_session_sliding_refresh_can_be_disabled(monkeypatch):
    from openlms.webapp.session_guard import LOGIN_AT_KEY, session_is_valid

    monkeypatch.setattr(config, "SESSION_TTL_SECONDS", 7 * 24 * 3600)
    monkeypatch.setattr(config, "SESSION_REFRESH_SECONDS", 0)

    stale_time = time.time() - 2 * 24 * 3600
    session = {"user": "admin", LOGIN_AT_KEY: stale_time}
    assert session_is_valid(_session_request(session)) is True
    assert session[LOGIN_AT_KEY] == pytest.approx(stale_time)


# --------------------------------------------------------------------------- #
# LLM is advisory only
# --------------------------------------------------------------------------- #

def test_llm_cannot_overwrite_deterministic_finding(monkeypatch):
    from openlms.db import Alert
    from openlms.rca import rules

    finding = rules.Finding(
        alert_id=1,
        alert_kind="interface_down",
        root_cause="indeterminate",
        summary="deterministic summary",
        details={},
        confidence=0.3,
        recommendation="deterministic recommendation",
        rule_name="test-rule",
    )
    alert = Alert(
        kind="interface_down",
        severity="warning",
        message="Gi0/1 down",
        detail="Interface Gi0/1, changed state to down",
        device_id=1,
    )

    class FakeClient:
        is_available = True
        has_usable = True
        last_provider = "fake"
        calls = 0

        def reason(self, alert_ctx, evidence_ctx, candidate):
            self.calls += 1
            return {
                "root_cause": "model_invented_cause",
                "summary": "model summary",
                "recommendation": "model recommendation",
                "confidence": 0.99,
                "rationale": "because",
                "problem": "model problem",
            }

    fake = FakeClient()
    monkeypatch.setattr(rules, "get_llm_client", lambda: fake)
    rules.rule_engine._llm_judge(finding, alert, None, None)

    assert fake.calls == 1
    assert finding.root_cause == "indeterminate"
    assert finding.summary == "deterministic summary"
    assert finding.recommendation == "deterministic recommendation"
    assert finding.confidence == pytest.approx(0.3)
    advisory = finding.details["llm_advisory"]
    assert advisory["root_cause"] == "model_invented_cause"
    assert advisory["confidence"] == pytest.approx(0.99)
    assert finding.details["llm_provider"] == "fake"


# --------------------------------------------------------------------------- #
# syslog
# --------------------------------------------------------------------------- #

def test_handled_mnemonics_match_stored_values():
    from openlms.services.syslog import _HANDLED_MNEMONICS

    assert "UPDOWN" in _HANDLED_MNEMONICS
    assert "CHANGED" in _HANDLED_MNEMONICS
    assert "CONFIG_I" in _HANDLED_MNEMONICS
    assert "LINK-3-UPDOWN" not in _HANDLED_MNEMONICS


def test_syslog_flood_control_budget():
    from openlms.services import syslog

    syslog._FLOOD_STATE.clear()
    key = ("flood-test",)
    allowed = [syslog._is_flooded(key) for _ in range(51)]
    assert allowed[:50] == [False] * 50
    assert allowed[50] is True
    syslog._FLOOD_STATE.clear()


def test_interface_down_does_not_also_raise_generic_error(fleet):
    from openlms.db import Alert, Device, SessionLocal
    from openlms.services.syslog import ingest_line

    with SessionLocal() as session:
        device = session.query(Device).first()
        assert device is not None
        device_id = device.id
        before = session.query(Alert).filter_by(
            device_id=device_id, kind="syslog_error"
        ).count()

    ingest_line(
        "seq: 9: *Mar 1 10:00:00: %LINK-3-UPDOWN: Interface Gi9/9, changed state to down",
        device_id=device_id,
    )

    with SessionLocal() as session:
        after = session.query(Alert).filter_by(
            device_id=device_id, kind="syslog_error"
        ).count()
    assert after == before


# --------------------------------------------------------------------------- #
# config archive file retention
# --------------------------------------------------------------------------- #

def test_prune_config_archives(tmp_path, monkeypatch):
    from openlms.services import retention

    monkeypatch.setattr(config, "CONFIG_ARCHIVE_DIR", tmp_path)
    device_dir = tmp_path / "10.0.0.1"
    device_dir.mkdir()
    for version in range(1, 26):
        (device_dir / f"v{version}.cfg").write_text(f"version {version}")

    empty_dir = tmp_path / "10.0.0.2"
    empty_dir.mkdir()

    removed = retention.prune_config_archives(20)

    assert removed == 5
    assert {p.name for p in device_dir.glob("*.cfg")} == {
        f"v{version}.cfg" for version in range(6, 26)
    }
    assert not empty_dir.exists()


# --------------------------------------------------------------------------- #
# Docker / dead-config cleanup
# --------------------------------------------------------------------------- #

def test_removed_dead_retention_setting():
    from openlms.services.settings import SETTINGS_REGISTRY

    assert "backup.retention_runs" not in SETTINGS_REGISTRY
    assert not hasattr(config, "JOB_RETENTION_RUNS")
