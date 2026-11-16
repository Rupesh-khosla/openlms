"""Availability regressions: ping hysteresis, alert flap damping, retention,
job approval/overlap/stuck-run reconciliation."""
from __future__ import annotations

import json
import sys
from datetime import timedelta
from types import SimpleNamespace

import pytest

from openlms.db import (
    Alert, ConfigVersion, Device, Job, JobRun, Metric, SessionLocal, StpHistory,
    SyslogMessage, TopologyEvent, utcnow,
)
from openlms.services import alerts as alertsvc
from openlms.services import ping_service, retention


def _device(ip: str = "198.51.100.7") -> int:
    with SessionLocal() as session:
        device = Device(name="availability-test", mgmt_ip=ip, state="managed")
        session.add(device)
        session.commit()
        return device.id


def _cleanup_device(device_id: int) -> None:
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if device:
            session.delete(device)
            session.commit()


# --------------------------------------------------------------------------- #
# ping
# --------------------------------------------------------------------------- #

def test_ping_uses_os_specific_flags(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(ping_service.subprocess, "run", fake_run)

    monkeypatch.setattr(sys, "platform", "win32")
    assert ping_service._ping("192.0.2.1") is True
    assert calls[-1][:4] == ["ping", "-n", "1", "-w"]

    monkeypatch.setattr(sys, "platform", "linux")
    assert ping_service._ping("192.0.2.1") is True
    assert calls[-1][:4] == ["ping", "-c", "1", "-W"]


def test_ping_hysteresis_damps_flapping(database):
    device = Device(name="hysteresis", mgmt_ip="198.51.100.8", status="unknown")
    fail_threshold, up_threshold = 3, 2

    for _ in range(2):
        assert ping_service._apply_result(device, False, up_threshold, fail_threshold) is None
    assert device.status == "unknown"
    assert device.consecutive_failures == 2

    # Third failure reaches the threshold and marks the device down.
    assert ping_service._apply_result(device, False, up_threshold, fail_threshold) == "down"
    assert device.status == "down"

    # One reply is not enough to flap the device back up.
    assert ping_service._apply_result(device, True, up_threshold, fail_threshold) is None
    assert device.status == "down"
    assert device.consecutive_successes == 1

    # Second consecutive success recovers it and clears the retry backoff.
    device.next_retry_at = utcnow()
    assert ping_service._apply_result(device, True, up_threshold, fail_threshold) == "up"
    assert device.status == "up"
    assert device.consecutive_successes == 2
    assert device.consecutive_failures == 0
    assert device.next_retry_at is None


def test_ping_steady_state_does_not_rewrite_device(database):
    """A healthy device at its threshold must not be dirtied on every pass."""
    seen = utcnow()
    device = Device(name="steady", mgmt_ip="198.51.100.9", status="up",
                    consecutive_successes=2, consecutive_failures=0,
                    last_seen=seen)

    assert ping_service._apply_result(device, True, 2, 3) is None
    assert device.last_seen == seen
    assert device.consecutive_successes == 2

    # Once the minute window expires, last_seen is refreshed.
    device.last_seen = seen - timedelta(seconds=120)
    assert ping_service._apply_result(device, True, 2, 3) is None
    assert device.last_seen > seen - timedelta(seconds=120)


def test_ping_stays_write_free_while_device_is_down(database):
    device = Device(name="down-steady", mgmt_ip="198.51.100.10", status="down",
                    consecutive_failures=5, consecutive_successes=0)
    assert ping_service._apply_result(device, False, 2, 3) is None
    assert device.consecutive_failures == 5


# --------------------------------------------------------------------------- #
# alert cooldown / aggregation
# --------------------------------------------------------------------------- #

def test_recently_cleared_alert_is_reopened_not_duplicated(database):
    fingerprint = "availability:flap"
    with SessionLocal() as session:
        first = alertsvc.raise_alert(
            session, None, "device_down", "critical", "flap", fingerprint=fingerprint)
        session.commit()
        first_id = first.id

        assert alertsvc.clear_alert(session, fingerprint, detail="recovered")
        session.commit()

        second = alertsvc.raise_alert(
            session, None, "device_down", "critical", "flap again",
            fingerprint=fingerprint)
        session.commit()
        assert second.id == first_id, "cleared row should be reused inside the cooldown"
        assert second.status == "active"
        assert second.cleared_at is None
        assert "flap again" in second.message

        count = session.query(Alert).filter_by(fingerprint=fingerprint).count()
        assert count == 1

        session.query(Alert).filter_by(fingerprint=fingerprint).delete()
        session.commit()


# --------------------------------------------------------------------------- #
# retention
# --------------------------------------------------------------------------- #

def test_retention_prunes_old_rows_and_keeps_state(database):
    device_id = _device("198.51.100.9")
    old = utcnow() - timedelta(days=10)
    try:
        with SessionLocal() as session:
            job = Job(name="retention-test", kind="poll", schedule="every:3600")
            session.add(job)
            session.flush()

            session.add_all([
                StpHistory(device_id=device_id, vlan=10, recorded_at=old),
                Metric(device_id=device_id, cpu=1.0, recorded_at=old),
                Metric(device_id=device_id, cpu=2.0, recorded_at=utcnow()),
                SyslogMessage(message="old", received_at=old),
                SyslogMessage(message="new", received_at=utcnow()),
                TopologyEvent(kind="link_down", summary="old", occurred_at=old),
                TopologyEvent(kind="link_up", summary="new", occurred_at=utcnow()),
                JobRun(job_id=job.id, status="success", started_at=old,
                       finished_at=old),
                JobRun(job_id=job.id, status="running", started_at=old),
                Alert(kind="device_down", severity="critical", message="active old",
                      status="active", fingerprint="retention:active",
                      opened_at=old),
                Alert(kind="device_down", severity="critical", message="cleared old",
                      status="cleared", fingerprint="retention:cleared",
                      opened_at=old, cleared_at=old),
            ])
            session.commit()
            job_id = job.id

        result = retention.prune({
            "alerts": 1, "stp_history": 1, "metrics": 1, "syslog": 1,
            "topology_events": 1, "job_runs": 1, "interface_counters": 1,
        })
        assert result["status"] == "ok"
        assert result["deleted"]["stp_history"] == 1
        assert result["deleted"]["metrics"] == 1
        assert result["deleted"]["syslog_messages"] == 1
        assert result["deleted"]["topology_events"] == 1
        assert result["deleted"]["job_runs"] == 1
        assert result["deleted"]["alerts"] == 1

        with SessionLocal() as session:
            assert session.query(Metric).filter_by(device_id=device_id).count() == 1
            assert session.query(JobRun).filter_by(job_id=job_id).count() == 1
            statuses = {
                a.fingerprint: a.status
                for a in session.query(Alert).filter(
                    Alert.fingerprint.in_(["retention:active", "retention:cleared"]))
            }
            assert statuses == {"retention:active": "active"}
            session.query(JobRun).filter_by(job_id=job_id).delete()
            session.query(Job).filter_by(id=job_id).delete()
            session.commit()
    finally:
        with SessionLocal() as session:
            session.query(Alert).filter(
                Alert.fingerprint.in_(["retention:active", "retention:cleared"])
            ).delete(synchronize_session=False)
            session.commit()
        _cleanup_device(device_id)


def test_retention_keeps_latest_config_versions(database):
    from openlms.services.settings import set_setting
    device_id = _device("198.51.100.10")
    try:
        with SessionLocal() as session:
            for version in range(1, 6):
                session.add(ConfigVersion(
                    device_id=device_id, version=version,
                    running_text=f"config {version}", size=10,
                ))
            session.commit()
        set_setting("retention.config_versions_per_device", "2")
        with SessionLocal() as session:
            retention.prune_config_versions(session, 2)
        with SessionLocal() as session:
            versions = [
                v.version for v in session.query(ConfigVersion)
                .filter_by(device_id=device_id).order_by(ConfigVersion.version)
            ]
            assert versions == [4, 5]
    finally:
        from openlms.db import Setting
        with SessionLocal() as session:
            session.query(Setting).filter_by(
                key="retention.config_versions_per_device").delete()
            session.query(ConfigVersion).filter_by(device_id=device_id).delete()
            session.commit()
        _cleanup_device(device_id)


# --------------------------------------------------------------------------- #
# jobs
# --------------------------------------------------------------------------- #

def test_default_retention_job_is_seeded(database):
    with SessionLocal() as session:
        job = session.query(Job).filter_by(kind="retention").first()
        assert job is not None
        assert job.enabled is True


def test_run_job_enforces_approval(database):
    from openlms.services.jobs import run_job
    with SessionLocal() as session:
        job = Job(name="needs-approval", kind="retention", schedule="every:3600",
                  requires_approval=True, approved=False)
        session.add(job)
        session.commit()
        job_id = job.id
    try:
        run = run_job(job_id)
        assert run.status == "skipped"
        assert "approval" in json.loads(run.result)["reason"]
        with SessionLocal() as session:
            assert session.query(JobRun).filter_by(job_id=job_id).count() == 1
    finally:
        with SessionLocal() as session:
            session.query(JobRun).filter_by(job_id=job_id).delete()
            session.query(Job).filter_by(id=job_id).delete()
            session.commit()


def test_reconcile_stuck_jobs(database):
    from openlms.services.jobs import reconcile_stuck_jobs
    with SessionLocal() as session:
        job = Job(name="stuck-test", kind="retention", schedule="every:3600")
        session.add(job)
        session.flush()
        stale = JobRun(job_id=job.id, status="running",
                       started_at=utcnow() - timedelta(days=10))
        fresh = JobRun(job_id=job.id, status="running", started_at=utcnow())
        session.add_all([stale, fresh])
        session.commit()
        job_id, stale_id, fresh_id = job.id, stale.id, fresh.id
    try:
        assert reconcile_stuck_jobs(hours=2) >= 1
        with SessionLocal() as session:
            assert session.get(JobRun, stale_id).status == "failed"
            assert session.get(JobRun, fresh_id).status == "running"
    finally:
        with SessionLocal() as session:
            session.query(JobRun).filter_by(job_id=job_id).delete()
            session.query(Job).filter_by(id=job_id).delete()
            session.commit()
