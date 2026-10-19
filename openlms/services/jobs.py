"""Job scheduler service: periodic execution of backups, polls, STP collection,
compliance runs, and discovery — with run history and approval gating."""
from __future__ import annotations

import json
import logging
import threading
import time
from datetime import datetime, timedelta
from typing import Any

from ..db import Job, JobRun, SessionLocal, utcnow, commit_with_retry
from . import event_bus

log = logging.getLogger("openlms.jobs")


def parse_schedule(schedule: str) -> float:
    """Parse "every:3600" or "daily:02:00" into a seconds interval."""
    schedule = (schedule or "").strip().lower()
    if schedule.startswith("every:"):
        try:
            return max(30.0, float(schedule.split(":", 1)[1]))
        except ValueError:
            return 3600.0
    if schedule.startswith("daily:"):
        try:
            hh, mm = schedule.split(":", 1)[1].split(":")
            target = datetime.now().replace(hour=int(hh), minute=int(mm),
                                            second=0, microsecond=0)
            if target <= datetime.now():
                target += timedelta(days=1)
            return max(30.0, (target - datetime.now()).total_seconds())
        except (ValueError, IndexError):
            return 86400.0
    return 3600.0


def execute_job(kind: str, payload: dict | None) -> dict:
    """Execute one job kind and return a result summary dict."""
    from . import backup, poller, topology, compliance, discovery, tracking, routing

    payload = payload or {}
    if kind == "backup":
        device_ids = payload.get("device_ids")
        if device_ids:
            results = {i: backup.backup_device(i) for i in device_ids}
        else:
            results = backup.backup_all()
        ok = sum(1 for r in results.values() if r.get("status") in ("ok", "unchanged"))
        return {"devices": len(results), "ok": ok}
    if kind == "poll":
        results = poller.poll_all()
        if isinstance(results, dict) and "status" in results and results["status"] == "skipped":
            return results
        up = sum(1 for r in results.values() if isinstance(r, dict) and r.get("status") == "up")
        return {"devices": len(results), "up": up}
    if kind == "stp_poll":
        results = topology.collect_all()
        if isinstance(results, dict) and "status" in results and results["status"] == "skipped":
            return results
        stp_events = sum(len(v.get("events", [])) for v in results["stp"].values())
        nbr_events = sum(len(v.get("events", [])) for v in results["neighbors"].values())
        return {"devices": len(results["stp"]), "stp_events": stp_events,
                "neighbor_events": nbr_events}
    if kind == "tracking":
        results = tracking.collect_all()
        if isinstance(results, dict) and "status" in results and results["status"] == "skipped":
            return results
        macs = sum(v.get("mac", 0) for v in results.values())
        arps = sum(v.get("arp", 0) for v in results.values())
        moves = sum(v.get("moves", 0) for v in results.values())
        return {"devices": len(results), "mac_entries": macs,
                "arp_entries": arps, "mac_moves": moves}
    if kind == "routes":
        results = routing.collect_all()
        if isinstance(results, dict) and "status" in results and results["status"] == "skipped":
            return results
        total = sum(v.get("routes", 0) for v in results.values())
        return {"devices": len(results), "routes": total}
    if kind == "compliance":
        result = compliance.run_compliance()
        return result
    if kind == "duplicate_ip_check":
        from . import ipam
        return ipam.check_duplicate_alerts()
    if kind == "discovery":
        seed = payload.get("seed_device_id")
        if not seed:
            return {"status": "skipped", "reason": "no seed device"}
        result = discovery.discover_from_seed(int(seed), max_depth=int(payload.get("depth", 3)))
        return result
    if kind == "retry_backoff":
        """Retry devices whose backoff has expired."""
        from . import discovery
        from ..db import Device, SessionLocal, utcnow
        from ..services.poller import should_skip
        
        with SessionLocal() as session:
            # Find devices in backoff where retry time has passed
            now = utcnow()
            backed_off = session.query(Device).filter(
                Device.state == "managed",
                Device.next_retry_at != None,
                Device.next_retry_at <= now
            ).all()
        
        retried = 0
        for device in backed_off:
            try:
                result = discovery.sync_device_inventory(device.id)
                if result.get("status") == "ok":
                    retried += 1
            except Exception as exc:
                log.warning("backoff retry failed for %s: %s", device.name, exc)
        
        return {"checked": len(backed_off), "retried": retried}
    raise ValueError(f"unknown job kind {kind}")


def run_job(job_id: int) -> JobRun:
    """Run a job now (bypassing approval if called directly by an admin)."""
    with SessionLocal() as session:
        job = session.get(Job, job_id)
        if not job:
            raise ValueError("no such job")
        run = JobRun(job_id=job.id, status="running", started_at=utcnow())
        session.add(run)
        if not commit_with_retry(session):
            log.error("Failed to create job run for job %s", job_id)
            raise RuntimeError("database busy - could not create job run")
        job_id_val, kind, payload_raw = job.id, job.kind, job.payload
        run_id = run.id

    result: dict[str, Any] = {}
    status = "success"
    try:
        payload = json.loads(payload_raw) if payload_raw else {}
        result = execute_job(kind, payload)
    except Exception as exc:
        log.exception("job %s failed", job_id_val)
        result = {"error": str(exc)}
        status = "failed"

    with SessionLocal() as session:
        run = session.get(JobRun, run_id)
        if not run:
            log.error("Job run %s not found after creation", run_id)
            return None
        run.status = status
        run.finished_at = utcnow()
        run.result = json.dumps(result, default=str)
        if not commit_with_retry(session):
            log.error("job %s run %s final status update failed (database busy)",
                      job_id_val, run_id)
    event_bus.publish("job_complete", {
        "job_id": job_id_val,
        "run_id": run_id,
        "kind": kind,
        "status": status,
    })
    return run


def _approve_and_run(job_id: int) -> None:
    """Run job if approved; otherwise mark the run skipped."""
    try:
        with SessionLocal() as session:
            job = session.get(Job, job_id)
            if not job or not job.enabled:
                return
            if job.requires_approval and not job.approved:
                run = JobRun(job_id=job.id, status="skipped",
                             result=json.dumps({"reason": "awaiting approval"}))
                session.add(run)
                if not commit_with_retry(session):
                    log.error("job %s skipped-run create failed (database busy)", job_id)
                return
        run_job(job_id)
    except Exception as exc:
        log.exception("job %s execution failed: %s", job_id, exc)


class JobScheduler:
    """Background thread that runs enabled jobs according to their schedules."""

    def __init__(self) -> None:
        self._next_run: dict[int, float] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="job-scheduler")
        self._thread.start()

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stop.is_set())

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._schedule_pass()
            except Exception:  # pragma: no cover
                log.exception("scheduler pass failed")
            self._stop.wait(15)

    def _schedule_pass(self) -> None:
        with SessionLocal() as session:
            jobs = session.query(Job).filter_by(enabled=True).all()
            now = time.time()
            due: list[int] = []
            for job in jobs:
                interval = parse_schedule(job.schedule or "every:3600")
                nxt = self._next_run.get(job.id)
                if nxt is None:
                    # first sighting: stagger by hash to avoid thundering herd
                    self._next_run[job.id] = now + (job.id % 12) * 5
                    continue
                if now >= nxt:
                    due.append(job.id)
                    self._next_run[job.id] = now + interval
        for job_id in due:
            log.info("scheduler firing job %s", job_id)
            threading.Thread(target=_approve_and_run, args=(job_id,), daemon=True).start()


scheduler = JobScheduler()


def seed_default_jobs() -> None:
    """Create the standard LMS job set if absent."""
    defaults = [
        ("Nightly config backup", "backup", "daily:02:00"),
        ("Health poll", "poll", f"every:{__import__('openlms.config', fromlist=['POLL_INTERVAL']).POLL_INTERVAL}"),
        ("STP & topology collection", "stp_poll",
         f"every:{__import__('openlms.config', fromlist=['STP_POLL_INTERVAL']).STP_POLL_INTERVAL}"),
        ("User tracking collection", "tracking",
         f"every:{__import__('openlms.config', fromlist=['TRACKING_INTERVAL']).TRACKING_INTERVAL}"),
        ("Routing table collection", "routes",
         f"every:{__import__('openlms.config', fromlist=['ROUTE_INTERVAL']).ROUTE_INTERVAL}"),
        ("Compliance check", "compliance", "every:21600"),
        ("Duplicate IP check", "duplicate_ip_check", "every:600"),
        ("Backoff retry", "retry_backoff", "every:300"),
    ]
    with SessionLocal() as session:
        for name, kind, schedule in defaults:
            if not session.query(Job).filter_by(name=name).first():
                session.add(Job(name=name, kind=kind, schedule=schedule,
                                enabled=True, created_by="system"))
        commit_with_retry(session)
