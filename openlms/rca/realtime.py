"""Real-time RCA: process alerts as they are raised (event bus subscriber).

Instead of waiting for the 30s poller, subscribe to alert events and
enqueue immediately for analysis. Falls back to worker for backlog.
"""
from __future__ import annotations

import logging
import queue
import threading
import time

log = logging.getLogger("openlms.rca.realtime")

_queue: queue.Queue[int] = queue.Queue(maxsize=500)
_stop = threading.Event()
_thread: threading.Thread | None = None
_started = False


def enqueue_alert(alert_id: int) -> None:
    """Non-blocking enqueue (called from alert raise path / bus)."""
    try:
        _queue.put_nowait(int(alert_id))
    except queue.Full:
        log.debug("RCA realtime queue full, dropping alert %s", alert_id)


def _loop() -> None:
    while not _stop.is_set():
        try:
            alert_id = _queue.get(timeout=1.0)
        except queue.Empty:
            continue
        try:
            _process(alert_id)
        except Exception as e:
            log.exception("realtime RCA failed alert=%s: %s", alert_id, e)
        finally:
            try:
                _queue.task_done()
            except Exception:
                pass


def _process(alert_id: int) -> None:
    from ..db import Alert, SessionLocal, commit_with_retry
    from .rules import rule_engine

    with SessionLocal() as session:
        alert = session.get(Alert, alert_id)
        if not alert:
            return
        if alert.finding_status != "pending":
            return
        from .rules import AlertBusy
        try:
            finding = rule_engine.execute(alert, session)
        except AlertBusy:
            # Worker/refresh path already owns this alert's run; it will commit
            log.debug("realtime: alert %s RCA already running elsewhere", alert_id)
            return
        if finding:
            alert.enriched_finding = finding.to_dict()
            alert.finding_status = "complete"
        else:
            alert.finding_status = "skipped"
            alert.enriched_finding = {"error": "No matching RCA rule", "alert_kind": alert.kind}
        commit_with_retry(session)
        log.info("realtime RCA done alert=%s status=%s", alert_id, alert.finding_status)

        # Publish RCA result for live UI
        try:
            from ..services import event_bus
            event_bus.publish("rca", {
                "action": "complete",
                "alert_id": alert_id,
                "root_cause": (alert.enriched_finding or {}).get("root_cause"),
                "confidence": (alert.enriched_finding or {}).get("confidence"),
            })
        except Exception:
            pass


def start_realtime() -> None:
    global _thread, _started
    if _started and _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, daemon=True, name="rca-realtime")
    _thread.start()
    _started = True
    log.info("Real-time RCA subscriber started")

    # Also hook event bus: listen for alert.raised in a lightweight way
    def _bus_hook() -> None:
        try:
            from ..services import event_bus
            for ev in event_bus.subscribe(since=0):
                if _stop.is_set():
                    break
                if ev.get("type") == "alert" and ev.get("action") == "raised":
                    aid = ev.get("id")
                    if aid:
                        enqueue_alert(aid)
        except Exception as e:
            log.warning("RCA bus hook ended: %s", e)

    t = threading.Thread(target=_bus_hook, daemon=True, name="rca-bus-hook")
    t.start()


def stop_realtime() -> None:
    _stop.set()
    global _thread, _started
    if _thread:
        _thread.join(timeout=3)
    _thread = None
    _started = False
    log.info("Real-time RCA stopped")


def queue_size() -> int:
    return _queue.qsize()
