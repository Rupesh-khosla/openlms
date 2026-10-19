"""RCA worker service - background processor for alert root cause analysis."""
from __future__ import annotations

import logging
import threading

from ..db import Alert, SessionLocal, commit_with_retry
from .rules import AlertBusy, rule_engine

log = logging.getLogger("openlms.rca.worker")


def _poll_interval_from_settings(default: int = 30) -> int:
    try:
        from ..services import settings as s
        return int(s.get_setting_int("rca.poll_interval", default))
    except Exception:
        return default


class RCAWorker:
    """Background worker that processes pending alerts for RCA."""
    
    def __init__(self, poll_interval: int = 30):
        self.poll_interval = poll_interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
    
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="rca-worker")
        self._thread.start()
        log.info("RCA worker started (poll=%ss)", self.poll_interval)
    
    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        log.info("RCA worker stopped")
    
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                # Re-read poll interval so settings changes take effect
                self.poll_interval = _poll_interval_from_settings(self.poll_interval)
                self._process_pending()
            except Exception as e:
                log.exception("RCA worker loop error: %s", e)
            self._stop.wait(self.poll_interval)
    
    def _process_pending(self) -> None:
        """Find and process ALL alerts with pending RCA (fallback covers unknown kinds)."""
        with SessionLocal() as session:
            alerts = session.query(Alert).filter(
                Alert.finding_status == "pending",
            ).limit(50).all()
        
        if not alerts:
            return
        
        log.info("RCA worker processing %d pending alerts", len(alerts))
        
        for alert in alerts:
            try:
                self._process_alert(alert)
            except Exception as e:
                log.exception("Failed to process alert %d: %s", alert.id, e)
                self._mark_failed(alert.id, str(e))
    
    def _process_alert(self, alert: Alert) -> None:
        """Process a single alert through the rule engine."""
        with SessionLocal() as session:
            alert_obj = session.get(Alert, alert.id)
            if not alert_obj:
                return
            
            if alert_obj.finding_status != "pending":
                return
            
            try:
                finding = rule_engine.execute(alert_obj, session)
            except AlertBusy:
                # Realtime/refresh path already owns this alert's run
                log.debug("Alert %d RCA in flight elsewhere, skipping", alert.id)
                return
            
            if finding:
                alert_obj.enriched_finding = finding.to_dict()
                alert_obj.finding_status = "complete"
            else:
                alert_obj.finding_status = "skipped"
                alert_obj.enriched_finding = {
                    "error": "No matching RCA rule",
                    "alert_kind": alert_obj.kind,
                }
            
            if commit_with_retry(session):
                log.debug("Processed alert %d: status=%s", alert.id, alert_obj.finding_status)
    
    def _mark_failed(self, alert_id: int, error: str) -> None:
        with SessionLocal() as session:
            alert = session.get(Alert, alert_id)
            if alert:
                alert.finding_status = "failed"
                alert.enriched_finding = {"error": error}
                commit_with_retry(session)


rca_worker = RCAWorker(poll_interval=_poll_interval_from_settings(30))


def start_rca_worker() -> None:
    rca_worker.start()


def stop_rca_worker() -> None:
    rca_worker.stop()
