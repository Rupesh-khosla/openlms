"""Alert service: creation with dedup, lifecycle (ack/clear), notifications."""
from __future__ import annotations

import json
import logging
import smtplib
import threading
import urllib.request
from datetime import timedelta
from email.mime.text import MIMEText
from typing import Optional

from sqlalchemy.exc import IntegrityError

from ..db import Alert, Device, SessionLocal, utcnow
from .. import config
from . import event_bus
from .settings import get_setting_int

# NOTE: no process-wide lock around alert writes. Callers such as
# topology.collect_stp already hold SQLite's single write lock when they call
# raise_alert(); taking a Python lock here while waiting for the same database
# lock (or vice versa) deadlocks both threads until the 60s busy timeout.
# Dedup is guaranteed by the partial unique index uq_alerts_active_fingerprint
# plus the SAVEPOINT retry below, so no application lock is needed.
log = logging.getLogger("openlms.alerts")


def _notify(alert: Alert) -> None:
    """Fire notifications in the background (never blocks the caller)."""
    def _run() -> None:
        text = f"[OpenLMS][{alert.severity.upper()}] {alert.message}"
        detail = alert.detail or ""
        # Email
        if config.SMTP_HOST:
            try:
                msg = MIMEText(f"{text}\n\n{detail}")
                msg["Subject"] = text
                msg["From"] = config.SMTP_FROM
                msg["To"] = config.SMTP_FROM  # single sink by default; extend via settings
                with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as smtp:
                    if config.SMTP_USER:
                        smtp.starttls()
                        smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
                    smtp.send_message(msg)
            except Exception:
                pass
        # Webhook
        if config.WEBHOOK_URL:
            try:
                payload = json.dumps({
                    "text": text, "detail": detail,
                    "kind": alert.kind, "severity": alert.severity,
                    "device_id": alert.device_id,
                }).encode()
                req = urllib.request.Request(
                    config.WEBHOOK_URL, data=payload,
                    headers={"Content-Type": "application/json"},
                )
                urllib.request.urlopen(req, timeout=10)
            except Exception:
                pass
    threading.Thread(target=_run, daemon=True).start()


def _publish_raised(session, alert: Alert) -> None:
    device_name = ""
    if alert.device_id:
        dev = session.get(Device, alert.device_id)
        if dev:
            device_name = dev.name
    event_bus.publish("alert", {
        "action": "raised",
        "id": alert.id,
        "device_id": alert.device_id,
        "device_name": device_name,
        "kind": alert.kind,
        "severity": alert.severity,
        "message": alert.message,
        "status": "active",
        "opened_at": str(alert.opened_at),
    })


def raise_alert(
    session,
    device_id: Optional[int],
    kind: str,
    severity: str,
    message: str,
    detail: str = "",
    fingerprint: str | None = None,
    notify: bool = True,
) -> Alert:
    """Create or update an alert, deduplicated by fingerprint.

    Race-safe: uses a SAVEPOINT so a concurrent insert of the same
    fingerprint (caught by the partial unique index on active/acknowledged
    rows) rolls back only the attempted insert, then reuses the winner.
    """
    fp = fingerprint or f"{kind}:{device_id}"
    existing = (
        session.query(Alert)
        .filter(Alert.fingerprint == fp, Alert.status.in_(("active", "acknowledged")))
        .first()
    )
    if existing:
        existing.detail = detail or existing.detail
        existing.severity = severity
        return existing

    # Flap damping: if this fingerprint was cleared very recently, reopen
    # the existing row instead of inserting a new one. Without this, a
    # flapping link creates a fresh alert row every few seconds and the
    # alerts table grows without bound.
    cooldown = get_setting_int("alerts.reopen_cooldown_seconds", 300)
    if cooldown > 0:
        cutoff = utcnow() - timedelta(seconds=cooldown)
        recent = (
            session.query(Alert)
            .filter(
                Alert.fingerprint == fp,
                Alert.status == "cleared",
                Alert.cleared_at.isnot(None),
                Alert.cleared_at >= cutoff,
            )
            .order_by(Alert.cleared_at.desc())
            .first()
        )
        if recent is not None:
            recent.status = "active"
            recent.severity = severity
            recent.message = message[:250]
            recent.detail = detail
            recent.opened_at = utcnow()
            recent.acknowledged_at = None
            recent.acknowledged_by = None
            recent.cleared_at = None
            recent.finding_status = "pending"
            recent.enriched_finding = None
            session.flush()
            _publish_raised(session, recent)
            if notify:
                _notify(recent)
            return recent

    alert = Alert(
        device_id=device_id, kind=kind, severity=severity,
        message=message[:250], detail=detail, fingerprint=fp[:250],
        status="active", opened_at=utcnow(),
    )
    try:
        # SAVEPOINT: on IntegrityError only this insert rolls back
        with session.begin_nested():
            session.add(alert)
            session.flush()
    except IntegrityError:
        # Another writer won the race for this fingerprint — reuse theirs
        session.expire_all()
        existing = (
            session.query(Alert)
            .filter(Alert.fingerprint == fp, Alert.status.in_(("active", "acknowledged")))
            .first()
        )
        if existing:
            existing.detail = detail or existing.detail
            existing.severity = severity
            return existing
        raise

    _publish_raised(session, alert)
    if notify:
        _notify(alert)
    return alert


def _record_precedent_case(session, alert) -> None:
    """Best-effort precedent capture — never break alert clearing."""
    try:
        from ..rca.cases import record_case
        case = record_case(session, alert)
        if case is not None:
            log.debug("precedent case recorded alert=%s fp=%s", alert.id, case.fingerprint)
    except Exception as exc:
        log.debug("precedent case skipped alert=%s: %s", alert.id, exc)


def clear_alert(session, fingerprint: str, detail: str = "") -> bool:
    fp = fingerprint[:250]
    alert = (
        session.query(Alert)
        .filter(Alert.fingerprint == fp, Alert.status.in_(("active", "acknowledged")))
        .first()
    )
    if not alert:
        return False
    alert.status = "cleared"
    alert.cleared_at = utcnow()
    if detail:
        alert.detail = (alert.detail or "") + f" | cleared: {detail}"
    _record_precedent_case(session, alert)
    device_name = ""
    if alert.device_id:
        dev = session.get(Device, alert.device_id)
        if dev:
            device_name = dev.name
    event_bus.publish("alert", {
        "action": "cleared",
        "id": alert.id,
        "device_id": alert.device_id,
        "device_name": device_name,
        "kind": alert.kind,
        "severity": alert.severity,
        "message": alert.message,
        "status": "cleared",
        "opened_at": str(alert.opened_at),
    })
    return True


def clear_alerts_for_device(session, device_id: int, kinds: list[str] | None = None) -> int:
    q = session.query(Alert).filter(
        Alert.device_id == device_id,
        Alert.status.in_(("active", "acknowledged")),
    )
    if kinds:
        q = q.filter(Alert.kind.in_(kinds))
    n = 0
    for alert in q.all():
        alert.status = "cleared"
        alert.cleared_at = utcnow()
        _record_precedent_case(session, alert)
        device_name = ""
        if alert.device_id:
            dev = session.get(Device, alert.device_id)
            if dev:
                device_name = dev.name
        event_bus.publish("alert", {
            "action": "cleared",
            "id": alert.id,
            "device_id": alert.device_id,
            "device_name": device_name,
            "kind": alert.kind,
            "severity": alert.severity,
            "message": alert.message,
            "status": "cleared",
            "opened_at": str(alert.opened_at),
        })
        n += 1
    return n


def acknowledge(session, alert_id: int, by: str) -> Alert | None:
    alert = session.get(Alert, alert_id)
    if not alert or alert.status == "cleared":
        return None
    alert.status = "acknowledged"
    alert.acknowledged_at = utcnow()
    alert.acknowledged_by = by
    return alert


# --------------------------------------------------------------------------- #
# Listing (shared by UI + API)
# --------------------------------------------------------------------------- #

def alert_counts(session) -> dict:
    """Tile counts for the alerts page / dashboard."""
    def _c(*statuses, severity=None, severity_in=None):
        q = session.query(Alert).filter(Alert.status.in_(statuses))
        if severity is not None:
            q = q.filter(Alert.severity == severity)
        if severity_in is not None:
            q = q.filter(Alert.severity.in_(severity_in))
        return q.count()

    active = _c("active")
    return {
        "active": active,
        "acknowledged": _c("acknowledged"),
        "cleared": _c("cleared"),
        "critical": _c("active", "acknowledged", severity="critical"),
        "warning": _c("active", "acknowledged", severity="warning"),
        "info": _c("active", "acknowledged", severity="info"),
        "total": session.query(Alert).count(),
    }


def list_alerts(
    session,
    status: str | None = None,
    severity: str | None = None,
    device_id: int | None = None,
    q: str | None = None,
    limit: int = 300,
) -> list[Alert]:
    """Filtered alert rows (opened_at DESC). Optional filters are AND-ed."""
    query = session.query(Alert)
    if status:
        query = query.filter(Alert.status == status)
    if severity:
        query = query.filter(Alert.severity == severity)
    if device_id is not None:
        query = query.filter(Alert.device_id == device_id)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            (Alert.message.ilike(like))
            | (Alert.kind.ilike(like))
            | (Alert.detail.ilike(like))
            | (Alert.fingerprint.ilike(like))
        )
    return query.order_by(Alert.opened_at.desc()).limit(limit).all()
