"""Precedent RCA cases: record on clear, match during RCA, confirm via API.

The matcher answers "have we seen this exact incident before?" using
(alert_kind, root_cause, platform) fingerprints. Rows are auto-recorded when
an alert clears with a completed finding; humans promote rows to
`confirmed`, and confirmed precedents rank first.
"""
from __future__ import annotations

import logging
from typing import Any

from ..db import Alert, Device, RcaCase, utcnow

log = logging.getLogger("openlms.rca.cases")


def _fingerprint(kind: str, root_cause: str, platform: str | None) -> str:
    return f"{kind}:{root_cause}:{(platform or 'unknown').lower()}"[:255]


def record_case(session, alert: Alert) -> RcaCase | None:
    """Upsert a precedent case from a cleared alert's completed finding.

    Returns None for findings that make poor precedents (missing/failed
    finding, indeterminate root cause). Never raises — case recording must
    not break alert clearing.
    """
    try:
        if alert.finding_status != "complete" or not alert.enriched_finding:
            return None
        finding = alert.enriched_finding
        if isinstance(finding, str):
            return None
        root_cause = finding.get("root_cause") or ""
        if not root_cause or root_cause == "indeterminate":
            return None

        platform = None
        device_name = None
        if alert.device_id:
            dev = session.get(Device, alert.device_id)
            if dev:
                platform = dev.platform
                device_name = dev.name

        fp = _fingerprint(alert.kind, root_cause, platform)
        now = utcnow()
        case = session.query(RcaCase).filter(RcaCase.fingerprint == fp).first()
        if case is None:
            case = RcaCase(
                fingerprint=fp,
                alert_kind=alert.kind,
                root_cause=root_cause,
                device_platform=platform,
                device_name=device_name,
                summary=(finding.get("summary") or "")[:500],
                resolution=finding.get("recommendation") or "",
                confidence=float(finding.get("confidence") or 0.0),
                occurrences=1,
                confirmed=False,
                first_seen_at=now,
                last_seen_at=now,
            )
            session.add(case)
        else:
            case.occurrences = (case.occurrences or 1) + 1
            case.last_seen_at = now
            # keep the freshest narrative + confidence
            case.summary = (finding.get("summary") or case.summary or "")[:500]
            if finding.get("recommendation"):
                case.resolution = finding["recommendation"]
            if finding.get("confidence") is not None:
                case.confidence = float(finding["confidence"])
            if device_name:
                case.device_name = device_name
        return case
    except Exception as exc:
        log.warning("record_case failed alert=%s: %s", alert.id, exc)
        return None


def find_precedents(
    session,
    alert_kind: str,
    root_cause: str,
    platform: str | None = None,
    limit: int = 3,
) -> list[RcaCase]:
    """Prior incidents with the same kind+root cause; confirmed first."""
    q = (
        session.query(RcaCase)
        .filter(RcaCase.alert_kind == alert_kind, RcaCase.root_cause == root_cause)
    )
    if platform:
        q = q.filter(RcaCase.device_platform == platform)
    return (
        q.order_by(
            RcaCase.confirmed.desc(),
            RcaCase.last_seen_at.desc(),
            RcaCase.occurrences.desc(),
        )
        .limit(limit)
        .all()
    )


def match_precedents(
    session,
    alert_kind: str,
    root_cause: str,
    platform: str | None = None,
    limit: int = 3,
) -> list[dict[str, Any]]:
    """Same as find_precedents but JSON-ready for finding details."""
    return [c.to_dict() for c in find_precedents(
        session, alert_kind, root_cause, platform=platform, limit=limit
    )]


def confirm_case(session, case_id: int, note: str = "") -> RcaCase | None:
    case = session.get(RcaCase, case_id)
    if not case:
        return None
    case.confirmed = True
    if note:
        case.confirm_note = note[:500]
    return case


def list_cases(
    session,
    confirmed: bool | None = None,
    limit: int = 50,
) -> list[RcaCase]:
    q = session.query(RcaCase)
    if confirmed is not None:
        q = q.filter(RcaCase.confirmed == confirmed)
    return (
        q.order_by(RcaCase.last_seen_at.desc(), RcaCase.occurrences.desc())
        .limit(max(1, min(limit, 200)))
        .all()
    )
