"""Historical incident memory for RCA.

Stores compact signatures of completed findings; on new alerts, retrieves
similar past incidents to (a) boost confidence when pattern matches, and
(b) reuse proven solutions. In-memory ring + optional DB persistence via
enriched_finding scan (lazy, bounded).
"""
from __future__ import annotations

import logging
import threading
from collections import deque
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

log = logging.getLogger("openlms.rca.memory")

_MAX = 500
_lock = threading.Lock()
_ring: deque[dict] = deque(maxlen=_MAX)


@dataclass
class SimilarIncident:
    alert_kind: str
    root_cause: str
    summary: str
    recommendation: str | None
    confidence: float
    age_hours: float | None = None
    device_name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_kind": self.alert_kind,
            "root_cause": self.root_cause,
            "summary": self.summary,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
            "age_hours": self.age_hours,
            "device_name": self.device_name,
        }


def remember(finding_dict: dict, alert_kind: str, device_name: str | None = None) -> None:
    """Record a completed finding for future similarity lookup."""
    if not finding_dict:
        return
    entry = {
        "alert_kind": alert_kind,
        "root_cause": finding_dict.get("root_cause"),
        "summary": (finding_dict.get("summary") or "")[:300],
        "recommendation": (finding_dict.get("recommendation") or "")[:400],
        "confidence": float(finding_dict.get("confidence") or 0),
        "device_name": device_name,
        "ts": finding_dict.get("_ts") or __import__("time").time(),
    }
    with _lock:
        _ring.append(entry)


def similar(
    alert_kind: str,
    root_cause: str | None = None,
    limit: int = 3,
) -> list[SimilarIncident]:
    """Find past incidents with same kind (and optionally same root cause)."""
    import time
    now = time.time()
    out: list[SimilarIncident] = []
    with _lock:
        for e in reversed(_ring):
            if e["alert_kind"] != alert_kind:
                continue
            if root_cause and e.get("root_cause") != root_cause:
                continue
            age_h = (now - e.get("ts", now)) / 3600.0
            out.append(SimilarIncident(
                alert_kind=e["alert_kind"],
                root_cause=e.get("root_cause") or "",
                summary=e.get("summary") or "",
                recommendation=e.get("recommendation"),
                confidence=e.get("confidence") or 0,
                age_hours=round(age_h, 1),
                device_name=e.get("device_name"),
            ))
            if len(out) >= limit:
                break
    return out


def seed_from_db(session, limit: int = 100) -> int:
    """Warm memory from recent completed alerts (lazy boot)."""
    from ..db import Alert
    try:
        rows = (
            session.query(Alert)
            .filter(Alert.finding_status == "complete")
            .order_by(Alert.id.desc())
            .limit(limit)
            .all()
        )
        n = 0
        for a in rows:
            f = a.enriched_finding or {}
            if not isinstance(f, dict) or not f.get("root_cause"):
                continue
            remember(f, a.kind)
            n += 1
        return n
    except Exception as e:
        log.warning("Memory seed failed: %s", e)
        return 0


def confidence_boost(kind: str, proposed_root_cause: str) -> tuple[float, list[str]]:
    """If this (kind, root_cause) pattern worked before, return boost + notes."""
    hits = similar(kind, root_cause=proposed_root_cause, limit=3)
    if not hits:
        # same kind only — mild prior
        kind_hits = similar(kind, limit=1)
        if kind_hits:
            return 0.03, [f"prior_same_kind({kind_hits[0].root_cause})"]
        return 0.0, []
    avg = sum(h.confidence for h in hits) / len(hits)
    boost = min(0.08, 0.03 * len(hits))
    notes = [f"historical_match x{len(hits)} (past_conf~{avg:.2f})"]
    return boost, notes


def clear() -> None:
    with _lock:
        _ring.clear()


def size() -> int:
    with _lock:
        return len(_ring)
