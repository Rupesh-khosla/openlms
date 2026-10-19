"""Temporal + spatial event correlator for RCA.

Implements G-RCA-style correlation:
  - Temporal: alerts/events within padded time windows form a causal cluster
  - Spatial: topology-adjacent devices share a cluster
  - Storm detection: N+ alerts in T minutes → single incident
  - Change-point: config / topology changes just before alert elevate cause score

Produces CorrelationResult used by the hypothesis ranker.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from ..db import Alert, ConfigVersion, TopologyEvent, utcnow

log = logging.getLogger("openlms.rca.correlator")

# Temporal padding (minutes) — cause/effect rarely exact (protocol timers)
TEMPORAL_PAD_BEFORE = 15
TEMPORAL_PAD_AFTER = 5
STORM_WINDOW_MIN = 10
STORM_THRESHOLD = 3  # ≥3 alerts in window = storm
CHANGE_POINT_WINDOW_MIN = 30  # config/topo change within 30min elevates score


@dataclass
class TemporalCluster:
    alerts: list[dict] = field(default_factory=list)
    start: datetime | None = None
    end: datetime | None = None
    kinds: list[str] = field(default_factory=list)
    device_ids: list[int] = field(default_factory=list)
    is_storm: bool = False
    size: int = 0


@dataclass
class ChangePoint:
    kind: str  # config_change | topology_event | job_run
    at: datetime | None
    summary: str
    device_id: int | None = None
    minutes_before: float | None = None
    weight: float = 0.0


@dataclass
class CorrelationResult:
    temporal: TemporalCluster
    spatial_device_ids: list[int] = field(default_factory=list)
    change_points: list[ChangePoint] = field(default_factory=list)
    earliest_signal: datetime | None = None
    # independent evidence labels for confidence scoring
    sources: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "temporal": {
                "size": self.temporal.size,
                "is_storm": self.temporal.is_storm,
                "kinds": self.temporal.kinds,
                "start": self.temporal.start.isoformat() if self.temporal.start else None,
                "end": self.temporal.end.isoformat() if self.temporal.end else None,
                "alert_ids": [a.get("id") for a in self.temporal.alerts[:20]],
            },
            "spatial_device_ids": self.spatial_device_ids[:20],
            "change_points": [
                {
                    "kind": c.kind,
                    "at": c.at.isoformat() if c.at else None,
                    "summary": c.summary,
                    "device_id": c.device_id,
                    "minutes_before": c.minutes_before,
                    "weight": c.weight,
                }
                for c in self.change_points[:10]
            ],
            "earliest_signal": self.earliest_signal.isoformat() if self.earliest_signal else None,
            "sources": self.sources,
            "notes": self.notes[:12],
        }


def _alert_dict(a: Alert) -> dict:
    return {
        "id": a.id,
        "kind": a.kind,
        "severity": a.severity,
        "message": a.message,
        "device_id": a.device_id,
        "status": a.status,
        "opened_at": a.opened_at,
        "fingerprint": a.fingerprint,
    }


class EventCorrelator:
    """Temporal-spatial correlation around one seed alert."""

    def correlate(
        self,
        alert: Alert,
        session,
        topology=None,  # TopologyGraph | None
    ) -> CorrelationResult:
        res = CorrelationResult(temporal=TemporalCluster())
        opened = alert.opened_at or utcnow()
        start = opened - timedelta(minutes=TEMPORAL_PAD_BEFORE)
        end = opened + timedelta(minutes=TEMPORAL_PAD_AFTER)

        # ---- Temporal cluster: same device OR topology-nearby OR same fingerprint family
        seed_devices: set[int] = set()
        if alert.device_id:
            seed_devices.add(alert.device_id)
        spatial: list[int] = []
        if topology is not None and alert.device_id:
            hops = topology.hops(alert.device_id, 2)
            for nid, hop in hops.items():
                if hop >= 1 and hop <= 2:
                    seed_devices.add(nid)
                    spatial.append(nid)
            # also include 1-hop as spatial for reporting
            spatial = [nid for nid, h in hops.items() if 1 <= h <= 2]
        res.spatial_device_ids = spatial

        q = (
            session.query(Alert)
            .filter(Alert.opened_at >= start, Alert.opened_at <= end)
        )
        # Prefer alerts on seed devices; if none, fall back to time-only window
        if seed_devices:
            from sqlalchemy import or_
            conds = [Alert.device_id.in_(seed_devices)]
            if alert.fingerprint:
                # same kind prefix
                prefix = (alert.fingerprint or "").split(":")[0]
                if prefix:
                    conds.append(Alert.fingerprint.like(f"{prefix}:%"))
            q = q.filter(or_(*conds))
        rows = q.order_by(Alert.opened_at.asc()).limit(80).all()

        # Ensure seed alert present
        ids = {r.id for r in rows}
        if alert.id not in ids:
            rows = [alert] + [r for r in rows if r.id != alert.id]
            rows.sort(key=lambda a: a.opened_at or opened)

        cluster = res.temporal
        cluster.alerts = [_alert_dict(a) for a in rows]
        cluster.size = len(rows)
        cluster.kinds = sorted({a.kind for a in rows})
        cluster.device_ids = sorted({a.device_id for a in rows if a.device_id})
        times = [a.opened_at for a in rows if a.opened_at]
        cluster.start = min(times) if times else opened
        cluster.end = max(times) if times else opened
        # Storm: enough alerts in short window
        span_min = 0.0
        if cluster.start and cluster.end:
            span_min = (cluster.end - cluster.start).total_seconds() / 60.0
        if cluster.size >= STORM_WINDOW_MIN and span_min <= STORM_WINDOW_MIN:
            cluster.is_storm = True
        elif cluster.size >= STORM_THRESHOLD and span_min <= 5:
            cluster.is_storm = True
        if cluster.is_storm:
            res.sources.append("alert_storm")
            res.notes.append(
                f"Alert storm: {cluster.size} alerts in {span_min:.1f} min "
                f"({', '.join(cluster.kinds[:6])})"
            )

        if cluster.size > 1:
            res.sources.append("temporal_correlation")

        # ---- Change points: config + topology just before alert
        cp_start = opened - timedelta(minutes=CHANGE_POINT_WINDOW_MIN)
        cp_end = opened + timedelta(minutes=2)

        cfgs = (
            session.query(ConfigVersion)
            .filter(ConfigVersion.device_id == alert.device_id)
            .filter(ConfigVersion.recorded_at >= cp_start, ConfigVersion.recorded_at <= cp_end)
            .order_by(ConfigVersion.recorded_at.desc())
            .limit(5)
            .all()
            if alert.device_id else []
        )
        for c in cfgs:
            minutes = (opened - c.recorded_at).total_seconds() / 60.0 if c.recorded_at else None
            weight = 0.8 if minutes is not None and minutes <= 10 else 0.5
            res.change_points.append(ChangePoint(
                kind="config_change",
                at=c.recorded_at,
                summary=f"Config v{c.version} changed_lines={c.changed_lines or 0} source={c.source}",
                device_id=c.device_id,
                minutes_before=round(minutes, 1) if minutes is not None else None,
                weight=weight,
            ))
            res.sources.append("config_change_proximity")

        tops = (
            session.query(TopologyEvent)
            .filter(TopologyEvent.device_id == alert.device_id)
            .filter(TopologyEvent.occurred_at >= cp_start, TopologyEvent.occurred_at <= cp_end)
            .order_by(TopologyEvent.occurred_at.desc())
            .limit(8)
            .all()
            if alert.device_id else []
        )
        # Also topology events on spatial neighbors
        if spatial:
            tops_n = (
                session.query(TopologyEvent)
                .filter(TopologyEvent.device_id.in_(spatial[:20]))
                .filter(TopologyEvent.occurred_at >= cp_start, TopologyEvent.occurred_at <= cp_end)
                .order_by(TopologyEvent.occurred_at.desc())
                .limit(8)
                .all()
            )
            tops = list(tops) + [t for t in tops_n if t.id not in {x.id for x in tops}]
        for t in tops:
            minutes = (opened - t.occurred_at).total_seconds() / 60.0 if t.occurred_at else None
            weight = 0.7 if minutes is not None and minutes <= 5 else 0.4
            res.change_points.append(ChangePoint(
                kind="topology_event",
                at=t.occurred_at,
                summary=t.summary or t.kind,
                device_id=t.device_id,
                minutes_before=round(minutes, 1) if minutes is not None else None,
                weight=weight,
            ))
            if t.kind not in ("link_up",):
                res.sources.append("topology_change")

        # Deduplicate sources preserving order
        seen: set[str] = set()
        res.sources = [s for s in res.sources if not (s in seen or seen.add(s))]

        # Earliest signal for "when"
        candidates = [cluster.start]
        candidates += [c.at for c in res.change_points if c.at]
        candidates = [c for c in candidates if c]
        res.earliest_signal = min(candidates) if candidates else opened

        if spatial:
            res.sources.append("topology_adjacency")
            res.notes.append(f"{len(spatial)} topology-adjacent device(s) in window")

        return res


def correlate_alert(alert: Alert, session, topology=None) -> CorrelationResult:
    return EventCorrelator().correlate(alert, session, topology=topology)
