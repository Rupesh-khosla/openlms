"""Evidence collector for RCA — gathers time-windowed multi-source context around an alert."""
from __future__ import annotations

import difflib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from ..db import (
    Alert,
    ConfigVersion,
    Device,
    Interface,
    InterfaceCounter,
    Job,
    JobRun,
    MacMoveEvent,
    Metric,
    Neighbor,
    StpHistory,
    StpInstance,
    SyslogMessage,
    TopologyEvent,
)
from ..services.settings import get_setting_float

log = logging.getLogger("openlms.rca.evidence")

# Default correlation windows (minutes relative to alert.opened_at)
WINDOW_SYSLOG = 10
WINDOW_TOPOLOGY = 15
WINDOW_METRICS = 15
WINDOW_STP_HISTORY = 15
WINDOW_CONFIG = 30
WINDOW_JOBS = 30
WINDOW_RELATED_ALERTS = 10
WINDOW_MAC_MOVES = 10
WINDOW_COUNTERS = 15
WINDOW_PEER = 10

MAX_SYSLOG = 40
MAX_RELATED_ALERTS = 15
MAX_METRICS = 40
MAX_TOPOLOGY = 30
MAX_PEERS = 5
MAX_PEER_SYSLOG = 8
MAX_PEER_ALERTS = 5


def _window(at: datetime | None, minutes_before: int, minutes_after: int):
    """Return (start, end) datetimes; fall back to wide window if at is None."""
    if at is None:
        at = datetime.utcnow()
    return at - timedelta(minutes=minutes_before), at + timedelta(minutes=minutes_after)


@dataclass
class EvidenceBundle:
    """Time-correlated evidence gathered for one alert."""

    alert_id: int
    alert_kind: str
    device_id: int | None
    opened_at: datetime | None

    device: dict[str, Any] | None = None
    interfaces: list[dict[str, Any]] = field(default_factory=list)
    neighbors: list[dict[str, Any]] = field(default_factory=list)
    syslog: list[dict[str, Any]] = field(default_factory=list)
    topology_events: list[dict[str, Any]] = field(default_factory=list)
    metrics: list[dict[str, Any]] = field(default_factory=list)
    stp_instances: list[dict[str, Any]] = field(default_factory=list)
    stp_history: list[dict[str, Any]] = field(default_factory=list)
    config_versions: list[dict[str, Any]] = field(default_factory=list)
    config_diff: str | None = None
    config_diff_stats: dict[str, int] | None = None
    # "windowed" = versions found inside the alert window (diff trustworthy);
    # "none" = no config version near the alert (never falls back silently)
    config_certainty: str = "none"
    job_runs: list[dict[str, Any]] = field(default_factory=list)
    related_alerts: list[dict[str, Any]] = field(default_factory=list)
    mac_moves: list[dict[str, Any]] = field(default_factory=list)
    interface_flaps: list[dict[str, Any]] = field(default_factory=list)
    peer_evidence: list[dict[str, Any]] = field(default_factory=list)
    counter_spikes: list[dict[str, Any]] = field(default_factory=list)
    reboot_suspected: bool = False
    notes: list[str] = field(default_factory=list)

    def quality_score(self) -> float:
        """0.0–1.0 estimate of how much corroborating evidence exists."""
        score = 0.0
        if self.syslog:
            score += 0.25
        if self.topology_events:
            score += 0.15
        if self.metrics:
            score += 0.15
        if self.stp_history:
            score += 0.10
        if self.config_diff and self.config_certainty == "windowed":
            score += 0.15
        if self.related_alerts:
            score += 0.10
        if self.neighbors or self.interfaces:
            score += 0.05
        if self.job_runs:
            score += 0.05
        if self.mac_moves:
            score += 0.05
        if self.peer_evidence:
            score += 0.05
        if self.counter_spikes:
            score += 0.05
        return min(score, 1.0)

    def to_context_dict(self, max_items: int = 12) -> dict[str, Any]:
        """Compact dict for LLM prompts / finding details."""
        def clip(rows: list[dict], n: int = max_items) -> list[dict]:
            return rows[:n]

        return {
            "alert": {
                "id": self.alert_id,
                "kind": self.alert_kind,
                "device_id": self.device_id,
                "opened_at": self.opened_at.isoformat() if self.opened_at else None,
            },
            "device": self.device,
            "syslog": clip(self.syslog, 15),
            "topology_events": clip(self.topology_events),
            "metrics_recent": clip(self.metrics, 10),
            "stp_history": clip(self.stp_history, 10),
            "config_diff_preview": (self.config_diff or "")[:2000] or None,
            "config_diff_stats": self.config_diff_stats,
            "config_certainty": self.config_certainty,
            "related_alerts": clip(self.related_alerts, 10),
            "job_runs": clip(self.job_runs, 5),
            "mac_moves": clip(self.mac_moves, 5),
            "interface_flaps": clip(self.interface_flaps, 5),
            "neighbors": clip(self.neighbors, 8),
            "peer_evidence": clip(self.peer_evidence, 5),
            "counter_spikes": clip(self.counter_spikes, 8),
            "reboot_suspected": self.reboot_suspected,
            "evidence_quality": round(self.quality_score(), 2),
            "notes": self.notes[:10],
        }


class EvidenceCollector:
    """Gathers multi-source evidence around alert.opened_at."""

    def collect(self, alert: Alert, session) -> EvidenceBundle:
        opened_at = alert.opened_at
        device_id = alert.device_id

        bundle = EvidenceBundle(
            alert_id=alert.id,
            alert_kind=alert.kind,
            device_id=device_id,
            opened_at=opened_at,
        )

        try:
            if device_id:
                self._collect_device(bundle, session, device_id)
                self._collect_interfaces(bundle, session, device_id)
                self._collect_neighbors(bundle, session, device_id)
                self._collect_syslog(bundle, session, device_id, opened_at)
                self._collect_topology(bundle, session, device_id, opened_at)
                self._collect_metrics(bundle, session, device_id, opened_at)
                self._collect_stp(bundle, session, device_id, opened_at)
                self._collect_config(bundle, session, device_id, opened_at)
                self._collect_mac_moves(bundle, session, device_id, opened_at)
                self._collect_counter_spikes(bundle, session, device_id, opened_at)
                self._collect_peer_evidence(bundle, session, device_id, opened_at)
                self._detect_reboot(bundle, session, device_id, opened_at)

            self._collect_job_runs(bundle, session, opened_at)
            self._collect_related_alerts(bundle, session, alert, opened_at)
        except Exception as e:
            log.warning("Evidence collection failed for alert %s: %s", alert.id, e)
            bundle.notes.append(f"evidence_collection_error: {e}")

        return bundle

    # ---- individual collectors -------------------------------------------

    def _collect_device(self, b: EvidenceBundle, session, device_id: int) -> None:
        d = session.get(Device, device_id)
        if not d:
            return
        b.device = {
            "id": d.id,
            "name": d.name,
            "mgmt_ip": d.mgmt_ip,
            "platform": d.platform,
            "model": d.model,
            "role": d.role,
            "location": d.location,
            "site": d.site,
            "status": d.status,
            "uptime": d.uptime,
            "consecutive_failures": d.consecutive_failures,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
        }

    def _collect_interfaces(self, b: EvidenceBundle, session, device_id: int) -> None:
        rows = session.query(Interface).filter(Interface.device_id == device_id).all()
        for i in rows:
            b.interfaces.append({
                "name": i.name,
                "description": i.description,
                "admin_status": i.admin_status,
                "oper_status": i.oper_status,
                "mode": i.mode,
                "vlan": i.vlan,
                "last_flap": i.last_flap.isoformat() if i.last_flap else None,
            })
            if i.last_flap and b.opened_at:
                delta = abs((b.opened_at - i.last_flap).total_seconds())
                if delta <= 3600:
                    b.interface_flaps.append({
                        "interface": i.name,
                        "last_flap": i.last_flap.isoformat(),
                        "seconds_before_alert": int(delta),
                        "oper_status": i.oper_status,
                    })

    def _collect_neighbors(self, b: EvidenceBundle, session, device_id: int) -> None:
        rows = session.query(Neighbor).filter(Neighbor.device_id == device_id).all()
        for n in rows:
            b.neighbors.append({
                "local_port": n.local_port,
                "neighbor_name": n.neighbor_name,
                "neighbor_ip": n.neighbor_ip,
                "neighbor_port": n.neighbor_port,
                "miss_count": n.miss_count,
            })

    def _collect_syslog(self, b: EvidenceBundle, session, device_id: int, opened_at) -> None:
        start, end = _window(opened_at, WINDOW_SYSLOG, WINDOW_SYSLOG)
        rows = (
            session.query(SyslogMessage)
            .filter(
                SyslogMessage.device_id == device_id,
                SyslogMessage.received_at >= start,
                SyslogMessage.received_at <= end,
            )
            .order_by(SyslogMessage.received_at.asc())
            .limit(MAX_SYSLOG)
            .all()
        )
        for r in rows:
            b.syslog.append({
                "at": r.received_at.isoformat() if r.received_at else None,
                "severity": r.severity,
                "mnemonic": r.mnemonic,
                "message": (r.message or "")[:300],
                "facility": r.facility,
            })

    def _collect_topology(self, b: EvidenceBundle, session, device_id: int, opened_at) -> None:
        start, end = _window(opened_at, WINDOW_TOPOLOGY, WINDOW_TOPOLOGY)
        rows = (
            session.query(TopologyEvent)
            .filter(
                TopologyEvent.device_id == device_id,
                TopologyEvent.occurred_at >= start,
                TopologyEvent.occurred_at <= end,
            )
            .order_by(TopologyEvent.occurred_at.asc())
            .limit(MAX_TOPOLOGY)
            .all()
        )
        for r in rows:
            b.topology_events.append({
                "at": r.occurred_at.isoformat() if r.occurred_at else None,
                "kind": r.kind,
                "vlan": r.vlan,
                "summary": r.summary,
                "severity": r.severity,
            })

    def _collect_metrics(self, b: EvidenceBundle, session, device_id: int, opened_at) -> None:
        start, end = _window(opened_at, WINDOW_METRICS, WINDOW_METRICS)
        rows = (
            session.query(Metric)
            .filter(
                Metric.device_id == device_id,
                Metric.recorded_at >= start,
                Metric.recorded_at <= end,
            )
            .order_by(Metric.recorded_at.asc())
            .limit(MAX_METRICS)
            .all()
        )
        if not rows:
            # fall back to latest N if window empty
            rows = (
                session.query(Metric)
                .filter(Metric.device_id == device_id)
                .order_by(Metric.recorded_at.desc())
                .limit(15)
                .all()
            )
            rows = list(reversed(rows))
            if rows:
                b.notes.append("metrics_window_empty_used_latest")
        for r in rows:
            b.metrics.append({
                "at": r.recorded_at.isoformat() if r.recorded_at else None,
                "cpu": r.cpu,
                "mem_used": r.mem_used,
                "mem_total": r.mem_total,
                "temp_c": r.temp_c,
            })

    def _collect_stp(self, b: EvidenceBundle, session, device_id: int, opened_at) -> None:
        inst = session.query(StpInstance).filter(StpInstance.device_id == device_id).all()
        for i in inst:
            b.stp_instances.append({
                "vlan": i.vlan,
                "root_mac": i.root_mac,
                "root_priority": i.root_priority,
                "local_priority": i.local_priority,
                "is_root": i.is_root,
                "topology_changes": i.topology_changes,
                "root_port": i.root_port,
                "last_change": i.last_change.isoformat() if i.last_change else None,
            })

        start, end = _window(opened_at, WINDOW_STP_HISTORY, WINDOW_STP_HISTORY)
        rows = (
            session.query(StpHistory)
            .filter(
                StpHistory.device_id == device_id,
                StpHistory.recorded_at >= start,
                StpHistory.recorded_at <= end,
            )
            .order_by(StpHistory.recorded_at.asc())
            .limit(80)
            .all()
        )
        for r in rows:
            b.stp_history.append({
                "at": r.recorded_at.isoformat() if r.recorded_at else None,
                "vlan": r.vlan,
                "root_mac": r.root_mac,
                "root_priority": r.root_priority,
                "is_root": r.is_root,
                "topology_changes": r.topology_changes,
            })

    def _collect_config(self, b: EvidenceBundle, session, device_id: int, opened_at) -> None:
        """Collect config versions inside the alert window ONLY.

        No silent fallback to "latest 2": a diff of old versions would look
        like a change near the alert but be weeks stale. Absence is reported
        honestly via config_certainty="none" + a note pointing at the last
        known change (so the RCA can say "no config change near this alert").
        """
        start, end = _window(opened_at, WINDOW_CONFIG, WINDOW_CONFIG)
        near = (
            session.query(ConfigVersion)
            .filter(
                ConfigVersion.device_id == device_id,
                ConfigVersion.recorded_at >= start,
                ConfigVersion.recorded_at <= end,
            )
            .order_by(ConfigVersion.version.desc())
            .limit(5)
            .all()
        )
        if not near:
            last = (
                session.query(ConfigVersion)
                .filter(ConfigVersion.device_id == device_id)
                .order_by(ConfigVersion.version.desc())
                .first()
            )
            b.config_certainty = "none"
            if last:
                b.notes.append(
                    f"config_change_window_empty_last_change_v{last.version}"
                    f"_at_{last.recorded_at.isoformat() if last.recorded_at else 'unknown'}"
                )
            else:
                b.notes.append("config_change_window_empty_no_versions_at_all")
            return

        b.config_certainty = "windowed"
        for v in near:
            b.config_versions.append({
                "version": v.version,
                "changed_lines": v.changed_lines,
                "source": v.source,
                "recorded_at": v.recorded_at.isoformat() if v.recorded_at else None,
                "size": v.size,
            })

        if len(near) >= 2:
            latest, prev = near[0], near[1]
            b.config_diff = self._diff_texts(prev.running_text or "", latest.running_text or "")
            b.config_diff_stats = self._diff_stats(prev.running_text or "", latest.running_text or "")
        elif len(near) == 1:
            b.config_diff_stats = {"changed_lines": near[0].changed_lines or 0, "added": 0, "removed": 0}

    @staticmethod
    def _diff_texts(old: str, new: str, max_lines: int = 120) -> str:
        lines = list(
            difflib.unified_diff(
                old.splitlines(),
                new.splitlines(),
                fromfile="previous",
                tofile="current",
                lineterm="",
                n=2,
            )
        )
        if len(lines) > max_lines:
            lines = lines[:max_lines] + [f"... ({len(lines) - max_lines} more diff lines)"]
        return "\n".join(lines)

    @staticmethod
    def _diff_stats(old: str, new: str) -> dict[str, int]:
        added = removed = 0
        for line in difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm=""):
            if line.startswith("+") and not line.startswith("+++"):
                added += 1
            elif line.startswith("-") and not line.startswith("---"):
                removed += 1
        return {"added": added, "removed": removed, "changed_lines": added + removed}

    def _collect_job_runs(self, b: EvidenceBundle, session, opened_at) -> None:
        start, end = _window(opened_at, WINDOW_JOBS, 5)
        rows = (
            session.query(JobRun, Job)
            .join(Job, JobRun.job_id == Job.id)
            .filter(JobRun.started_at >= start, JobRun.started_at <= end)
            .order_by(JobRun.started_at.desc())
            .limit(8)
            .all()
        )
        for run, job in rows:
            b.job_runs.append({
                "job": job.name,
                "kind": job.kind,
                "status": run.status,
                "started_at": run.started_at.isoformat() if run.started_at else None,
                "finished_at": run.finished_at.isoformat() if run.finished_at else None,
            })

    def _collect_related_alerts(
        self, b: EvidenceBundle, session, alert: Alert, opened_at
    ) -> None:
        start, end = _window(opened_at, WINDOW_RELATED_ALERTS, WINDOW_RELATED_ALERTS)
        q = session.query(Alert).filter(
            Alert.id != alert.id,
            Alert.opened_at >= start,
            Alert.opened_at <= end,
        )
        if alert.device_id:
            # same device OR same fingerprint prefix (device-scoped kinds)
            from sqlalchemy import or_
            q = q.filter(
                or_(
                    Alert.device_id == alert.device_id,
                    Alert.fingerprint.like(f"%:{alert.device_id}:%"),
                    Alert.fingerprint.like(f"%:{alert.device_id}"),
                )
            )
        rows = q.order_by(Alert.opened_at.asc()).limit(MAX_RELATED_ALERTS).all()
        for a in rows:
            b.related_alerts.append({
                "id": a.id,
                "kind": a.kind,
                "severity": a.severity,
                "message": (a.message or "")[:200],
                "status": a.status,
                "device_id": a.device_id,
                "opened_at": a.opened_at.isoformat() if a.opened_at else None,
            })

    def _collect_mac_moves(self, b: EvidenceBundle, session, device_id: int, opened_at) -> None:
        start, end = _window(opened_at, WINDOW_MAC_MOVES, WINDOW_MAC_MOVES)
        rows = (
            session.query(MacMoveEvent)
            .filter(
                MacMoveEvent.occurred_at >= start,
                MacMoveEvent.occurred_at <= end,
            )
            .filter(
                (MacMoveEvent.from_device_id == device_id)
                | (MacMoveEvent.to_device_id == device_id)
            )
            .order_by(MacMoveEvent.occurred_at.asc())
            .limit(20)
            .all()
        )
        for r in rows:
            b.mac_moves.append({
                "at": r.occurred_at.isoformat() if r.occurred_at else None,
                "mac": r.mac,
                "vlan": r.vlan,
                "from_device_id": r.from_device_id,
                "to_device_id": r.to_device_id,
                "from_port": r.from_port,
                "to_port": r.to_port,
            })

    def _collect_counter_spikes(
        self, b: EvidenceBundle, session, device_id: int, opened_at
    ) -> None:
        """Compute counter DELTAS in the window (rows are cumulative snapshots).

        A spike = errors/CRC that increased between two samples inside the
        window, or utilization at/above the configured threshold. Interfaces
        with no stored rows contribute nothing (boring rows are filtered at
        poll time, so 'absent' means 'not notable', never 'unsupported').
        """
        start, end = _window(opened_at, WINDOW_COUNTERS, WINDOW_COUNTERS)
        rows = (
            session.query(InterfaceCounter)
            .filter(
                InterfaceCounter.device_id == device_id,
                InterfaceCounter.recorded_at >= start,
                InterfaceCounter.recorded_at <= end,
            )
            .order_by(InterfaceCounter.recorded_at.asc())
            .all()
        )
        if not rows:
            return
        thr = get_setting_float("counters.util_threshold", 10.0)
        by_port: dict[str, list[InterfaceCounter]] = {}
        for r in rows:
            by_port.setdefault(r.interface_name, []).append(r)

        for port, samples in by_port.items():
            first, last = samples[0], samples[-1]
            err_delta = max(0, (last.errors_total or 0) - (first.errors_total or 0))
            crc_delta = max(0, (last.crc_errors or 0) - (first.crc_errors or 0))
            max_in = max((s.in_util_pct or 0.0) for s in samples)
            max_out = max((s.out_util_pct or 0.0) for s in samples)
            if err_delta <= 0 and crc_delta <= 0 and max_in < thr and max_out < thr:
                continue
            b.counter_spikes.append({
                "interface": port,
                "errors_delta": err_delta,
                "crc_delta": crc_delta,
                "in_util_pct_max": max_in,
                "out_util_pct_max": max_out,
                "samples": len(samples),
                "first_at": first.recorded_at.isoformat() if first.recorded_at else None,
                "last_at": last.recorded_at.isoformat() if last.recorded_at else None,
            })
        if b.counter_spikes:
            b.counter_spikes.sort(
                key=lambda s: max(s["errors_delta"], s["crc_delta"]), reverse=True
            )
            b.notes.append(f"counter_spikes_detected: {len(b.counter_spikes)} interface(s)")

    def _collect_peer_evidence(
        self, b: EvidenceBundle, session, device_id: int, opened_at
    ) -> None:
        """Cross-device context: up to MAX_PEERS CDP neighbors of this device.

        For each resolved peer (matched by mgmt_ip, then name): peer syslogs
        and alerts in the same ±window, plus the peer-side interface state of
        the interconnect port — the classic 'is it me or you?' discriminator.
        """
        neighbors = (
            session.query(Neighbor)
            .filter(Neighbor.device_id == device_id)
            .limit(MAX_PEERS)
            .all()
        )
        if not neighbors:
            return
        start, end = _window(opened_at, WINDOW_PEER, WINDOW_PEER)

        for n in neighbors:
            peer = None
            if n.neighbor_ip:
                peer = session.query(Device).filter(
                    Device.mgmt_ip == n.neighbor_ip
                ).first()
            if not peer and n.neighbor_name:
                short = n.neighbor_name.split(".")[0]
                peer = session.query(Device).filter(
                    (Device.name == n.neighbor_name) | (Device.name == short)
                ).first()

            entry: dict[str, Any] = {
                "local_port": n.local_port,
                "neighbor_name": n.neighbor_name,
                "neighbor_ip": n.neighbor_ip,
                "neighbor_port": n.neighbor_port,
                "resolved_device_id": peer.id if peer else None,
                "syslog": [],
                "alerts": [],
                "interface_state": None,
            }
            if not peer:
                entry["note"] = "peer_device_not_in_inventory"
                b.peer_evidence.append(entry)
                continue

            plogs = (
                session.query(SyslogMessage)
                .filter(
                    SyslogMessage.device_id == peer.id,
                    SyslogMessage.received_at >= start,
                    SyslogMessage.received_at <= end,
                )
                .order_by(SyslogMessage.received_at.asc())
                .limit(MAX_PEER_SYSLOG)
                .all()
            )
            for r in plogs:
                entry["syslog"].append({
                    "at": r.received_at.isoformat() if r.received_at else None,
                    "severity": r.severity,
                    "mnemonic": r.mnemonic,
                    "message": (r.message or "")[:240],
                })

            palerts = (
                session.query(Alert)
                .filter(
                    Alert.device_id == peer.id,
                    Alert.opened_at >= start,
                    Alert.opened_at <= end,
                )
                .order_by(Alert.opened_at.asc())
                .limit(MAX_PEER_ALERTS)
                .all()
            )
            for a in palerts:
                entry["alerts"].append({
                    "id": a.id,
                    "kind": a.kind,
                    "severity": a.severity,
                    "status": a.status,
                    "message": (a.message or "")[:200],
                })

            if n.neighbor_port:
                pif = (
                    session.query(Interface)
                    .filter(
                        Interface.device_id == peer.id,
                        Interface.name == n.neighbor_port,
                    )
                    .first()
                )
                if pif:
                    entry["interface_state"] = {
                        "name": pif.name,
                        "admin_status": pif.admin_status,
                        "oper_status": pif.oper_status,
                        "last_flap": pif.last_flap.isoformat() if pif.last_flap else None,
                    }

            b.peer_evidence.append(entry)

    def _detect_reboot(
        self, b: EvidenceBundle, session, device_id: int, opened_at
    ) -> None:
        """Heuristic: uptime string shrink or device_down + recover in window."""
        if not b.device:
            return
        # device_down related alerts in window often imply reload if uptime low
        uptime = (b.device.get("uptime") or "").lower()
        if any(x in uptime for x in ("0 minutes", "1 minute", "2 minutes", "0:0", "uptime: 0")):
            b.reboot_suspected = True
            b.notes.append(f"uptime_suggests_recent_boot: {b.device.get('uptime')}")
        # syslog reload markers
        for s in b.syslog:
            msg = (s.get("message") or "").lower()
            mnem = (s.get("mnemonic") or "").lower()
            if any(k in msg for k in ("reload", "boot", "restart", "came online")) or "reload" in mnem:
                b.reboot_suspected = True
                b.notes.append(f"syslog_reload_marker: {s.get('mnemonic')}")
                break


_collector = EvidenceCollector()


def collect_evidence(alert: Alert, session) -> EvidenceBundle:
    """Module-level convenience wrapper."""
    return _collector.collect(alert, session)
