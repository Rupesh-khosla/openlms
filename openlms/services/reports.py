"""Reports service: LMS-style operational reports with CSV/JSON export."""
from __future__ import annotations

import csv
import io
import json
from typing import Any

from ..db import (
    ConfigVersion, Device, Alert, TopologyEvent, StpInstance, SessionLocal,
)
from .compliance import latest_results

REPORT_TYPES = ["inventory", "os_versions", "config_changes", "alerts",
                "topology_events", "stp_roots", "compliance",
                "subnet_utilization", "duplicate_ips"]


def _to_csv(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def generate(report_type: str) -> dict[str, Any]:
    """Generate a report; returns {columns, rows} plus csv/json strings."""
    with SessionLocal() as session:
        if report_type == "inventory":
            rows = [
                {
                    "name": d.name, "mgmt_ip": d.mgmt_ip, "platform": d.platform,
                    "model": d.model, "serial": d.serial, "os_version": d.os_version,
                    "role": d.role, "site": d.site, "status": d.status,
                    "last_backup": d.last_backup.isoformat() if d.last_backup else "",
                }
                for d in session.query(Device).order_by(Device.name).all()
            ]
        elif report_type == "os_versions":
            counts: dict[str, int] = {}
            for d in session.query(Device).all():
                key = f"{d.platform} / {d.os_version or 'unknown'}"
                counts[key] = counts.get(key, 0) + 1
            rows = [{"platform_os": k, "devices": v} for k, v in sorted(counts.items())]
        elif report_type == "config_changes":
            rows = [
                {
                    "device": d.name, "version": c.version, "source": c.source,
                    "changed_lines": c.changed_lines, "size": c.size,
                    "recorded_at": c.recorded_at.isoformat(),
                }
                for c in (
                    session.query(ConfigVersion)
                    .order_by(ConfigVersion.recorded_at.desc())
                    .limit(500).all()
                )
                if (d := session.get(Device, c.device_id))
            ]
        elif report_type == "alerts":
            rows = [
                {
                    "device": d.name if (d := session.get(Device, a.device_id)) else "",
                    "kind": a.kind, "severity": a.severity, "status": a.status,
                    "message": a.message, "opened_at": a.opened_at.isoformat(),
                }
                for a in session.query(Alert)
                .order_by(Alert.opened_at.desc()).limit(500).all()
            ]
        elif report_type == "topology_events":
            rows = [
                {
                    "device": d.name if (d := session.get(Device, e.device_id)) else "",
                    "kind": e.kind, "vlan": e.vlan or "",
                    "summary": e.summary, "severity": e.severity,
                    "occurred_at": e.occurred_at.isoformat(),
                }
                for e in session.query(TopologyEvent)
                .order_by(TopologyEvent.occurred_at.desc()).limit(500).all()
            ]
        elif report_type == "stp_roots":
            rows = [
                {
                    "device": d.name, "vlan": s.vlan,
                    "root_mac": s.root_mac, "root_priority": s.root_priority,
                    "root_cost": s.root_cost if s.root_cost is not None else "",
                    "local_priority": s.local_priority, "is_root": s.is_root,
                    "root_port": s.root_port or "",
                    "topology_changes": s.topology_changes,
                }
                for s in session.query(StpInstance).join(Device).order_by(
                    Device.name, StpInstance.vlan).all()
                if (d := session.get(Device, s.device_id))
            ]
        elif report_type == "compliance":
            rows = latest_results(session)
        elif report_type == "subnet_utilization":
            from . import ipam
            rows = [
                {
                    "subnet": s["cidr"], "mask": s["mask"],
                    "source": s["source"],
                    "known_ips": s["known_ips"],
                    "free_ips": s.get("free_ips", 0),
                    "reserved": s.get("reserved_count", 0),
                    "capacity": s["capacity"],
                    "utilization_pct": s["utilization"],
                    "status": s.get("status", ""),
                    "vlan": s.get("vlan") if s.get("vlan") is not None else "",
                    "macs": s["macs"],
                    "gateway": s.get("gateway") or "",
                    "gateway_source": s.get("gateway_source") or "",
                    "arp_last_seen": s.get("arp_last_seen") or "",
                    "arp_age_minutes": (s.get("arp_age_minutes")
                                        if s.get("arp_age_minutes") is not None else ""),
                    "devices": "; ".join(s["devices"]),
                    "route_protocol": s.get("route_protocol") or "",
                    "route_next_hop": s.get("route_next_hop") or "",
                }
                for s in ipam.derive_subnets(session)
            ]
        elif report_type == "duplicate_ips":
            from . import ipam
            rows = [
                {
                    "ip": d["ip"], "mac_count": d["mac_count"],
                    "macs": "; ".join(d["macs"]),
                    "claims": "; ".join(
                        f"{c['mac']}@{c['device']}({c['interface'] or '?'})"
                        for c in d["claims"]),
                    "kind": d.get("kind", ""),
                    "severity": d["severity"],
                }
                for d in ipam.find_duplicates(session)
            ]
        else:
            raise ValueError(f"unknown report type {report_type}")

        return {
            "type": report_type,
            "rows": rows,
            "count": len(rows),
            "csv": _to_csv(rows),
            "json": json.dumps(rows, default=str, indent=2),
        }
