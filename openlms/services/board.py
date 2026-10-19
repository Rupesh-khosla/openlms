"""NOC status board payload — classifies devices into tiers and builds the
real-data payload consumed by dashboard.html (the widget grid, availability
rings and device hexagons).

Tier resolution (two layers):
  1. Device.role — data-driven classification (services/classify.py: model
     family + CDP neighbor degree, admin-overridable). Values: core /
     distribution / edge / router / firewall.
  2. Name-pattern fallback — only for devices whose role is still NULL
     (classification not yet run on legacy rows):
       CORE in name  -> Core          (e.g. PHHCCORE-NIC, PHHCEDGE_NCC_CORE)
       DIST / PHHCDGE -> Distribution (PHHCDIST-*, PHHCDGE-* typo)
       EDG / EGE      -> Edge          (PHHCEDGE-*, PHCEDGE, PHHCEGE)
       anything else  -> Router bucket (legacy catch-all)
"""
from __future__ import annotations

import re
from typing import Any

from sqlalchemy import func

from ..db import Alert, Device

TIERS = ("Router", "Core", "Distribution", "Edge")

_NON_ALPHA = re.compile(r"[^A-Z0-9]")


def classify_tier(name: str | None) -> str:
    """Name-pattern tier mapping — fallback for NULL Device.role rows."""
    u = _NON_ALPHA.sub("", (name or "").upper())
    if "CORE" in u:
        return "Core"
    if "DIST" in u or u.startswith("PHHCDGE"):
        return "Distribution"
    if "EDG" in u or "EGE" in u:
        return "Edge"
    return "Router"


_ROLE_TO_TIER = {
    "core": "Core",
    "distribution": "Distribution",
    "edge": "Edge",
    "router": "Router",
    "firewall": "Router",   # mock board filed firewalls under Router tier
    "switch": None,         # legacy generic value -> name fallback
}


def tier_for(device: Device) -> str:
    """Role-first tier: Device.role (classified) beats name patterns."""
    mapped = _ROLE_TO_TIER.get((device.role or "").lower())
    if mapped:
        return mapped
    return classify_tier(device.name)


def icon_type(device: Device) -> str:
    """Board hexagon icon: r=router, f=firewall, s=switch (mock icon set)."""
    platform = (device.platform or "").lower()
    role = (device.role or "").lower()
    if platform == "asa" or role == "firewall":
        return "f"
    if role == "router" or "ROUTER" in (device.name or "").upper():
        return "r"
    return "s"


def tag_label(tier: str, itype: str) -> str:
    """List-drawer TAG chip: firewall / router / <tier>-switch."""
    if itype == "f":
        return "firewall"
    if itype == "r":
        return "router"
    return {"Core": "core-switch", "Distribution": "dist-switch",
            "Edge": "edge-switch", "Router": "switch"}.get(tier, "switch")


def build_board_payload(session) -> dict[str, Any]:
    """Real-data payload for the NOC board (JSON-embedded in dashboard.html)."""
    devices = session.query(Device).order_by(Device.name).all()

    alert_counts = dict(
        session.query(Alert.device_id, func.count())
        .filter(Alert.status.in_(("active", "acknowledged")),
                Alert.device_id.isnot(None))
        .group_by(Alert.device_id)
        .all()
    )
    active_alerts = (
        session.query(func.count()).select_from(Alert)
        .filter(Alert.status == "active").scalar() or 0
    )

    tiers: dict[str, dict[str, int]] = {
        t: {"up": 0, "down": 0, "unknown": 0, "total": 0} for t in TIERS
    }
    rows: list[dict[str, Any]] = []
    for d in devices:
        tier = tier_for(d)
        status = d.status if d.status in ("up", "down") else "unknown"
        t = tiers[tier]
        t[status] += 1
        t["total"] += 1
        itype = icon_type(d)
        rows.append({
            "id": d.id,
            "name": d.name,
            "ip": d.mgmt_ip or "",
            "status": status,
            "tier": tier,
            "type": itype,
            "vendor": d.model or d.platform or "",
            "platform": d.platform or "",
            "os": d.os_version or d.os_image or "",
            "serial": d.serial or "",
            "tag": tag_label(tier, itype),
            "uptime": d.uptime or "",
            "state": d.state or "",
            "failures": d.consecutive_failures or 0,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
            "last_polled": d.last_polled.isoformat() if d.last_polled else None,
            "alerts": alert_counts.get(d.id, 0),
        })

    totals = {
        "up": sum(t["up"] for t in tiers.values()),
        "down": sum(t["down"] for t in tiers.values()),
        "unknown": sum(t["unknown"] for t in tiers.values()),
        "total": len(rows),
    }
    return {
        "devices": rows,
        "tiers": tiers,
        "totals": totals,
        "active_alerts": active_alerts,
    }
