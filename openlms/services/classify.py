"""Data-driven device tier classification (replaces name-pattern guessing).

Derives Device.role from facts already in the database:
  1. platform/model        — ASA -> firewall, ISR/ASR -> router, C4500X/C6500 ->
                             core, C3750 -> distribution, access models -> edge
  2. CDP neighbor degree   — >= 10 neighbors means aggregation duties even if
                             the box is an access model (Central_copy2: a
                             C3750X with degree 21 is distribution gear)

role_source records provenance: 'auto' (this classifier) vs 'manual' (admin
override on the device detail page, which classify_all(force=True) never
touches). NULL role_source with a NULL role = not yet classified.
"""
from __future__ import annotations

import logging
import re
from typing import Any

from sqlalchemy import func

from ..db import Device, Neighbor, SessionLocal

log = logging.getLogger("openlms.classify")

ROLE_CORE = "core"
ROLE_DISTRIBUTION = "distribution"
ROLE_EDGE = "edge"
ROLE_ROUTER = "router"
ROLE_FIREWALL = "firewall"

ROLES = (ROLE_CORE, ROLE_DISTRIBUTION, ROLE_EDGE, ROLE_ROUTER, ROLE_FIREWALL)

_AGGREGATION_DEGREE = 10

_NON_ALNUM = re.compile(r"[^A-Z0-9]")
# Matched against the alnum model key (no \b: "ISR4451" / "ASA5506" have
# digits directly after the keyword, which would defeat word boundaries).
_FIREWALL_MODEL = re.compile(r"(ASA|FIREPOWER|FPR)")
_ROUTER_KEYWORD = re.compile(r"(ISR|ASR|ROUTER)")
_MODEL_PREFIX = ("WS", "CISCO")  # "WS-C2960X-48FPD-L" -> "C2960X48FPDL"

# Cisco product-number families (after WS-/CISCO- prefix + non-alnum strip).
_ROUTER_FAMILIES = (
    "C1111", "C1121", "C1131", "C1921", "C1941",
    "C2901", "C2911", "C2921", "C2951",
    "C4321", "C4331", "C4351", "C4431", "C4451",
    "C819", "C829", "C891",
)
# Chassis families cover the whole line, not just the base number:
# C4503/C4507R/C4510, C6503/C6509, C6803/C6840, C9404/C9407, C9606.
_CORE_FAMILIES = ("C45", "C65", "C68", "C94", "C96")
_EDGE_FAMILIES = ("C2960", "C9200", "C9300", "C3560", "C3850")


def _model_key(model: str | None) -> str:
    """Uppercase alnum-only model with vendor prefixes stripped."""
    key = _NON_ALNUM.sub("", (model or "").upper())
    stripped = True
    while stripped and key:
        stripped = False
        for prefix in _MODEL_PREFIX:
            if key.startswith(prefix) and len(key) > len(prefix) + 3:
                key = key[len(prefix):]
                stripped = True
    return key


def classify_device(device: Device, degree: int = 0) -> tuple[str, str]:
    """Return (role, reason) for one device from model family + CDP degree."""
    model = (device.model or "").upper()
    platform = (device.platform or "").lower()
    model_key = _model_key(device.model)

    if platform == "asa" or _FIREWALL_MODEL.search(model_key):
        return ROLE_FIREWALL, f"platform/model firewall ({device.platform or model})"
    if _ROUTER_KEYWORD.search(model_key) or model_key.startswith(_ROUTER_FAMILIES):
        return ROLE_ROUTER, f"router chassis ({model})"

    if model_key.startswith(_CORE_FAMILIES):
        return ROLE_CORE, f"core-class chassis ({model})"
    if model_key.startswith("C3750"):
        return ROLE_DISTRIBUTION, f"distribution-class stack ({model})"

    if degree >= _AGGREGATION_DEGREE:
        return ROLE_DISTRIBUTION, f"CDP degree {degree} >= {_AGGREGATION_DEGREE}"

    if model_key.startswith(_EDGE_FAMILIES):
        return ROLE_EDGE, f"access-class model ({model})"
    if degree:
        return ROLE_EDGE, f"CDP degree {degree} (< {_AGGREGATION_DEGREE})"
    return ROLE_EDGE, "no model or degree signal; default edge"


def _cdp_degrees(session) -> dict[int, int]:
    """device_id -> number of CDP neighbor rows (aggregation signal)."""
    rows = (
        session.query(Neighbor.device_id, func.count())
        .group_by(Neighbor.device_id)
        .all()
    )
    return {device_id: count for device_id, count in rows}


def classify_all(force: bool = False) -> dict[str, Any]:
    """Classify every device. Default fills NULL roles only; force=True
    re-derives auto-classified devices too but never touches role_source
    == 'manual' overrides."""
    with SessionLocal() as session:
        degrees = _cdp_degrees(session)
        devices = session.query(Device).all()

        classified: list[dict[str, str]] = []
        skipped_manual = 0
        skipped_set = 0

        for device in devices:
            is_manual = device.role_source == "manual"
            has_role = bool(device.role)
            if is_manual:
                skipped_manual += 1
                continue
            if has_role and not force:
                skipped_set += 1
                continue

            role, reason = classify_device(device, degrees.get(device.id, 0))
            changed = (device.role != role)
            if changed or not has_role:
                device.role = role
                device.role_source = "auto"
                classified.append({"name": device.name, "role": role, "reason": reason})

        session.commit()

        by_role: dict[str, int] = {r: 0 for r in ROLES}
        for device in devices:
            if device.role in by_role:
                by_role[device.role] += 1

        result = {
            "force": force,
            "classified": len(classified),
            "skipped_manual": skipped_manual,
            "skipped_set": skipped_set,
            "by_role": by_role,
            "devices": classified,
        }
        log.info(
            "classify_all(force=%s): %d classified, %d manual kept, %d pre-set; %s",
            force, len(classified), skipped_manual, skipped_set, by_role,
        )
        return result
