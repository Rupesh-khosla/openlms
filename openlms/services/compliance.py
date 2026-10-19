"""Compliance service: rule evaluation against latest archived configs."""
from __future__ import annotations

import re

from ..db import (
    ComplianceRule, ComplianceResult, ConfigVersion, Device, SessionLocal, utcnow,
    commit_with_retry,
)


def evaluate_rule(session, rule: ComplianceRule, device: Device,
                  config_text: str) -> ComplianceResult:
    """Check one rule against one device's config."""
    matched = False
    if rule.is_regex:
        try:
            matched = re.search(rule.pattern, config_text, re.M) is not None
        except re.error:
            matched = False
    else:
        matched = rule.pattern.lower() in config_text.lower()

    compliant = matched if rule.mode == "must_contain" else not matched
    detail = (
        "pattern present" if matched else "pattern absent"
    ) + (f" (regex)" if rule.is_regex else "")
    result = ComplianceResult(
        rule_id=rule.id, device_id=device.id,
        compliant=compliant, detail=detail, checked_at=utcnow(),
    )
    session.add(result)
    return result


def run_compliance() -> dict:
    """Evaluate every rule against every device's latest config."""
    with SessionLocal() as session:
        rules = session.query(ComplianceRule).all()
        devices = session.query(Device).filter(Device.state == "managed").all()
        checked = 0
        violations = 0
        for device in devices:
            latest = (
                session.query(ConfigVersion)
                .filter_by(device_id=device.id)
                .order_by(ConfigVersion.version.desc())
                .first()
            )
            if latest is None:
                continue
            for rule in rules:
                if rule.platform and rule.platform != device.platform:
                    continue
                result = evaluate_rule(session, rule, device, latest.running_text)
                checked += 1
                if not result.compliant:
                    violations += 1
        commit_with_retry(session)
        return {"checked": checked, "violations": violations,
                "devices": len(devices), "rules": len(rules)}


def latest_results(session) -> list[dict]:
    """Latest compliance result per (rule, device) for reporting."""
    rows = (
        session.query(ComplianceResult)
        .order_by(ComplianceResult.checked_at.desc())
        .limit(2000)
        .all()
    )
    seen: set[tuple[int, int]] = set()
    out: list[dict] = []
    for r in rows:
        key = (r.rule_id, r.device_id)
        if key in seen:
            continue
        seen.add(key)
        rule = session.get(ComplianceRule, r.rule_id)
        device = session.get(Device, r.device_id)
        out.append({
            "rule": rule.name if rule else f"rule {r.rule_id}",
            "rule_id": r.rule_id,
            "device": device.name if device else f"device {r.device_id}",
            "device_id": r.device_id,
            "compliant": r.compliant,
            "detail": r.detail,
            "checked_at": r.checked_at.isoformat(),
        })
    return out
