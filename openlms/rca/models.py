"""RCA data models."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class Event:
    """Single event in the RCA timeline."""
    timestamp: datetime
    source: str          # device name, "poller", "syslog", etc.
    event_type: str      # "device_down", "uplink_down", "root_bridge_elected", etc.
    description: str
    raw_data: dict | None = None


@dataclass
class Conclusion:
    """High-confidence operational RCA answer for on-call engineers.

    Answers: what broke, when, impact, why, what to do, how to do it.
    """
    problem: str = ""       # what went wrong
    when: str = ""          # when it happened / first observed
    impact: str = ""        # what is affected
    why: str = ""           # root-cause explanation
    solution: str = ""      # what to do now
    how: str = ""           # concrete steps to fix / verify
    confidence_basis: list[str] = field(default_factory=list)  # why we trust this

    def to_dict(self) -> dict[str, Any]:
        return {
            "problem": self.problem,
            "when": self.when,
            "impact": self.impact,
            "why": self.why,
            "solution": self.solution,
            "how": self.how,
            "confidence_basis": list(self.confidence_basis),
        }

    @classmethod
    def from_dict(cls, data: dict | None) -> "Conclusion | None":
        if not data:
            return None
        return cls(
            problem=str(data.get("problem") or ""),
            when=str(data.get("when") or ""),
            impact=str(data.get("impact") or ""),
            why=str(data.get("why") or ""),
            solution=str(data.get("solution") or ""),
            how=str(data.get("how") or ""),
            confidence_basis=list(data.get("confidence_basis") or []),
        )


@dataclass
class Finding:
    """Structured RCA finding attached to an alert."""
    alert_id: int
    alert_kind: str
    root_cause: str                    # "root_bridge_failure" | "uplink_failure" | "priority_change" | "indeterminate"
    summary: str                       # one-line human-readable summary
    details: dict                      # structured evidence
    confidence: float                  # 0.0 - 1.0
    timeline: list[Event] = field(default_factory=list)
    affected_devices: list[int] = field(default_factory=list)
    affected_vlans: list[int] = field(default_factory=list)
    recommendation: str | None = None
    rule_name: str | None = None       # which rule produced this finding
    conclusion: Conclusion | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "alert_kind": self.alert_kind,
            "root_cause": self.root_cause,
            "summary": self.summary,
            "details": self.details,
            "confidence": self.confidence,
            "timeline": [
                {
                    "timestamp": e.timestamp.isoformat(),
                    "source": e.source,
                    "event_type": e.event_type,
                    "description": e.description,
                    "raw_data": e.raw_data,
                }
                for e in self.timeline
            ],
            "affected_devices": self.affected_devices,
            "affected_vlans": self.affected_vlans,
            "recommendation": self.recommendation,
            "rule_name": self.rule_name,
            "conclusion": self.conclusion.to_dict() if self.conclusion else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Finding:
        return cls(
            alert_id=data["alert_id"],
            alert_kind=data["alert_kind"],
            root_cause=data["root_cause"],
            summary=data["summary"],
            details=data["details"],
            confidence=data["confidence"],
            timeline=[
                Event(
                    timestamp=datetime.fromisoformat(e["timestamp"]),
                    source=e["source"],
                    event_type=e["event_type"],
                    description=e["description"],
                    raw_data=e.get("raw_data"),
                )
                for e in data.get("timeline", [])
            ],
            affected_devices=data.get("affected_devices", []),
            affected_vlans=data.get("affected_vlans", []),
            recommendation=data.get("recommendation"),
            rule_name=data.get("rule_name"),
            conclusion=Conclusion.from_dict(data.get("conclusion")),
        )


# Root cause type constants
ROOT_CAUSE_DEVICE_DOWN = "device_down"
ROOT_CAUSE_UPLINK_DOWN = "uplink_down"
ROOT_CAUSE_PRIORITY_CHANGE = "priority_change"
ROOT_CAUSE_INDETERMINATE = "indeterminate"