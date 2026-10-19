"""RCA rule engine — evidence-driven correlation with optional LLM judgment."""
from __future__ import annotations

import logging
import re
import threading
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Any

from ..db import Alert, Device, Interface, SessionLocal, StpInstance
from .evidence import EvidenceBundle, collect_evidence
from .models import Conclusion, Event, Finding, ROOT_CAUSE_DEVICE_DOWN, ROOT_CAUSE_INDETERMINATE, ROOT_CAUSE_PRIORITY_CHANGE, ROOT_CAUSE_UPLINK_DOWN
from .llm import get_llm_client

log = logging.getLogger("openlms.rca")

# Defaults (overridable via settings rca.*)
LLM_CONFIDENCE_THRESHOLD = 0.9  # below this, ask LLM to review/judge
LLM_ENABLED = True


class AlertBusy(RuntimeError):
    """Another path (worker / realtime / refresh) is already running RCA
    for this alert. Raised by RuleEngine.execute; callers must leave the
    alert's finding_status untouched — the in-flight run owns it."""


_inflight: set[int] = set()
_inflight_lock = threading.Lock()


def _settings():
    """Lazy settings access — avoids import cycles / DB hits at module load."""
    try:
        from ..services import settings as s
        return s
    except Exception:
        return None


def llm_enabled() -> bool:
    s = _settings()
    if s is None:
        return LLM_ENABLED
    try:
        return bool(s.get_setting_bool("rca.enabled", LLM_ENABLED))
    except Exception:
        return LLM_ENABLED


def llm_confidence_threshold() -> float:
    s = _settings()
    if s is None:
        return LLM_CONFIDENCE_THRESHOLD
    try:
        return float(s.get_setting_float("rca.confidence_threshold", LLM_CONFIDENCE_THRESHOLD))
    except Exception:
        return LLM_CONFIDENCE_THRESHOLD


class RuleBase(ABC):
    """Base class for RCA rules."""

    @property
    @abstractmethod
    def alert_kind(self) -> str:
        """Alert kind this rule handles (e.g., 'stp_root_change')."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique rule name."""

    def execute(
        self,
        alert: Alert,
        session,
        evidence: EvidenceBundle | None = None,
    ) -> Finding | None:
        """Execute rule against alert. Override `_analyze` for custom logic.

        Default implementation passes evidence through when the subclass
        implements `_analyze(alert, session, evidence)`.
        """
        return self._analyze(alert, session, evidence)

    def _analyze(
        self,
        alert: Alert,
        session,
        evidence: EvidenceBundle | None = None,
    ) -> Finding | None:
        """Subclasses override this; default returns None."""
        return None


class RuleEngine:
    """Registry and executor for RCA rules.

    Pipeline:
      1. Collect multi-source evidence around alert.opened_at
      2. Run registered rules (first non-None wins) with evidence
      3. Fall through to fallback if all return None
      4. Optionally ask LLM to judge/refine the finding
    """

    def __init__(self):
        self._rules: dict[str, list[RuleBase]] = {}
        self._fallback: RuleBase | None = None

    def register(self, rule: RuleBase) -> None:
        """Register a rule for its alert_kind."""
        self._rules.setdefault(rule.alert_kind, []).append(rule)
        log.info("Registered RCA rule: %s for %s", rule.name, rule.alert_kind)

    def set_fallback(self, rule: RuleBase) -> None:
        """Set fallback rule for unmatched alert kinds."""
        self._fallback = rule

    def execute(self, alert: Alert, session) -> Finding | None:
        """Full RCA pipeline for one alert.

        Modern path (engine v2): rules produce a signal Finding → topology +
        temporal-spatial correlator + multi-hypothesis ranker refine it into
        a ranked, blast-radius-aware conclusion. Falls back to rule finding
        alone if the engine fails.

        Claims the alert in-memory first: worker, realtime subscriber, the
        on-demand GET and the force-refresh endpoint can all reach this for
        the same alert, and a full run (with LLM) takes tens of seconds —
        without the claim every path re-runs RCA concurrently for the same
        alert. If claimed elsewhere, raises AlertBusy.
        """
        with _inflight_lock:
            if alert.id in _inflight:
                raise AlertBusy(f"RCA already running for alert {alert.id}")
            _inflight.add(alert.id)
        try:
            return self._execute_pipeline(alert, session)
        finally:
            with _inflight_lock:
                _inflight.discard(alert.id)

    def _execute_pipeline(self, alert: Alert, session) -> Finding | None:
        # 1. Evidence
        evidence: EvidenceBundle | None = None
        try:
            evidence = collect_evidence(alert, session)
        except Exception as e:
            log.warning("Evidence collection failed for alert %s: %s", alert.id, e)

        # 2. Rules (signal generators)
        finding = self._run_rules(alert, session, evidence)

        # 3. Modern RCA engine: topology + temporal + hypotheses + conclusion
        try:
            from .engine import rca_engine
            engine_finding = rca_engine.analyze(
                alert, session,
                rule_finding=finding,
                evidence=evidence,
            )
            if engine_finding is not None:
                finding = engine_finding
        except Exception as e:
            log.warning("RCA engine failed for alert %s (using rule finding): %s", alert.id, e)

        # 4. LLM judgment (optional refine when confidence still low)
        if finding and llm_enabled():
            try:
                self._llm_judge(finding, alert, session, evidence)
            except Exception as e:
                log.warning("LLM judgment failed for alert %s: %s", alert.id, e)

        # 5. Attach evidence snapshot + score confidence from multi-source corroboration
        if finding is not None:
            if evidence is not None:
                finding.details.setdefault("evidence_quality", round(evidence.quality_score(), 2))
                if evidence.related_alerts:
                    finding.details["related_alerts"] = evidence.related_alerts[:8]
                if evidence.reboot_suspected:
                    finding.details["reboot_suspected"] = True
                if evidence.notes:
                    finding.details["evidence_notes"] = evidence.notes[:8]
                if evidence.config_diff_stats:
                    finding.details["config_diff_stats"] = evidence.config_diff_stats
            # Engine already scored confidence; re-score only if engine didn't run
            if "engine" not in (finding.details or {}):
                finding.confidence = self._score_confidence(finding, alert, evidence)

            # 6. Build structured conclusion if engine didn't
            if finding.conclusion is None:
                try:
                    finding.conclusion = self._build_conclusion(finding, alert, evidence)
                except Exception as e:
                    log.warning("Conclusion build failed for alert %s: %s", alert.id, e)

        return finding

    @staticmethod
    def _score_confidence(
        finding: Finding,
        alert: Alert,
        evidence: EvidenceBundle | None,
    ) -> float:
        """Blend rule/LLM confidence with multi-source evidence corroboration.

        Independent sources raise confidence; thin evidence caps it low so
        the UI never shows high certainty without basis.
        """
        base = max(0.0, min(1.0, float(finding.confidence or 0.0)))
        if evidence is None:
            return round(base, 3)

        sources: list[str] = []
        eq = evidence.quality_score()
        if evidence.syslog:
            sources.append("syslog")
        if evidence.related_alerts:
            # correlated same-device alerts are strong corroboration
            kinds = {r.get("kind") for r in evidence.related_alerts}
            if len(kinds) > 1 or (kinds and alert.kind in kinds):
                sources.append("related_alerts")
            elif evidence.related_alerts:
                sources.append("related_alerts")
        if evidence.topology_events:
            sources.append("topology")
        if evidence.metrics:
            sources.append("metrics")
        if evidence.stp_history or evidence.stp_instances:
            sources.append("stp")
        if evidence.config_diff:
            sources.append("config_diff")
        if evidence.reboot_suspected:
            sources.append("reboot_signal")
        if evidence.interface_flaps:
            sources.append("interface_flaps")
        if evidence.job_runs:
            sources.append("job_runs")
        if evidence.mac_moves:
            sources.append("mac_moves")

        finding.details["confidence_sources"] = sources

        # Multi-source bonus (diminishing): +0.06 per extra independent source, max +0.18
        n = len(sources)
        bonus = min(0.18, max(0.0, (n - 1) * 0.06)) if n else 0.0
        # Evidence-quality modulation: thin evidence pulls confidence down
        if eq < 0.2:
            quality_scale = 0.75
        elif eq < 0.4:
            quality_scale = 0.9
        else:
            quality_scale = 1.0

        # Indeterminate findings never claim high confidence from blending alone
        if finding.root_cause in (ROOT_CAUSE_INDETERMINATE, "indeterminate"):
            blended = min(base + bonus * 0.5, 0.45)
        else:
            blended = min(base + bonus, 0.97)

        blended = blended * quality_scale
        # Never drop a confident rule finding below itself when evidence is solid
        if eq >= 0.4 and not sources:
            blended = max(blended, base * 0.9)
        return round(max(0.0, min(1.0, blended)), 3)

    def _build_conclusion(
        self,
        finding: Finding,
        alert: Alert,
        evidence: EvidenceBundle | None,
    ) -> Conclusion:
        """Produce a structured problem → solution → how answer with confidence basis."""
        # Prefer LLM-provided conclusion fields already merged into finding.details
        d = finding.details or {}
        problem = str(d.get("conclusion_problem") or "").strip()
        when = str(d.get("conclusion_when") or "").strip()
        impact = str(d.get("conclusion_impact") or "").strip()
        why = str(d.get("conclusion_why") or "").strip()
        solution = str(d.get("conclusion_solution") or "").strip()
        how = str(d.get("conclusion_how") or "").strip()
        basis: list[str] = list(d.get("confidence_sources") or [])

        opened = alert.opened_at.isoformat() if alert.opened_at else "unknown time"
        if not when:
            when = opened

        if not problem:
            problem = f"{alert.kind} on {self._device_label(alert, evidence)}: {alert.message or finding.summary}"

        if not impact:
            impact = self._default_impact(finding, alert, evidence)

        if not why:
            why = self._default_why(finding, alert)

        if not solution:
            solution = finding.recommendation or "Review correlated evidence and restore normal operation."

        if not how:
            how = self._default_how(finding, alert, evidence)

        # Confidence basis narrative for the UI
        if not basis:
            if evidence and evidence.quality_score() >= 0.4:
                basis = [f"evidence_quality={round(evidence.quality_score(), 2)}"]
            else:
                basis = ["single-source / thin evidence"]
        if finding.rule_name and finding.rule_name != "fallback_v1":
            basis.insert(0, f"rule:{finding.rule_name}")
        if d.get("llm_enhanced"):
            prov = d.get("llm_provider") or "llm"
            basis.append(f"narrative:{prov}")
        conf_pct = int(round(finding.confidence * 100))
        basis.append(f"confidence={conf_pct}%")

        return Conclusion(
            problem=problem[:500],
            when=when[:200],
            impact=impact[:500],
            why=why[:700],
            solution=solution[:700],
            how=how[:900],
            confidence_basis=basis[:10],
        )

    @staticmethod
    def _device_label(alert: Alert, evidence: EvidenceBundle | None) -> str:
        if evidence and evidence.device and evidence.device.get("name"):
            return str(evidence.device["name"])
        if evidence and evidence.device and evidence.device.get("hostname"):
            return str(evidence.device["hostname"])
        if alert.device_id:
            return f"device #{alert.device_id}"
        return "network"

    @staticmethod
    def _default_impact(
        finding: Finding,
        alert: Alert,
        evidence: EvidenceBundle | None,
    ) -> str:
        bits: list[str] = []
        if finding.affected_vlans:
            bits.append("VLANs " + ", ".join(str(v) for v in finding.affected_vlans[:8]))
        if finding.affected_devices:
            if len(finding.affected_devices) == 1:
                bits.append(f"device #{finding.affected_devices[0]}")
            else:
                bits.append(f"{len(finding.affected_devices)} devices")
        if evidence and evidence.related_alerts:
            bits.append(f"{len(evidence.related_alerts)} correlated alert(s)")
        if evidence and evidence.interface_flaps:
            bits.append("interface instability")
        if not bits:
            bits.append(alert.kind.replace("_", " "))
        return "Potential impact: " + ", ".join(bits) + "."

    @staticmethod
    def _default_why(finding: Finding, alert: Alert) -> str:
        cause = finding.root_cause.replace("_", " ")
        return (
            f"Root cause classified as '{cause}' "
            f"(rule: {finding.rule_name or 'n/a'}, confidence {int(round(finding.confidence * 100))}%). "
            f"Alert message: {alert.message or finding.summary}"
        )

    @staticmethod
    def _default_how(
        finding: Finding,
        alert: Alert,
        evidence: EvidenceBundle | None,
    ) -> str:
        steps: list[str] = []
        # Solution already carries the primary recommendation — don't duplicate it as step 1
        if evidence and evidence.reboot_suspected:
            steps.append("Confirm whether the device rebooted and check boot logs / uptime.")
        if evidence and evidence.config_diff_stats:
            st = evidence.config_diff_stats
            if (st.get("added") or 0) or (st.get("removed") or 0) or (st.get("changed_lines") or 0):
                steps.append(
                    f"Review config diff (+{st.get('added', 0)}/-{st.get('removed', 0)}) "
                    "and roll back unintended changes if needed."
                )
        if evidence and evidence.related_alerts:
            steps.append(
                f"Work the {len(evidence.related_alerts)} related alert(s) first — "
                "they often share the same root cause."
            )
        if evidence and evidence.interface_flaps:
            steps.append("Check physical/peer side of flapping interfaces; reseat or replace optics if errors persist.")
        if evidence and evidence.syslog:
            top = evidence.syslog[-1]
            mnem = top.get("mnemonic") or "msg"
            steps.append(f"Inspect device syslog around alert time (last: [{mnem}]).")
        steps.append("Verify recovery: confirm alert clears and metrics return to baseline.")
        return "\n".join(f"{i+1}. {s}" for i, s in enumerate(steps[:6]))

    def _run_rules(
        self,
        alert: Alert,
        session,
        evidence: EvidenceBundle | None,
    ) -> Finding | None:
        rules = self._rules.get(alert.kind, [])
        if not rules and self._fallback:
            rules = [self._fallback]

        for rule in rules:
            try:
                finding = self._call_rule(rule, alert, session, evidence)
                if finding:
                    log.info(
                        "RCA rule %s produced finding for alert %s (confidence=%.2f)",
                        rule.name, alert.id, finding.confidence,
                    )
                    return finding
            except Exception as e:
                log.exception("RCA rule %s failed for alert %s: %s", rule.name, alert.id, e)

        # All registered rules returned None — try fallback before giving up
        if rules and self._fallback and self._fallback not in rules:
            try:
                finding = self._call_rule(self._fallback, alert, session, evidence)
                if finding:
                    log.info(
                        "RCA fallback produced finding for alert %s (kind=%s)",
                        alert.id, alert.kind,
                    )
                    return finding
            except Exception as e:
                log.exception("RCA fallback failed for alert %s: %s", alert.id, e)

        if not rules:
            log.debug("No RCA rules registered for alert kind: %s", alert.kind)
        return None

    @staticmethod
    def _call_rule(
        rule: RuleBase,
        alert: Alert,
        session,
        evidence: EvidenceBundle | None,
    ) -> Finding | None:
        """Call rule.execute with evidence, tolerating old 2-arg signatures."""
        try:
            return rule.execute(alert, session, evidence)
        except TypeError:
            # Legacy rule that only accepts (alert, session)
            return rule.execute(alert, session)  # type: ignore[arg-type]

    def _llm_judge(
        self,
        finding: Finding,
        alert: Alert,
        session,
        evidence: EvidenceBundle | None,
    ) -> None:
        """Ask LLM to review/refine the deterministic finding when confidence is low
        or root cause is indeterminate. LLM can adjust root_cause, confidence,
        summary, and recommendation — grounded in the evidence bundle.
        """
        threshold = llm_confidence_threshold()
        needs_help = (
            finding.confidence < threshold
            or finding.root_cause == ROOT_CAUSE_INDETERMINATE
            or finding.root_cause == "indeterminate"
        )
        if not needs_help:
            return

        client = get_llm_client()
        if not client.is_available or not client.has_usable:
            # Deterministic narrative fallback (also when every provider is
            # in cooldown — a disabled chain must not be re-tried per alert)
            self._deterministic_narrative(finding, alert, evidence)
            return

        alert_ctx = {
            "id": alert.id,
            "kind": alert.kind,
            "severity": alert.severity,
            "message": alert.message,
            "detail": (alert.detail or "")[:500],
            "device_id": alert.device_id,
            "opened_at": alert.opened_at.isoformat() if alert.opened_at else None,
        }
        ev_ctx = evidence.to_context_dict() if evidence else {}
        candidate = {
            "root_cause": finding.root_cause,
            "confidence": finding.confidence,
            "summary": finding.summary,
            "recommendation": finding.recommendation,
            "rule_name": finding.rule_name,
        }

        reason = client.reason(alert_ctx, ev_ctx, candidate)
        if not reason:
            self._deterministic_narrative(finding, alert, evidence)
            return

        # Merge LLM judgment — only accept non-empty fields
        if reason.get("root_cause"):
            finding.details["deterministic_root_cause"] = finding.root_cause
            finding.root_cause = reason["root_cause"]
        if reason.get("summary"):
            finding.details["deterministic_summary"] = finding.summary
            finding.summary = reason["summary"]
        if reason.get("recommendation"):
            finding.recommendation = reason["recommendation"]
        if reason.get("rationale"):
            finding.details["llm_rationale"] = reason["rationale"]
        # Structured conclusion fields from LLM
        for key in ("problem", "when", "impact", "why", "solution", "how"):
            val = reason.get(key)
            if val:
                finding.details[f"conclusion_{key}"] = val
        if reason.get("confidence_basis"):
            finding.details["confidence_sources"] = list(reason["confidence_basis"])
        # Confidence: take max of deterministic and LLM (LLM alone shouldn't tank a good rule)
        try:
            llm_conf = float(reason.get("confidence", finding.confidence))
            llm_conf = max(0.0, min(1.0, llm_conf))
            finding.confidence = max(finding.confidence, llm_conf * 0.9)
        except (TypeError, ValueError):
            pass
        finding.details["llm_enhanced"] = True
        finding.details["llm_reviewed"] = True
        finding.details["llm_provider"] = client.last_provider or "llm"
        log.info(
            "LLM judged alert %s: %s (conf=%.2f)",
            alert.id, finding.root_cause, finding.confidence,
        )

    @staticmethod
    def _deterministic_narrative(
        finding: Finding,
        alert: Alert,
        evidence: EvidenceBundle | None,
    ) -> None:
        """Build a better summary from evidence when no LLM is available."""
        if finding.details.get("llm_summary"):
            return
        parts = [finding.summary]
        if evidence:
            if evidence.related_alerts:
                kinds = sorted({r["kind"] for r in evidence.related_alerts})
                parts.append(
                    f"{len(evidence.related_alerts)} related alert(s) in ±10min window: {', '.join(kinds)}."
                )
            if evidence.syslog:
                top = evidence.syslog[-1]
                parts.append(
                    f"Recent syslog: [{top.get('mnemonic') or 'msg'}] {(top.get('message') or '')[:120]}"
                )
            if evidence.reboot_suspected:
                parts.append("Device reboot appears likely around alert time.")
            if evidence.config_diff_stats:
                st = evidence.config_diff_stats
                parts.append(
                    f"Config diff: +{st.get('added', 0)}/-{st.get('removed', 0)} lines."
                )
        finding.details["llm_summary"] = " ".join(parts)
        finding.details["llm_enhanced"] = True
        finding.details["llm_provider"] = "deterministic"
        # Seed structured conclusion fields from evidence when LLM is offline
        if not finding.details.get("conclusion_problem"):
            finding.details["conclusion_problem"] = (
                f"{alert.kind}: {alert.message or finding.summary}"
            )
        if not finding.details.get("conclusion_why"):
            finding.details["conclusion_why"] = finding.summary
        if evidence and not finding.details.get("conclusion_impact"):
            bits = []
            if evidence.related_alerts:
                bits.append(f"{len(evidence.related_alerts)} related alert(s)")
            if evidence.reboot_suspected:
                bits.append("possible reboot")
            if bits:
                finding.details["conclusion_impact"] = ", ".join(bits)
        if not finding.details.get("conclusion_solution") and finding.recommendation:
            finding.details["conclusion_solution"] = finding.recommendation


# Global rule engine instance
rule_engine = RuleEngine()


def register_rule(rule: RuleBase) -> None:
    """Convenience function to register a rule."""
    rule_engine.register(rule)


# --- STP Root Change Rule ---

# Regex patterns for STP root change alert message variants
# Full MAC-to-MAC (old format): "STP root change on VLAN 10: 0023.04ee.8801 -> 0023.04ee.8802"
STP_ROOT_CHANGE_PATTERN = re.compile(
    r"STP root change on VLAN (\d+):\s*([0-9a-f.]+)\s*->\s*([0-9a-f.]+)",
    re.IGNORECASE
)
# Elected/lost (reconcile): "STP root elected on VLAN 5" / "STP root lost on VLAN 5"
STP_ROOT_ELECTED_LOST = re.compile(
    r"STP root (elected|lost) on VLAN (\d+)",
    re.IGNORECASE
)
# Device-prefixed collect_stp: "sw1: STP root change on VLAN 25"
STP_ROOT_DEVICE_PREFIX = re.compile(
    r"[^\s:]+:\s*STP root change on VLAN (\d+)",
    re.IGNORECASE
)
# Detail: "Root bridge elected/lost/changed on VLAN X: MAC (priority N)"
STP_ROOT_BRIDGE_DETAIL = re.compile(
    r"Root bridge (?:elected|lost|changed) on VLAN (\d+)(?::\s*([0-9a-f.]+))?",
    re.IGNORECASE
)
# Syslog: "spanning-tree root change detected" (+ optional VLAN)
STP_ROOT_SYSLOG = re.compile(
    r"spanning[- ]tree root change(?:\s+on VLAN (\d+))?",
    re.IGNORECASE
)
# Fingerprint fallback: stproot:{device}:{vlan}
STP_ROOT_FINGERPRINT = re.compile(r"^stproot:\d+:(\d+)$")


class StpRootChangeRule(RuleBase):
    """RCA rule for stp_root_change alerts.

    Handles three real-world message formats:
      1. MAC-to-MAC:  "STP root change on VLAN 10: aa -> bb"  (full evidence path)
      2. elected/lost: "STP root elected/lost on VLAN X"      (degraded path via STP data)
      3. syslog:       "...spanning-tree root change..."       (degraded path)
    When old/new MACs are unavailable, degrades to lower-confidence Finding
    based on current STP instances rather than returning None.
    """

    @property
    def alert_kind(self) -> str:
        return "stp_root_change"

    @property
    def name(self) -> str:
        return "stp_root_change_v1"

    def execute(self, alert: Alert, session) -> Finding | None:
        # 1. Parse old/new MACs and VLANs from alert message
        parsed = self._parse_alert(alert)
        if not parsed:
            return None

        old_root_mac = parsed.get("old_root_mac")
        new_root_mac = parsed.get("new_root_mac")
        vlans = parsed["vlans"]
        if not vlans:
            return None

        # --- Full evidence path: both MACs present ---
        if old_root_mac and new_root_mac:
            return self._execute_full(alert, session, old_root_mac, new_root_mac, vlans)

        # --- Degraded path: derive from current STP instances ---
        return self._execute_degraded(alert, session, vlans, parsed)

    def _execute_full(self, alert, session, old_root_mac, new_root_mac, vlans) -> Finding | None:
        """Original full-evidence path when both old and new root MACs are known."""
        # 2. Map MACs to device IDs via STP instances
        old_root_device = self._find_device_by_root_mac(session, old_root_mac, vlans[0])
        new_root_device = self._find_device_by_root_mac(session, new_root_mac, vlans[0])

        if not old_root_device or not new_root_device:
            log.debug(
                "Could not map MACs to devices: old=%s new=%s — falling back to degraded",
                old_root_mac, new_root_mac,
            )
            return self._execute_degraded(
                alert, session, vlans,
                {"old_root_mac": old_root_mac, "new_root_mac": new_root_mac, "vlans": vlans},
            )

        alerting_device_id = alert.device_id

        # 3. Check old root status around alert time
        old_root_status = self._get_device_status_at(session, old_root_device.id, alert.opened_at)
        new_root_status = self._get_device_status_at(session, new_root_device.id, alert.opened_at)

        # 4. Check uplink between old root and alerting device
        uplink_info = self._get_uplink_info(session, old_root_device.id, alerting_device_id)

        # 5. Determine root cause
        root_cause, confidence, evidence = self._determine_cause(
            old_root_device, new_root_device,
            old_root_status, new_root_status,
            uplink_info, vlans,
        )

        # 6. Build timeline
        timeline = self._build_timeline(
            session, old_root_device, new_root_device,
            alerting_device_id, vlans, alert.opened_at, alert,
        )

        # 7. Build summary
        summary = self._build_summary(
            old_root_device, new_root_device, vlans, root_cause,
        )

        # 8. Recommendation
        recommendation = self._build_recommendation(root_cause, old_root_device, new_root_device)

        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evidence,
            confidence=confidence,
            timeline=timeline,
            affected_devices=[old_root_device.id, new_root_device.id, alerting_device_id],
            affected_vlans=vlans,
            recommendation=recommendation,
            rule_name=self.name,
        )

    def _execute_degraded(self, alert, session, vlans, parsed) -> Finding | None:
        """Degraded path: no old/new MAC pair — derive context from STP instances.

        Produces a lower-confidence Finding instead of returning None so the
        alert is never stuck with "No RCA rule for this alert type".
        """
        vlan = vlans[0]
        alerting_device_id = alert.device_id
        alerting_device = session.get(Device, alerting_device_id) if alerting_device_id else None

        # Find current root (if any) and the alerting device's instance for this VLAN
        instances = session.query(StpInstance).filter(StpInstance.vlan == vlan).all()
        current_root = None
        alerting_inst = None
        for inst in instances:
            if inst.is_root:
                current_root = inst
            if inst.device_id == alerting_device_id:
                alerting_inst = inst

        root_device = session.get(Device, current_root.device_id) if current_root else None

        # Classify election vs loss vs pure change
        msg_l = (alert.message or "").lower()
        if "elected" in msg_l or (current_root and current_root.device_id == alerting_device_id):
            cause = "root_bridge_elected"
            confidence = 0.55
        elif "lost" in msg_l:
            cause = "root_bridge_lost"
            confidence = 0.55
        else:
            cause = "root_bridge_change"
            confidence = 0.45

        evidence: dict = {
            "vlans_affected": vlans,
            "vlan": vlan,
            "parse_mode": "degraded",
            "alert_message": alert.message,
        }
        if parsed.get("old_root_mac"):
            evidence["old_root_mac"] = parsed["old_root_mac"]
        if parsed.get("new_root_mac"):
            evidence["new_root_mac"] = parsed["new_root_mac"]
        if alerting_inst:
            evidence["alerting_root_mac"] = alerting_inst.root_mac
            evidence["alerting_root_priority"] = alerting_inst.root_priority
            evidence["alerting_is_root"] = alerting_inst.is_root
        if root_device:
            evidence["current_root_device"] = root_device.name
            evidence["current_root_mac"] = current_root.root_mac
            evidence["current_root_priority"] = current_root.root_priority

        # Alerting device status
        if alerting_device:
            evidence["alerting_device_status"] = alerting_device.status
            evidence["alerting_device_failures"] = alerting_device.consecutive_failures or 0

        # Nearby topology events for the same VLAN (context)
        from ..db import TopologyEvent
        nearby = (
            session.query(TopologyEvent)
            .filter(TopologyEvent.kind == "stp_root_change")
            .filter(
                (TopologyEvent.vlan == vlan)
                | (TopologyEvent.device_id == alerting_device_id)
            )
            .order_by(TopologyEvent.occurred_at.desc())
            .limit(5)
            .all()
        )
        if nearby:
            evidence["nearby_topology_events"] = [
                {"summary": e.summary, "occurred_at": str(e.occurred_at)} for e in nearby
            ]

        alerting_name = alerting_device.name if alerting_device else f"device {alerting_device_id}"
        root_name = root_device.name if root_device else "unknown"
        summary = (
            f"STP root change on VLAN {vlan} reported by {alerting_name}. "
            f"Current root bridge: {root_name}. "
            f"(Degraded analysis: old/new root MACs not available in alert message.)"
        )

        timeline = [Event(
            timestamp=alert.opened_at,
            source="stp",
            event_type="root_change",
            description=f"STP root change alert for VLAN {vlan}: {alert.message}",
            raw_data={"vlan": vlan, "parse_mode": "degraded"},
        )]
        for e in (nearby or []):
            timeline.append(Event(
                timestamp=e.occurred_at,
                source="topology",
                event_type="stp_root_change",
                description=e.summary or "",
                raw_data={"event_id": e.id},
            ))

        affected = [alerting_device_id] if alerting_device_id else []
        if root_device and root_device.id not in affected:
            affected.append(root_device.id)

        recommendation = (
            f"Verify STP root bridge election for VLAN {vlan}. "
            f"Check {alerting_name} and {root_name} for unexpected topology changes. "
            f"Run 'show spanning-tree vlan {vlan}' on both devices to confirm current root."
        )

        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=cause,
            summary=summary,
            details=evidence,
            confidence=confidence,
            timeline=timeline,
            affected_devices=affected,
            affected_vlans=vlans,
            recommendation=recommendation,
            rule_name=self.name,
        )

    def _parse_alert(self, alert: Alert) -> dict | None:
        """Extract old/new MACs and VLANs from alert message (all known formats).

        Returns dict with 'vlans' always set when a VLAN can be found, and
        optional 'old_root_mac'/'new_root_mac'. Returns None only if no VLAN
        can be determined at all.
        """
        vlans = set()
        old_root_mac = None
        new_root_mac = None
        text_fields = [alert.message or ""]
        if alert.detail:
            text_fields.append(alert.detail)
        combined = " ".join(text_fields)

        # Format 1: MAC-to-MAC
        for field in text_fields:
            for vlan, old_mac, new_mac in STP_ROOT_CHANGE_PATTERN.findall(field):
                vlans.add(int(vlan))
                if old_root_mac is None:
                    old_root_mac = old_mac
                    new_root_mac = new_mac

        # Format 2: elected/lost
        for m in STP_ROOT_ELECTED_LOST.finditer(combined):
            vlans.add(int(m.group(2)))

        # Format 2b: device-prefixed "sw1: STP root change on VLAN X"
        for m in STP_ROOT_DEVICE_PREFIX.finditer(combined):
            vlans.add(int(m.group(1)))

        # Format 3: detail "Root bridge elected/lost/changed on VLAN X: MAC..."
        for m in STP_ROOT_BRIDGE_DETAIL.finditer(combined):
            vlans.add(int(m.group(1)))
            if old_root_mac is None and m.group(2):
                # Only one MAC available — treat as the new root
                new_root_mac = m.group(2)

        # Format 4: syslog
        for m in STP_ROOT_SYSLOG.finditer(combined):
            if m.group(1):
                vlans.add(int(m.group(1)))

        # Fingerprint fallback: stproot:{device}:{vlan}
        if not vlans and alert.fingerprint:
            m = STP_ROOT_FINGERPRINT.match(alert.fingerprint)
            if m:
                vlans.add(int(m.group(1)))

        if not vlans:
            return None

        result: dict = {"vlans": sorted(vlans)}
        if old_root_mac and new_root_mac:
            result["old_root_mac"] = old_root_mac.lower()
            result["new_root_mac"] = new_root_mac.lower()
        elif new_root_mac:
            result["new_root_mac"] = new_root_mac.lower()
        return result
    
    def _find_device_by_root_mac(self, session, root_mac: str, vlan: int) -> Device | None:
        """Find device that has this MAC as root for given VLAN."""
        # Check alerting device's STP instances first
        stp = session.query(StpInstance).filter(
            StpInstance.root_mac == root_mac,
            StpInstance.vlan == vlan
        ).first()
        if stp:
            return session.get(Device, stp.device_id)
        
        # Fallback: check all devices
        all_stp = session.query(StpInstance).filter(
            StpInstance.root_mac == root_mac
        ).first()
        if all_stp:
            return session.get(Device, all_stp.device_id)
        
        return None
    
    def _get_device_status_at(self, session, device_id: int, at_time) -> dict:
        """Get device status at a specific time."""
        device = session.get(Device, device_id)
        if not device:
            return {"status": "unknown", "last_polled": None, "failures": 0}
        
        # For now, use current status (in future, could query poll history)
        return {
            "status": device.status,
            "last_polled": device.last_polled,
            "failures": device.consecutive_failures or 0,
            "next_retry": device.next_retry_at,
        }
    
    def _get_uplink_info(self, session, old_root_id: int, alerting_id: int) -> dict:
        """Check uplink between old root and alerting device."""
        from ..db import Interface
        
        # Check neighbors table
        neighbor = session.query(Interface).join(Device).filter(
            Device.id == old_root_id,
            Interface.name.like("%")  # all interfaces
        ).first()
        
        # Better: check neighbors table
        from ..db import Neighbor
        neighbor = session.query(Neighbor).filter(
            Neighbor.device_id == old_root_id,
            Neighbor.neighbor_name.like(f"%{session.get(Device, alerting_id).name}%")
        ).first()
        
        if neighbor:
            # Check interface status on both sides
            old_iface = session.query(Interface).filter(
                Interface.device_id == old_root_id,
                Interface.name == neighbor.local_port
            ).first()
            
            return {
                "old_root_port": neighbor.local_port,
                "old_root_port_status": old_iface.oper_status if old_iface else "unknown",
                "alerting_port": neighbor.neighbor_port,
                "neighbor_name": neighbor.neighbor_name,
            }
        
        return {}
    
    def _determine_cause(
        self,
        old_root: Device,
        new_root: Device,
        old_status: dict,
        new_status: dict,
        uplink: dict,
        vlans: list[int]
    ) -> tuple[str, float, dict]:
        """Determine root cause based on evidence."""
        
        evidence = {
            "old_root": old_root.name,
            "old_root_ip": old_root.mgmt_ip,
            "new_root": new_root.name,
            "new_root_ip": new_root.mgmt_ip,
            "vlans_affected": vlans,
            "old_root_status": old_status.get("status"),
            "old_root_failures": old_status.get("failures", 0),
            "new_root_status": new_status.get("status"),
            "uplink": uplink,
        }
        
        # Case 1: Old root is down + uplink down → root bridge failure
        if old_status.get("status") == "down" and uplink.get("old_root_port_status") == "down":
            return ROOT_CAUSE_DEVICE_DOWN, 0.95, evidence
        
        # Case 2: Old root is down (any reason) → root bridge failure
        if old_status.get("status") == "down":
            evidence["reason"] = "old_root_down"
            return ROOT_CAUSE_DEVICE_DOWN, 0.85, evidence
        
        # Case 3: Old root up but in backoff → likely down
        if old_status.get("failures", 0) > 0:
            evidence["reason"] = "old_root_in_backoff"
            return ROOT_CAUSE_DEVICE_DOWN, 0.75, evidence
        
        # Case 4: Uplink down but old root up → uplink failure
        if uplink.get("old_root_port_status") == "down":
            evidence["reason"] = "uplink_down"
            return ROOT_CAUSE_UPLINK_DOWN, 0.80, evidence
        
        # Case 5: Priority change on new root (check if new root has lower priority)
        # This would require checking STP priorities over time
        # For now, fallback
        return ROOT_CAUSE_INDETERMINATE, 0.40, evidence
    
    def _build_timeline(
        self, session, old_root: Device, new_root: Device,
        alerting_id: int, vlans: list[int], alert_time, alert: Alert
    ) -> list[Event]:
        """Build event timeline."""
        timeline = []
        
        # Event: Old root went down (if down)
        if old_root.status == "down":
            timeline.append(Event(
                timestamp=old_root.last_polled or alert_time,
                source="poller",
                event_type="device_down",
                description=f"{old_root.name} ({old_root.mgmt_ip}) went down",
                raw_data={"device_id": old_root.id, "failures": old_root.consecutive_failures},
            ))
        
        # Event: Uplink down
        if True:  # we know uplink was involved
            timeline.append(Event(
                timestamp=alert_time,
                source="stp",
                event_type="uplink_down",
                description=f"Uplink between {old_root.name} and alerting switch down",
                raw_data={"vlans": vlans},
            ))
        
        # Event: New root elected
        timeline.append(Event(
            timestamp=alert_time,
            source=new_root.name,
            event_type="root_bridge_elected",
            description=f"{new_root.name} ({new_root.mgmt_ip}) became root for VLANs {vlans}",
            raw_data={"device_id": new_root.id, "vlans": vlans},
        ))
        
        # Event: Alert generated
        timeline.append(Event(
            timestamp=alert_time,
            source="alerting",
            event_type="alert_generated",
            description=f"STP root change alert fired for VLANs {vlans}",
            raw_data={"alert_id": alert.id, "vlans": vlans},
        ))
        
        return timeline
    
    def _build_summary(
        self, old_root: Device, new_root: Device,
        vlans: list[int], root_cause: str
    ) -> str:
        """Build one-line summary."""
        cause_map = {
            ROOT_CAUSE_DEVICE_DOWN: "went down",
            ROOT_CAUSE_UPLINK_DOWN: "uplink failed",
            ROOT_CAUSE_PRIORITY_CHANGE: "priority changed",
            ROOT_CAUSE_INDETERMINATE: "unknown reason",
        }
        cause_desc = cause_map.get(root_cause, "unknown reason")
        
        return (
            f"{old_root.name} ({old_root.mgmt_ip}) {cause_desc}; "
            f"{new_root.name} ({new_root.mgmt_ip}) elected root for VLANs {vlans}"
        )
    
    def _build_recommendation(
        self, root_cause: str, old_root: Device, new_root: Device
    ) -> str:
        """Build actionable recommendation."""
        recs = {
            ROOT_CAUSE_DEVICE_DOWN: (
                f"Investigate {old_root.name} ({old_root.mgmt_ip}): check power, console access, "
                f"and uplink connectivity. Verify it recovers and reclaims root role."
            ),
            ROOT_CAUSE_UPLINK_DOWN: (
                f"Check physical uplink between {old_root.name} and downstream switches. "
                f"Look for cable issues, port errors, or config mismatch."
            ),
            ROOT_CAUSE_PRIORITY_CHANGE: (
                f"Review STP priorities on {old_root.name} and {new_root.name}. "
                f"Ensure intended root has lower (better) priority."
            ),
            ROOT_CAUSE_INDETERMINATE: (
                f"Monitor {old_root.name} and {new_root.name} for recurring root changes. "
                f"Check STP stability and link health."
            ),
        }
        return recs.get(root_cause, "Monitor for recurrence.")


# Register the rule
register_rule(StpRootChangeRule())


# --- Interface Down Rule ---

# Multiple real-world phrasings:
#   "interface Gi1/0/1 down"
#   "Interface Gi1/0/1 changed state to down"
#   "Gi1/0/1 is down"
#   "%LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down"
INTERFACE_DOWN_PATTERNS = [
    re.compile(
        r"interface\s+(\S+)\s+(?:changed\s+state\s+to\s+)?(?:down|up|flapped|errdisabled)",
        re.IGNORECASE,
    ),
    re.compile(
        r"interface\s+(\S+).*?changed\s+state\s+to\s+(\w+)",
        re.IGNORECASE,
    ),
    re.compile(
        r"([A-Za-z][A-Za-z0-9/.:-]+)\s+(?:is\s+)?(?:down|up)\b",
        re.IGNORECASE,
    ),
]
# Keep legacy name for any external refs
INTERFACE_DOWN_PATTERN = INTERFACE_DOWN_PATTERNS[0]


class InterfaceDownRule(RuleBase):
    """RCA rule for interface_down alerts."""

    @property
    def alert_kind(self) -> str:
        return "interface_down"

    @property
    def name(self) -> str:
        return "interface_down_v1"

    def execute(self, alert: Alert, session, evidence=None) -> Finding | None:
        # 1. Parse interface name from alert message
        parsed = self._parse_alert(alert)
        if not parsed:
            return None

        interface_name = parsed["interface"]
        direction = parsed.get("direction", "down")  # down, up, flapped

        # 2. Get alerting device
        device = session.get(Device, alert.device_id)
        if not device:
            return None

        # 3. Get interface details
        iface = session.query(Interface).filter(
            Interface.device_id == device.id,
            Interface.name == interface_name
        ).first()

        # 4. Check if this is an uplink to another switch
        uplink_info = self._check_uplink(session, device, iface, interface_name)

        # 5. Check neighbor status on the other side
        neighbor_info = self._check_neighbor(session, device, interface_name)

        # 6. Error-disable / root-cause reasons from evidence syslog (preferred) or query
        syslog_reason = None
        if evidence is not None:
            syslog_reason = self._syslog_reason_from_evidence(evidence, interface_name)
        if not syslog_reason:
            syslog_reason = self._check_syslog_reason(session, device, interface_name, alert.opened_at)

        # 7. Determine root cause
        root_cause, confidence, evidence_dict = self._determine_cause(
            iface, uplink_info, neighbor_info, syslog_reason, direction
        )

        # 8. Build timeline from real evidence when available
        timeline = self._build_timeline(device, iface, interface_name, direction, alert.opened_at)
        if evidence is not None:
            timeline = self._augment_timeline(timeline, evidence, interface_name)

        # 9. Build summary
        summary = self._build_summary(device, interface_name, direction, root_cause, uplink_info)

        # 10. Recommendation
        recommendation = self._build_recommendation(root_cause, device, interface_name, uplink_info)

        # Confidence boost when multiple evidence sources agree
        if evidence is not None:
            q = evidence.quality_score()
            if q >= 0.4 and confidence < 0.95:
                confidence = min(0.95, confidence + 0.05)
            evidence_dict["evidence_quality"] = round(q, 2)

        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evidence_dict,
            confidence=confidence,
            timeline=timeline,
            affected_devices=[device.id],
            recommendation=recommendation,
            rule_name=self.name,
        )

    def _parse_alert(self, alert: Alert) -> dict | None:
        """Extract interface name and direction from alert message."""
        text = f"{alert.message} {alert.detail or ''}"
        interface_name = None
        direction = None

        for pat in INTERFACE_DOWN_PATTERNS:
            m = pat.search(text)
            if m:
                interface_name = m.group(1)
                if m.lastindex and m.lastindex >= 2 and m.group(2):
                    direction = m.group(2).lower()
                break

        if not interface_name:
            return None

        # Strip trailing punctuation captured by greedy patterns (e.g. "Gi1/0/1,")
        interface_name = interface_name.rstrip(",.;:)]")

        # Normalize direction from free text
        low = text.lower()
        if direction in (None, ""):
            direction = "down"
            if "errdisabled" in low or "error-disable" in low:
                direction = "errdisabled"
            elif "flapped" in low or "flap" in low:
                direction = "flap"
            elif "changed state to up" in low or re.search(r"\bis up\b", low):
                direction = "up"
            elif "changed state to down" in low or re.search(r"\bis down\b", low):
                direction = "down"
        elif direction in ("up", "down"):
            pass
        else:
            if "errdisable" in direction:
                direction = "errdisabled"
            elif "flap" in direction:
                direction = "flap"

        return {"interface": interface_name, "direction": direction}

    @staticmethod
    def _syslog_reason_from_evidence(evidence, interface_name: str) -> dict | None:
        keywords = (
            "errdisable", "bpdu", "udld", "link-flap", "security",
            "link down", "changed state to down", "loopback",
        )
        for s in evidence.syslog:
            msg = (s.get("message") or "").lower()
            if interface_name.lower() in msg and any(k in msg for k in keywords):
                reasons: list[str] = []
                if "errdisable" in msg or "error-disable" in msg:
                    reasons.append("errdisable")
                if "bpdu" in msg:
                    reasons.append("bpduguard")
                if "udld" in msg:
                    reasons.append("udld")
                if "flap" in msg:
                    reasons.append("link_flap")
                if "security" in msg:
                    reasons.append("port_security")
                if "link down" in msg or "changed state to down" in msg or "line protocol" in msg:
                    reasons.append("link_down")
                if "loopback" in msg:
                    reasons.append("loopback")
                if not reasons:
                    reasons = ["syslog_match"]
                return {
                    "found": True,
                    "reasons": reasons,
                    "mnemonic": s.get("mnemonic"),
                    "message": (s.get("message") or "")[:300],
                    "at": s.get("at"),
                    "severity": s.get("severity"),
                }
        return None

    @staticmethod
    def _augment_timeline(timeline: list, evidence, interface_name: str) -> list:
        """Prepend real syslog/topology events for this interface."""
        from .models import Event as _Ev
        extra: list = []
        for s in evidence.syslog:
            msg = s.get("message") or ""
            if interface_name.lower() in msg.lower() and s.get("at"):
                try:
                    ts = datetime.fromisoformat(s["at"])
                except Exception:
                    continue
                extra.append(_Ev(
                    timestamp=ts,
                    source="syslog",
                    event_type="interface_syslog",
                    description=f"[{s.get('mnemonic') or 'syslog'}] {msg[:160]}",
                    raw_data={"mnemonic": s.get("mnemonic")},
                ))
        # merge chronologically, cap length
        merged = extra + list(timeline)
        merged.sort(key=lambda e: e.timestamp or datetime.min)
        return merged[:20]

    def _check_uplink(self, session, device: Device, iface: Interface | None, interface_name: str) -> dict:
        """Check if this interface is an uplink to another switch."""
        if not iface:
            return {"is_uplink": False}
        
        # Check neighbor on this interface
        from ..db import Neighbor
        neighbor = session.query(Neighbor).filter(
            Neighbor.device_id == device.id,
            Neighbor.local_port == interface_name
        ).first()
        
        if neighbor:
            return {
                "is_uplink": True,
                "neighbor_name": neighbor.neighbor_name,
                "neighbor_ip": neighbor.neighbor_ip,
                "neighbor_port": neighbor.neighbor_port,
                "neighbor_platform": neighbor.neighbor_platform,
            }
        
        # Check if interface is trunk (likely uplink)
        is_trunk = iface.mode == "trunk"
        
        return {
            "is_uplink": is_trunk,
            "is_trunk": is_trunk,
        }
    
    def _check_neighbor(self, session, device: Device, interface_name: str) -> dict:
        """Check neighbor device status on the other side of the link."""
        from ..db import Neighbor
        neighbor = session.query(Neighbor).filter(
            Neighbor.device_id == device.id,
            Neighbor.local_port == interface_name
        ).first()
        
        if not neighbor or not neighbor.neighbor_ip:
            return {"neighbor_found": False}
        
        # Check if neighbor device exists in our DB
        neighbor_device = session.query(Device).filter(
            Device.mgmt_ip == neighbor.neighbor_ip
        ).first()
        
        if not neighbor_device:
            return {"neighbor_found": True, "neighbor_monitored": False}
        
        return {
            "neighbor_found": True,
            "neighbor_monitored": True,
            "neighbor_device_id": neighbor_device.id,
            "neighbor_name": neighbor_device.name,
            "neighbor_status": neighbor_device.status,
            "neighbor_last_polled": neighbor_device.last_polled,
        }
    
    def _check_syslog_reason(self, session, device: Device, interface_name: str, at_time) -> dict:
        """Check syslog for error-disable reason around alert time."""
        from ..db import SyslogMessage
        from datetime import timedelta
        
        window_start = at_time - timedelta(minutes=5)
        window_end = at_time + timedelta(minutes=5)
        
        msgs = session.query(SyslogMessage).filter(
            SyslogMessage.device_id == device.id,
            SyslogMessage.received_at >= window_start,
            SyslogMessage.received_at <= window_end,
        ).all()
        
        reasons = []
        for msg in msgs:
            msg_text = msg.message.lower()
            if interface_name.lower() in msg_text:
                if "errdisable" in msg_text or "error-disable" in msg_text:
                    if "bpdu" in msg_text:
                        reasons.append("bpduguard")
                    elif "udld" in msg_text:
                        reasons.append("udld")
                    elif "link-flap" in msg_text:
                        reasons.append("link_flap")
                    elif "security" in msg_text:
                        reasons.append("port_security")
                    else:
                        reasons.append("errdisable")
                elif "link down" in msg_text or "line protocol" in msg_text:
                    reasons.append("link_down")
        
        return {
            "found": len(reasons) > 0,
            "reasons": list(set(reasons)),
        }
    
    def _determine_cause(
        self, iface: Interface | None, uplink: dict, neighbor: dict, syslog: dict, direction: str
    ) -> tuple[str, float, dict]:
        """Determine root cause."""
        
        evidence = {
            "interface": iface.name if iface else "unknown",
            "direction": direction,
            "uplink": uplink,
            "neighbor": neighbor,
            "syslog": syslog,
        }
        
        # Interface up - recovery, not a failure
        if direction == "up":
            return "interface_recovery", 0.9, evidence
        
        # Flap - unstable link
        if direction == "flap":
            evidence["reason"] = "link_flap"
            return "link_flap", 0.85, evidence
        
        # ErrDisabled - check syslog for specific reason
        if direction == "errdisabled":
            if syslog.get("found"):
                reasons = syslog.get("reasons") or []
                reason = reasons[0] if reasons else "unknown"
                evidence["reason"] = f"errdisabled_{reason}"
                return f"errdisabled_{reason}", 0.9, evidence
            evidence["reason"] = "errdisabled_unknown"
            return "errdisabled_unknown", 0.7, evidence
        
        # Down - check uplink/neighbor
        if uplink.get("is_uplink"):
            if neighbor.get("neighbor_monitored"):
                if neighbor.get("neighbor_status") == "down":
                    return "neighbor_down", 0.9, evidence
                elif neighbor.get("neighbor_status") == "up":
                    return "uplink_failure", 0.85, evidence
            elif uplink.get("is_uplink"):
                return "uplink_failure", 0.8, evidence
        
        # Check syslog for link down reason
        if syslog.get("found") and "link_down" in (syslog.get("reasons") or []):
            return "link_down", 0.75, evidence
        
        # Physical layer issue
        if direction == "down":
            return "physical_layer_down", 0.6, evidence
        
        return "indeterminate", 0.4, evidence
    
    def _build_timeline(self, device: Device, iface: Interface | None, interface_name: str, direction: str, at_time) -> list[Event]:
        """Build event timeline."""
        timeline = []
        
        timeline.append(Event(
            timestamp=at_time,
            source="interface",
            event_type=f"interface_{direction}",
            description=f"{device.name} interface {interface_name} {direction}",
            raw_data={"interface": interface_name, "direction": direction},
        ))
        
        if direction == "down":
            timeline.append(Event(
                timestamp=at_time,
                source="interface",
                event_type="interface_down",
                description=f"Interface {interface_name} went down",
                raw_data={"interface": interface_name},
            ))
        elif direction == "up":
            timeline.append(Event(
                timestamp=at_time,
                source="interface",
                event_type="interface_up",
                description=f"Interface {interface_name} came up (recovery)",
                raw_data={"interface": interface_name},
            ))
        
        return timeline
    
    def _build_summary(self, device: Device, interface_name: str, direction: str, root_cause: str, uplink: dict) -> str:
        """Build one-line summary."""
        uplink_desc = ""
        if uplink.get("is_uplink") and uplink.get("neighbor_name"):
            uplink_desc = f" (uplink to {uplink['neighbor_name']})"
        elif uplink.get("is_uplink"):
            uplink_desc = " (uplink)"
        
        direction_map = {
            "down": "went down",
            "up": "came up",
            "flap": "flapped",
            "errdisabled": "error-disabled",
        }
        direction_desc = direction_map.get(direction, direction)
        
        return f"{device.name} interface {interface_name}{uplink_desc} {direction_desc}"
    
    def _build_recommendation(self, root_cause: str, device: Device, interface_name: str, uplink: dict) -> str:
        """Build actionable recommendation."""
        recs = {
            "link_flap": (
                f"Check physical layer on {device.name} {interface_name}: cable, SFP, "
                f"CRC errors. Run 'show interface {interface_name}' for counters."
            ),
            "errdisabled_bpduguard": (
                f"{device.name} {interface_name} errdisabled by BPDU Guard. "
                f"Check for unauthorized switch/device connected. Run 'errdisable recovery cause bpduguard' to auto-recover."
            ),
            "errdisabled_udld": (
                f"{device.name} {interface_name} errdisabled by UDLD. "
                f"Check fiber/copper unidirectional link. Verify UDLD configuration."
            ),
            "errdisabled_link_flap": (
                f"{device.name} {interface_name} errdisabled due to link flapping. "
                f"Check physical layer, then run 'errdisable recovery cause link-flap'."
            ),
            "errdisabled_port_security": (
                f"{device.name} {interface_name} errdisabled by Port Security. "
                f"Check for MAC address violations. Review port-security config."
            ),
            "errdisabled_unknown": (
                f"{device.name} {interface_name} errdisabled. "
                f"Run 'show interfaces {interface_name} status err-disabled' for reason. "
                f"Configure 'errdisable recovery' for auto-recovery."
            ),
            "neighbor_down": (
                f"Uplink to {uplink.get('neighbor_name', 'neighbor')} is down. "
                f"Check neighbor device status and physical connectivity."
            ),
            "uplink_failure": (
                f"Uplink {device.name} {interface_name} failed but neighbor appears up. "
                f"Check cable, SFP, and port errors on both ends."
            ),
            "link_down": (
                f"Link down on {device.name} {interface_name}. "
                f"Check physical connectivity, cable, and SFP module."
            ),
            "physical_layer_down": (
                f"Physical layer issue on {device.name} {interface_name}. "
                f"Check cable, SFP, and port statistics for errors."
            ),
            "interface_recovery": (
                f"Interface {device.name} {interface_name} recovered. Monitor for recurrence."
            ),
        }
        return recs.get(root_cause, "Monitor interface for recurrence.")


# Register the rule
register_rule(InterfaceDownRule())


# --- Device Down Rule ---

class DeviceDownRule(RuleBase):
    """RCA rule for device_down alerts."""
    
    @property
    def alert_kind(self) -> str:
        return "device_down"
    
    @property
    def name(self) -> str:
        return "device_down_v1"
    
    def execute(self, alert: Alert, session) -> Finding | None:
        device = session.get(Device, alert.device_id)
        if not device:
            return None
        
        # Check if device was in backoff before going down
        failures = device.consecutive_failures or 0
        in_backoff = device.next_retry_at is not None
        
        # Check for uplink interfaces that went down
        from ..db import Interface
        uplinks = session.query(Interface).filter(
            Interface.device_id == device.id,
            Interface.mode == "trunk",
            Interface.oper_status == "down"
        ).all()
        
        # Check neighbors for cascade failures
        from ..db import Neighbor
        down_neighbors = []
        for n in session.query(Neighbor).filter(Neighbor.device_id == device.id).all():
            if n.neighbor_ip:
                neighbor_dev = session.query(Device).filter(Device.mgmt_ip == n.neighbor_ip).first()
                if neighbor_dev and neighbor_dev.status == "down":
                    down_neighbors.append(neighbor_dev)
        
        # Determine cause
        root_cause, confidence, evidence = self._determine_cause(device, failures, in_backoff, uplinks, down_neighbors)
        
        # Timeline
        timeline = self._build_timeline(device, alert.opened_at)
        
        # Summary
        summary = f"{device.name} ({device.mgmt_ip}) went down"
        
        # Recommendation
        recommendation = self._build_recommendation(root_cause, device)
        
        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evidence,
            confidence=confidence,
            timeline=timeline,
            affected_devices=[device.id],
            recommendation=recommendation,
            rule_name=self.name,
        )
    
    def _determine_cause(self, device: Device, failures: int, in_backoff: bool, uplinks: list, down_neighbors: list) -> tuple[str, float, dict]:
        evidence = {
            "device": device.name,
            "ip": device.mgmt_ip,
            "failures": failures,
            "in_backoff": in_backoff,
            "uplink_count": len(uplinks),
            "down_neighbors": len(down_neighbors),
        }
        
        # If multiple neighbors also down -> upstream/power issue
        if len(down_neighbors) > 1:
            return "upstream_failure", 0.85, evidence
        
        # If uplinks down -> uplink failure
        if uplinks:
            return "uplink_failure", 0.8, evidence
        
        # If in backoff -> was already flapping
        if in_backoff:
            return "flapping_device", 0.75, evidence
        
        # If multiple failures -> persistent issue
        if failures >= 3:
            return "persistent_failure", 0.7, evidence
        
        return "device_down", 0.6, evidence
    
    def _build_timeline(self, device: Device, at_time) -> list[Event]:
        timeline = [
            Event(
                timestamp=at_time,
                source="poller",
                event_type="device_down",
                description=f"{device.name} ({device.mgmt_ip}) became unreachable",
                raw_data={"device_id": device.id, "ip": device.mgmt_ip},
            )
        ]
        return timeline
    
    def _build_recommendation(self, root_cause: str, device: Device) -> str:
        recs = {
            "upstream_failure": (
                f"Multiple devices down near {device.name}. Check upstream switch/power. "
                f"Investigate core uplink and power distribution."
            ),
            "uplink_failure": (
                f"{device.name} lost uplink connectivity. Check uplink interfaces, "
                f"cables, and neighbor device status."
            ),
            "flapping_device": (
                f"{device.name} was flapping before going down. Check for unstable "
                f"uplink, power issues, or hardware failure."
            ),
            "persistent_failure": (
                f"{device.name} has failed repeatedly ({device.consecutive_failures} times). "
                f"Investigate hardware health, power, and environmental factors."
            ),
            "device_down": (
                f"{device.name} ({device.mgmt_ip}) is unreachable. "
                f"Check power, console access, and management connectivity."
            ),
        }
        return recs.get(root_cause, "Investigate device connectivity.")


# Register the rule
register_rule(DeviceDownRule())


# --- IPAM Duplicate IP Rule ---

class IpamDuplicateIpRule(RuleBase):
    """RCA rule for ipam_duplicate_ip alerts."""
    
    @property
    def alert_kind(self) -> str:
        return "ipam_duplicate_ip"
    
    @property
    def name(self) -> str:
        return "ipam_duplicate_ip_v1"
    
    def execute(self, alert: Alert, session) -> Finding | None:
        # Parse alert message for IP and MAC info
        from ..services import ipam
        
        # Get current duplicates
        dups = ipam.find_duplicates(session)
        if not dups:
            return None
        
        # Find the specific duplicate from alert
        target_dup = None
        for dup in dups:
            if dup["ip"] in (alert.message or "") or (alert.device_id and dup["claims"][0]["device_id"] == alert.device_id):
                target_dup = dup
                break
        
        if not target_dup:
            target_dup = dups[0]  # fallback to first
        
        ip = target_dup["ip"]
        macs = target_dup.get("macs", [])
        claims = target_dup.get("claims", [])
        
        # Get devices involved
        claim_devices = []
        for claim in claims:
            dev = session.get(Device, claim.get("device_id"))
            if dev:
                claim_devices.append(dev)
        
        # Determine cause
        root_cause, confidence, evidence = self._determine_cause(claim_devices, claims)
        
        # Timeline
        timeline = self._build_timeline(claims, alert.opened_at)
        
        # Summary
        summary = f"Duplicate IP {ip} claimed by {len(claims)} devices with {len(macs)} MACs"
        
        # Recommendation
        recommendation = self._build_recommendation(root_cause, claims)
        
        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evidence,
            confidence=confidence,
            timeline=timeline,
            affected_devices=[c.get("device_id") for c in claims if c.get("device_id")],
            recommendation=recommendation,
            rule_name=self.name,
        )
    
    def _determine_cause(self, devices: list[Device], claims: list[dict]) -> tuple[str, float, dict]:
        evidence = {
            "device_count": len(devices),
            "mac_count": len(set(c.get("mac") for c in claims if c.get("mac"))),
            "devices": [{"name": d.name, "ip": d.mgmt_ip, "status": d.status} for d in devices],
        }
        
        # If one device is down and another claims its IP -> IP theft after failure
        down_devices = [d for d in devices if d.status == "down"]
        up_devices = [d for d in devices if d.status == "up"]
        
        if down_devices and up_devices:
            return "ip_reuse_after_failure", 0.9, evidence
        
        # If all devices up with different MACs -> misconfiguration
        if len(up_devices) > 1:
            return "misconfiguration", 0.85, evidence
        
        # If single device with multiple MACs -> virtualization/load balancer
        macs = set(c.get("mac") for c in claims if c.get("mac"))
        if len(claims) == 1 and len(macs) > 1:
            return "virtualization_multiple_macs", 0.8, evidence
        
        return "indeterminate", 0.5, evidence
    
    def _build_timeline(self, claims: list[dict], at_time) -> list[Event]:
        timeline = [
            Event(
                timestamp=at_time,
                source="ipam",
                event_type="duplicate_ip_detected",
                description=f"Duplicate IP detected across {len(claims)} devices",
                raw_data={"claims": claims},
            )
        ]
        return timeline
    
    def _build_recommendation(self, root_cause: str, claims: list[dict]) -> str:
        recs = {
            "ip_reuse_after_failure": (
                "A device failure led to its IP being reused by another device. "
                "Check if the failed device recovered and now has an IP conflict. "
                "Resolve by changing IP on one device or waiting for DHCP lease expiry."
            ),
            "misconfiguration": (
                "Multiple active devices configured with the same static IP. "
                "Identify which device should own the IP and reconfigure the other(s). "
                "Check DHCP scope overlaps with static assignments."
            ),
            "virtualization_multiple_macs": (
                "Single device reporting multiple MACs for same IP (virtualization/load balancer). "
                "This may be normal for VRRP/HSRP/VIP. Verify this is expected."
            ),
            "indeterminate": (
                "Duplicate IP detected. Manually verify which device should own the IP "
                "and reconfigure the other. Check DHCP server for lease conflicts."
            ),
        }
        return recs.get(root_cause, "Investigate IP conflict.")


# Register the rule
register_rule(IpamDuplicateIpRule())


# --- Config Change Rule ---

class ConfigChangeRule(RuleBase):
    """RCA rule for config_change alerts."""
    
    @property
    def alert_kind(self) -> str:
        return "config_change"
    
    @property
    def name(self) -> str:
        return "config_change_v1"
    
    def execute(self, alert: Alert, session, evidence=None) -> Finding | None:
        device = session.get(Device, alert.device_id)
        if not device:
            return None
        
        # Check recent config versions for this device
        from ..db import ConfigVersion
        recent = (session.query(ConfigVersion)
                  .filter_by(device_id=device.id)
                  .order_by(ConfigVersion.version.desc())
                  .limit(5).all())
        
        if not recent:
            return None
        
        latest = recent[0]
        prev = recent[1] if len(recent) > 1 else None
        
        # Determine change type
        root_cause, confidence, evd = self._determine_cause(latest, prev, device)
        
        # Use real config diff from evidence collector when available
        if evidence is not None and isinstance(evd, dict):
            if evidence.config_diff:
                evd["config_diff"] = evidence.config_diff[:100]  # cap size
            if evidence.config_diff_stats:
                evd["config_diff_stats"] = evidence.config_diff_stats
                st = evidence.config_diff_stats
                summary = (
                    f"{device.name} ({device.mgmt_ip}) config changed: "
                    f"+{st.get('added', 0)}/-{st.get('removed', 0)} lines "
                    f"(v{latest.version})"
                )
            else:
                summary = f"{device.name} ({device.mgmt_ip}) config changed: {latest.changed_lines} lines"
            evd["evidence_quality"] = round(evidence.quality_score(), 2)
            if evidence.related_alerts:
                evd["related_alerts"] = evidence.related_alerts[:8]
            if evidence.job_runs:
                evd["job_runs"] = [
                    {"job_id": r.get("job_id"), "outcome": r.get("outcome"), "at": r.get("at")}
                    for r in evidence.job_runs[:4]
                ]
        else:
            summary = f"{device.name} ({device.mgmt_ip}) config changed: {latest.changed_lines} lines"
        
        timeline = self._build_timeline(latest, prev, alert.opened_at)
        recommendation = self._build_recommendation(root_cause, latest, prev)
        
        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evd if isinstance(evd, dict) else {},
            confidence=confidence,
            timeline=timeline,
            affected_devices=[device.id],
            recommendation=recommendation,
            rule_name=self.name,
        )
    
    def _determine_cause(self, latest: "ConfigVersion", prev: "ConfigVersion | None", device: Device) -> tuple[str, float, dict]:
        evidence = {
            "device": device.name,
            "ip": device.mgmt_ip,
            "version": latest.version,
            "changed_lines": latest.changed_lines,
            "source": latest.source,
        }
        
        if not prev:
            return "initial_config", 0.8, evidence
        
        # Could analyze diff here for more specific classification
        if latest.changed_lines > 50:
            return "major_reconfigure", 0.75, {**evidence, "reason": "large_change"}
        elif latest.changed_lines > 10:
            return "moderate_change", 0.7, {**evidence, "reason": "moderate_change"}
        else:
            return "minor_tweak", 0.6, {**evidence, "reason": "minor_change"}
    
    def _build_timeline(self, latest: "ConfigVersion", prev: "ConfigVersion | None", at_time) -> list:
        from .models import Event
        timeline = [
            Event(
                timestamp=latest.recorded_at or at_time,
                source="config",
                event_type="config_changed",
                description=f"Config version {latest.version} recorded ({'+' if latest.changed_lines > 0 else ''}{latest.changed_lines} lines)",
                raw_data={"version": latest.version, "changed_lines": latest.changed_lines},
            )
        ]
        if prev:
            timeline.append(Event(
                timestamp=prev.recorded_at or at_time,
                source="config",
                event_type="previous_config",
                description=f"Previous config version {prev.version}",
                raw_data={"version": prev.version},
            ))
        return timeline
    
    def _build_recommendation(self, root_cause: str, latest: "ConfigVersion", prev: "ConfigVersion | None") -> str:
        if root_cause == "major_reconfigure":
            return "Major configuration change detected. Review diff for unintended changes. Verify device functionality."
        elif root_cause == "moderate_change":
            return "Moderate config change. Verify intended changes and monitor device stability."
        else:
            return "Minor config tweak. Monitor for any unexpected behavior."


# Register the rule
register_rule(ConfigChangeRule())


# --- High CPU Rule ---

class HighCpuRule(RuleBase):
    """RCA rule for high_cpu alerts."""
    
    @property
    def alert_kind(self) -> str:
        return "high_cpu"
    
    @property
    def name(self) -> str:
        return "high_cpu_v1"
    
    def execute(self, alert: Alert, session, evidence=None) -> Finding | None:
        device = session.get(Device, alert.device_id)
        if not device:
            return None
        
        from ..db import Metric
        # Prefer time-windowed metrics from evidence collector
        recent = []
        if evidence is not None and evidence.metrics:
            recent = evidence.metrics
        else:
            from datetime import datetime as _dt, timedelta as _td
            cutoff = (alert.opened_at or _dt.utcnow()) - _td(minutes=15)
            recent = (session.query(Metric)
                      .filter(Metric.device_id == device.id,
                              Metric.recorded_at >= cutoff)
                      .order_by(Metric.recorded_at.desc())
                      .limit(20).all())
            if not recent:
                recent = (session.query(Metric)
                          .filter_by(device_id=device.id)
                          .order_by(Metric.recorded_at.desc())
                          .limit(10).all())

        if not recent:
            return None

        # Metrics may come from evidence (dict) or ORM (objects)
        cpus = []
        for m in recent:
            val = m.get("cpu") if isinstance(m, dict) else getattr(m, "cpu", None)
            if val is not None:
                cpus.append(float(val))

        if not cpus:
            return None  # ZeroDivision fix: no cpu samples

        avg_cpu = sum(cpus) / len(cpus)
        max_cpu = max(cpus)

        # Evidence quality + related syslog context
        extra = {}
        if evidence is not None:
            extra["evidence_quality"] = round(evidence.quality_score(), 2)
            if evidence.syslog:
                extra["recent_syslog"] = [
                    {"at": s.get("at"), "mnemonic": s.get("mnemonic"), "message": (s.get("message") or "")[:160]}
                    for s in evidence.syslog[-6:]
                ]
            if evidence.related_alerts:
                extra["related_alerts"] = evidence.related_alerts[:8]
            if evidence.reboot_suspected:
                extra["reboot_suspected"] = True

        root_cause, confidence, evd = self._determine_cause(device, recent, avg_cpu, max_cpu)
        if isinstance(evd, dict):
            evd.update(extra)
        else:
            evd = extra
        timeline = self._build_timeline(recent, alert.opened_at)
        summary = f"{device.name} ({device.mgmt_ip}) high CPU: avg {avg_cpu:.1f}%, peak {max_cpu:.1f}%"
        recommendation = self._build_recommendation(root_cause, device)
        
        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evd if isinstance(evd, dict) else {},
            confidence=confidence,
            timeline=timeline,
            affected_devices=[device.id],
            recommendation=recommendation,
            rule_name=self.name,
        )
    
    def _determine_cause(self, device: Device, metrics: list, avg_cpu: float, max_cpu: float) -> tuple[str, float, dict]:
        evidence = {
            "device": device.name,
            "ip": device.mgmt_ip,
            "avg_cpu": round(avg_cpu, 1),
            "max_cpu": round(max_cpu, 1),
            "samples": len(metrics),
        }
        
        if max_cpu >= 95:
            return "cpu_saturation", 0.9, {**evidence, "reason": "near_saturation"}
        elif avg_cpu >= 85:
            return "sustained_high_load", 0.8, {**evidence, "reason": "sustained_load"}
        elif max_cpu >= 85:
            return "cpu_spike", 0.75, {**evidence, "reason": "spike"}
        else:
            return "elevated_load", 0.6, evidence
    
    def _build_timeline(self, metrics: list, at_time) -> list:
        from .models import Event
        timeline = []
        for m in metrics[:3]:
            if isinstance(m, dict):
                cpu = m.get("cpu")
                if cpu is None:
                    continue
                timeline.append(Event(
                    timestamp=at_time,
                    source="metrics",
                    event_type="cpu_sample",
                    description=f"CPU {float(cpu):.1f}%",
                    raw_data=m,
                ))
            elif getattr(m, "cpu", None) is not None:
                timeline.append(Event(
                    timestamp=getattr(m, "recorded_at", None) or at_time,
                    source="metrics",
                    event_type="cpu_sample",
                    description=f"CPU {m.cpu:.1f}%",
                    raw_data={"cpu": m.cpu, "mem_used": m.mem_used, "mem_total": m.mem_total},
                ))
        return timeline
    
    def _build_recommendation(self, root_cause: str, device: Device) -> str:
        recs = {
            "cpu_saturation": (
                f"{device.name} CPU at saturation. Check for runaway processes, "
                f"routing loops, or excessive traffic. Run 'show processes cpu' on device."
            ),
            "sustained_high_load": (
                f"{device.name} sustained high CPU load. Check for routing protocol issues, "
                f"excessive logging, or traffic bursts. Consider upgrading hardware."
            ),
            "cpu_spike": (
                f"{device.name} experienced CPU spike. Check for transient events like "
                f"routing reconvergence, spanning-tree changes, or traffic bursts."
            ),
            "elevated_load": (
                f"{device.name} CPU elevated. Monitor trend and investigate if sustained."
            ),
        }
        return recs.get(root_cause, "Monitor CPU utilization.")


# Register the rule
register_rule(HighCpuRule())


# --- STP Priority Change Rule ---

# Full: "STP priority change on VLAN 10: 32768 -> 32864"
STP_PRIO_FULL = re.compile(
    r"STP priority change on VLAN (\d+):\s*(\d+)\s*->\s*(\d+)",
    re.IGNORECASE,
)
# Detail: "Bridge priority changed on VLAN 10 (sw1): 32768 -> 32864"
STP_PRIO_BRIDGE = re.compile(
    r"Bridge priority changed on VLAN (\d+).*?:\s*(\d+)\s*->\s*(\d+)",
    re.IGNORECASE,
)
# VLAN only: "sw1: STP priority change on VLAN 25" or "Bridge priority changed on VLAN X"
STP_PRIO_VLAN_ONLY = re.compile(
    r"(?:STP priority change|Bridge priority changed) on VLAN (\d+)",
    re.IGNORECASE,
)


class StpPriorityChangeRule(RuleBase):
    """RCA rule for stp_priority_change alerts.

    Handles message formats:
      1. "STP priority change on VLAN X: N -> M"       (full)
      2. "Bridge priority changed on VLAN X (dev): N -> M" (detail, full)
      3. "sw1: STP priority change on VLAN X"          (degraded — no numbers)
    When old/new priority values are unavailable, degrades to lower-confidence
    Finding based on current STP instance data rather than returning None.
    """

    @property
    def alert_kind(self) -> str:
        return "stp_priority_change"

    @property
    def name(self) -> str:
        return "stp_priority_change_v1"

    def execute(self, alert: Alert, session) -> Finding | None:
        text_fields = [alert.message or ""]
        if alert.detail:
            text_fields.append(alert.detail)
        combined = " ".join(text_fields)

        vlan: int | None = None
        old_prio: int | None = None
        new_prio: int | None = None

        # Format 1: full pattern in message or detail
        m = STP_PRIO_FULL.search(combined)
        if not m:
            m = STP_PRIO_BRIDGE.search(combined)
        if m:
            vlan = int(m.group(1))
            old_prio = int(m.group(2))
            new_prio = int(m.group(3))
        else:
            # Format 3: VLAN only
            m = STP_PRIO_VLAN_ONLY.search(combined)
            if m:
                vlan = int(m.group(1))

        if vlan is None:
            # Fingerprint fallback: stpprio:{device}:{vlan}
            if alert.fingerprint:
                parts = alert.fingerprint.split(":")
                if len(parts) >= 3 and parts[0] == "stpprio" and parts[2].isdigit():
                    vlan = int(parts[2])
            if vlan is None:
                return None

        device = session.get(Device, alert.device_id) if alert.device_id else None
        if not device:
            return None

        # --- Degraded path: no priority values ---
        if old_prio is None or new_prio is None:
            return self._execute_degraded(alert, session, device, vlan)

        root_cause, confidence, evidence = self._determine_cause(old_prio, new_prio)

        summary = f"{device.name} STP priority VLAN {vlan}: {old_prio} -> {new_prio}"
        timeline = [Event(
            timestamp=alert.opened_at,
            source="stp",
            event_type="priority_change",
            description=f"STP priority changed on VLAN {vlan}: {old_prio} -> {new_prio}",
            raw_data={"vlan": vlan, "old": old_prio, "new": new_prio},
        )]

        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evidence,
            confidence=confidence,
            timeline=timeline,
            affected_devices=[alert.device_id],
            affected_vlans=[vlan],
            recommendation=self._build_recommendation(root_cause, old_prio, new_prio),
            rule_name=self.name,
        )

    def _execute_degraded(self, alert, session, device, vlan) -> Finding | None:
        """Degraded path: derive priority context from current STP instance."""
        inst = (
            session.query(StpInstance)
            .filter_by(device_id=device.id, vlan=vlan)
            .first()
        )
        evidence: dict = {
            "vlan": vlan,
            "parse_mode": "degraded",
            "alert_message": alert.message,
            "device_name": device.name,
        }
        if inst:
            evidence["local_priority"] = inst.local_priority
            evidence["root_priority"] = inst.root_priority
            evidence["is_root"] = inst.is_root

        confidence = 0.4
        root_cause = "priority_change_unverified"
        summary = (
            f"{device.name}: STP priority change reported on VLAN {vlan} "
            f"(priority values not present in alert message; current local "
            f"priority = {inst.local_priority if inst else 'unknown'})."
        )
        timeline = [Event(
            timestamp=alert.opened_at,
            source="stp",
            event_type="priority_change",
            description=f"STP priority change alert for VLAN {vlan}: {alert.message}",
            raw_data={"vlan": vlan, "parse_mode": "degraded"},
        )]
        recommendation = (
            f"Check whether STP priority on VLAN {vlan} of {device.name} was "
            f"intentionally modified. Run 'show spanning-tree vlan {vlan}' "
            f"and compare with change records."
        )
        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evidence,
            confidence=confidence,
            timeline=timeline,
            affected_devices=[device.id],
            affected_vlans=[vlan],
            recommendation=recommendation,
            rule_name=self.name,
        )

    def _determine_cause(self, old_prio: int, new_prio: int) -> tuple[str, float, dict]:
        evidence = {"old_priority": old_prio, "new_priority": new_prio}

        if new_prio < old_prio:
            # Lower priority number = higher priority = more likely to become root
            return "intentional_root_promotion", 0.85, {**evidence, "reason": "promoted_to_root"}
        elif new_prio > old_prio:
            # Higher priority number = lower priority = demoted
            return "intentional_root_demotion", 0.8, {**evidence, "reason": "demoted_from_root"}
        else:
            return "indeterminate", 0.4, evidence

    def _build_recommendation(self, root_cause: str, old_prio: int, new_prio: int) -> str:
        if root_cause == "intentional_root_promotion":
            return f"STP priority lowered from {old_prio} to {new_prio} (promoted to root). Verify this is intentional and monitor topology stability."
        elif root_cause == "intentional_root_demotion":
            return f"STP priority raised from {old_prio} to {new_prio} (demoted from root). Verify new root bridge is stable."
        else:
            return "STP priority changed. Verify change was intentional and monitor for topology changes."


# Register the rule
register_rule(StpPriorityChangeRule())


# --- STP TCN Burst Rule ---

class StpTcnBurstRule(RuleBase):
    """RCA rule for stp_tcn_burst alerts."""
    
    @property
    def alert_kind(self) -> str:
        return "stp_tcn_burst"
    
    @property
    def name(self) -> str:
        return "stp_tcn_burst_v1"
    
    def execute(self, alert: Alert, session, evidence=None) -> Finding | None:
        device = session.get(Device, alert.device_id)
        if not device:
            return None
        
        from ..db import StpInstance
        # Get recent TCN count
        instances = session.query(StpInstance).filter_by(device_id=device.id).all()
        total_tcn = sum(i.topology_changes for i in instances)
        
        # Prefer time-windowed TCN rate from evidence.stp_history when available
        tcn_rate = None
        evd_extra = {}
        if evidence is not None and evidence.stp_history:
            deltas = [max(0, int(h.get("topology_changes") or 0)) for h in evidence.stp_history]
            if deltas:
                tcn_rate = sum(deltas)
                # If rate is much higher than cumulative total, use rate as better signal
                if tcn_rate > 0 and (total_tcn == 0 or tcn_rate > total_tcn):
                    total_tcn = max(total_tcn, tcn_rate)
                evd_extra["stp_history_samples"] = len(evidence.stp_history)
                evd_extra["tcn_delta_sum"] = tcn_rate
            if evidence.related_alerts:
                evd_extra["related_alerts"] = evidence.related_alerts[:8]
            if evidence.syslog:
                evd_extra["recent_syslog"] = [
                    {"at": s.get("at"), "mnemonic": s.get("mnemonic"), "message": (s.get("message") or "")[:140]}
                    for s in evidence.syslog[-6:]
                ]
            evd_extra["evidence_quality"] = round(evidence.quality_score(), 2)
        
        root_cause, confidence, evd = self._determine_cause(total_tcn)
        if isinstance(evd, dict):
            evd.update(evd_extra)
        
        summary = f"{device.name} STP TCN burst: {total_tcn} topology changes"
        timeline = [Event(
            timestamp=alert.opened_at,
            source="stp",
            event_type="tcn_burst",
            description=f"STP TCN burst detected: {total_tcn} topology changes",
            raw_data={"topology_changes": total_tcn, "tcn_rate": tcn_rate},
        )]
        
        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evd if isinstance(evd, dict) else {},
            confidence=confidence,
            timeline=timeline,
            affected_devices=[device.id],
            recommendation=self._build_recommendation(root_cause, total_tcn),
            rule_name=self.name,
        )
    
    def _determine_cause(self, tcn_count: int) -> tuple[str, float, dict]:
        evidence = {"topology_changes": tcn_count}
        
        if tcn_count >= 100:
            return "massive_flapping", 0.9, {**evidence, "reason": "massive_flapping"}
        elif tcn_count >= 50:
            return "severe_flapping", 0.85, {**evidence, "reason": "severe_flapping"}
        elif tcn_count >= 20:
            return "moderate_flapping", 0.75, {**evidence, "reason": "moderate_flapping"}
        elif tcn_count >= 10:
            return "minor_flapping", 0.7, {**evidence, "reason": "minor_flapping"}
        else:
            return "normal_churn", 0.5, evidence
    
    def _build_recommendation(self, root_cause: str, tcn_count: int) -> str:
        recs = {
            "massive_flapping": (
                f"Massive STP flapping detected ({tcn_count} TCNs). Immediate investigation required. "
                f"Check for failing links, duplex mismatch, or unidirectional link failure."
            ),
            "severe_flapping": (
                f"Severe STP flapping ({tcn_count} TCNs). Check for link instability, "
                f"failing optics, or spanning-tree timer mismatches."
            ),
            "moderate_flapping": (
                f"Moderate STP flapping ({tcn_count} TCNs). Check for intermittent link issues "
                f"or spanning-tree timer mismatches."
            ),
            "minor_flapping": (
                f"Minor STP flapping ({tcn_count} TCNs). Monitor for escalation. "
                f"Check for occasional link bounces."
            ),
            "normal_churn": (
                f"Normal STP topology change activity ({tcn_count} TCNs). Monitor for escalation."
            ),
        }
        return recs.get(root_cause, "Monitor STP topology changes.")


# Register the rule
register_rule(StpTcnBurstRule())


# --- High Memory Rule ---

class HighMemRule(RuleBase):
    """RCA rule for high_mem alerts."""

    @property
    def alert_kind(self) -> str:
        return "high_mem"

    @property
    def name(self) -> str:
        return "high_mem_v1"

    def execute(self, alert: Alert, session, evidence=None) -> Finding | None:
        device = session.get(Device, alert.device_id)
        if not device:
            return None

        from ..db import Metric
        metrics = []
        if evidence is not None and evidence.metrics:
            metrics = evidence.metrics
        else:
            cutoff = (alert.opened_at or datetime.utcnow()) - timedelta(minutes=15)
            metrics = (
                session.query(Metric)
                .filter(Metric.device_id == device.id, Metric.recorded_at >= cutoff)
                .order_by(Metric.recorded_at.desc())
                .limit(20)
                .all()
            )
            if not metrics:
                metrics = (
                    session.query(Metric)
                    .filter_by(device_id=device.id)
                    .order_by(Metric.recorded_at.desc())
                    .limit(10)
                    .all()
                )

        pcts: list[float] = []
        samples: list[dict] = []
        for m in metrics:
            if isinstance(m, dict):
                mem_used, mem_total = m.get("mem_used"), m.get("mem_total")
                ts = m.get("at")
            else:
                mem_used, mem_total = getattr(m, "mem_used", None), getattr(m, "mem_total", None)
                ts = getattr(m, "recorded_at", None)
            if mem_total and mem_used is not None and mem_total > 0:
                pct = 100.0 * float(mem_used) / float(mem_total)
                pcts.append(pct)
                samples.append({"at": ts, "mem_pct": round(pct, 1), "mem_used": mem_used, "mem_total": mem_total})

        if not pcts:
            # Fallback: parse from alert text
            text = f"{alert.message} {alert.detail or ''}"
            m = re.search(r"(\d+(?:\.\d+)?)\s*%", text)
            if not m:
                return None
            max_mem = avg_mem = float(m.group(1))
            samples = []
        else:
            max_mem = max(pcts)
            avg_mem = sum(pcts) / len(pcts)
            # Alert message may carry the actual reported peak — take the higher signal
            text = f"{alert.message} {alert.detail or ''}"
            m = re.search(r"(\d+(?:\.\d+)?)\s*%", text)
            if m:
                msg_pct = float(m.group(1))
                if msg_pct > max_mem:
                    max_mem = msg_pct
                if msg_pct > avg_mem:
                    avg_mem = (avg_mem + msg_pct) / 2

        if max_mem >= 95:
            root_cause, confidence = "memory_exhaustion", 0.9
            reason = "near_exhaustion"
        elif avg_mem >= 90:
            root_cause, confidence = "sustained_high_memory", 0.8
            reason = "sustained"
        elif max_mem >= 90:
            root_cause, confidence = "memory_spike", 0.75
            reason = "spike"
        else:
            root_cause, confidence = "elevated_memory", 0.6
            reason = "elevated"

        evd: dict = {
            "device": device.name,
            "ip": device.mgmt_ip,
            "avg_mem": round(avg_mem, 1),
            "max_mem": round(max_mem, 1),
            "samples": samples[:5],
            "reason": reason,
        }
        if evidence is not None:
            evd["evidence_quality"] = round(evidence.quality_score(), 2)
            if evidence.related_alerts:
                evd["related_alerts"] = evidence.related_alerts[:8]
            if evidence.syslog:
                evd["recent_syslog"] = [
                    {"at": s.get("at"), "mnemonic": s.get("mnemonic"), "message": (s.get("message") or "")[:140]}
                    for s in evidence.syslog[-6:]
                ]

        rec = {
            "memory_exhaustion": (
                f"{device.name} memory at exhaustion ({max_mem:.0f}%). Check for memory leaks, "
                f"large routing tables, or core dumps. Consider restart of control plane processes."
            ),
            "sustained_high_memory": (
                f"{device.name} sustained high memory ({avg_mem:.0f}% avg). Monitor trend; "
                f"investigate processes consuming memory."
            ),
            "memory_spike": (
                f"{device.name} memory spike to {max_mem:.0f}%. Often caused by routing reconvergence "
                f"or large config push. Monitor for recurrence."
            ),
            "elevated_memory": (
                f"{device.name} memory elevated ({max_mem:.0f}%). Monitor trend."
            ),
        }.get(root_cause, "Monitor memory utilization.")

        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=f"{device.name} ({device.mgmt_ip}) high memory: peak {max_mem:.1f}%",
            details=evd,
            confidence=confidence,
            timeline=[],
            affected_devices=[device.id],
            recommendation=rec,
            rule_name=self.name,
        )


register_rule(HighMemRule())


# --- Syslog Error Rule ---

# Severity classifiers for free-form syslog_error alerts
_CRIT_RE = re.compile(
    r"\b(crit(?:ical)?|emergency|alert|fatal|segfault|crash|core dump|traceback|panic|exception|failed|failure|error|err)\b",
    re.IGNORECASE,
)
_WARN_RE = re.compile(
    r"\b(warn(?:ing)?|deprecated|retry|timeout|unreachable|refused|denied|mismatch|dup(?:licate)?)\b",
    re.IGNORECASE,
)
_REBOOT_RE = re.compile(
    r"\b(reload|reboot(?:ed)?|restart(?:ed)?|boot(?:ed)?|power(?:ed)?\s*on|cold\s*start|line\s*proto(?:col)?\s*down.*changed\s*state\s*to\s*up)\b",
    re.IGNORECASE,
)
_IFACE_RE = re.compile(
    r"interface\s+([A-Za-z][A-Za-z0-9/.:-]+)",
    re.IGNORECASE,
)


class SyslogErrorRule(RuleBase):
    """RCA rule for syslog_error alerts — classifies severity and extracts context."""

    @property
    def alert_kind(self) -> str:
        return "syslog_error"

    @property
    def name(self) -> str:
        return "syslog_error_v1"

    def execute(self, alert: Alert, session, evidence=None) -> Finding | None:
        device = session.get(Device, alert.device_id) if alert.device_id else None
        text = " ".join(filter(None, [alert.message, alert.detail])).strip()
        if not text:
            return None

        severity = "warn" if _WARN_RE.search(text) else "info"
        if _CRIT_RE.search(text):
            severity = "critical"

        reboot = bool(_REBOOT_RE.search(text))
        if evidence is not None and evidence.reboot_suspected:
            reboot = True

        iface_m = _IFACE_RE.search(text)
        iface_name = iface_m.group(1) if iface_m else None

        # Mnemonic / facility from evidence or detail
        mnemonic = None
        if evidence is not None:
            for s in evidence.syslog:
                if s.get("mnemonic"):
                    mnemonic = s["mnemonic"]
                    break

        if severity == "critical":
            root_cause = "critical_syslog_event"
            confidence = 0.75
            rec = (
                "Critical syslog event detected. Review device logs and correlate with "
                "change windows or peer alerts before remediating."
            )
        elif severity == "warn":
            root_cause = "warning_syslog_event"
            confidence = 0.6
            rec = "Warning-level syslog event. Monitor for escalation or repeated occurrences."
        else:
            root_cause = "syslog_notification"
            confidence = 0.5
            rec = "Informational syslog event. No immediate action required unless pattern repeats."

        if reboot:
            root_cause = "device_reboot"
            confidence = max(confidence, 0.85)
            rec = (
                "Device reboot/restart indicated. Verify uptime, check for crash dumps, "
                "and confirm whether restart was planned."
            )
            summary = f"{device.name if device else 'device'} rebooted: {text[:160]}"
        elif iface_name and severity == "critical":
            root_cause = "interface_fault"
            confidence = max(confidence, 0.8)
            rec = f"Critical event on {iface_name}. Check physical layer, optics, and peer device."
            summary = f"Critical syslog on {iface_name}: {text[:160]}"
        else:
            name = device.name if device else (alert.message or "syslog")
            summary = f"{name} syslog ({severity}): {text[:160]}"

        evd: dict = {
            "severity_class": severity,
            "raw_message": text[:500],
            "mnemonic": mnemonic,
            "interface": iface_name,
            "reboot_suspected": reboot,
        }
        if alert.detail:
            evd["detail"] = alert.detail[:400]
        if evidence is not None:
            evd["evidence_quality"] = round(evidence.quality_score(), 2)
            if evidence.related_alerts:
                evd["related_alerts"] = evidence.related_alerts[:8]
            if evidence.syslog:
                evd["correlated_syslog"] = [
                    {"at": s.get("at"), "mnemonic": s.get("mnemonic"), "severity": s.get("severity"),
                     "message": (s.get("message") or "")[:160]}
                    for s in evidence.syslog[:10]
                ]
            if evidence.interface_flaps:
                evd["interface_flaps"] = evidence.interface_flaps[:5]

        timeline: list[Event] = []
        if evidence is not None:
            for s in evidence.syslog[:8]:
                if not s.get("at"):
                    continue
                try:
                    ts = datetime.fromisoformat(s["at"])
                except Exception:
                    continue
                timeline.append(Event(
                    timestamp=ts,
                    source="syslog",
                    event_type="syslog",
                    description=f"[{s.get('mnemonic') or 'msg'}] {(s.get('message') or '')[:140]}",
                    raw_data={"severity": s.get("severity")},
                ))
            timeline.sort(key=lambda e: e.timestamp or datetime.min)

        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=root_cause,
            summary=summary,
            details=evd,
            confidence=confidence,
            timeline=timeline,
            affected_devices=[alert.device_id] if alert.device_id else [],
            recommendation=rec,
            rule_name=self.name,
        )


register_rule(SyslogErrorRule())


# --- Fallback Rule (for unknown alert kinds) ---

class FallbackRule(RuleBase):
    """Fallback rule that returns an evidence-rich indeterminate finding."""
    
    @property
    def alert_kind(self) -> str:
        return "*"
    
    @property
    def name(self) -> str:
        return "fallback_v1"
    
    def execute(self, alert: Alert, session, evidence=None) -> Finding:
        details: dict = {
            "message": alert.message,
            "detail": alert.detail,
            "alert_kind": alert.kind,
        }
        timeline: list[Event] = []
        if evidence is not None:
            details["evidence_quality"] = round(evidence.quality_score(), 2)
            if evidence.related_alerts:
                details["related_alerts"] = evidence.related_alerts[:8]
                kinds = sorted({r.get("kind") for r in evidence.related_alerts if r.get("kind")})
                if kinds:
                    details["correlated_kinds"] = kinds
            if evidence.syslog:
                details["recent_syslog"] = [
                    {"at": s.get("at"), "mnemonic": s.get("mnemonic"), "message": (s.get("message") or "")[:140]}
                    for s in evidence.syslog[-6:]
                ]
            if evidence.topology_events:
                details["topology_events"] = evidence.topology_events[:6]
            if evidence.notes:
                details["evidence_notes"] = evidence.notes[:6]
            for s in evidence.syslog[:6]:
                if not s.get("at"):
                    continue
                try:
                    ts = datetime.fromisoformat(s["at"])
                except Exception:
                    continue
                timeline.append(Event(
                    timestamp=ts,
                    source="syslog",
                    event_type="syslog",
                    description=f"[{s.get('mnemonic') or 'msg'}] {(s.get('message') or '')[:140]}",
                    raw_data={},
                ))
            timeline.sort(key=lambda e: e.timestamp or datetime.min)

        n_related = len(evidence.related_alerts) if evidence and evidence.related_alerts else 0
        summary = f"No dedicated RCA rule for {alert.kind}"
        if n_related:
            summary += f"; {n_related} related alert(s) correlated in window"
        summary += "; manual investigation needed"

        return Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=ROOT_CAUSE_INDETERMINATE,
            summary=summary,
            details=details,
            confidence=0.1 if not n_related else 0.2,
            timeline=timeline,
            affected_devices=[alert.device_id] if alert.device_id else [],
            recommendation="Manual investigation required. Review related alerts and device syslog.",
            rule_name=self.name,
        )


# Register fallback (will be used if no specific rule matches)
rule_engine.set_fallback(FallbackRule())