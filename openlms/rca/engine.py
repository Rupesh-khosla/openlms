"""Next-gen RCA engine orchestrator.

Pipeline (2026-grade, topology + temporal-spatial + multi-hypothesis):
  1. Collect multi-source evidence
  2. Build/load topology causal graph
  3. Temporal-spatial correlation + storm + change-points
  4. Run legacy rules as signal generators (still valuable)
  5. Rank competing hypotheses with independent-source fusion
  6. Select top hypothesis → Finding + Conclusion
  7. Optional LLM refine when confidence low
  8. Remember pattern for historical boost

Real-time: enqueue on alert raise via event_bus hook (see worker).
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from ..db import Alert, Device, SessionLocal
from .chain import build_chain
from .correlator import CorrelationResult, correlate_alert
from .evidence import EvidenceBundle, collect_evidence
from .hypothesis import (
    Hypothesis,
    ProofItem,
    confidence_label_for,
    rank_hypotheses,
    verdict_for,
)
from .memory import confidence_boost, remember, seed_from_db, similar
from .models import Conclusion, Event, Finding, ROOT_CAUSE_INDETERMINATE
from .topology_graph import TopologyGraph, get_topology_graph

log = logging.getLogger("openlms.rca.engine")

ENGINE_VERSION = "3.0-proof-backed-causal-chain"


class RCAEngine:
    """Orchestrates modern RCA pipeline and produces a single Finding."""

    def __init__(self):
        self.version = ENGINE_VERSION

    def analyze(
        self,
        alert: Alert,
        session,
        rule_finding: Finding | None = None,
        evidence: EvidenceBundle | None = None,
        correlation: CorrelationResult | None = None,
        topology: TopologyGraph | None = None,
    ) -> Finding | None:
        # Lazy inputs
        if evidence is None:
            try:
                evidence = collect_evidence(alert, session)
            except Exception as e:
                log.warning("evidence failed alert=%s: %s", alert.id, e)
        if topology is None:
            try:
                topology = get_topology_graph()
            except Exception as e:
                log.warning("topology failed alert=%s: %s", alert.id, e)
                topology = None
        if correlation is None:
            try:
                correlation = correlate_alert(alert, session, topology=topology)
            except Exception as e:
                log.warning("correlation failed alert=%s: %s", alert.id, e)
                correlation = CorrelationResult(temporal=__import__(
                    "openlms.rca.correlator", fromlist=["TemporalCluster"]
                ).TemporalCluster())

        # Verified causal chain (Phase 2)
        chain = None
        try:
            chain = build_chain(
                alert, evidence=evidence,
                correlation=correlation, topology=topology,
            )
        except Exception as e:
            log.warning("causal chain failed alert=%s: %s", alert.id, e)

        # Rank hypotheses
        try:
            hyps = rank_hypotheses(
                alert, session,
                evidence=evidence,
                correlation=correlation,
                topology=topology,
                rule_finding=rule_finding,
            )
        except Exception as e:
            log.exception("hypothesis rank failed alert=%s: %s", alert.id, e)
            hyps = []

        if not hyps:
            return rule_finding

        top = hyps[0]

        # Verified causal chain corroborates the selected hypothesis
        # (never lifts 'indeterminate' — that verdict has a hard ceiling)
        if chain is not None and chain.verified and top.root_cause != "indeterminate":
            top.confidence = round(min(0.97, top.confidence + 0.05), 3)
            top.evidence.append("causal_chain_verified")
            top.evidence_weights["causal_chain"] = 0.6
            top.proof.append(ProofItem(
                claim=f"Verified causal chain: {chain.summary()}",
                source="causal_chain", ref="causal_chain",
            ))

        # Historical boost
        boost, notes = confidence_boost(alert.kind, top.root_cause)
        if boost:
            top.confidence = round(min(0.97, top.confidence + boost), 3)
            top.evidence.extend(notes)

        # Recompute verdict/label after boosts so UI shows final values
        for h in hyps:
            h.confidence_label = confidence_label_for(h.confidence)
            h.verdict = verdict_for(h)

        # Merge with rule finding details when rule produced richer summary
        details: dict[str, Any] = {}
        if rule_finding is not None and rule_finding.details:
            details.update(rule_finding.details)
        if evidence is not None:
            details.setdefault("evidence_quality", round(evidence.quality_score(), 2))
            if evidence.related_alerts:
                details["related_alerts"] = evidence.related_alerts[:8]
            if evidence.reboot_suspected:
                details["reboot_suspected"] = True
            if evidence.notes:
                details["evidence_notes"] = evidence.notes[:8]
            if evidence.config_diff_stats:
                details["config_diff_stats"] = evidence.config_diff_stats

        # Engine metadata
        details["engine"] = self.version
        details["hypotheses"] = [h.to_dict() for h in hyps]
        details["selected_hypothesis"] = top.root_cause
        details["verdict"] = top.verdict
        details["confidence_label"] = top.confidence_label
        details["proof"] = [p.to_dict() for p in top.proof]
        details["alternatives"] = top.alternatives
        if chain is not None:
            details["causal_chain"] = chain.to_dict()

        # Phase 3: precedent cases + platform runbook
        platform = None
        if evidence is not None and evidence.device:
            platform = evidence.device.get("platform")
        iface = ""
        peer_name = peer_port = ""
        if evidence is not None:
            if evidence.counter_spikes:
                iface = evidence.counter_spikes[0].get("interface") or ""
            elif evidence.interface_flaps:
                iface = evidence.interface_flaps[0].get("interface") or ""
            if evidence.peer_evidence:
                peer_name = evidence.peer_evidence[0].get("neighbor_name") or ""
                peer_port = evidence.peer_evidence[0].get("neighbor_port") or ""
        try:
            from .cases import match_precedents
            precedents = match_precedents(
                session, alert.kind, top.root_cause, platform=platform, limit=3,
            )
            if precedents:
                details["precedents"] = precedents
                top.proof.append(ProofItem(
                    claim=(
                        f"Matched {len(precedents)} prior incident(s) with the "
                        f"same root cause (last seen {precedents[0].get('last_seen_at')})"
                    ),
                    source="rca_cases",
                    ref=precedents[0].get("fingerprint", ""),
                ))
        except Exception as e:
            log.debug("precedent lookup failed alert=%s: %s", alert.id, e)
        if details.get("precedents"):
            details["proof"] = [p.to_dict() for p in top.proof]

        runbook = None
        try:
            from .runbooks import get_runbook
            runbook = get_runbook(top.root_cause, platform=platform, context={
                "device": self._device_name(session, alert.device_id) or "",
                "interface": iface,
                "peer_name": peer_name,
                "peer_port": peer_port,
            })
            details["runbook"] = runbook
        except Exception as e:
            log.debug("runbook build failed alert=%s: %s", alert.id, e)

        if correlation is not None:
            details["correlation"] = correlation.to_dict()
            details["confidence_sources"] = list(dict.fromkeys(
                (details.get("confidence_sources") or []) + correlation.sources
            ))
        if topology is not None and alert.device_id:
            details["topology_context"] = topology.spatial_context(alert.device_id)
            blast = topology.blast_radius(alert.device_id, 2)
            if blast:
                details["blast_radius"] = blast[:15]

        # Build summary / recommendation from top hypothesis
        summary = top.title
        if rule_finding is not None and rule_finding.summary and top.rule_signal:
            # Prefer specific rule narrative when rule matched this hypothesis
            summary = rule_finding.summary
        device_name = self._device_name(session, alert.device_id)
        if device_name and device_name not in summary:
            summary = f"{device_name}: {summary}"

        recommendation = top.solution or (
            rule_finding.recommendation if rule_finding else None
        ) or "Investigate correlated evidence and restore service."

        # Timeline: correlation + rule timeline
        timeline: list[Event] = []
        if rule_finding is not None:
            timeline.extend(rule_finding.timeline or [])
        if correlation is not None and correlation.temporal.alerts:
            for a in correlation.temporal.alerts[:8]:
                ts = a.get("opened_at")
                if isinstance(ts, str):
                    try:
                        ts = datetime.fromisoformat(ts)
                    except Exception:
                        continue
                if not isinstance(ts, datetime):
                    continue
                timeline.append(Event(
                    timestamp=ts,
                    source=f"alert:{a.get('kind')}",
                    event_type=a.get("kind") or "alert",
                    description=(a.get("message") or "")[:160],
                    raw_data={"id": a.get("id"), "severity": a.get("severity")},
                ))
        if correlation is not None:
            for cp in correlation.change_points[:6]:
                if cp.at:
                    timeline.append(Event(
                        timestamp=cp.at,
                        source=cp.kind,
                        event_type=cp.kind,
                        description=cp.summary[:160],
                        raw_data={"weight": cp.weight, "minutes_before": cp.minutes_before},
                    ))
        if chain is not None:
            for ce in chain.events:
                if ce.at is None:
                    continue
                timeline.append(Event(
                    timestamp=ce.at,
                    source="causal_chain",
                    event_type=ce.kind,
                    description=ce.description[:160],
                    raw_data={"ref": ce.ref, "event_id": ce.id},
                ))
        timeline.sort(key=lambda e: e.timestamp)

        # Affected devices from blast + seeds
        affected = list({alert.device_id} - {None})
        if top.blast_device_ids:
            for d in top.blast_device_ids[:10]:
                if d and d not in affected:
                    affected.append(d)

        affected_vlans: list[int] = []
        if rule_finding is not None:
            affected_vlans = list(rule_finding.affected_vlans or [])

        rule_name = top.rule_signal or (
            rule_finding.rule_name if rule_finding else None
        ) or "topology_hypothesis_v1"

        finding = Finding(
            alert_id=alert.id,
            alert_kind=alert.kind,
            root_cause=top.root_cause,
            summary=summary,
            details=details,
            confidence=float(top.confidence),
            timeline=timeline,
            affected_devices=affected,
            affected_vlans=affected_vlans,
            recommendation=recommendation,
            rule_name=rule_name,
        )

        # Structured conclusion from hypothesis
        finding.conclusion = self._conclusion(
            alert, top, correlation, evidence, finding, chain, runbook)

        # Remember for future similarity
        try:
            remember(finding.to_dict(), alert.kind, device_name)
        except Exception:
            pass

        log.info(
            "RCA engine v%s alert=%s root=%s conf=%.2f hyps=%d storm=%s",
            self.version, alert.id, finding.root_cause, finding.confidence,
            len(hyps),
            bool(correlation and correlation.temporal.is_storm),
        )
        return finding

    def _conclusion(
        self,
        alert: Alert,
        top: Hypothesis,
        correlation: CorrelationResult | None,
        evidence: EvidenceBundle | None,
        finding: Finding,
        chain=None,
        runbook: dict | None = None,
    ) -> Conclusion:
        when = ""
        if correlation and correlation.earliest_signal:
            when = correlation.earliest_signal.isoformat()
        elif alert.opened_at:
            when = alert.opened_at.isoformat()

        impact_bits: list[str] = []
        if top.blast_device_ids:
            impact_bits.append(f"{len(top.blast_device_ids)} device(s) in blast radius")
        if correlation and correlation.temporal.size > 1:
            impact_bits.append(f"{correlation.temporal.size} correlated alerts")
            if correlation.temporal.is_storm:
                impact_bits.append("alert storm")
        if finding.affected_vlans:
            impact_bits.append("VLANs " + ", ".join(str(v) for v in finding.affected_vlans[:6]))
        if evidence and evidence.interface_flaps:
            impact_bits.append("interface instability")
        if not impact_bits:
            impact_bits.append(alert.kind.replace("_", " "))
        impact = "Potential impact: " + ", ".join(impact_bits) + "."

        why_bits = [top.why or top.title]
        if chain is not None and chain.summary():
            why_bits.append(chain.summary())
        if correlation:
            for cp in correlation.change_points[:2]:
                why_bits.append(f"Change-point: {cp.summary} ({cp.minutes_before}m before)")
            if correlation.temporal.is_storm:
                why_bits.append(
                    f"Storm of {correlation.temporal.size} alerts "
                    f"({', '.join(correlation.temporal.kinds[:5])})"
                )
        why = " ".join(why_bits)

        if runbook and runbook.get("steps"):
            steps = "\n".join(
                f"{i}. {s}" for i, s in enumerate(runbook["steps"], 1)
            )
            verify = runbook.get("verification") or []
            if verify:
                steps += "\nVerify: " + " | ".join(verify)
            how = steps
        else:
            how = top.how or (
                "1. Review correlated evidence\n"
                "2. Apply solution\n"
                "3. Verify alert clears and metrics recover"
            )

        basis = [f"proof: {p.claim} [{p.source}]" for p in top.proof[:6]]
        basis.extend(top.evidence[:6])
        if correlation:
            basis.extend(correlation.sources[:6])
        basis = list(dict.fromkeys(basis))
        tail: list[str] = [
            f"verdict={top.verdict} confidence="
            f"{int(round(finding.confidence * 100))}% "
            f"({top.confidence_label or confidence_label_for(finding.confidence)})"
        ]
        if chain is not None:
            tail.append(
                f"causal_chain={'verified' if chain.verified else 'unverified'}"
            )
        tail.append(f"engine={self.version}")
        # Evidence may overflow the 12-entry cap; the verdict/chain/engine
        # summary tail must never be truncated away.
        keep = max(0, 12 - len(tail))

        return Conclusion(
            problem=f"{alert.kind}: {top.title}",
            when=when,
            impact=impact,
            why=why,
            solution=top.solution or finding.recommendation or "",
            how=how,
            confidence_basis=basis[:keep] + tail,
        )

    @staticmethod
    def _device_name(session, device_id: int | None) -> str | None:
        if not device_id:
            return None
        d = session.get(Device, device_id)
        return d.name if d else None


# Singleton
rca_engine = RCAEngine()


def analyze_alert(alert: Alert, session, rule_finding: Finding | None = None) -> Finding | None:
    """Convenience: run modern engine (optionally after a rule finding)."""
    return rca_engine.analyze(alert, session, rule_finding=rule_finding)
