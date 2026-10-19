"""Multi-hypothesis root-cause ranker.

Generates candidate root causes from:
  - alert kind + rule signal
  - topology reverse ranking
  - change-points (config / topology)
  - temporal cluster patterns (storms, kind mix)

Scores each hypothesis with independent evidence fusion (no single source
can push confidence above a ceiling). Returns ranked hypotheses for the UI
and the top hypothesis for the Finding.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from .correlator import CorrelationResult
from .topology_graph import TopologyGraph

log = logging.getLogger("openlms.rca.hypothesis")


@dataclass
class ProofItem:
    """One proof-backed claim: WHAT we claim, WHICH source proves it."""
    claim: str
    source: str = ""
    ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"claim": self.claim, "source": self.source, "ref": self.ref}


# Numeric confidence → plain words (never fake precision for humans)
def confidence_label_for(conf: float) -> str:
    if conf >= 0.85:
        return "very high"
    if conf >= 0.70:
        return "high"
    if conf >= 0.50:
        return "moderate"
    if conf >= 0.30:
        return "low"
    return "speculative"


# Sources that count as "hard" proof for a confirmed verdict
_HARD_PROOF_SOURCES = {
    "rule_engine", "evidence.config", "correlator.change_points",
    "evidence.counter_spikes", "causal_chain", "evidence.peer",
}


def verdict_for(h: "Hypothesis") -> str:
    """confirmed | probable | possible | unproven.

    'confirmed' needs BOTH high confidence AND at least one hard,
    independently-verifiable proof item (rule match, windowed config change,
    counter spike, verified causal chain...).
    """
    if h.root_cause == "indeterminate":
        return "unproven"
    hard = sum(1 for p in h.proof if p.source in _HARD_PROOF_SOURCES)
    if h.confidence >= 0.70 and len(h.proof) >= 2 and hard >= 1:
        return "confirmed"
    if h.confidence >= 0.55 and h.proof:
        return "probable"
    if h.confidence >= 0.35:
        return "possible"
    return "unproven"


@dataclass
class Hypothesis:
    root_cause: str
    title: str
    score: float = 0.0
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    evidence_weights: dict[str, float] = field(default_factory=dict)
    device_id: int | None = None
    blast_device_ids: list[int] = field(default_factory=list)
    why: str = ""
    solution: str = ""
    how: str = ""
    rule_signal: str | None = None
    # Phase 2 (RCA v3): proof-backed conclusion fields
    proof: list[ProofItem] = field(default_factory=list)
    verdict: str = "unproven"
    confidence_label: str = ""
    alternatives: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_cause": self.root_cause,
            "title": self.title,
            "score": round(self.score, 4),
            "confidence": round(self.confidence, 4),
            "confidence_label": self.confidence_label or confidence_label_for(self.confidence),
            "verdict": self.verdict,
            "evidence": self.evidence,
            "evidence_weights": self.evidence_weights,
            "proof": [p.to_dict() for p in self.proof],
            "alternatives": self.alternatives,
            "device_id": self.device_id,
            "blast_device_ids": self.blast_device_ids[:20],
            "why": self.why,
            "solution": self.solution,
            "how": self.how,
            "rule_signal": self.rule_signal,
        }


# Kind → default hypothesis templates
_KIND_HYPOTHESES: dict[str, list[dict]] = {
    "device_down": [
        {"root_cause": "device_unreachable", "title": "Device unreachable (power/network/process)",
         "solution": "Verify power, management path, and out-of-band access; power-cycle if safe.",
         "how": "1. Ping/telnet mgmt IP\n2. Check upstream uplink alarms\n3. Power-cycle or console in\n4. Confirm polling resumes"},
        {"root_cause": "upstream_uplink_failure", "title": "Upstream uplink failed causing management loss",
         "solution": "Inspect adjacency and physical uplink toward core/distribution.",
         "how": "1. Check neighbor device alarms\n2. Inspect CDP/LLDP and optics\n3. Clear or replace failed link"},
    ],
    "interface_down": [
        {"root_cause": "physical_layer_down", "title": "Physical layer down (cable/SFP/port)",
         "solution": "Check cable, SFP/optics, and port error counters; replace faulty media.",
         "how": "1. Show interface counters (CRC/input errors)\n2. Reseat or replace optic/cable\n3. Verify oper status returns up"},
        {"root_cause": "peer_side_down", "title": "Peer side administratively/operationally down",
         "solution": "Coordinate with peer device owner; restore peer interface.",
         "how": "1. Identify neighbor via CDP\n2. Check peer oper/admin status\n3. Restore peer or fix mis-config"},
        {"root_cause": "config_caused_down", "title": "Configuration change brought interface down",
         "solution": "Diff config around alert time and roll back unintended change.",
         "how": "1. Open config change near alert\n2. Revert risky lines\n3. Bounce interface if needed"},
    ],
    "stp_root_change": [
        {"root_cause": "root_bridge_failure", "title": "Previous root bridge failed or lost priority",
         "solution": "Restore old root health/priority or promote intended root with explicit priority.",
         "how": "1. Identify old/new root from alert\n2. Check old root reachability\n3. Set spanning-tree priority deliberately\n4. Verify single root per VLAN"},
        {"root_cause": "priority_misconfiguration", "title": "STP priority misconfiguration / unintended promotion",
         "solution": "Align root priorities with design (lowest priority on intended root).",
         "how": "1. Audit local_priority on all switches\n2. Set intended root to 4096/8192\n3. Lower others\n4. Confirm election stability"},
        {"root_cause": "topology_flap_induced_election", "title": "Link/topology flap triggered re-election",
         "solution": "Stabilize flapping links first, then re-check root election.",
         "how": "1. Find flapping interfaces in window\n2. Fix physical/peer issue\n3. Reconcile STP roots"},
    ],
    "stp_priority_change": [
        {"root_cause": "priority_change_unverified", "title": "STP priority changed (intentional or not)",
         "solution": "Verify change against change ticket; restore designed priority.",
         "how": "1. Diff STP history\n2. Match against change record\n3. Restore or document"},
    ],
    "high_cpu": [
        {"root_cause": "cpu_saturation_process", "title": "Process/traffic driving CPU saturation",
         "solution": "Identify top process, mitigate load, schedule maintenance if sustained.",
         "how": "1. show processes cpu\n2. Check routing/protocol churn\n3. Rate-limit or schedule work\n4. Re-check baseline"},
    ],
    "high_mem": [
        {"root_cause": "memory_exhaustion", "title": "Memory exhaustion / leak",
         "solution": "Identify leaking process; plan reload in maintenance window if critical.",
         "how": "1. show memory / processes\n2. Track growth trend\n3. Reload in window if OOM risk"},
    ],
    "config_change": [
        {"root_cause": "config_misconfiguration", "title": "Configuration change caused degradation",
         "solution": "Review diff, roll back unintended lines, re-verify service.",
         "how": "1. Open config diff\n2. Revert bad lines\n3. Validate protocols/interfaces"},
    ],
    "syslog_error": [
        {"root_cause": "critical_syslog_event", "title": "Critical device syslog event",
         "solution": "Triage syslog mnemonic; apply vendor runbook for that fault.",
         "how": "1. Read correlated syslog\n2. Apply vendor runbook\n3. Confirm clear"},
    ],
    "stp_tcn_burst": [
        {"root_cause": "topology_change_burst", "title": "Burst of STP topology changes (instability)",
         "solution": "Find flapping access ports / unidirectional links; enable portfast/bpduguard where valid.",
         "how": "1. Identify flapping ports\n2. Enable portfast/bpduguard on access\n3. Fix physical flaps"},
    ],
    "ipam_duplicate_ip": [
        {"root_cause": "duplicate_ip_address", "title": "Duplicate IP address on network",
         "solution": "Identify conflicting hosts via ARP/MAC; re-address one host.",
         "how": "1. Review ARP/MAC claims\n2. Isolate second claimant\n3. Assign free IP"},
    ],
}


class HypothesisRanker:
    """Build and rank competing root-cause hypotheses."""

    def rank(
        self,
        alert,
        session,
        evidence=None,
        correlation: CorrelationResult | None = None,
        topology: TopologyGraph | None = None,
        rule_finding=None,  # optional baseline Finding from legacy rules
    ) -> list[Hypothesis]:
        seeds = self._seed_hypotheses(alert, rule_finding)
        self._score_all(
            seeds, alert, evidence, correlation, topology, rule_finding
        )
        # Fuse independent sources → confidence
        for h in seeds:
            h.confidence = self._fuse_confidence(h, evidence, correlation, rule_finding)
        seeds.sort(key=lambda h: (-h.confidence, -h.score, h.root_cause))
        # Keep top 5 for UI
        seeds = seeds[:5]
        # Phase 2: proof items → verdicts → alternatives for the leader
        for h in seeds:
            h.proof = self._build_proof(h, evidence, correlation, rule_finding)
            h.confidence_label = confidence_label_for(h.confidence)
            h.verdict = verdict_for(h)
        if seeds:
            self._attach_alternatives(seeds)
        return seeds

    # ---- Phase 2: proof + alternatives ------------------------------------

    @staticmethod
    def _build_proof(h, evidence, correlation, rule_finding) -> list[ProofItem]:
        """Map each evidence label to a human claim + machine-checkable source."""
        items: list[ProofItem] = []
        for label in h.evidence:
            item = HypothesisRanker._label_to_proof(label, evidence, correlation, rule_finding)
            if item:
                items.append(item)
        # Deduplicate by claim, keep order
        seen: set[str] = set()
        out: list[ProofItem] = []
        for p in items:
            if p.claim in seen:
                continue
            seen.add(p.claim)
            out.append(p)
        return out

    @staticmethod
    def _label_to_proof(label, evidence, correlation, rule_finding) -> ProofItem | None:
        if label.startswith("rule:"):
            name = label.split(":", 1)[1]
            return ProofItem(
                claim=f"Rule '{name}' matched this alert signature",
                source="rule_engine", ref=name,
            )
        if label == "kind_in_temporal_cluster":
            kinds = ", ".join(correlation.temporal.kinds[:5]) if correlation else ""
            return ProofItem(
                claim=f"Alert kind appears with other alerts in the same time window ({kinds})",
                source="correlator.temporal", ref="temporal_cluster",
            )
        if label == "alert_storm":
            size = correlation.temporal.size if correlation else "?"
            return ProofItem(
                claim=f"Alert storm: {size} alerts clustered in minutes",
                source="correlator.temporal", ref="storm",
            )
        if label.startswith("config_change_proximity"):
            cp = next(
                (c for c in (correlation.change_points or [])
                 if c.kind == "config_change"), None) if correlation else None
            return ProofItem(
                claim=f"Configuration change {label[label.find('(')+1:-1]} before the alert",
                source="correlator.change_points",
                ref=cp.summary if cp else "config_change",
            )
        if label.startswith("topology_change("):
            cp = next(
                (c for c in (correlation.change_points or [])
                 if c.kind == "topology_event"), None) if correlation else None
            return ProofItem(
                claim="Topology change recorded near the alert time",
                source="correlator.change_points",
                ref=cp.summary if cp else "topology_event",
            )
        if label == "config_diff_present":
            return ProofItem(
                claim="Config diff exists INSIDE the alert window "
                      f"(certainty={getattr(evidence, 'config_certainty', '?')})",
                source="evidence.config", ref="config_diff",
            )
        if label == "reboot_suspected":
            return ProofItem(
                claim="Device shows signs of a recent reboot (uptime/syslog)",
                source="evidence.device", ref="reboot_suspected",
            )
        if label.startswith("interface_flaps("):
            n = label[label.find("(") + 1:-1]
            return ProofItem(
                claim=f"{n} interface flap(s) recorded within an hour of the alert",
                source="evidence.interfaces", ref="interface_flaps",
            )
        if label.startswith("counter_spike("):
            return ProofItem(
                claim=f"Error/CRC counters increased between poll samples: {label[label.find('(')+1:-1]}",
                source="evidence.counter_spikes", ref="counter_spikes",
            )
        if label.startswith("peer_oper_down("):
            name = label[label.find("(") + 1:-1]
            return ProofItem(
                claim=f"Neighbor {name} reports the interconnect port DOWN",
                source="evidence.peer", ref="peer_evidence",
            )
        if label == "peer_state_down_nearby":
            return ProofItem(
                claim="Topology-neighbor interface is down near the alert time",
                source="evidence.peer", ref="peer_evidence",
            )
        if label.startswith("syslog("):
            n = label[label.find("(") + 1:-1]
            return ProofItem(
                claim=f"{n} correlated syslog message(s) in the ±10m window",
                source="evidence.syslog", ref="syslog",
            )
        if label.startswith("related_alerts("):
            n = label[label.find("(") + 1:-1]
            return ProofItem(
                claim=f"{n} related alert(s) fired around the same time",
                source="evidence.related_alerts", ref="related_alerts",
            )
        if label.startswith("local_down_ifaces("):
            n = label[label.find("(") + 1:-1]
            return ProofItem(
                claim=f"Topology shows {n} down interface(s) on the alerting device",
                source="topology_graph", ref="reverse_candidates",
            )
        if label.startswith("blast_radius("):
            n = label[label.find("(") + 1:-1]
            return ProofItem(
                claim=f"{n} device(s) sit inside the failure blast radius",
                source="topology_graph", ref="blast_radius",
            )
        # Unknown label → still record it, but with engine as source
        return ProofItem(claim=label, source="engine", ref=label)

    @staticmethod
    def _attach_alternatives(hyps: list[Hypothesis]) -> None:
        """For the leader: why the other candidates lost (honest comparison)."""
        top = hyps[0]
        alts: list[dict] = []
        for other in hyps[1:4]:
            reasons: list[str] = []
            if len(other.proof) < len(top.proof):
                reasons.append(
                    f"weaker proof ({len(other.proof)} vs {len(top.proof)} items)"
                )
            if other.rule_signal is None and top.rule_signal:
                reasons.append("no matching detection rule")
            if other.confidence < top.confidence - 0.1:
                reasons.append(
                    f"lower confidence ({other.confidence_label or confidence_label_for(other.confidence)}"
                    f" vs {top.confidence_label})"
                )
            if not reasons:
                reasons.append("fewer independent sources corroborate it")
            alts.append({
                "root_cause": other.root_cause,
                "title": other.title,
                "confidence": round(other.confidence, 4),
                "confidence_label": other.confidence_label,
                "verdict": other.verdict,
                "why_not": "; ".join(reasons),
            })
        top.alternatives = alts

    def _seed_hypotheses(self, alert, rule_finding) -> list[Hypothesis]:
        out: list[Hypothesis] = []
        templates = _KIND_HYPOTHESES.get(alert.kind, [])
        for t in templates:
            out.append(Hypothesis(
                root_cause=t["root_cause"],
                title=t["title"],
                solution=t.get("solution", ""),
                how=t.get("how", ""),
                device_id=alert.device_id,
                why="",
            ))
        # Rule signal becomes a strong seed if present
        if rule_finding is not None:
            rc = rule_finding.root_cause
            existing = next((h for h in out if h.root_cause == rc), None)
            if existing is None:
                out.insert(0, Hypothesis(
                    root_cause=rc,
                    title=rule_finding.summary or rc.replace("_", " "),
                    solution=rule_finding.recommendation or "",
                    how="",
                    device_id=alert.device_id,
                    rule_signal=rule_finding.rule_name,
                ))
            else:
                existing.rule_signal = rule_finding.rule_name
                if rule_finding.recommendation and not existing.solution:
                    existing.solution = rule_finding.recommendation
            # Give the rule-matched hypothesis a base score bump
            for h in out:
                if h.root_cause == rc:
                    h.score += 2.0
                    h.evidence.append(f"rule:{rule_finding.rule_name}")
                    h.evidence_weights["rule"] = 1.0
        if not out:
            out.append(Hypothesis(
                root_cause="indeterminate",
                title="Insufficient signal — manual investigation",
                solution="Gather syslog, topology, and recent changes.",
                how="1. Collect device syslog\n2. Check neighbors\n3. Review last config change",
                device_id=alert.device_id,
            ))
        return out

    def _score_all(self, hyps, alert, evidence, correlation, topology, rule_finding) -> None:
        corr_sources = set(correlation.sources) if correlation else set()

        for h in hyps:
            # --- Kind alignment with correlated kinds
            if correlation and correlation.temporal.kinds:
                if alert.kind in correlation.temporal.kinds and correlation.temporal.size > 1:
                    h.score += 0.5
                    h.evidence.append("kind_in_temporal_cluster")
                    h.evidence_weights["temporal"] = 0.5

            # --- Storm elevates systemic hypotheses
            if correlation and correlation.temporal.is_storm:
                if h.root_cause in (
                    "device_unreachable", "upstream_uplink_failure",
                    "root_bridge_failure", "topology_flap_induced_election",
                    "topology_change_burst",
                ):
                    h.score += 0.8
                    h.evidence.append("alert_storm")
                    h.evidence_weights["storm"] = 0.8

            # --- Change points
            if correlation and correlation.change_points:
                config_cps = [c for c in correlation.change_points if c.kind == "config_change"]
                topo_cps = [c for c in correlation.change_points if c.kind == "topology_event"]
                if config_cps and h.root_cause in (
                    "config_misconfiguration", "config_caused_down",
                    "priority_misconfiguration", "priority_change_unverified",
                ):
                    w = max(c.weight for c in config_cps)
                    h.score += 1.0 * w
                    h.evidence.append(f"config_change_proximity({config_cps[0].minutes_before}m)")
                    h.evidence_weights["config"] = w
                if topo_cps and h.root_cause in (
                    "root_bridge_failure", "topology_flap_induced_election",
                    "topology_change_burst", "physical_layer_down", "peer_side_down",
                ):
                    w = max(c.weight for c in topo_cps)
                    h.score += 0.7 * w
                    h.evidence.append(f"topology_change({topo_cps[0].summary[:40]})")
                    h.evidence_weights["topology_event"] = w

            # --- Evidence signals
            if evidence is not None:
                if evidence.reboot_suspected and h.root_cause in (
                    "device_unreachable", "root_bridge_failure",
                ):
                    h.score += 0.9
                    h.evidence.append("reboot_suspected")
                    h.evidence_weights["reboot"] = 0.9
                if evidence.interface_flaps and h.root_cause in (
                    "physical_layer_down", "peer_side_down",
                    "topology_flap_induced_election", "topology_change_burst",
                ):
                    h.score += 0.7
                    h.evidence.append(f"interface_flaps({len(evidence.interface_flaps)})")
                    h.evidence_weights["flaps"] = 0.7
                if (evidence.config_diff
                        and evidence.config_certainty == "windowed"
                        and (h.root_cause.startswith("config")
                             or h.root_cause.startswith("priority"))):
                    h.score += 0.5
                    h.evidence.append("config_diff_present")
                    h.evidence_weights["config_diff"] = 0.5
                if evidence.syslog and h.root_cause in (
                    "critical_syslog_event", "device_unreachable",
                ):
                    h.score += 0.3
                    h.evidence.append(f"syslog({len(evidence.syslog)})")
                    h.evidence_weights["syslog"] = 0.3
                if evidence.related_alerts and len(evidence.related_alerts) >= 2:
                    h.score += 0.4
                    h.evidence.append(f"related_alerts({len(evidence.related_alerts)})")
                    h.evidence_weights["related"] = 0.4
                # --- Phase 1d counter spikes → physical fault hypothesis
                err_spikes = [
                    s for s in (evidence.counter_spikes or [])
                    if (s.get("errors_delta") or 0) > 0 or (s.get("crc_delta") or 0) > 0
                ]
                if err_spikes and h.root_cause in (
                    "physical_layer_down", "peer_side_down",
                ):
                    worst = err_spikes[0]
                    h.score += 0.6
                    h.evidence.append(
                        f"counter_spike({worst.get('interface')},"
                        f"+{worst.get('errors_delta')}err)"
                    )
                    h.evidence_weights["counters"] = 0.6
                # --- Phase 1b peer evidence → peer-side hypothesis
                peer_down = [
                    p for p in (evidence.peer_evidence or [])
                    if ((p.get("interface_state") or {}).get("oper_status") == "down")
                    or any("down" in (s.get("message") or "").lower()
                           for s in (p.get("syslog") or []))
                ]
                if peer_down and h.root_cause == "peer_side_down":
                    h.score += 0.7
                    h.evidence.append(
                        f"peer_oper_down({peer_down[0].get('neighbor_name')})"
                    )
                    h.evidence_weights["peer"] = 0.7
                elif peer_down and h.root_cause in (
                    "physical_layer_down", "upstream_uplink_failure",
                ):
                    h.score += 0.3
                    h.evidence.append("peer_state_down_nearby")
                    h.evidence_weights["peer"] = 0.3

            # --- Topology reverse ranking
            if topology is not None and alert.device_id:
                cands = topology.reverse_candidates([alert.device_id], max_hops=2)
                top = cands[0] if cands else None
                if top and top.get("device_id") == alert.device_id and top.get("down_interfaces"):
                    if h.root_cause in ("physical_layer_down", "device_unreachable"):
                        h.score += 0.5
                        h.evidence.append(f"local_down_ifaces({top['down_interfaces']})")
                        h.evidence_weights["topology_local"] = 0.5
                # blast radius attached to highest-scoring systemic hyps
                if h.root_cause in ("device_unreachable", "upstream_uplink_failure", "root_bridge_failure"):
                    blast = topology.blast_radius(alert.device_id, 2)
                    h.blast_device_ids = [b["device_id"] for b in blast]
                    if len(h.blast_device_ids) >= 2:
                        h.score += 0.3
                        h.evidence.append(f"blast_radius({len(h.blast_device_ids)})")
                        h.evidence_weights["blast"] = 0.3

            # --- Why text
            if not h.why:
                bits = [h.title]
                if h.evidence:
                    bits.append("Supported by: " + ", ".join(h.evidence[:6]))
                h.why = ". ".join(bits) + "."

    def _fuse_confidence(
        self,
        h: Hypothesis,
        evidence,
        correlation: CorrelationResult | None,
        rule_finding,
    ) -> float:
        """Independent-source fusion. Ceiling scales with number of distinct sources.

        confidence = min(0.97, base_rule + sum(weights) * scale)
        Distinct source categories: rule, temporal, storm, config, topology,
        reboot, flaps, syslog, related, evidence_quality.
        """
        base = 0.15
        if h.rule_signal:
            base = 0.55 if rule_finding else 0.45
        elif h.root_cause == "indeterminate":
            base = 0.12

        # Sum evidence weights but count distinct categories only once per category
        cat_totals: dict[str, float] = {}
        for label, w in h.evidence_weights.items():
            # group related labels
            cat = label
            if label.startswith("topology"):
                cat = "topology"
            elif label in ("flaps", "interface_flaps"):
                cat = "flaps"
            cat_totals[cat] = max(cat_totals.get(cat, 0.0), float(w))

        # Evidence quality modulation
        eq = 1.0
        if evidence is not None:
            eq = max(0.5, min(1.0, evidence.quality_score() + 0.3))

        raw = base + sum(cat_totals.values()) * 0.22 * eq
        # Ceiling by number of independent categories (more sources → higher ceiling)
        n_cat = len(cat_totals)
        ceiling = min(0.97, 0.45 + 0.12 * n_cat)
        if h.root_cause == "indeterminate":
            ceiling = min(ceiling, 0.4)
        conf = max(0.05, min(raw, ceiling))

        # Storm alone cannot mint 90% without a rule or change-point
        if n_cat <= 1 and not h.rule_signal:
            conf = min(conf, 0.55)
        return round(conf, 3)


def rank_hypotheses(
    alert,
    session,
    evidence=None,
    correlation=None,
    topology=None,
    rule_finding=None,
) -> list[Hypothesis]:
    return HypothesisRanker().rank(
        alert, session,
        evidence=evidence,
        correlation=correlation,
        topology=topology,
        rule_finding=rule_finding,
    )
