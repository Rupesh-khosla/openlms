"""Verified causal chain builder (Phase 2, RCA v3).

Turns loose evidence into an ordered chain of cause → effect links where
EVERY link is machine-checked:

  temporal            cause happened at/before effect (within max lag)
  adjacency           cause device and effect device are the same box or
                      topology neighbors (skipped when graph unavailable)
  state_consistency   the claimed state actually holds (e.g. peer interface
                      really oper-down, reload really in syslog)

A chain with all applicable checks passing is `verified=True` and can be
shown to an engineer as a proof trail instead of a vibe.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

log = logging.getLogger("openlms.rca.chain")

MAX_CHAIN_EVENTS = 12
MAX_CHAIN_LINKS = 6
MAX_LAG_MIN = 60          # cause older than 60m before effect is stale
EFFECT_SLACK_MIN = 2      # effect may lead cause by ≤2m (clock jitter)


@dataclass
class ChainEvent:
    id: str
    kind: str
    at: datetime | None
    device_id: int | None
    description: str
    ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "at": self.at.isoformat() if self.at else None,
            "device_id": self.device_id,
            "description": self.description,
            "ref": self.ref,
        }


@dataclass
class ChainCheck:
    check: str              # temporal | adjacency | state_consistency
    ok: bool | None         # None = not applicable / skipped
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"check": self.check, "ok": self.ok, "detail": self.detail}


@dataclass
class ChainLink:
    cause: str              # event id
    effect: str
    relation: str
    checks: list[ChainCheck] = field(default_factory=list)

    @property
    def verified(self) -> bool:
        applicable = [c for c in self.checks if c.ok is not None]
        return bool(applicable) and all(c.ok for c in applicable)

    @property
    def failed_checks(self) -> list[ChainCheck]:
        return [c for c in self.checks if c.ok is False]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cause": self.cause,
            "effect": self.effect,
            "relation": self.relation,
            "checks": [c.to_dict() for c in self.checks],
            "verified": self.verified,
        }


@dataclass
class CausalChain:
    events: list[ChainEvent] = field(default_factory=list)
    links: list[ChainLink] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def verified(self) -> bool:
        return bool(self.links) and all(l.verified for l in self.links)

    @property
    def verified_links(self) -> list[ChainLink]:
        return [l for l in self.links if l.verified]

    def summary(self) -> str:
        if not self.links:
            return ""
        by_id = {e.id: e for e in self.events}
        parts: list[str] = []
        for link in sorted(
            self.links,
            key=lambda l: (by_id[l.cause].at or datetime.max),
        ):
            c, e = by_id[link.cause], by_id[link.effect]
            parts.append(f"{_fmt(c.at)} {c.description} → {e.description}")
        verdict = "verified" if self.verified else "unverified"
        return f"[{verdict}] " + " | ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "events": [e.to_dict() for e in self.events],
            "links": [l.to_dict() for l in self.links],
            "verified": self.verified,
            "summary": self.summary(),
            "notes": self.notes[:8],
        }


def _fmt(at: datetime | None) -> str:
    return at.strftime("%H:%M:%S") if at else "??:??:??"


def _parse_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            return None
    return None


# cause_kinds → effect_kinds, relation label
_RULES: list[tuple[set[str], set[str], str]] = [
    ({"config_change"},
     {"interface_flap", "topology_event", "interface_down", "interface_error",
      "stp_root_change", "stp_priority_change", "syslog_error", "high_cpu",
      "config_change"},
     "triggered"),
    ({"counter_spike"},
     {"interface_down", "interface_error", "syslog_error"},
     "degraded_before"),
    ({"interface_flap"},
     {"interface_down", "device_down", "stp_root_change", "stp_tcn_burst"},
     "contributed_to"),
    ({"syslog_link_down"},
     {"interface_down", "device_down"},
     "preceded"),
    ({"peer_link_down"},
     {"interface_down", "device_down"},
     "corroborates"),
    ({"syslog_reload"},
     {"device_down"},
     "explains"),
    ({"topology_event"},
     {"stp_root_change", "stp_tcn_burst", "interface_down"},
     "corroborates"),
    ({"interface_down"},
     {"device_down"},
     "escalated_to"),
]


class ChainBuilder:
    def build(self, alert, evidence=None, correlation=None, topology=None) -> CausalChain:
        chain = CausalChain()
        events: list[ChainEvent] = []

        if evidence is not None:
            events.extend(self._evidence_events(alert, evidence))
        if correlation is not None:
            events.extend(self._correlation_events(correlation))

        # Seed alert is the primary effect
        events.append(ChainEvent(
            id="alert",
            kind=alert.kind,
            at=alert.opened_at,
            device_id=alert.device_id,
            description=f"alert {alert.kind}",
            ref=f"alert:{alert.id}",
        ))

        events = self._dedupe(events)[:MAX_CHAIN_EVENTS]
        events.sort(key=lambda e: (e.at or datetime.max, e.id))
        chain.events = events
        chain.links = self._links(events, topology, evidence, chain)
        return chain

    # ---- event extraction --------------------------------------------------

    def _evidence_events(self, alert, evidence) -> list[ChainEvent]:
        out: list[ChainEvent] = []
        dev = alert.device_id

        for i, ev in enumerate(evidence.topology_events or []):
            out.append(ChainEvent(
                id=f"topo:{i}",
                kind="topology_event",
                at=_parse_dt(ev.get("at")),
                device_id=dev,
                description=f"topology {ev.get('kind')}: {(ev.get('summary') or '')[:80]}",
                ref=f"evidence.topology_events[{i}]",
            ))

        for i, msg in enumerate(evidence.syslog or []):
            text = f"{msg.get('mnemonic') or ''} {msg.get('message') or ''}".lower()
            if "reload" in text or "boot" in text or "came online" in text:
                kind = "syslog_reload"
                desc = f"syslog reload marker: {msg.get('mnemonic')}"
            elif "changed state to down" in text or "link down" in text or "down" in text and "link" in text:
                kind = "syslog_link_down"
                desc = f"syslog {msg.get('mnemonic')}: link down"
            else:
                continue
            out.append(ChainEvent(
                id=f"syslog:{i}",
                kind=kind,
                at=_parse_dt(msg.get("at")),
                device_id=dev,
                description=desc,
                ref=f"evidence.syslog[{i}]",
            ))

        for i, flap in enumerate(evidence.interface_flaps or []):
            out.append(ChainEvent(
                id=f"flap:{i}",
                kind="interface_flap",
                at=_parse_dt(flap.get("last_flap")),
                device_id=dev,
                description=f"interface {flap.get('interface')} flapped",
                ref=f"evidence.interface_flaps[{i}]",
            ))

        for i, sp in enumerate(evidence.counter_spikes or []):
            out.append(ChainEvent(
                id=f"counters:{i}",
                kind="counter_spike",
                at=_parse_dt(sp.get("last_at")),
                device_id=dev,
                description=(
                    f"{sp.get('interface')} errors +{sp.get('errors_delta')}"
                    f" crc +{sp.get('crc_delta')} util {sp.get('in_util_pct_max')}%"
                ),
                ref=f"evidence.counter_spikes[{i}]",
            ))

        for i, p in enumerate(evidence.peer_evidence or []):
            state = p.get("interface_state") or {}
            has_down_syslog = any(
                "down" in (s.get("message") or "").lower()
                for s in (p.get("syslog") or [])
            )
            if state.get("oper_status") == "down" or has_down_syslog:
                at = _parse_dt(state.get("last_flap")) or (
                    _parse_dt((p.get("syslog") or [{}])[0].get("at"))
                    if p.get("syslog") else None
                )
                out.append(ChainEvent(
                    id=f"peer:{i}",
                    kind="peer_link_down",
                    at=at,
                    device_id=p.get("resolved_device_id"),
                    description=(
                        f"peer {p.get('neighbor_name')} port "
                        f"{p.get('neighbor_port')} down"
                    ),
                    ref=f"evidence.peer_evidence[{i}]",
                ))

        return out

    def _correlation_events(self, correlation) -> list[ChainEvent]:
        out: list[ChainEvent] = []
        for i, cp in enumerate(correlation.change_points or []):
            if cp.kind == "config_change":
                out.append(ChainEvent(
                    id=f"config:{i}",
                    kind="config_change",
                    at=cp.at,
                    device_id=cp.device_id,
                    description=cp.summary[:100],
                    ref=f"correlation.change_points[{i}]",
                ))
            elif cp.kind == "topology_event":
                out.append(ChainEvent(
                    id=f"cpto:{i}",
                    kind="topology_event",
                    at=cp.at,
                    device_id=cp.device_id,
                    description=cp.summary[:100],
                    ref=f"correlation.change_points[{i}]",
                ))
        return out

    def _dedupe(self, events: list[ChainEvent]) -> list[ChainEvent]:
        seen: set[tuple] = set()
        out: list[ChainEvent] = []
        for e in events:
            key = (e.kind, e.at, e.device_id, e.description)
            if key in seen:
                continue
            seen.add(key)
            out.append(e)
        return out

    # ---- link building + verification --------------------------------------

    def _links(
        self,
        events: list[ChainEvent],
        topology,
        evidence,
        chain: CausalChain,
    ) -> list[ChainLink]:
        by_kind: dict[str, list[ChainEvent]] = {}
        for e in events:
            by_kind.setdefault(e.kind, []).append(e)

        links: list[ChainLink] = []
        used_pairs: set[tuple[str, str]] = set()

        for cause_kinds, effect_kinds, relation in _RULES:
            causes = [e for k in cause_kinds for e in by_kind.get(k, [])]
            causes.sort(key=lambda e: e.at or datetime.min)
            effects = [e for k in effect_kinds for e in by_kind.get(k, [])]
            for cause in causes:
                if len(links) >= MAX_CHAIN_LINKS:
                    break
                effect = next(
                    (x for x in effects
                     if x.id != cause.id
                     and (x.at is None or cause.at is None
                          or x.at >= cause.at - timedelta(minutes=EFFECT_SLACK_MIN))),
                    None,
                )
                if effect is None:
                    # No time-consistent match: still form a candidate so the
                    # temporal check can FAIL EXPLICITLY instead of vanishing.
                    effect = next(
                        (x for x in effects if x.id != cause.id), None
                    )
                if effect is None:
                    continue
                pair = (cause.id, effect.id)
                if pair in used_pairs:
                    continue
                used_pairs.add(pair)
                link = ChainLink(
                    cause=cause.id, effect=effect.id, relation=relation,
                )
                link.checks.append(self._check_temporal(cause, effect))
                link.checks.append(self._check_adjacency(cause, effect, topology, chain))
                link.checks.append(
                    self._check_state(cause, effect, evidence))
                links.append(link)

        if not links:
            chain.notes.append("no_causal_link_candidates")
        elif not any(l.verified for l in links):
            chain.notes.append("links_found_but_checks_failed")
        return links

    def _check_temporal(self, cause: ChainEvent, effect: ChainEvent) -> ChainCheck:
        if cause.at is None or effect.at is None:
            return ChainCheck("temporal", False, "missing timestamp(s) — order unknown")
        lag = (effect.at - cause.at).total_seconds() / 60.0
        if lag < -EFFECT_SLACK_MIN:
            return ChainCheck("temporal", False,
                              f"cause {_fmt(cause.at)} is AFTER effect {_fmt(effect.at)}")
        if lag > MAX_LAG_MIN:
            return ChainCheck("temporal", False,
                              f"cause {lag:.0f}m before effect (>{MAX_LAG_MIN}m stale)")
        return ChainCheck("temporal", True, f"cause {lag:.1f}m before effect")

    def _check_adjacency(self, cause, effect, topology, chain) -> ChainCheck:
        if cause.device_id is None or effect.device_id is None:
            return ChainCheck("adjacency", None, "device unknown — not applicable")
        if cause.device_id == effect.device_id:
            return ChainCheck("adjacency", True, "same device")
        if topology is None:
            return ChainCheck("adjacency", None, "topology graph unavailable")
        try:
            neighbors = topology.neighbors_of(cause.device_id)
            if effect.device_id in neighbors:
                return ChainCheck("adjacency", True, "topology neighbors")
            return ChainCheck("adjacency", False, "not topology neighbors")
        except Exception as exc:
            return ChainCheck("adjacency", None, f"adjacency check error: {exc}")

    def _check_state(self, cause, effect, evidence) -> ChainCheck:
        if evidence is None:
            return ChainCheck("state_consistency", None, "no evidence bundle")
        if cause.kind == "peer_link_down":
            for p in evidence.peer_evidence or []:
                state = p.get("interface_state") or {}
                if p.get("resolved_device_id") == cause.device_id:
                    if state.get("oper_status") == "down":
                        return ChainCheck("state_consistency", True,
                                          "peer interface oper-down confirmed")
                    return ChainCheck("state_consistency", False,
                                      "peer interface NOT oper-down")
            return ChainCheck("state_consistency", None, "peer state not collected")
        if cause.kind == "counter_spike":
            if evidence.counter_spikes:
                return ChainCheck("state_consistency", True,
                                  f"{len(evidence.counter_spikes)} spike(s) recorded")
            return ChainCheck("state_consistency", False, "no counter spikes recorded")
        if cause.kind == "syslog_reload":
            if evidence.reboot_suspected:
                return ChainCheck("state_consistency", True, "reboot corroborated")
            return ChainCheck("state_consistency", None, "reboot not corroborated")
        if cause.kind == "config_change":
            if evidence.config_certainty == "windowed":
                return ChainCheck("state_consistency", True,
                                  "config change inside alert window")
            return ChainCheck("state_consistency", False,
                              f"config certainty={evidence.config_certainty}")
        return ChainCheck("state_consistency", None, "no state predicate defined")


def build_chain(alert, evidence=None, correlation=None, topology=None) -> CausalChain:
    return ChainBuilder().build(
        alert, evidence=evidence, correlation=correlation, topology=topology
    )
