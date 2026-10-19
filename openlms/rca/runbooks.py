"""Device runbooks: concrete, platform-aware steps per root cause.

Every hypothesis's `how` text is generic teaching; this catalog is what the
on-call engineer actually types. Steps are templates with placeholders
({device}, {interface}, {peer_port}...) substituted from the finding context
at request time; unknown placeholders stay visible instead of exploding.
"""
from __future__ import annotations

from typing import Any

# root_cause → base runbook (platform-neutral phrasing + IOS-flavoured cmds)
_RUNBOOKS: dict[str, dict[str, Any]] = {
    "device_unreachable": {
        "title": "Restore device reachability",
        "steps": [
            "Confirm the failure: ping {device} mgmt IP (3x) and check poller status",
            "Check upstream: on the neighbor, show CDP/LLDP detail for the adjacency",
            "Verify management path: traceroute from another management host",
            "If reachable but unresponsive: console/aux access, check 'show processes cpu'",
            "Power-cycle remotely (PDU/AAA) or physically if no response",
            "Confirm: device returns to polled/OK state and last_seen updates",
        ],
        "verification": [
            "ping {device} repeat 5",
            "show lldp neighbors detail | include {device}",
        ],
    },
    "upstream_uplink_failure": {
        "title": "Fix failed uplink toward core/distribution",
        "steps": [
            "Identify the uplink: show cdp neighbors (find local port toward core)",
            "Check both ends: show interface {interface} — status, errors, light levels",
            "Check optics: show interface transceiver (Rx/Tx dBm, invalid bits)",
            "Reseat optic/cable; replace if Rx below -20 dBm or DOM alarms",
            "Verify both ends return up/up and STP settles (no new topology changes)",
        ],
        "verification": [
            "show interface {interface} | include up|down|error",
            "show interface counters errors | include {interface}",
            "show spanning-tree root",
        ],
    },
    "physical_layer_down": {
        "title": "Repair physical layer on the failed interface",
        "steps": [
            "Baseline errors: show interfaces counters errors (CRC/input increments?)",
            "Check state: show interface {interface} — admin vs oper status",
            "If admin-up but oper-down: inspect cable/SFP, reseat, swap port",
            "If CRC climbing: replace cable/optic (dominant real-world cause)",
            "Clear counters after fix: clear counters {interface}",
            "Confirm oper-up and no new error increments for 5 minutes",
        ],
        "verification": [
            "show interface {interface} status",
            "show interfaces counters errors | include {interface}",
            "clear counters {interface}",
        ],
    },
    "peer_side_down": {
        "title": "Coordinate peer-side interface restoration",
        "steps": [
            "Identify peer: show cdp neighbors (neighbor device + port)",
            "Check our side: show interface {interface} (admin/oper, errors)",
            "Check peer side (via peer CLI or RCA peer evidence): interface {peer_port} status",
            "If peer is admin-down: restore with 'no shutdown' on {peer_port}",
            "If peer flapping: escalate to peer owner; check shared physical plant",
            "Confirm the adjacency resumes (CDP entry returns, link up/up)",
        ],
        "verification": [
            "show cdp neighbors | include {peer_name}",
            "show interface {interface} status",
        ],
    },
    "config_caused_down": {
        "title": "Roll back the config change that broke the interface",
        "steps": [
            "Open the config diff recorded in the alert window (RCA config evidence)",
            "Identify the risky lines (shutdown, vlan change, channel-group, STP)",
            "Revert only the offending lines (configure terminal + no <line>)",
            "Bounce the interface if state did not recover: shutdown / no shutdown",
            "Verify service: ping across, counters clean, no new alerts",
        ],
        "verification": [
            "show interface {interface} status",
            "show run interface {interface} | section shutdown",
        ],
    },
    "root_bridge_failure": {
        "title": "Restore STP root stability",
        "steps": [
            "Identify old/new root: show spanning-tree root / show spanning-tree vlan <vlan>",
            "Check old root health: is it up? reachable? still present in topology?",
            "If old root failed: restore it, or promote the intended root deliberately",
            "Set designed priority: spanning-tree vlan <vlan> priority 4096 on intended root",
            "Lower other candidates (8192/16384) so election is deterministic",
            "Confirm a single root per VLAN and stable for 5 minutes",
        ],
        "verification": [
            "show spanning-tree root",
            "show spanning-tree vlan <vlan> bridge | include root",
            "show spanning-tree vlan <vlan> topology change | last 10",
        ],
    },
    "priority_misconfiguration": {
        "title": "Align STP priorities with design",
        "steps": [
            "Audit priorities: show spanning-tree vlan <vlan> bridge priority on all L2 nodes",
            "Compare against design (intended root = 4096/8192)",
            "Fix the unintended root: raise its priority; set intended root lower",
            "Watch for a single, clean re-election (one topology change event)",
            "Document the change (change ticket / config backup)",
        ],
        "verification": [
            "show spanning-tree root",
            "show spanning-tree vlan <vlan> detail | include root id",
        ],
    },
    "topology_flap_induced_election": {
        "title": "Stabilize flapping links, then reconcile STP",
        "steps": [
            "Find the flapper: RCA interface_flaps evidence + show interfaces status",
            "Fix the physical cause first (errors, optic, loop)",
            "Guard access ports: spanning-tree portfast + bpduguard where valid",
            "After stability: show spanning-tree root — confirm intended root",
            "Monitor 15 min for new topology change bursts",
        ],
        "verification": [
            "show interfaces status | include err-disabled|down",
            "show spanning-tree vlan <vlan> topology change",
        ],
    },
    "priority_change_unverified": {
        "title": "Verify the STP priority change against the ticket",
        "steps": [
            "Diff STP history around the alert (RCA topology/config evidence)",
            "Match against the change ticket — intended or not?",
            "If unintended: restore designed priority (see priority_misconfiguration)",
            "If intended: record it so future alerts classify as expected change",
        ],
        "verification": [
            "show spanning-tree root",
            "show run | section spanning-tree",
        ],
    },
    "cpu_saturation_process": {
        "title": "Mitigate CPU saturation",
        "steps": [
            "Identify the hog: show processes cpu sorted (top 5 processes)",
            "Correlate: routing churn? control-plane policing? scan/SSH burst?",
            "If routing churn: dampen flapping routes, verify adjacency stability",
            "Apply CoPP / rate-limit abusive traffic if identifiable",
            "Re-check: one-minute CPU returns toward baseline",
        ],
        "verification": [
            "show processes cpu sorted | include CPU",
            "show processes cpu history",
        ],
    },
    "memory_exhaustion": {
        "title": "Resolve memory exhaustion",
        "steps": [
            "Size it: show processes memory sorted (who holds memory)",
            "Look for growth trend: compare metrics across recent polls",
            "Known leaky process on this image? Check vendor advisory for {device}",
            "If OOM risk imminent: schedule reload in maintenance window",
            "Post-reload: confirm process memory returns to baseline",
        ],
        "verification": [
            "show processes memory sorted | include Processor",
            "show memory summary",
        ],
    },
    "config_misconfiguration": {
        "title": "Review and roll back the bad config change",
        "steps": [
            "Open the windowed config diff (RCA evidence: config_certainty=windowed)",
            "Review every +/- line with the change owner",
            "Revert unintended lines; keep intended ones",
            "Validate protocols/interfaces came back healthy",
            "Archive the corrected config (trigger backup job)",
        ],
        "verification": [
            "show run | section <changed-section>",
            "show ip interface brief",
        ],
    },
    "critical_syslog_event": {
        "title": "Triage the critical syslog fault",
        "steps": [
            "Read the mnemonic from RCA syslog evidence (e.g. LINK-3-UPDOWN, SYS-5-RESTART)",
            "Look up the vendor error message translator for that mnemonic",
            "Apply the vendor-recommended action (often: reload/process restart/optic swap)",
            "Watch for recurrence in syslog for 15 minutes after the fix",
        ],
        "verification": [
            "show logging | include <mnemonic> | last 20",
        ],
    },
    "topology_change_burst": {
        "title": "Stop the STP topology-change storm",
        "steps": [
            "Find the source port: show spanning-tree detail — top talker / TCN source",
            "Likely flapping access port or a loop — inspect error counters there",
            "Apply portfast + bpduguard on access ports; fix or remove loops",
            "Confirm TCN rate drops to zero over 10 minutes",
        ],
        "verification": [
            "show spanning-tree detail | include topology change",
            "show interfaces counters errors | include <tcn-port>",
        ],
    },
    "duplicate_ip_address": {
        "title": "Resolve the duplicate IP conflict",
        "steps": [
            "Identify claimants: show ip arp <ip> and show mac address-table | <mac>",
            "Pinpoint the second claimant (MAC move events in RCA evidence)",
            "Isolate it (shut port / quarantine VLAN) or re-address to a free IP",
            "Verify: single ARP entry, no more IP conflict syslogs",
        ],
        "verification": [
            "show ip arp <ip>",
            "show logging | include duplicate | last 10",
        ],
    },
    "device_reboot": {
        "title": "Verify post-reboot state and crash cause",
        "steps": [
            "Confirm reboot: show version | include uptime (uptime since reload)",
            "Find why: show reload / check syslog CRASH-1 / reason from boot log",
            "Verify services came back: interfaces up, routing adjacencies, STP root",
            "If unexpected crash: capture 'show technical-support' and open vendor case",
            "Watch for repeat reloads (loop) — suspect power/PSU or image bug",
        ],
        "verification": [
            "show version | include uptime|reload",
            "show logging | include CRASH | last 10",
            "show ip interface brief",
        ],
    },
    "indeterminate": {
        "title": "Structured manual investigation",
        "steps": [
            "Start from RCA evidence bundle (syslog, topology, config window)",
            "Check the causal chain panel — which links verified and which failed?",
            "Collect missing evidence: device syslog, neighbor state, recent changes",
            "Escalate to vendor TAC with RCA timeline export if no cause emerges",
        ],
        "verification": [
            "show logging | last 100",
            "show interface status",
        ],
    },
}

# (root_cause, platform) → replacement step list (platform-specific commands)
_PLATFORM_OVERRIDES: dict[tuple[str, str], list[str]] = {
    ("physical_layer_down", "nx-os"): [
        "Baseline errors: show interface counters errors (CRC/input increments?)",
        "Check state: show interface {interface} — admin vs oper status",
        "NX-OS optics: show interface {interface} transceiver detail",
        "Reseat/replace optic or cable; verify light levels",
        "Clear: clear counters {interface}",
        "Confirm oper-up, zero new increments for 5 minutes",
    ],
    ("device_unreachable", "asa"): [
        "Confirm: ping {device} mgmt IP and check ASDM/SSH reachability",
        "ASA path: show route <mgmt-net> — is the management route present?",
        "Check failover state if HA: show failover",
        "Console/serial fallback; reload if hung: reload",
        "Confirm polled/OK state returns",
    ],
    ("cpu_saturation_process", "nx-os"): [
        "Identify the hog: show processes cpu sorted",
        "Ingress policing: show policy-map interface control-plane",
        "Control-plane punt rate: show system internal ethics cpu",
        "Mitigate, then confirm 1-min CPU toward baseline",
    ],
}

# Rule-engine root causes → canonical runbook template. Rules emit ~45
# cause ids (link_down, cpu_spike, major_reconfigure, ...) — every one must
# resolve to concrete steps, not the indeterminate fallback.
_ALIASES: dict[str, str] = {
    # reachability / link state
    "device_down": "device_unreachable",
    "persistent_failure": "device_unreachable",
    "uplink_down": "upstream_uplink_failure",
    "uplink_failure": "upstream_uplink_failure",
    "upstream_failure": "upstream_uplink_failure",
    "link_down": "physical_layer_down",
    "link_flap": "physical_layer_down",
    "interface_recovery": "physical_layer_down",
    "errdisabled_unknown": "physical_layer_down",
    "neighbor_down": "peer_side_down",
    # flapping
    "flapping_device": "topology_flap_induced_election",
    "minor_flapping": "physical_layer_down",
    "moderate_flapping": "physical_layer_down",
    "severe_flapping": "physical_layer_down",
    "massive_flapping": "physical_layer_down",
    # cpu / load
    "cpu_saturation": "cpu_saturation_process",
    "cpu_spike": "cpu_saturation_process",
    "sustained_high_load": "cpu_saturation_process",
    "elevated_load": "cpu_saturation_process",
    # config
    "major_reconfigure": "config_misconfiguration",
    "moderate_change": "config_misconfiguration",
    "minor_tweak": "config_misconfiguration",
    "initial_config": "config_misconfiguration",
    "misconfiguration": "config_misconfiguration",
    # STP
    "root_bridge_elected": "root_bridge_failure",
    "root_bridge_lost": "root_bridge_failure",
    "root_bridge_change": "root_bridge_failure",
    "priority_change": "priority_misconfiguration",
    "intentional_root_promotion": "priority_change_unverified",
    "intentional_root_demotion": "priority_change_unverified",
    "normal_churn": "topology_change_burst",
    # address anomalies
    "ip_reuse_after_failure": "duplicate_ip_address",
    "virtualization_multiple_macs": "duplicate_ip_address",
    # syslog family
    "warning_syslog_event": "critical_syslog_event",
    "syslog_notification": "critical_syslog_event",
}


class _SafeDict(dict):
    def __missing__(self, key: str) -> str:  # keep placeholder visible
        return "{" + key + "}"


def get_runbook(
    root_cause: str,
    platform: str | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return {root_cause, platform, title, steps, verification, matched}.

    Falls back platform-generic → indeterminate; placeholders outside the
    provided context are left as visible {tokens} rather than raising.
    """
    ctx = _SafeDict({
        "device": "<device>",
        "interface": "<interface>",
        "peer_port": "<peer-port>",
        "peer_name": "<peer>",
    })
    if context:
        ctx.update({k: v for k, v in context.items() if v})

    canonical = _ALIASES.get(root_cause, root_cause)
    entry = _RUNBOOKS.get(canonical)
    matched = entry is not None
    if entry is None:
        entry = _RUNBOOKS["indeterminate"]

    plat = (platform or "").lower()
    steps = _PLATFORM_OVERRIDES.get((canonical, plat), entry["steps"])

    return {
        "root_cause": root_cause,
        "platform": platform or "unknown",
        "title": entry["title"],
        "steps": [s.format_map(ctx) for s in steps],
        "verification": [s.format_map(ctx) for s in entry["verification"]],
        "matched": matched,
    }


def known_root_causes() -> list[str]:
    return sorted(_RUNBOOKS)


def known_aliases() -> dict[str, str]:
    return dict(_ALIASES)
