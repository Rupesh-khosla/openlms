"""Centralized settings service with a registry of all configurable settings.

The registry defines every user-tuneable setting with metadata (type, group,
label, default, min/max, options).  The DB stores only key/value overrides;
missing keys fall back to the registry default.
"""
from __future__ import annotations

import logging
from typing import Any

from ..db import Setting, SessionLocal, commit_with_retry

log = logging.getLogger("openlms.settings")

# Legacy alias for backward compatibility
DNS_ENABLED_KEY = "dns.enabled"

# --------------------------------------------------------------------------- #
# Settings registry
# --------------------------------------------------------------------------- #

SETTINGS_REGISTRY: dict[str, dict[str, Any]] = {
    # ---- IPAM ------------------------------------------------------------- #
    "ipam.arp_expire_minutes": {
        "group": "IPAM",
        "label": "ARP Entry Expiry (minutes)",
        "type": "number",
        "default": "15",
        "min": "1",
        "max": "1440",
        "description": "Delete ARP rows not seen for this many minutes. The effective horizon auto-extends to at least 2x the tracking collection cycle so rows are never swept before their device is re-collected.",
    },
    "ipam.cache_ttl_seconds": {
        "group": "IPAM",
        "label": "Subnet Cache TTL (seconds)",
        "type": "number",
        "default": "30",
        "min": "0",
        "max": "600",
        "description": "How long derived subnet lists are cached before recompute (0 = no cache).",
    },

    # ---- Poller ---------------------------------------------------------- #
    "poller.cpu_warn": {
        "group": "Poller",
        "label": "CPU Warning Threshold (%)",
        "type": "number",
        "default": "85",
        "min": "1",
        "max": "100",
        "description": "Trigger alert when device CPU exceeds this percentage.",
    },
    "poller.mem_warn": {
        "group": "Poller",
        "label": "Memory Warning Threshold (%)",
        "type": "number",
        "default": "90",
        "min": "1",
        "max": "100",
        "description": "Trigger alert when device memory exceeds this percentage.",
    },
    "poller.batch_size": {
        "group": "Poller",
        "label": "Batch Size",
        "type": "number",
        "default": "12",
        "min": "1",
        "max": "200",
        "description": "Number of devices polled per batch cycle.",
    },
    "poller.max_workers": {
        "group": "Poller",
        "label": "Max Workers",
        "type": "number",
        "default": "3",
        "min": "1",
        "max": "50",
        "description": "Parallel threads for polling devices.",
    },
    "poller.backoff_minutes": {
        "group": "Poller",
        "label": "Backoff Schedule (minutes, comma-separated)",
        "type": "string",
        "default": "5,15,60,360,360",
        "description": "Exponential backoff sequence for unreachable devices.",
    },
    "counters.enabled": {
        "group": "Poller",
        "label": "Collect Interface Counters",
        "type": "boolean",
        "default": "true",
        "description": "Poll error/CRC/utilization counters each cycle (feeds RCA physical-layer proof).",
    },
    "counters.util_threshold": {
        "group": "Poller",
        "label": "Counter Utilization Threshold (%)",
        "type": "number",
        "default": "10",
        "min": "1",
        "max": "100",
        "description": "Store counter rows for ports at/above this utilization (nonzero errors always stored).",
    },
    "counters.retention_days": {
        "group": "Poller",
        "label": "Counter Retention (days)",
        "type": "number",
        "default": "7",
        "min": "1",
        "max": "90",
        "description": "Interface counter rows older than this are pruned.",
    },

    # ---- Ping Service ---------------------------------------------------- #
    "ping.fail_threshold": {
        "group": "Ping Service",
        "label": "Fail Threshold",
        "type": "number",
        "default": "3",
        "min": "1",
        "max": "100",
        "description": "Consecutive ping failures before marking device down.",
    },
    "ping.interval": {
        "group": "Ping Service",
        "label": "Ping Interval (seconds)",
        "type": "number",
        "default": "1.0",
        "min": "0.5",
        "max": "60",
        "description": "Seconds between ping cycles.",
    },
    "ping.workers": {
        "group": "Ping Service",
        "label": "Max Workers",
        "type": "number",
        "default": "20",
        "min": "1",
        "max": "200",
        "description": "Parallel ping threads.",
    },
    "ping.timeout": {
        "group": "Ping Service",
        "label": "Timeout (seconds)",
        "type": "number",
        "default": "3",
        "min": "1",
        "max": "30",
        "description": "Subprocess timeout for each ping command.",
    },
    "ping.up_threshold": {
        "group": "Ping Service",
        "label": "Recovery Threshold",
        "type": "number",
        "default": "2",
        "min": "1",
        "max": "100",
        "description": "Consecutive successful pings before a down device is marked up again.",
    },

    # ---- Retention -------------------------------------------------------- #
    "retention.enabled": {
        "group": "Retention",
        "label": "Enable Automatic Pruning",
        "type": "boolean",
        "default": "true",
        "description": "Run the scheduled retention job that trims historical data.",
    },
    "retention.interval_hours": {
        "group": "Retention",
        "label": "Prune Interval (hours)",
        "type": "number",
        "default": "24",
        "min": "1",
        "max": "720",
        "description": "How often the retention job runs.",
    },
    "retention.alerts_days": {
        "group": "Retention",
        "label": "Cleared Alerts (days)",
        "type": "number",
        "default": "30",
        "min": "1",
        "max": "3650",
        "description": "Delete cleared alerts older than this. Active alerts are never pruned.",
    },
    "retention.stp_history_days": {
        "group": "Retention",
        "label": "STP History (days)",
        "type": "number",
        "default": "30",
        "min": "1",
        "max": "3650",
        "description": "Delete STP snapshots older than this.",
    },
    "retention.metrics_days": {
        "group": "Retention",
        "label": "Metrics (days)",
        "type": "number",
        "default": "30",
        "min": "1",
        "max": "3650",
        "description": "Delete polled metrics older than this.",
    },
    "retention.syslog_days": {
        "group": "Retention",
        "label": "Syslog DB Rows (days)",
        "type": "number",
        "default": "30",
        "min": "1",
        "max": "3650",
        "description": "Delete searchable syslog rows older than this. The on-disk archive is retained separately.",
    },
    "retention.syslog_archive_days": {
        "group": "Retention",
        "label": "Syslog Archive (days)",
        "type": "number",
        "default": "120",
        "min": "1",
        "max": "3650",
        "description": "Keep daily syslog files on disk for this many days (90 minimum is recommended for a 3-month record).",
    },
    "retention.syslog_compress_after_days": {
        "group": "Retention",
        "label": "Compress Syslog After (days)",
        "type": "number",
        "default": "7",
        "min": "0",
        "max": "365",
        "description": "Gzip daily syslog files older than this. Set 0 to keep plain text files.",
    },
    "retention.topology_events_days": {
        "group": "Retention",
        "label": "Topology Events (days)",
        "type": "number",
        "default": "30",
        "min": "1",
        "max": "3650",
        "description": "Delete topology change events older than this.",
    },
    "retention.job_runs_days": {
        "group": "Retention",
        "label": "Job Runs (days)",
        "type": "number",
        "default": "30",
        "min": "1",
        "max": "3650",
        "description": "Delete finished job runs older than this.",
    },
    "retention.config_versions_per_device": {
        "group": "Retention",
        "label": "Config Versions per Device",
        "type": "number",
        "default": "20",
        "min": "1",
        "max": "1000",
        "description": "Keep at most this many configuration versions per device.",
    },
    "alerts.reopen_cooldown_seconds": {
        "group": "Live Alerts",
        "label": "Alert Reopen Cooldown (seconds)",
        "type": "number",
        "default": "300",
        "min": "0",
        "max": "86400",
        "description": "Reuse a recently cleared alert row instead of inserting a new one when the same condition flaps.",
    },
    "jobs.stuck_hours": {
        "group": "Jobs",
        "label": "Stuck Run Timeout (hours)",
        "type": "number",
        "default": "2",
        "min": "1",
        "max": "72",
        "description": "Runs left in 'running' longer than this are marked failed at startup.",
    },

    # ---- User Tracking --------------------------------------------------- #
    "tracking.batch_size": {
        "group": "User Tracking",
        "label": "Batch Size",
        "type": "number",
        "default": "16",
        "min": "1",
        "max": "200",
        "description": "Number of devices collected per tracking batch cycle.",
    },
    "tracking.max_workers": {
        "group": "User Tracking",
        "label": "Max Workers",
        "type": "number",
        "default": "2",
        "min": "1",
        "max": "50",
        "description": "Parallel threads for tracking collection.",
    },
    "tracking.stale_minutes": {
        "group": "User Tracking",
        "label": "Stale Expiry (minutes)",
        "type": "number",
        "default": "30",
        "min": "5",
        "max": "1440",
        "description": "MAC/ARP entries older than this are pruned.",
    },

    # ---- Routing --------------------------------------------------------- #
    "routing.batch_size": {
        "group": "Routing",
        "label": "Batch Size",
        "type": "number",
        "default": "8",
        "min": "1",
        "max": "200",
        "description": "Devices per routing table collection batch.",
    },
    "routing.max_workers": {
        "group": "Routing",
        "label": "Max Workers",
        "type": "number",
        "default": "2",
        "min": "1",
        "max": "50",
        "description": "Parallel threads for routing collection.",
    },
    "routing.stale_minutes": {
        "group": "Routing",
        "label": "Stale Expiry (minutes)",
        "type": "number",
        "default": "30",
        "min": "5",
        "max": "1440",
        "description": "Route entries older than this are pruned.",
    },

    # ---- Topology / STP -------------------------------------------------- #
    "topology.tc_burst_threshold": {
        "group": "Topology & STP",
        "label": "TC Burst Threshold",
        "type": "number",
        "default": "10",
        "min": "1",
        "max": "1000",
        "description": "Topology change events per minute to trigger burst alert.",
    },
    "topology.batch_size": {
        "group": "Topology & STP",
        "label": "Batch Size",
        "type": "number",
        "default": "20",
        "min": "1",
        "max": "200",
        "description": "Devices per STP collection batch.",
    },
    "topology.max_workers": {
        "group": "Topology & STP",
        "label": "Max Workers",
        "type": "number",
        "default": "4",
        "min": "1",
        "max": "50",
        "description": "Parallel threads for STP collection.",
    },
    "topology.stale_threshold": {
        "group": "Topology & STP",
        "label": "Neighbor Stale Threshold",
        "type": "number",
        "default": "3",
        "min": "1",
        "max": "20",
        "description": "Consecutive misses before a neighbor is deleted.",
    },

    # ---- Syslog ---------------------------------------------------------- #
    "syslog.timezone": {
        "group": "Syslog",
        "label": "Timezone Offset",
        "type": "select",
        "default": "UTC+5:30",
        "options": [
            "UTC", "UTC-12:00", "UTC-11:00", "UTC-10:00", "UTC-09:00",
            "UTC-08:00", "UTC-07:00", "UTC-06:00", "UTC-05:00", "UTC-04:00",
            "UTC-03:00", "UTC-02:00", "UTC-01:00",
            "UTC+01:00", "UTC+02:00", "UTC+03:00", "UTC+04:00", "UTC+05:00",
            "UTC+05:30", "UTC+06:00", "UTC+07:00", "UTC+08:00", "UTC+09:00",
            "UTC+10:00", "UTC+11:00", "UTC+12:00",
        ],
        "description": "System timezone for timestamp display.",
    },
    "syslog.msg_max_len": {
        "group": "Syslog",
        "label": "Max Message Length (chars)",
        "type": "number",
        "default": "4000",
        "min": "500",
        "max": "65535",
        "description": "Truncate syslog messages longer than this.",
    },
    "syslog.severity_threshold": {
        "group": "Syslog",
        "label": "Alert Severity Threshold",
        "type": "number",
        "default": "3",
        "min": "0",
        "max": "7",
        "description": "Syslog messages at or below this severity (0=crit..7=debug) trigger alerts.",
    },
    "syslog.flood_window_seconds": {
        "group": "Syslog",
        "label": "Flood Window (seconds)",
        "type": "number",
        "default": "60",
        "min": "10",
        "max": "3600",
        "description": "Window used to detect a device stuck in a syslog loop.",
    },
    "syslog.flood_max_per_window": {
        "group": "Syslog",
        "label": "Max Alerts per Window",
        "type": "number",
        "default": "50",
        "min": "1",
        "max": "10000",
        "description": (
            "Identical syslog lines beyond this many per window are still "
            "stored but no longer create alerts."
        ),
    },

    # ---- DNS ------------------------------------------------------------- #
    "dns.enabled": {
        "group": "DNS",
        "label": "Reverse-DNS Enrichment",
        "type": "boolean",
        "default": "0",
        "description": "Resolve PTR records for endpoint IPs. Cached results still display when off.",
    },
    "dns.ttl_minutes": {
        "group": "DNS",
        "label": "Cache TTL (minutes)",
        "type": "number",
        "default": "60",
        "min": "5",
        "max": "10080",
        "description": "How long positive DNS results are cached.",
    },
    "dns.timeout_seconds": {
        "group": "DNS",
        "label": "Lookup Timeout (seconds)",
        "type": "number",
        "default": "1.5",
        "min": "0.5",
        "max": "10",
        "description": "Timeout for each PTR lookup.",
    },
    "dns.max_lookups": {
        "group": "DNS",
        "label": "Max Live Lookups per View",
        "type": "number",
        "default": "50",
        "min": "1",
        "max": "500",
        "description": "Maximum DNS lookups triggered per page load.",
    },

    # ---- Backup ---------------------------------------------------------- #

    # ---- SSH / Driver ---------------------------------------------------- #
    "driver.ssh_timeout": {
        "group": "SSH / Driver",
        "label": "SSH/Telnet Timeout (seconds)",
        "type": "number",
        "default": "5.0",
        "min": "1",
        "max": "60",
        "description": "Connection timeout for device sessions.",
    },
    "driver.fast_cli": {
        "group": "SSH / Driver",
        "label": "Netmiko Fast CLI",
        "type": "boolean",
        "default": "true",
        "description": "Enable Netmiko fast_cli optimization (disable for slow devices).",
    },
    "driver.stp_fallback_vlans": {
        "group": "SSH / Driver",
        "label": "STP Fallback VLANs (comma-separated)",
        "type": "string",
        "default": "1,10,20",
        "description": "VLAN IDs tried when parsing STP from devices that don't report active VLANs.",
    },

    # ---- Security / Auth ------------------------------------------------- #
    "auth.login_rate_limit": {
        "group": "Security",
        "label": "Login Rate Limit",
        "type": "string",
        "default": "10/minute",
        "description": "Max login attempts per minute (FastAPI-limitlang format).",
    },
    "auth.api_rate_limit": {
        "group": "Security",
        "label": "API Rate Limit",
        "type": "string",
        "default": "100/minute",
        "description": "Max API requests per minute per client.",
    },

    # ---- RCA / LLM ------------------------------------------------------- #
    "rca.enabled": {
        "group": "RCA / LLM",
        "label": "LLM-Assisted RCA",
        "type": "boolean",
        "default": "true",
        "description": "Use a local LLM for root-cause analysis suggestions.",
    },
    "rca.confidence_threshold": {
        "group": "RCA / LLM",
        "label": "Confidence Threshold",
        "type": "number",
        "default": "0.9",
        "min": "0.1",
        "max": "1.0",
        "description": "Minimum confidence score to surface an RCA finding.",
    },
    "rca.poll_interval": {
        "group": "RCA / LLM",
        "label": "Processing Interval (seconds)",
        "type": "number",
        "default": "30",
        "min": "5",
        "max": "600",
        "description": "How often the RCA worker checks for pending alerts.",
    },
    "rca.ollama_url": {
        "group": "RCA / LLM",
        "label": "Ollama Base URL",
        "type": "string",
        "default": "http://localhost:11434",
        "description": "Base URL for the Ollama inference server.",
    },
    "rca.ollama_model": {
        "group": "RCA / LLM",
        "label": "Ollama Model",
        "type": "string",
        "default": "qwen3:0.6b",
        "description": "Model name for Ollama inference.",
    },
    "rca.llm_timeout_seconds": {
        "group": "RCA / LLM",
        "label": "LLM Timeout (seconds)",
        "type": "number",
        "default": "180",
        "min": "10",
        "max": "900",
        "description": (
            "Maximum time to wait for one local inference. A timeout skips "
            "the LLM advisory and keeps the deterministic RCA."
        ),
    },

    # ---- UI --------------------------------------------------------------- #
    "ui.auto_refresh_seconds": {
        "group": "UI",
        "label": "Auto-Refresh Interval (seconds)",
        "type": "number",
        "default": "30",
        "min": "0",
        "max": "3600",
        "description": "Soft page refresh interval (background fetch, no white flash). 0 disables auto-refresh.",
    },

    # ---- Live Alerts ----------------------------------------------------- #
    "alerts.live_enabled": {
        "group": "Live Alerts",
        "label": "Enable Live Alerts",
        "type": "boolean",
        "default": "true",
        "description": "Push real-time alert events to the browser via SSE.",
    },
    "alerts.sound_enabled": {
        "group": "Live Alerts",
        "label": "Alert Sound",
        "type": "boolean",
        "default": "true",
        "description": "Play a beep sound when a live alert arrives.",
    },
    "alerts.desktop_notifications": {
        "group": "Live Alerts",
        "label": "Desktop Notifications",
        "type": "boolean",
        "default": "false",
        "description": "Show native OS desktop popups for live alerts (browser must grant permission).",
    },
}

# Legacy key mapping (dns_enabled -> dns.enabled for backward compatibility)
_LEGACY_KEYS = {
    "dns_enabled": "dns.enabled",
}

# --------------------------------------------------------------------------- #
# Core get / set
# --------------------------------------------------------------------------- #

def get_setting(key: str, default: str | None = None) -> str:
    """Return the current value for *key*.

    Lookup order:
      1. Database ``Setting`` row (user override).
      2. ``SETTINGS_REGISTRY`` default.
      3. Caller-supplied *default* (or ``""``).
    """
    # map legacy key if needed
    db_key = _LEGACY_KEYS.get(key, key)

    with SessionLocal() as session:
        row = session.get(Setting, db_key)
        if row is not None:
            return row.value

    reg = SETTINGS_REGISTRY.get(key) or SETTINGS_REGISTRY.get(db_key)
    if reg:
        return reg["default"]

    return default if default is not None else ""


def set_setting(key: str, value: str) -> None:
    """Persist a setting override to the database."""
    db_key = _LEGACY_KEYS.get(key, key)
    with SessionLocal() as session:
        row = session.get(Setting, db_key)
        if row is None:
            session.add(Setting(key=db_key, value=value))
        else:
            row.value = value
        commit_with_retry(session)


def get_setting_override(key: str) -> str | None:
    """DB override only — None when unset.

    Lets callers layer fallbacks that sit *between* an explicit user
    override and the registry default (e.g. Ollama model: DB override >
    OLLAMA_MODEL env > registry default).
    """
    db_key = _LEGACY_KEYS.get(key, key)
    with SessionLocal() as session:
        row = session.get(Setting, db_key)
        if row is not None:
            return row.value
    return None


def get_setting_float(key: str, default: float = 0.0) -> float:
    """Convenience: return the setting as a float."""
    try:
        return float(get_setting(key, str(default)))
    except (ValueError, TypeError):
        return default


def get_setting_int(key: str, default: int = 0) -> int:
    """Convenience: return the setting as an int."""
    try:
        return int(get_setting(key, str(default)))
    except (ValueError, TypeError):
        return default


def get_setting_bool(key: str, default: bool = False) -> bool:
    """Convenience: return the setting as a bool (truthy string check)."""
    val = get_setting(key, str(default).lower())
    return val.lower() in ("true", "1", "yes", "on")


def get_setting_list(key: str, default: str = "") -> list[str]:
    """Convenience: return the setting split by comma, stripped."""
    val = get_setting(key, default)
    return [s.strip() for s in val.split(",") if s.strip()]


# --------------------------------------------------------------------------- #
# Registry helpers (used by API / UI)
# --------------------------------------------------------------------------- #

def get_registry() -> dict[str, dict[str, Any]]:
    """Return the full settings registry."""
    return SETTINGS_REGISTRY


def get_groups() -> list[str]:
    """Return an ordered list of unique group names."""
    seen: set[str] = set()
    groups: list[str] = []
    for meta in SETTINGS_REGISTRY.values():
        g = meta["group"]
        if g not in seen:
            seen.add(g)
            groups.append(g)
    return groups


def get_settings_by_group() -> dict[str, list[dict[str, Any]]]:
    """Return settings grouped by group, with current DB values merged."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for key, meta in SETTINGS_REGISTRY.items():
        g = meta["group"]
        entry = {**meta, "key": key, "value": get_setting(key)}
        groups.setdefault(g, []).append(entry)
    return groups


def get_all_settings() -> list[dict[str, Any]]:
    """Return every setting with its current value as a flat list."""
    return [
        {**meta, "key": key, "value": get_setting(key)}
        for key, meta in SETTINGS_REGISTRY.items()
    ]
