"""Syslog collection service: UDP listener + message parsing + alert rules."""
from __future__ import annotations

import logging
import re
import socket
import threading
import time
from datetime import datetime, timezone, timedelta

from ..db import SyslogMessage, Device, SessionLocal, utcnow, commit_with_retry
from . import alerts as alertsvc
from . import syslog_archive
from .settings import get_setting, get_setting_int
from . import event_bus

log = logging.getLogger("openlms.syslog")

# Priority field: <189> = facility*8 + severity
PRIORITY_PAT = re.compile(r"^<(\d+)>")

# Cisco IOS pattern: seq: timestamp: %FACILITY-SEVERITY-MNEMONIC: message
CISCO_PAT = re.compile(
    r"(?:\d+:\s+)?(?:\w+\s+\d+\s+\d+:\d+:\d+(?:\.\d+)?(?:\s+\w+)?):\s*"
    r"%([A-Z0-9_]+)-(\d)-([A-Z0-9_]+):\s*(.*)"
)

# Mnemonic with embedded severity: %LINK-3-UPDOWN
MNEMONIC_SEV_PAT = re.compile(r"%([A-Z0-9_]+)-(\d)-([A-Z0-9_]+)")

# Mnemonics already handled by specific rules (excluded from generic error).
# parse_syslog() stores only the short mnemonic (UPDOWN, CHANGED, CONFIG_I).
_HANDLED_MNEMONICS = frozenset({
    "UPDOWN", "CHANGED", "CONFIG_I",
})


def _msg_max_len() -> int:
    return get_setting_int("syslog.msg_max_len", 4000)


def _severity_threshold() -> int:
    return get_setting_int("syslog.severity_threshold", 3)


# --------------------------------------------------------------------------- #
# Flood control
# --------------------------------------------------------------------------- #
# A device stuck in a log loop can emit thousands of identical lines per
# minute. Rows are still stored (they are the evidence), but alert processing
# is skipped once a key repeats more than the configured budget.
_FLOOD_LOCK = threading.Lock()
_FLOOD_STATE: dict[tuple, list[float]] = {}
_FLOOD_MAX_KEYS = 4096


def _flood_key(device: Device | None, source_ip: str | None, parsed: dict) -> tuple:
    message = parsed.get("message") or ""
    # Normalise digits so "Interface Gi0/1 down" and "Gi0/2 down" share a key.
    prefix = re.sub(r"\d+", "#", message[:80])
    mnemonic = parsed.get("mnemonic") or ""
    return (device.id if device else None, source_ip or "", mnemonic, prefix)


def _is_flooded(key: tuple) -> bool:
    """True when *key* exceeded its budget in the current window."""
    window = max(1, get_setting_int("syslog.flood_window_seconds", 60))
    limit = max(1, get_setting_int("syslog.flood_max_per_window", 50))
    now = time.monotonic()
    cutoff = now - window
    with _FLOOD_LOCK:
        stamps = _FLOOD_STATE.get(key)
        if stamps is None:
            if len(_FLOOD_STATE) >= _FLOOD_MAX_KEYS:
                _FLOOD_STATE.clear()
            stamps = []
            _FLOOD_STATE[key] = stamps
        stamps[:] = [t for t in stamps if t >= cutoff]
        if len(stamps) >= limit:
            return True
        stamps.append(now)
        return False


def _timezone_offset() -> timezone:
    """Parse the timezone offset string from settings into a timezone object."""
    tz_str = get_setting("syslog.timezone", "UTC+5:30")
    try:
        # Parse "UTC+5:30" or "UTC-05:00" format
        sign = 1 if "+" in tz_str else -1
        parts = tz_str.split(":", 1)
        hours = int(parts[0].replace("UTC", "").replace("+", "").replace("-", ""))
        minutes = int(parts[1]) if len(parts) > 1 else 0
        return timezone(timedelta(hours=sign * hours, minutes=sign * minutes))
    except Exception:
        return timezone(timedelta(hours=5, minutes=30))  # fallback to IST


def _get_tz() -> timezone:
    """Get the configured timezone."""
    return _timezone_offset()


def parse_syslog(raw: str) -> dict:
    """Parse one syslog line into components."""
    raw = raw.strip()

    # Extract severity and facility from priority field <189>
    sev_from_priority = None
    facility = None
    pm = PRIORITY_PAT.match(raw)
    if pm:
        priority = int(pm.group(1))
        sev_from_priority = priority % 8
        facility = priority // 8

    # Try to extract from mnemonic: %LINK-3-UPDOWN
    m = CISCO_PAT.search(raw)
    if m:
        sev_from_mnemonic = int(m.group(2))
        return {
            "host": None,
            "facility": facility,
            "severity": sev_from_mnemonic,
            "mnemonic": m.group(3),
            "message": f"%{m.group(1)}-{m.group(2)}-{m.group(3)}: {m.group(4)}",
        }

    # Fallback: try to find mnemonic pattern anywhere in message
    mm = MNEMONIC_SEV_PAT.search(raw)
    if mm:
        return {
            "host": None,
            "facility": facility,
            "severity": int(mm.group(2)),
            "mnemonic": mm.group(3),
            "message": raw,
        }

    # Use priority-based severity if available, else default to 6
    return {
        "host": None,
        "facility": facility,
        "severity": sev_from_priority if sev_from_priority is not None else 6,
        "mnemonic": None,
        "message": raw,
    }


def _device_for(session, source_ip: str | None) -> Device | None:
    if not source_ip:
        return None
    return session.query(Device).filter(Device.mgmt_ip == source_ip).first()


def ingest_line(
    raw: str,
    source_ip: str | None = None,
    device_id: int | None = None,
) -> SyslogMessage | None:
    """Ingest one syslog line from any source.

    device_id explicitly attributes the message to a device (HTTP ingest
    callers whose source_ip is not the device's mgmt_ip); otherwise the
    device is resolved from source_ip.
    """
    parsed = parse_syslog(raw)
    received_at = utcnow()
    with SessionLocal() as session:
        device = None
        if device_id is not None:
            device = session.query(Device).filter(Device.id == device_id).first()
        if device is None:
            device = _device_for(session, source_ip)
        # Write the physical record before the database commit: a locked or
        # failing database must not be able to lose the archive copy. Archive
        # errors are swallowed by the writer and never block ingestion.
        syslog_archive.archive_line(
            raw, parsed, device, source_ip,
            received_at=received_at, tz=_get_tz(),
        )
        msg = SyslogMessage(
            device_id=device.id if device else None,
            facility=parsed["facility"],
            severity=parsed["severity"],
            mnemonic=parsed["mnemonic"],
            message=parsed["message"][:_msg_max_len()],
            received_at=received_at,
        )
        session.add(msg)
        session.flush()
        if _is_flooded(_flood_key(device, source_ip, parsed)):
            log.debug("syslog flood suppressed alerting for %s", parsed.get("mnemonic"))
        else:
            _apply_rules(session, device, parsed)
        commit_with_retry(session)
        event_bus.publish("syslog", {
            "id": msg.id,
            "device_id": device.id if device else None,
            "device_name": device.name if device else None,
            "severity": parsed["severity"],
            "mnemonic": parsed["mnemonic"],
            "message": parsed["message"][:_msg_max_len()],
            "received_at": msg.received_at.isoformat() if msg.received_at else None,
            "source_ip": source_ip,
        })
        return msg


def _apply_rules(session, device: Device | None, parsed: dict) -> None:
    text = parsed["message"]
    mnem = (parsed.get("mnemonic") or "").upper()
    sev = parsed["severity"]

    if device is None:
        return

    # Interface down events
    if mnem in ("LINK-3-UPDOWN", "LINK5-3-UPDOWN") or "changed state to down" in text.lower():
        ifm = re.search(r"Interface ([\w/.-]+)", text)
        if ifm and "Vlan" not in ifm.group(1):
            if_name = ifm.group(1)
            alertsvc.raise_alert(
                session, device.id, "interface_down", "warning",
                f"{device.name}: interface {if_name} down",
                detail=text, fingerprint=f"ifdown:{device.id}:{if_name}",
            )
    if mnem in ("LINK-5-CHANGED",) or "changed state to up" in text.lower():
        ifm = re.search(r"Interface ([\w/.-]+)", text)
        if ifm:
            alertsvc.clear_alert(session, f"ifdown:{device.id}:{ifm.group(1)}",
                                 detail="interface back up")

    # Config change events
    if mnem in ("SYS-6-CONFIG_I", "SYS-5-CONFIG_I", "CONFIG_I"):
        alertsvc.raise_alert(
            session, device.id, "config_change", "info",
            f"{device.name}: configuration changed on device",
            detail=text, fingerprint=f"cfgchange:{device.id}",
        )

    # STP events
    if "ROOTCHANGE" in mnem or "ROOT_CHANGE" in text:
        # VLAN-aware fingerprint to match topology's stproot:{dev}:{vlan}
        _vm = re.search(r"VLAN\s*(\d+)", text, re.IGNORECASE)
        _fp = f"stproot:{device.id}:{_vm.group(1)}" if _vm else f"stproot:{device.id}"
        alertsvc.raise_alert(
            session, device.id, "stp_root_change", "critical",
            f"{device.name}: spanning-tree root change detected",
            detail=text, fingerprint=_fp,
        )
    elif "TOPOTRAP" in mnem or "topology change" in text.lower():
        # kind must match the registered RCA rule (stp_tcn_burst, not stp_tcn)
        _tm = re.search(r"VLAN\s*(\d+)", text, re.IGNORECASE)
        _tfp = f"stptcn:{device.id}:{_tm.group(1)}" if _tm else f"stptcn:{device.id}"
        alertsvc.raise_alert(
            session, device.id, "stp_tcn_burst", "warning",
            f"{device.name}: spanning-tree topology change",
            detail=text, fingerprint=_tfp,
            notify=False,
        )

    # Generic error-level syslog (exclude already-handled mnemonics)
    if sev <= _severity_threshold() and mnem not in _HANDLED_MNEMONICS:
        alertsvc.raise_alert(
            session, device.id, "syslog_error", "warning",
            f"{device.name}: syslog error",
            detail=text, fingerprint=f"syslog:{device.id}:{mnem or 'unknown'}",
        )


def start_listener(host: str, port: int) -> socket.socket:
    """Start the UDP syslog listener in a daemon thread."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))

    def _serve() -> None:
        while True:
            try:
                data, addr = sock.recvfrom(65535)
                source_ip = addr[0] if addr else None
                line = data.decode("utf-8", errors="replace")
                try:
                    ingest_line(line, source_ip=source_ip)
                except Exception:
                    log.exception("failed to ingest syslog from %s", source_ip)
            except OSError:
                continue

    t = threading.Thread(target=_serve, daemon=True, name="syslog-listener")
    t.start()
    return sock


# --------------------------------------------------------------------------- #
# Listing (shared by UI + API)
# --------------------------------------------------------------------------- #

def syslog_counts(session) -> dict:
    """Tile counts: total, critical (0-2), warning (3-4), devices reporting."""
    from sqlalchemy import func
    total = session.query(SyslogMessage).count()
    critical = session.query(SyslogMessage).filter(
        SyslogMessage.severity.isnot(None), SyslogMessage.severity <= 2).count()
    warning = session.query(SyslogMessage).filter(
        SyslogMessage.severity.isnot(None),
        SyslogMessage.severity >= 3, SyslogMessage.severity <= 4).count()
    devices = session.query(func.count(func.distinct(SyslogMessage.device_id))).filter(
        SyslogMessage.device_id.isnot(None)).scalar() or 0
    return {
        "total": total,
        "critical": critical,
        "warning": warning,
        "devices": int(devices),
    }


def list_messages(
    session,
    severity: str | None = None,
    device_id: int | None = None,
    q: str | None = None,
    limit: int = 300,
) -> list[SyslogMessage]:
    """Filtered syslog rows (received_at DESC).

    severity: band string like "critical" (0-2), "warning" (3-4),
              "info" (5-6), "debug" (7) — or a bare int 0-7 for exact match.
    """
    query = session.query(SyslogMessage)
    if device_id is not None:
        query = query.filter(SyslogMessage.device_id == device_id)
    if severity:
        sev = severity.strip().lower()
        if sev == "critical":
            query = query.filter(SyslogMessage.severity.isnot(None), SyslogMessage.severity <= 2)
        elif sev == "warning":
            query = query.filter(SyslogMessage.severity.isnot(None),
                                 SyslogMessage.severity >= 3, SyslogMessage.severity <= 4)
        elif sev == "info":
            query = query.filter(SyslogMessage.severity.isnot(None),
                                 SyslogMessage.severity >= 5, SyslogMessage.severity <= 6)
        elif sev == "debug":
            query = query.filter(SyslogMessage.severity == 7)
        else:
            try:
                query = query.filter(SyslogMessage.severity == int(sev))
            except ValueError:
                pass
    if q:
        from sqlalchemy import String, cast
        like = f"%{q.strip()}%"
        query = query.filter(
            (SyslogMessage.message.ilike(like))
            | (SyslogMessage.mnemonic.ilike(like))
            | (cast(SyslogMessage.facility, String).ilike(like))
        )
    return query.order_by(SyslogMessage.received_at.desc()).limit(limit).all()
