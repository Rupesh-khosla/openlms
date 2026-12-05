"""Physical syslog archive: one append-only file per device per day.

The database remains the fast search layer, but every datagram is also
written to disk so the full record survives database retention. The layout
mirrors config backups::

    data/syslog/<mgmt-ip>/YYYY-MM-DD.log
    data/syslog/<mgmt-ip>/YYYY-MM-DD.log.gz   (after compression)
    data/syslog/_unmatched/<source-ip>/YYYY-MM-DD.log

Each line is tab-separated metadata followed by the raw datagram. Writes are
best effort: a disk error is logged and never interrupts syslog ingestion.
"""
from __future__ import annotations

import atexit
import logging
import re
import threading
import time
from contextlib import suppress
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import TextIO

from .. import config
from .settings import get_setting

log = logging.getLogger("openlms.syslog_archive")

_LOCK = threading.RLock()
# folder key -> (date stamp, open handle). One handle per active device/day.
_HANDLES: dict[str, tuple[str, TextIO]] = {}

_SAFE_SEGMENT = re.compile(r"[^A-Za-z0-9._-]+")

# Reading the timezone setting on every datagram would put a database query
# on the hot ingest path. Cache it briefly; a settings change applies within
# a minute and a database hiccup falls back to the last known value.
_TZ_TTL_SECONDS = 60.0
_TZ_CACHE: tuple[float, timezone] | None = None
_TZ_FALLBACK = timezone(timedelta(hours=5, minutes=30))


def _parse_timezone(value: str) -> timezone:
    """Parse ``UTC+5:30`` / ``UTC-05:00`` into a fixed-offset timezone."""
    sign = 1 if "+" in value else -1
    parts = value.split(":", 1)
    hours = int(parts[0].replace("UTC", "").replace("+", "").replace("-", ""))
    minutes = int(parts[1]) if len(parts) > 1 else 0
    return timezone(timedelta(hours=sign * hours, minutes=sign * minutes))


def configured_timezone() -> timezone:
    """Timezone used for archive filenames and line timestamps."""
    global _TZ_CACHE
    now = time.monotonic()
    cached = _TZ_CACHE
    if cached and now - cached[0] < _TZ_TTL_SECONDS:
        return cached[1]
    try:
        tz = _parse_timezone(get_setting("syslog.timezone", "UTC+5:30"))
    except Exception:  # database unavailable or malformed setting
        tz = cached[1] if cached else _TZ_FALLBACK
    _TZ_CACHE = (now, tz)
    return tz


def archive_root() -> Path:
    """Current archive root (read dynamically so tests can relocate it)."""
    return Path(config.SYSLOG_ARCHIVE_DIR)


def _safe_segment(value: str) -> str:
    cleaned = _SAFE_SEGMENT.sub("_", (value or "").strip())
    return cleaned.strip("._") or "unknown"


def _folder_for(device, source_ip: str | None) -> Path:
    root = archive_root()
    if device is not None:
        mgmt_ip = getattr(device, "mgmt_ip", None)
        if mgmt_ip:
            return root / _safe_segment(str(mgmt_ip))
        return root / f"device-{getattr(device, 'id', 'unknown')}"
    return root / "_unmatched" / _safe_segment(source_ip or "unknown")


def _local_time(received_at: datetime | None, tz: timezone) -> datetime:
    if received_at is None:
        received_at = datetime.now(UTC)
    if received_at.tzinfo is None:
        received_at = received_at.replace(tzinfo=UTC)
    return received_at.astimezone(tz)


def _one_line(value: str) -> str:
    """Escape embedded newlines so one datagram stays one physical line."""
    return value.replace("\r\n", "\\n").replace("\r", "\\n").replace("\n", "\\n")


def _field(value) -> str:
    if value is None or value == "":
        return "-"
    return _one_line(str(value)).replace("\t", " ")


def _format_line(raw: str, parsed: dict, device, source_ip: str | None,
                 local_dt: datetime) -> str:
    raw_line = _one_line((raw or "").rstrip("\r\n"))
    return "\t".join((
        local_dt.isoformat(timespec="milliseconds"),
        _field(getattr(device, "name", None)),
        _field(source_ip),
        _field(parsed.get("severity")),
        _field(parsed.get("facility")),
        _field(parsed.get("mnemonic")),
        raw_line,
    )) + "\n"


def _close_entry(key: str) -> None:
    entry = _HANDLES.pop(key, None)
    if entry is None:
        return
    with suppress(OSError):  # close rarely fails
        entry[1].close()


def _write_line(folder: Path, path: Path, line: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    key = str(folder)
    stamp = path.stem
    entry = _HANDLES.get(key)
    if entry is None or entry[0] != stamp:
        _close_entry(key)
        handle = open(  # noqa: SIM115 - cached for the life of the active day
            path, "a", encoding="utf-8", errors="replace", newline="")
        entry = (stamp, handle)
        _HANDLES[key] = entry
    try:
        entry[1].write(line)
        entry[1].flush()
    except Exception:
        _close_entry(key)
        raise


def archive_line(raw: str, parsed: dict, device, source_ip: str | None,
                 received_at: datetime | None = None,
                 tz: timezone | None = None) -> Path | None:
    """Append one datagram to its device/day file.

    Returns the file path on success, ``None`` when the archive is
    unavailable. Never raises: syslog storage must not depend on the disk.
    """
    try:
        local_dt = _local_time(received_at, tz or configured_timezone())
        folder = _folder_for(device, source_ip)
        path = folder / f"{local_dt:%Y-%m-%d}.log"
        line = _format_line(raw, parsed, device, source_ip, local_dt)
        with _LOCK:
            _write_line(folder, path, line)
        return path
    except Exception:
        log.warning("syslog archive write failed (source=%s)", source_ip,
                    exc_info=True)
        return None


def close_all() -> None:
    """Close every cached handle (Windows blocks deletes on open files)."""
    with _LOCK:
        for key in list(_HANDLES):
            _close_entry(key)


atexit.register(close_all)
