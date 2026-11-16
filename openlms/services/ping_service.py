"""ICMP ping service — sole source of truth for device.status.

Continuously pings all managed devices using a ThreadPoolExecutor for parallel
pings. Availability uses hysteresis in both directions:

* a device is marked **down** after ``ping.fail_threshold`` consecutive losses;
* a down device is only marked **up** again after ``ping.up_threshold``
  consecutive replies.

Both thresholds damp flapping and the resulting alert storms. The ping binary
is invoked with OS-appropriate flags so the service works on Windows and in the
Linux/Docker deployment.
"""
from __future__ import annotations

import logging
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..db import Device, SessionLocal, utcnow, commit_with_retry
from . import alerts as alertsvc
from .settings import get_setting_float, get_setting_int
from . import event_bus

log = logging.getLogger("openlms.ping")


def _fail_threshold() -> int:
    return max(1, get_setting_int("ping.fail_threshold", 3))


def _up_threshold() -> int:
    return max(1, get_setting_int("ping.up_threshold", 2))


def _interval() -> float:
    return max(0.2, get_setting_float("ping.interval", 1.0))


def _workers() -> int:
    return max(1, min(get_setting_int("ping.workers", 20), 200))


def _timeout() -> int:
    return max(1, min(get_setting_int("ping.timeout", 3), 30))


PING_FAIL_THRESHOLD = 3   # fallback constant
PING_UP_THRESHOLD = 2     # fallback constant
PING_INTERVAL = 1.0       # fallback constant
PING_WORKERS = 20         # fallback constant
PING_TIMEOUT = 3          # fallback constant

_stop = threading.Event()
_ping_thread: threading.Thread | None = None


def start_ping_service() -> None:
    """Start the background ping service daemon thread."""
    global _ping_thread
    if _ping_thread and _ping_thread.is_alive():
        return
    _stop.clear()
    _ping_thread = threading.Thread(target=_loop, daemon=True, name="ping-service")
    _ping_thread.start()
    log.info("ping service started (workers=%d, interval=%.1fs)",
             _workers(), _interval())


def stop_ping_service() -> None:
    """Signal the ping service to stop."""
    _stop.set()


def _loop() -> None:
    """Main loop: run a ping pass every PING_INTERVAL seconds."""
    while not _stop.is_set():
        try:
            _ping_pass()
        except RuntimeError:
            if _stop.is_set():
                break
            log.debug("ping pass interrupted during shutdown")
            break
        except Exception:
            log.exception("ping pass failed")
        _stop.wait(_interval())


# ``last_seen`` is refreshed at minute granularity. The ping loop runs once a
# second for every managed device; rewriting all 155 device rows on every pass
# kept SQLite's single writer permanently busy (2-3s commits for logins, jobs
# and RCA). Minute granularity is plenty for a "last seen" badge.
_LAST_SEEN_WRITE_SECONDS = 60


def _apply_result(device: Device, ok: bool, up_threshold: int,
                  fail_threshold: int) -> str | None:
    """Update one device's counters/status. Returns the new status on change.

    Pure state transition (no I/O) so the hysteresis is unit-testable.

    Steady-state passes are made write-free: once a device is up and its
    counters have reached the hysteresis threshold, only ``last_seen`` is
    eligible for refresh, and only once per ``_LAST_SEEN_WRITE_SECONDS``.
    Likewise a device that is already down stops incrementing its failure
    counter. Without this every ping pass dirtied every device row.
    """
    now = utcnow()
    if ok:
        successes = device.consecutive_successes or 0
        last_seen = device.last_seen
        if (device.status == "up" and successes >= up_threshold
                and last_seen is not None
                and (now - last_seen).total_seconds() < _LAST_SEEN_WRITE_SECONDS):
            return None
        device.consecutive_failures = 0
        device.consecutive_successes = min(successes + 1, up_threshold)
        device.last_seen = now
        if device.status != "up" and device.consecutive_successes >= up_threshold:
            device.status = "up"
            device.next_retry_at = None
            return "up"
    else:
        failures = device.consecutive_failures or 0
        if device.status == "down" and failures >= fail_threshold:
            return None
        device.consecutive_successes = 0
        device.consecutive_failures = failures + 1
        if device.consecutive_failures >= fail_threshold and device.status != "down":
            device.status = "down"
            return "down"
    return None


def _ping_pass() -> None:
    """Ping all managed devices in parallel and update status."""
    # Single session: read devices, ping, then update in same session
    with SessionLocal() as session:
        devices = session.query(Device).filter(
            Device.state == "managed",
            Device.mgmt_ip.isnot(None),
        ).all()
        if not devices:
            return

        # Snapshot for parallel pings
        ping_targets = [(d.id, d.mgmt_ip) for d in devices]

    # Parallel ping all devices
    results: dict[int, bool] = {}
    with ThreadPoolExecutor(max_workers=_workers(), thread_name_prefix="ping") as executor:
        future_to_id = {
            executor.submit(_ping, ip): dev_id
            for dev_id, ip in ping_targets
        }
        for future in as_completed(future_to_id):
            dev_id = future_to_id[future]
            try:
                results[dev_id] = future.result()
            except Exception:
                results[dev_id] = False

    # Update database with results
    up_threshold = _up_threshold()
    fail_threshold = _fail_threshold()
    with SessionLocal() as session:
        up_count = 0
        down_count = 0
        changed = 0
        for dev_id, ok in results.items():
            device = session.get(Device, dev_id)
            if not device:
                continue

            if ok:
                up_count += 1
            else:
                down_count += 1

            previous_status = device.status or "unknown"
            transition = _apply_result(device, ok, up_threshold, fail_threshold)
            if not transition:
                continue

            changed += 1
            event_bus.publish("device_status", {
                "device_id": device.id,
                "device_name": device.name,
                "mgmt_ip": device.mgmt_ip,
                "status": transition,
                "previous_status": previous_status,
            })
            if transition == "up":
                alertsvc.clear_alert(session, f"down:{device.id}",
                                     detail="device reachable via ping")
            else:
                alertsvc.raise_alert(
                    session, device.id, "device_down", "critical",
                    f"{device.name} is unreachable (ping)",
                    detail=f"failed {device.consecutive_failures} consecutive pings",
                    fingerprint=f"down:{device.id}",
                )

        commit_with_retry(session)

    if changed:
        log.info("ping pass: %d up, %d down, %d status changed (of %d)",
                 up_count, down_count, changed, len(results))


def _ping(ip: str) -> bool:
    """Ping a single IP once. Returns True if the host answered."""
    timeout = _timeout()
    if sys.platform.startswith("win"):
        # Windows: -n count, -w timeout in milliseconds
        cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
    else:
        # Linux (Docker): -c count, -W timeout in seconds
        cmd = ["ping", "-c", "1", "-W", str(timeout), ip]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout + 2,
        )
        return result.returncode == 0
    except Exception:
        return False
