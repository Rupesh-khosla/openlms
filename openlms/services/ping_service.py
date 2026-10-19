"""ICMP ping service — sole source of truth for device.status.

Continuously pings all managed devices every 1 second using ThreadPoolExecutor
for parallel pings. Requires 3 consecutive failures before marking a device down
to avoid false positives from single dropped packets.
"""
from __future__ import annotations

import logging
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..db import Device, SessionLocal, utcnow, commit_with_retry
from . import alerts as alertsvc
from .settings import get_setting_float, get_setting_int
from . import event_bus

log = logging.getLogger("openlms.ping")


def _fail_threshold() -> int:
    return get_setting_int("ping.fail_threshold", 3)


def _interval() -> float:
    return get_setting_float("ping.interval", 1.0)


def _workers() -> int:
    return get_setting_int("ping.workers", 20)


def _timeout() -> int:
    return get_setting_int("ping.timeout", 3)


PING_FAIL_THRESHOLD = 3   # fallback constant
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
    log.info("ping service started (workers=%d, interval=%.1fs)", _workers(), _interval())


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
        device_map = {d.id: d for d in devices}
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
    with SessionLocal() as session:
        up_count = 0
        down_count = 0
        changed = 0
        for dev_id, ok in results.items():
            device = session.get(Device, dev_id)
            if not device:
                continue

            if ok:
                was_down = device.status == "down"
                device.consecutive_failures = 0
                if device.status != "up":
                    device.status = "up"
                    changed += 1
                    event_bus.publish("device_status", {
                        "device_id": device.id,
                        "device_name": device.name,
                        "mgmt_ip": device.mgmt_ip,
                        "status": "up",
                        "previous_status": "down",
                    })
                device.last_seen = utcnow()
                up_count += 1
                if was_down:
                    alertsvc.clear_alert(session, f"down:{device.id}",
                                         detail="device reachable via ping")
            else:
                device.consecutive_failures = (device.consecutive_failures or 0) + 1
                if device.consecutive_failures >= _fail_threshold() and device.status != "down":
                    device.status = "down"
                    changed += 1
                    event_bus.publish("device_status", {
                        "device_id": device.id,
                        "device_name": device.name,
                        "mgmt_ip": device.mgmt_ip,
                        "status": "down",
                        "previous_status": "up",
                    })
                    alertsvc.raise_alert(
                        session, device.id, "device_down", "critical",
                        f"{device.name} is unreachable (ping)",
                        detail=f"failed {device.consecutive_failures} consecutive pings",
                        fingerprint=f"down:{device.id}",
                    )
                down_count += 1

        commit_with_retry(session)

    if changed:
        log.info("ping pass: %d up, %d down, %d status changed (of %d)",
                 up_count, down_count, changed, len(results))


def _ping(ip: str) -> bool:
    """Ping a single IP. Returns True if reachable."""
    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "1000", ip],
            capture_output=True,
            timeout=_timeout(),
        )
        return result.returncode == 0
    except Exception:
        return False
