"""Health poller service: reachability, metrics, interface state, alerting."""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import timedelta

from ..db import Device, InterfaceCounter, Metric, Interface, SessionLocal, utcnow, commit_with_retry
from ..drivers import DeviceAccess, get_driver
from . import alerts as alertsvc
from .locks import _global_service_lock, ServiceLock
from .settings import get_setting_bool, get_setting_float, get_setting_int, get_setting_list

log = logging.getLogger("openlms.poller")


def _cpu_warn() -> float:
    return get_setting_float("poller.cpu_warn", 85.0)


def _mem_warn() -> float:
    return get_setting_float("poller.mem_warn", 90.0)


def _counters_enabled() -> bool:
    return get_setting_bool("counters.enabled", True)


def _counters_util_threshold() -> float:
    return get_setting_float("counters.util_threshold", 10.0)


def _counters_retention_days() -> int:
    return get_setting_int("counters.retention_days", 7)


def _backoff_minutes() -> list[int]:
    return [int(x) for x in get_setting_list("poller.backoff_minutes") or ["5", "15", "60", "360", "360"]]


def _max_poll_workers() -> int:
    return get_setting_int("poller.max_workers", 3)


# Exponential backoff: 5m, 15m, 1h, 6h, 6h...
BACKOFF_MINUTES = [5, 15, 60, 360, 360]

# Concurrency: prevent overlapping poll cycles and parallelize per-device polling
MAX_POLL_WORKERS = 3


def should_skip(device: Device) -> bool:
    """True if device is in backoff window and should not be polled."""
    now = utcnow()
    if device.next_retry_at and device.next_retry_at > now:
        return True
    return False


def record_failure(device: Device) -> None:
    """Increment consecutive failures and set next retry time."""
    device.consecutive_failures = (device.consecutive_failures or 0) + 1
    idx = min(device.consecutive_failures - 1, len(_backoff_minutes()) - 1)
    device.next_retry_at = utcnow() + timedelta(minutes=_backoff_minutes()[idx])
    log.info("device %s: failure #%d, next retry at %s",
             device.name, device.consecutive_failures, device.next_retry_at)


def record_success(device: Device) -> None:
    """Reset backoff counter on successful poll."""
    device.consecutive_failures = 0
    device.next_retry_at = None


def _access_for(device: Device) -> DeviceAccess:
    username = password = enable = None
    community = "public"
    if device.credential:
        from ..security import decrypt_secret
        username = device.credential.username
        password = decrypt_secret(device.credential.password_encrypted)
        if device.credential.enable_password_encrypted:
            enable = decrypt_secret(device.credential.enable_password_encrypted)
        community = device.credential.snmp_community_ro or "public"
    return DeviceAccess(
        mgmt_ip=device.mgmt_ip, platform=device.platform,
        username=username, password=password,
        enable_password=enable, snmp_community=community,
    )


def _record_counters(session, device_id: int, counters) -> None:
    """Persist interesting counter rows (nonzero errors/CRC or util >= thr).

    Filtered storage keeps row volume small while preserving spike history;
    absence of rows for a port means "nothing notable", not "unsupported"
    (support is inferred from whether the device produced ANY rows recently).
    """
    if not counters:
        return
    thr = _counters_util_threshold()
    for c in counters:
        interesting = (
            (c.errors_total or 0) > 0
            or (c.crc_errors or 0) > 0
            or (c.in_util_pct or 0) >= thr
            or (c.out_util_pct or 0) >= thr
        )
        if not interesting:
            continue
        session.add(InterfaceCounter(
            device_id=device_id, interface_name=c.name,
            errors_total=c.errors_total or 0, crc_errors=c.crc_errors or 0,
            in_util_pct=c.in_util_pct, out_util_pct=c.out_util_pct,
            recorded_at=utcnow(),
        ))


def _prune_counters() -> None:
    """Drop counter rows past retention (indexed delete; called per poll cycle)."""
    days = _counters_retention_days()
    if days <= 0:
        return
    try:
        with SessionLocal() as session:
            cutoff = utcnow() - timedelta(days=days)
            n = session.query(InterfaceCounter).filter(
                InterfaceCounter.recorded_at < cutoff
            ).delete(synchronize_session=False)
            session.commit()
            if n:
                log.info("pruned %d interface counter rows older than %d days", n, days)
    except Exception as exc:
        log.debug("counter prune failed: %s", exc)


def poll_device(device_id: int) -> dict:
    """Poll one device: liveness, metrics, interfaces. Returns summary dict."""
    summary: dict = {"device_id": device_id}
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device or device.state != "managed":
            summary["status"] = "skipped"
            return summary
        if should_skip(device):
            summary["status"] = "backoff"
            return summary
        try:
            driver = get_driver(_access_for(device), prefer=device.driver or "auto")
        except KeyError:
            summary["status"] = "skipped"
            return summary

        try:
            if not driver.reachable():
                log.warning("device %s unreachable via %s (ping handles status)",
                            device.name, device.driver or "auto")
                summary["status"] = "skipped"
                try:
                    driver.close()
                except Exception:
                    pass
                return summary
            inv = driver.get_inventory()
            metrics = driver.get_metrics()
            interfaces = driver.get_interfaces()
        except Exception as exc:
            log.warning("device %s command failed: %s (status unchanged by poller)",
                        device.name, exc)
            summary.update(status="error", error=str(exc))
            try:
                driver.close()
            except Exception:
                pass
            return summary

        # --- counters (network phase; fetched BEFORE any DB write below so
        #     the write lock is never held across device I/O) --------------- #
        counters = None
        if _counters_enabled():
            try:
                counters = driver.get_interface_counters()
            except Exception as exc:
                log.debug("counters skipped for %s: %s", device.name, exc)

        # --- update metrics (status is owned by ping service) --------------- #
        device.last_polled = utcnow()
        device.last_seen = utcnow()
        device.model = inv.model or device.model
        device.os_version = inv.os_version or device.os_version
        device.uptime = inv.uptime or device.uptime
        record_success(device)

        # --- metrics ------------------------------------------------------- #
        session.add(Metric(
            device_id=device.id, cpu=metrics.cpu,
            mem_used=metrics.mem_used, mem_total=metrics.mem_total,
            temp_c=metrics.temp_c, recorded_at=utcnow(),
        ))
        if metrics.cpu is not None and metrics.cpu >= _cpu_warn():
            alertsvc.raise_alert(
                session, device.id, "high_cpu", "warning",
                f"{device.name}: CPU at {metrics.cpu:.0f}%",
                detail=f"five-second CPU utilization {metrics.cpu}%",
                fingerprint=f"cpu:{device.id}",
            )
        elif metrics.cpu is not None:
            alertsvc.clear_alert(session, f"cpu:{device.id}", detail="CPU back to normal")
        if metrics.mem_used and metrics.mem_total:
            pct = metrics.mem_used / metrics.mem_total * 100
            if pct >= _mem_warn():
                alertsvc.raise_alert(
                    session, device.id, "high_mem", "warning",
                    f"{device.name}: memory at {pct:.0f}%",
                    detail=f"{metrics.mem_used:.0f}/{metrics.mem_total:.0f} bytes",
                    fingerprint=f"mem:{device.id}",
                )
            else:
                alertsvc.clear_alert(session, f"mem:{device.id}", detail="memory back to normal")

        # --- interfaces ---------------------------------------------------- #
        existing = {i.name: i for i in session.query(Interface).filter_by(device_id=device.id)}
        for info in interfaces:
            iface = existing.get(info.name)
            if iface is None:
                iface = Interface(device_id=device.id, name=info.name)
                session.add(iface)
                existing[info.name] = iface
            was_up = iface.oper_status == "up"
            iface.admin_status = info.admin_status
            iface.oper_status = info.oper_status
            iface.description = info.description or iface.description
            iface.vlan = info.vlan or iface.vlan
            iface.mode = info.mode or iface.mode
            iface.speed = info.speed or iface.speed
            if was_up and info.oper_status != "up":
                iface.last_flap = utcnow()
                alertsvc.raise_alert(
                    session, device.id, "interface_down", "warning",
                    f"{device.name}: interface {info.name} down",
                    detail=f"was up at last poll; now {info.oper_status}",
                    fingerprint=f"ifdown:{device.id}:{info.name}",
                )
            elif info.oper_status == "up":
                alertsvc.clear_alert(session, f"ifdown:{device.id}:{info.name}",
                                     detail="interface up")

        # --- interface counters (fetched during network phase above) ------- #
        if counters:
            _record_counters(session, device.id, counters)

        if not commit_with_retry(session):
            log.error("poll of %s: commit failed after retries (results dropped)",
                      device.name)
            summary.update(status="error", error="database busy")
        else:
            summary.update(status="ok", cpu=metrics.cpu)
        try:
            driver.close()
        except Exception:
            pass
    return summary


def poll_all() -> dict:
    """Poll a batch of managed device each cycle (round-robin).

    Instead of polling all 174+ devices every cycle (which takes 10+ minutes
    and crashes SQLite), poll a rotating batch of devices each time the
    scheduler fires.
    """
    # Use global service lock to prevent VTY exhaustion
    with ServiceLock(_global_service_lock, timeout=10.0, skip_if_locked=True) as svc_lock:
        if not svc_lock.is_acquired():
            log.warning("poll_all skipped: another service running")
            return {"status": "skipped", "reason": "another service running"}
        with SessionLocal() as session:
            ids = [row[0] for row in session.query(Device.id)
                   .filter(Device.state == "managed").all()]
        if not ids:
            return {}

        _prune_counters()

        # Round-robin: track position across calls
        if not hasattr(poll_all, "_pos"):
            poll_all._pos = 0
        pos = poll_all._pos % len(ids)
        batch_size = 12
        batch = ids[pos:pos + batch_size]
        if len(batch) < batch_size:
            batch += ids[:batch_size - len(batch)]
        poll_all._pos = (pos + batch_size) % len(ids)

        log.info("poll_all batch: %d devices (pos %d/%d)", len(batch), pos, len(ids))
        results: dict = {}
        with ThreadPoolExecutor(max_workers=_max_poll_workers()) as executor:
            futures = {executor.submit(poll_device, did): did for did in batch}
            for future in as_completed(futures):
                device_id = futures[future]
                try:
                    results[device_id] = future.result()
                except Exception as exc:
                    log.exception("poll failed for device %s", device_id)
                    results[device_id] = {"status": "error", "error": str(exc)}
        log.info("poll_all finished: %d devices polled", len(results))
        return results
