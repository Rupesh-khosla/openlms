"""User Tracking service (Campus Manager-style).

Collects MAC address tables and ARP tables from every device, maintains
first-seen/last-seen state, correlates IP->MAC->switch-port across devices,
detects MAC moves (roaming or spoofing), and answers the classic questions:

  * where is this MAC plugged in?
  * where is this IP / host?
  * what is connected to this port?
"""
from __future__ import annotations

import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import timedelta

from ..db import (
    ArpEntry, Device, DnsCache, Interface, MacEntry, MacMoveEvent,
    RouteEntry, SessionLocal, utcnow, commit_with_retry,
)
from . import event_bus
from ..drivers.base import normalize_mac
from .poller import _access_for, should_skip
from ..drivers import get_driver
from .locks import _global_service_lock, ServiceLock
from .settings import get_setting_int

log = logging.getLogger("openlms.tracking")


def _tracking_batch_size() -> int:
    return get_setting_int("tracking.batch_size", 16)


def _tracking_max_workers() -> int:
    return get_setting_int("tracking.max_workers", 2)


# Batch size for tracking collection
TRACKING_BATCH_SIZE = 16
TRACKING_MAX_WORKERS = 2


# --------------------------------------------------------------------------- #
# collection
# --------------------------------------------------------------------------- #

def collect_device(device_id: int) -> dict:
    """Collect MAC + ARP tables from one device, update state, detect moves."""
    stats = {"mac": 0, "arp": 0, "moves": 0, "status": "ok"}
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device or device.state != "managed":
            return {"status": "skipped"}
        if should_skip(device):
            return {"status": "backoff"}
        try:
            driver = get_driver(_access_for(device), prefer=device.driver or "auto")
        except KeyError:
            return {"status": "skipped"}

        now = utcnow()
        try:
            # ---- collect BOTH tables before any DML ----------------------- #
            # session.delete() below opens SQLite's write transaction
            # immediately. Fetching ARP afterwards would hold that single
            # writer lock for the whole SSH/SNMP round trip, stalling every
            # other writer (logins included) for tens of seconds.
            try:
                mac_entries = driver.get_mac_table()
            except Exception as exc:
                log.warning("mac table collection failed on %s: %s", device.name, exc)
                mac_entries = []
            try:
                arp_entries = driver.get_arp_table()
            except Exception as exc:
                log.warning("arp table collection failed on %s: %s", device.name, exc)
                arp_entries = []

            # ---- MAC address table ---------------------------------------- #
            for info in mac_entries:
                mac = normalize_mac(info.mac)
                entry = (
                    session.query(MacEntry)
                    .filter_by(device_id=device.id, vlan=info.vlan, mac=mac)
                    .first()
                )
                if entry is None:
                    entry = MacEntry(
                        device_id=device.id, vlan=info.vlan, mac=mac,
                        port=info.port, first_seen=now, last_seen=now,
                    )
                    session.add(entry)
                else:
                    if entry.port != info.port:
                        _record_move(session, device, mac, info.vlan,
                                     entry.port, info.port, now)
                        stats["moves"] += 1
                    entry.port = info.port
                    entry.last_seen = now
                stats["mac"] += 1

            # expire entries that vanished from the table (> 2 collection cycles)
            seen_keys = {(info.vlan, normalize_mac(info.mac)) for info in mac_entries}
            stale = (
                session.query(MacEntry)
                .filter(MacEntry.device_id == device.id,
                        MacEntry.last_seen < now - timedelta(minutes=30))
                .all()
            )
            for entry in stale:
                if (entry.vlan, entry.mac) not in seen_keys:
                    session.delete(entry)

            # ---- ARP table ------------------------------------------------ #
            seen_arp_ips: set[str] = set()
            for info in arp_entries:
                mac = normalize_mac(info.mac)
                seen_arp_ips.add(info.ip)
                entry = (
                    session.query(ArpEntry)
                    .filter_by(device_id=device.id, ip=info.ip)
                    .first()
                )
                if entry is None:
                    session.add(ArpEntry(
                        device_id=device.id, ip=info.ip, mac=mac,
                        interface=info.interface, vlan=info.vlan,
                        age_minutes=info.age_minutes, last_seen=now,
                    ))
                else:
                    entry.mac = mac
                    entry.interface = info.interface or entry.interface
                    entry.vlan = info.vlan if info.vlan is not None else entry.vlan
                    entry.age_minutes = info.age_minutes
                    entry.last_seen = now
                stats["arp"] += 1

            # expire ARP rows that vanished from this device's table.
            # Guard: an empty result may be a swallowed parse failure
            # (get_arp_table returns [] silently on error) — never delete real
            # rows on empty output; the cycle-aware global sweep owns cleanup.
            if arp_entries:
                from . import ipam as _ipam
                arp_expire_min = _ipam.effective_expire_minutes(session)
                stale_arp = (
                    session.query(ArpEntry)
                    .filter(ArpEntry.device_id == device.id,
                            ArpEntry.last_seen < now - timedelta(minutes=arp_expire_min))
                    .all()
                )
                for entry in stale_arp:
                    if entry.ip not in seen_arp_ips:
                        session.delete(entry)
                        stats["arp_expired"] = stats.get("arp_expired", 0) + 1

            commit_with_retry(session)
            # keep IPAM reservations fresh after a successful collect
            try:
                from . import ipam as _ipam
                _ipam.invalidate_cache()
                _ipam.learn_reservations(session)
                commit_with_retry(session)
            except Exception as exc:
                log.debug("reservation learn after tracking collect failed: %s", exc)
            try:
                driver.close()
            except Exception:
                pass
        except Exception as exc:
            session.rollback()
            try:
                driver.close()
            except Exception:
                pass
            log.exception("tracking collection failed on %s", device.name)
            return {"status": "error", "error": str(exc)}
    return stats


def _record_move(session, device: Device, mac: str, vlan: int,
                 from_port: str, to_port: str, now) -> None:
    """Record a MAC move event and correlate the IP via ARP tables."""
    ip = None
    arp = (
        session.query(ArpEntry)
        .filter(ArpEntry.mac == mac)
        .order_by(ArpEntry.last_seen.desc())
        .first()
    )
    if arp:
        ip = arp.ip
    session.add(MacMoveEvent(
        mac=mac, vlan=vlan,
        from_device_id=device.id, from_port=from_port,
        to_device_id=device.id, to_port=to_port,
        ip=ip, occurred_at=now,
    ))


def _route_holder_ids(session) -> set[int]:
    """Devices holding connected /8-/30 routes (L3 gateways).

    Their ARP tables cover essentially every user subnet, so they are
    collected first each cycle to keep the highest-value data freshest.
    """
    holders: set[int] = set()
    rows = session.query(RouteEntry.device_id, RouteEntry.prefix).filter(
        RouteEntry.protocol == "connected").all()
    for device_id, prefix in rows:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        if net.version == 4 and 8 <= net.prefixlen <= 30:
            holders.add(device_id)
    return holders


def collect_all() -> dict:
    """Collect MAC/ARP tables from managed devices in batches."""
    with ServiceLock(_global_service_lock, timeout=10.0, skip_if_locked=True) as svc_lock:
        if not svc_lock.is_acquired():
            log.warning("tracking collect_all skipped: another service running")
            return {"status": "skipped", "reason": "another service running"}
        with SessionLocal() as session:
            ids = [r[0] for r in session.query(Device.id)
                   .filter(Device.state == "managed").all()]
            gw_ids = _route_holder_ids(session)
    if not ids:
        return {}

    # L3/gateway devices first: their ARP tables cover most subnets
    ids.sort(key=lambda i: (i not in gw_ids, i))

    if not hasattr(collect_all, "_pos"):
        collect_all._pos = 0
    pos = collect_all._pos % len(ids)
    bs = _tracking_batch_size()
    batch = ids[pos:pos + bs]
    if len(batch) < bs:
        batch += ids[:bs - len(batch)]
    collect_all._pos = (pos + bs) % len(ids)

    log.info("tracking batch: %d devices (pos %d/%d)", len(batch), pos, len(ids))
    results = {}
    with ThreadPoolExecutor(max_workers=_tracking_max_workers()) as executor:
        futures = {executor.submit(collect_device, did): did for did in batch}
        for future in as_completed(futures):
            device_id = futures[future]
            try:
                results[device_id] = future.result()
            except Exception as exc:
                log.exception("tracking failed for device %s", device_id)
                results[device_id] = {"status": "error", "error": str(exc)}
    log.info("tracking batch finished: %d devices", len(results))
    event_bus.publish("tracking", {"device_count": len(results)})
    # global ARP hygiene + reservation refresh after a full cycle
    try:
        from . import ipam as _ipam
        _ipam.invalidate_cache()
        with SessionLocal() as s:
            _ipam.expire_stale_arp(s)
            _ipam.learn_reservations(s)
            commit_with_retry(s)
    except Exception as exc:
        log.debug("post-tracking IPAM hygiene failed: %s", exc)
    return results


# --------------------------------------------------------------------------- #
# queries — the "who is on which port" answers
# --------------------------------------------------------------------------- #

def _device_map(session) -> dict[int, Device]:
    return {d.id: d for d in session.query(Device).all()}


def search(session, query: str) -> dict:
    """Search endpoints by MAC (full or partial), IP (full or partial),
    or switch port (device:port).  Returns enriched rows."""
    q = (query or "").strip()
    if not q:
        return {"entries": [], "query": q}
    device_map = _device_map(session)
    entries: list[dict] = []

    # Split IP/MAC candidates: query may be an IP, a MAC, or both partial
    mac_rows = (
        session.query(MacEntry)
        .filter(MacEntry.mac.contains(q.lower()))
        .limit(200).all()
    )
    ip_rows = (
        session.query(ArpEntry)
        .filter(ArpEntry.ip.contains(q))
        .limit(200).all()
    )

    # Direct MAC hits: one row per MAC, at its best (access-port) location
    seen_macs: set[str] = set()
    for m in mac_rows:
        if m.mac in seen_macs:
            continue
        seen_macs.add(m.mac)
        best = _port_for_mac(session, m.mac)
        if best is None:
            continue
        dev_id, entry = best
        entries.append(_enrich(session, device_map, dev_id, entry.vlan,
                               entry.mac, entry.port, _ip_for_mac(session, entry.mac)))
    # Direct IP hits -> resolve to MAC then to port
    for a in ip_rows:
        mac_entry = _port_for_mac(session, a.mac)
        entries.append(_enrich(
            session, device_map,
            mac_entry[0] if mac_entry else a.device_id,
            mac_entry[1].vlan if mac_entry else a.vlan,
            a.mac,
            mac_entry[1].port if mac_entry else None,
            a.ip,
        ))
    # Hostname hits (from the DNS cache) -> resolve to IPs, then to port
    hostname_ips = [
        r[0] for r in (
            session.query(DnsCache.ip)
            .filter(DnsCache.hostname.contains(q.lower()))
            .all()
        )
    ]
    if hostname_ips:
        for a in (
            session.query(ArpEntry)
            .filter(ArpEntry.ip.in_(hostname_ips))
            .limit(200).all()
        ):
            mac_entry = _port_for_mac(session, a.mac)
            entries.append(_enrich(
                session, device_map,
                mac_entry[0] if mac_entry else a.device_id,
                mac_entry[1].vlan if mac_entry else a.vlan,
                a.mac,
                mac_entry[1].port if mac_entry else None,
                a.ip,
            ))
    _dns_enrich(entries)
    return {"entries": _dedupe(entries), "query": q}


def _dns_enrich(rows: list[dict]) -> None:
    """Attach hostnames via the DNS cache (no-op unless the toggle is on and
    the cache is warm; never blocks longer than the configured timeout)."""
    try:
        from . import dns
        dns.enrich_rows(rows)
    except Exception:  # enrichment must never break tracking queries
        pass


def _dedupe(rows: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for r in rows:
        key = (r.get("mac"), r.get("ip"), r.get("device"), r.get("port"))
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def _ip_for_mac(session, mac: str) -> str | None:
    arp = (
        session.query(ArpEntry)
        .filter(ArpEntry.mac == mac)
        .order_by(ArpEntry.last_seen.desc())
        .first()
    )
    return arp.ip if arp else None


def _port_for_mac(session, mac: str):
    """Return (device_id, MacEntry) for the best learning of this MAC.

    Campus Manager semantics: prefer access ports (endpoints live there);
    trunk/uplink learnings are only a fallback (MAC seen through the trunk).
    """
    entries = (
        session.query(MacEntry)
        .filter(MacEntry.mac == mac)
        .order_by(MacEntry.last_seen.desc())
        .all()
    )
    if not entries:
        return None
    # find an entry whose port is not a trunk
    for entry in entries:
        iface = (
            session.query(Interface)
            .filter_by(device_id=entry.device_id, name=entry.port)
            .first()
        )
        if iface is None or iface.mode != "trunk":
            return entry.device_id, entry
    return entries[0].device_id, entries[0]


def _enrich(session, device_map, device_id, vlan, mac, port, ip) -> dict:
    """Attach device name, port description, and site info to a row."""
    device = device_map.get(device_id)
    port_desc = None
    if device and port:
        for iface in device.interfaces:
            if iface.name == port:
                port_desc = iface.description
                break
    return {
        "mac": mac,
        "ip": ip,
        "vlan": vlan,
        "device": device.name if device else f"device {device_id}",
        "device_id": device_id,
        "port": port,
        "port_description": port_desc,
        "site": device.site if device else None,
    }


def port_view(session, device_name: str, port: str) -> dict:
    """Everything known about one switch port: MACs, IPs, description, STP."""
    device = session.query(Device).filter_by(name=device_name).first()
    if not device:
        return {"error": "no such device"}
    macs = (
        session.query(MacEntry)
        .filter_by(device_id=device.id, port=port)
        .order_by(MacEntry.last_seen.desc())
        .all()
    )
    rows = []
    for m in macs:
        rows.append({
            "mac": m.mac, "vlan": m.vlan, "ip": _ip_for_mac(session, m.mac),
            "first_seen": m.first_seen.isoformat(), "last_seen": m.last_seen.isoformat(),
        })
    _dns_enrich(rows)
    iface = next((i for i in device.interfaces if i.name == port), None)
    return {
        "device": device.name, "port": port,
        "description": iface.description if iface else None,
        "vlan": iface.vlan if iface else None,
        "admin_status": iface.admin_status if iface else None,
        "oper_status": iface.oper_status if iface else None,
        "endpoints": rows,
    }


def active_endpoints(session, limit: int = 500) -> list[dict]:
    """Currently-learned endpoints (most recent first), enriched.

    Campus Manager semantics: a MAC learned on a trunk port is traffic seen
    through the trunk (infrastructure or remote endpoint), not a locally
    connected host — so prefer the non-trunk learning when a MAC is known on
    both, and skip entries whose IP resolves to a managed device (switch
    management IPs, router interfaces, etc.).

    Implemented with batched lookups (4 queries total) instead of per-MAC
    N+1 round trips — the page timed out at >30s with 172k mac_entries.
    """
    device_map = _device_map(session)
    managed_ips = {d.mgmt_ip for d in device_map.values()}
    macs = (
        session.query(MacEntry)
        .order_by(MacEntry.last_seen.desc())
        .limit(limit * 2)
        .all()
    )
    if not macs:
        return []

    # Candidate MACs in most-recent order, deduplicated
    unique_macs: list[str] = []
    seen: set[str] = set()
    for m in macs:
        if m.mac not in seen:
            seen.add(m.mac)
            unique_macs.append(m.mac)

    # All learnings for candidate MACs (prefers access port per MAC)
    entries_by_mac: dict[str, list[MacEntry]] = {}
    for i in range(0, len(unique_macs), 400):
        chunk = unique_macs[i:i + 400]
        rows = (
            session.query(MacEntry)
            .filter(MacEntry.mac.in_(chunk))
            .order_by(MacEntry.last_seen.desc())
            .all()
        )
        for r in rows:
            entries_by_mac.setdefault(r.mac, []).append(r)

    # Interfaces for every device involved (mode + port description)
    device_ids = {r.device_id for rows in entries_by_mac.values() for r in rows}
    iface_info: dict[tuple[int, str], Interface] = {}
    if device_ids:
        for iface in session.query(Interface).filter(Interface.device_id.in_(device_ids)).all():
            iface_info[(iface.device_id, iface.name)] = iface

    # Latest ARP IP per candidate MAC
    latest_ip: dict[str, str] = {}
    for i in range(0, len(unique_macs), 400):
        chunk = unique_macs[i:i + 400]
        rows = (
            session.query(ArpEntry)
            .filter(ArpEntry.mac.in_(chunk))
            .order_by(ArpEntry.last_seen.desc())
            .all()
        )
        for r in rows:
            latest_ip.setdefault(r.mac, r.ip)

    out: list[dict] = []
    for mac in unique_macs:
        entries = entries_by_mac.get(mac) or []
        if not entries:
            continue
        # prefer the non-trunk learning; entries are newest-first
        best = entries[0]
        for entry in entries:
            iface = iface_info.get((entry.device_id, entry.port))
            if iface is None or iface.mode != "trunk":
                best = entry
                break
        ip = latest_ip.get(mac)
        if ip in managed_ips:
            continue  # infrastructure MAC (switch/router mgmt IP), not an endpoint
        device = device_map.get(best.device_id)
        port_desc = None
        if device and best.port:
            iface = iface_info.get((best.device_id, best.port))
            if iface is not None:
                port_desc = iface.description
        out.append({
            "mac": mac,
            "ip": ip,
            "vlan": best.vlan,
            "device": device.name if device else f"device {best.device_id}",
            "device_id": best.device_id,
            "port": best.port,
            "port_description": port_desc,
            "site": device.site if device else None,
        })
        if len(out) >= limit:
            break
    _dns_enrich(out)
    return out


def recent_moves(session, limit: int = 100) -> list[dict]:
    """Recent MAC move events with device names resolved."""
    device_map = _device_map(session)
    events = (
        session.query(MacMoveEvent)
        .order_by(MacMoveEvent.occurred_at.desc())
        .limit(limit)
        .all()
    )
    out = []
    for e in events:
        d = e.to_dict()
        d["from_device"] = device_map[e.from_device_id].name if e.from_device_id in device_map else None
        d["to_device"] = device_map[e.to_device_id].name if e.to_device_id in device_map else None
        out.append(d)
    return out
