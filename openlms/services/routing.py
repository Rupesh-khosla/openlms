"""Routing table service: collect `show ip route` from L3 devices.

Feeds IPAM with subnets beyond ARP reach (routed-only prefixes like transit
links or stub networks with no active hosts), and answers inter-subnet
reachability questions: how does traffic from subnet A reach subnet B?
"""
from __future__ import annotations

import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import timedelta

from ..db import ArpEntry, Device, RouteEntry, SessionLocal, utcnow, commit_with_retry
from ..drivers.base import parse_ip_route
from .poller import _access_for, should_skip
from ..drivers import get_driver
from .locks import _global_service_lock, ServiceLock
from .settings import get_setting_int

log = logging.getLogger("openlms.routing")


def _routing_batch_size() -> int:
    return get_setting_int("routing.batch_size", 8)


def _routing_max_workers() -> int:
    return get_setting_int("routing.max_workers", 2)


# Batch size for routing collection
ROUTING_BATCH_SIZE = 8
ROUTING_MAX_WORKERS = 2


# --------------------------------------------------------------------------- #
# collection
# --------------------------------------------------------------------------- #

def collect_device(device_id: int) -> dict:
    """Collect the routing table from one device, replacing stale entries."""
    stats = {"routes": 0, "status": "ok"}
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device or device.state != "managed":
            return {"status": "skipped"}
        if device.platform not in ("ios", "ios-xe", "nx-os"):
            return {"status": "skipped", "reason": "no L3 routing table"}
        if should_skip(device):
            return {"status": "backoff"}
        try:
            driver = get_driver(_access_for(device), prefer=device.driver or "auto")
        except KeyError:
            return {"status": "skipped"}

        try:
            infos = driver.get_routes()
        except Exception as exc:
            session.rollback()
            try:
                driver.close()
            except Exception:
                pass
            log.warning("route collection failed on %s: %s", device.name, exc)
            return {"status": "error", "error": str(exc)}

        now = utcnow()
        seen: set[str] = set()
        for info in infos:
            if not info.prefix:
                continue
            seen.add(info.prefix)
            entry = (
                session.query(RouteEntry)
                .filter_by(device_id=device.id, prefix=info.prefix, vrf="global")
                .first()
            )
            if entry is None:
                entry = RouteEntry(
                    device_id=device.id, prefix=info.prefix, vrf="global",
                    first_seen=now,
                )
                session.add(entry)
            entry.protocol = info.protocol
            entry.admin_distance = info.admin_distance
            entry.metric = info.metric
            entry.next_hop = info.next_hop
            entry.interface = info.interface
            entry.last_seen = now
            stats["routes"] += 1

        # Expire routes that vanished from the table.
        stale = (
            session.query(RouteEntry)
            .filter(RouteEntry.device_id == device.id,
                    RouteEntry.last_seen < now - timedelta(minutes=30))
            .all()
        )
        for entry in stale:
            if entry.prefix not in seen:
                session.delete(entry)

        commit_with_retry(session)
        try:
            driver.close()
        except Exception:
            pass
    return stats


def collect_all() -> dict:
    """Collect routing tables from managed L3 devices in batches."""
    with ServiceLock(_global_service_lock, timeout=10.0, skip_if_locked=True) as svc_lock:
        if not svc_lock.is_acquired():
            log.warning("routing collect_all skipped: another service running")
            return {"status": "skipped", "reason": "another service running"}
        with SessionLocal() as session:
            ids = [r[0] for r in session.query(Device.id)
                   .filter(Device.state == "managed",
                           Device.platform.in_(("ios", "ios-xe", "nx-os"))).all()]
    if not ids:
        return {}

    if not hasattr(collect_all, "_pos"):
        collect_all._pos = 0
    pos = collect_all._pos % len(ids)
    bs = _routing_batch_size()
    batch = ids[pos:pos + bs]
    if len(batch) < bs:
        batch += ids[:bs - len(batch)]
    collect_all._pos = (pos + bs) % len(ids)

    log.info("routing batch: %d devices (pos %d/%d)", len(batch), pos, len(ids))
    results = {}
    with ThreadPoolExecutor(max_workers=_routing_max_workers()) as executor:
        futures = {executor.submit(collect_device, did): did for did in batch}
        for future in as_completed(futures):
            device_id = futures[future]
            try:
                results[device_id] = future.result()
            except Exception as exc:
                log.exception("routing failed for device %s", device_id)
                results[device_id] = {"status": "error", "error": str(exc)}
    log.info("routing batch finished: %d devices", len(results))
    return results


# --------------------------------------------------------------------------- #
# queries
# --------------------------------------------------------------------------- #

def _device_map(session) -> dict[int, Device]:
    return {d.id: d for d in session.query(Device).all()}


def subnets_from_routes(session) -> dict[str, dict]:
    """Routed prefixes (connected/static/ospf/etc.) with no ARP hosts inside.

    Returns {cidr: {cidr, protocol, next_hop, via_device, interface, ...}}.
    ARP coverage is determined by real-network containment, not hardcoded /24.
    """
    arp_addrs: list[ipaddress.IPv4Address] = []
    for a in session.query(ArpEntry).all():
        try:
            ip = ipaddress.ip_address(a.ip)
        except ValueError:
            continue
        if ip.version == 4:
            arp_addrs.append(ip)

    devices = _device_map(session)
    merged: dict[str, dict] = {}
    for r in session.query(RouteEntry).all():
        try:
            net = ipaddress.ip_network(r.prefix, strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        # only meaningful aggregates for IPAM
        if net.prefixlen < 8 or net.prefixlen > 32:
            continue
        if net.prefixlen == 32:  # local /32s — not subnets
            continue
        cidr = str(net)
        if cidr == "0.0.0.0/0":
            continue
        # skip if any ARP host already lives inside this real prefix
        if any(ip in net for ip in arp_addrs):
            continue
        capacity = (
            max(1, net.num_addresses - 2) if net.prefixlen <= 30
            else (2 if net.prefixlen == 31 else 1)
        )
        info = {
            "cidr": cidr,
            "prefixlen": net.prefixlen,
            "capacity": capacity,
            "mask": str(net.netmask),
            "routed_only": True,
            "protocol": r.protocol,
            "admin_distance": r.admin_distance,
            "metric": r.metric,
            "next_hop": r.next_hop,
            "interface": r.interface,
            "vrf": r.vrf,
            "via_device": devices[r.device_id].name if r.device_id in devices else None,
            "devices": [devices[r.device_id].name] if r.device_id in devices else [],
        }
        if cidr in merged:
            existing = merged[cidr]
            if (r.admin_distance or 255) < (existing.get("admin_distance") or 255):
                merged[cidr] = info
            else:
                existing["devices"].extend(
                    d for d in info["devices"] if d not in existing["devices"])
        else:
            merged[cidr] = info
    return merged


def routes_to_subnet(session, cidr: str) -> list[dict]:
    """All routes pointing at a given subnet CIDR, with device names."""
    devices = _device_map(session)
    rows = (
        session.query(RouteEntry)
        .filter(RouteEntry.prefix == cidr)
        .order_by(RouteEntry.admin_distance.asc().nullslast())
        .all()
    )
    return [
        {
            "device": devices[r.device_id].name if r.device_id in devices else f"device {r.device_id}",
            "protocol": r.protocol,
            "admin_distance": r.admin_distance,
            "metric": r.metric,
            "next_hop": r.next_hop,
            "interface": r.interface,
        }
        for r in rows
    ]


def intersubnet_routes(session, src_cidr: str, dst_cidr: str, limit: int = 20) -> list[dict]:
    """Routes that carry traffic from src subnet to dst subnet.

    A device routes src->dst if it has a (connected|local) route in src and a
    route to dst; the dst route is the inter-subnet hop.  Ordered by protocol
    preference (connected first), then admin distance.
    """
    try:
        src_net = ipaddress.ip_network(src_cidr, strict=False)
        dst_net = ipaddress.ip_network(dst_cidr, strict=False)
    except ValueError:
        return []
    if src_net == dst_net:
        return []

    protocol_rank = {"connected": 0, "local": 1, "static": 2, "ospf": 3,
                     "eigrp": 4, "bgp": 5, "rip": 6, "isis": 7}

    def _in_net(entry: RouteEntry, net: ipaddress.IPv4Network) -> bool:
        try:
            return ipaddress.ip_network(entry.prefix, strict=False) == net
        except ValueError:
            return False

    devices = _device_map(session)
    by_device: dict[int, list[RouteEntry]] = {}
    for r in session.query(RouteEntry).all():
        by_device.setdefault(r.device_id, []).append(r)

    hops: list[dict] = []
    for device_id, routes in by_device.items():
        on_src = [r for r in routes if _in_net(r, src_net)]
        to_dst = [r for r in routes if _in_net(r, dst_net)]
        if not on_src or not to_dst:
            continue
        src_route = next((r for r in on_src if r.protocol in ("connected", "local")),
                         on_src[0])
        dst_route = next(
            (r for r in to_dst if r.protocol == "connected"),
            min(to_dst, key=lambda r: (r.admin_distance if r.admin_distance is not None else 255)),
        )
        hops.append({
            "device": devices[device_id].name if device_id in devices else f"device {device_id}",
            "device_id": device_id,
            "src_proto": src_route.protocol,
            "dst_proto": dst_route.protocol,
            "next_hop": dst_route.next_hop,
            "interface": dst_route.interface,
            "protocol": dst_route.protocol,
            "admin_distance": dst_route.admin_distance,
            "rank": protocol_rank.get(dst_route.protocol, 9),
        })
    hops.sort(key=lambda h: (h["rank"], h["admin_distance"] or 255))
    return hops[:limit]
