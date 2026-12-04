"""IPAM service: prefix-aware subnets, reservations, free-IP, FHRP-aware duplicates.

Known = ARP ∪ device mgmt_ip. Free = capacity − |known ∪ reserved| (in-network).
Builds a live subnet inventory from routing prefixes + ARP/mgmt, computes
utilization, detects duplicate IPs with severity tiers (excluding FHRP), and
learns reservations: local /32 → local_interface, FHRP vIP → gateway.
"""
from __future__ import annotations

import ipaddress
import logging
import math
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta

from ..config import TRACKING_INTERVAL
from ..db import (
    ArpEntry, Device, DnsCache, Interface, IpReservation, Job, MacEntry,
    RouteEntry, SessionLocal, commit_with_retry, utcnow,
)
from .routing import subnets_from_routes, routes_to_subnet  # noqa: F401 (re-exported)

log = logging.getLogger("openlms.ipam")

# --------------------------------------------------------------------------- #
# FHRP / virtual MAC detection (HSRP, VRRP, GLBP, proxy-ARP)
# --------------------------------------------------------------------------- #

# HSRP: 0000.0c07.acXX / 00:00:0c:07:ac:XX (group in last octet)
# VRRP: 0000.5e00.01XX / 00:5e:00:01:XX:XX (VRID in last octet)
# GLBP: 0000.0cdd.XXXX / 00:00:0c:dd:XX:XX
_FHRP_PREFIXES = (
    "0000.0c07.ac",  # HSRP v1/v2 (Cisco)
    "00:00:0c:07:ac",
    "0000.5e00.01",  # VRRP
    "00:5e:00:01",
    "0000.0cdd.",    # GLBP
    "00:00:0c:dd",
    "0000.0c9f.",    # HSRP v3
    "00:00:0c:9f",
)


def is_virtual_mac(mac: str | None) -> bool:
    """True if MAC is a known FHRP / virtual gateway MAC."""
    if not mac:
        return False
    m = mac.lower().replace("-", ":")
    # normalize to dot form for prefix match
    m_dot = m.replace(":", ".")
    return any(m_dot.startswith(p) or m.startswith(p) for p in _FHRP_PREFIXES)


def _iter_ipv4(network: ipaddress.IPv4Network):
    if network.prefixlen >= 31:
        return iter(network)
    return network.hosts()


# --------------------------------------------------------------------------- #
# TTL cache for derived subnets
# --------------------------------------------------------------------------- #

_cache_lock = threading.Lock()
_cache_data: list[dict] | None = None
_cache_ts: float = 0.0


def invalidate_cache() -> None:
    global _cache_data, _cache_ts, _cycle_cache, _eff_cache
    with _cache_lock:
        _cache_data = None
        _cache_ts = 0.0
    _cycle_cache = None
    _eff_cache = None


def _cache_ttl() -> float:
    try:
        from .settings import get_setting_int
        return float(get_setting_int("ipam.cache_ttl_seconds", 30))
    except Exception:
        return 30.0


def _arp_expire_minutes() -> int:
    try:
        from .settings import get_setting_int
        return int(get_setting_int("ipam.arp_expire_minutes", 15))
    except Exception:
        return 15


# --------------------------------------------------------------------------- #
# Effective ARP horizon: never shorter than 2 tracking collection cycles
# --------------------------------------------------------------------------- #

_cycle_cache: tuple[float, float] | None = None   # (monotonic ts, cycle minutes)
_eff_cache: tuple[float, int] | None = None       # (monotonic ts, effective min)
_HORIZON_CACHE_TTL = 60.0


def _effective_expire_floor(setting_minutes: int, cycle_minutes: float) -> int:
    """Retention/freshness horizon: never shorter than 2 full collection cycles.

    A fixed TTL shorter than the tracking cycle deletes ARP rows for devices
    that simply have not been re-collected yet (the global sweep in
    ``collect_all``), which zeroes out known/free counts for most subnets.
    """
    if cycle_minutes <= 0:
        return int(setting_minutes)
    return max(int(setting_minutes), math.ceil(2 * cycle_minutes))


def tracking_cycle_minutes(session) -> float:
    """Full MAC/ARP rotation time in minutes: ceil(managed / batch) * interval.

    Interval comes from the enabled tracking job schedule (``every:N``);
    falls back to ``config.TRACKING_INTERVAL`` when unparseable.
    Cached for 60s (also cleared by ``invalidate_cache``).
    """
    global _cycle_cache
    now = time.monotonic()
    if _cycle_cache is not None and (now - _cycle_cache[0]) < _HORIZON_CACHE_TTL:
        return _cycle_cache[1]
    cycle = 0.0
    try:
        from .settings import get_setting_int
        n = session.query(Device).filter(Device.state == "managed").count()
        if n:
            bs = max(1, get_setting_int("tracking.batch_size", 16))
            interval = float(TRACKING_INTERVAL)
            job = (session.query(Job)
                   .filter(Job.kind == "tracking", Job.enabled.is_(True))
                   .order_by(Job.id).first())
            if job and job.schedule and job.schedule.strip().lower().startswith("every:"):
                try:
                    interval = max(30.0, float(job.schedule.split(":", 1)[1]))
                except ValueError:
                    pass
            cycle = math.ceil(n / bs) * interval / 60.0
    except Exception:
        cycle = 0.0
    _cycle_cache = (now, cycle)
    return cycle


def effective_expire_minutes(session=None) -> int:
    """Horizon for ARP retention, the global sweep and freshness badges.

    = max(ipam.arp_expire_minutes, 2 × tracking cycle). Opens its own short
    session when called without one (e.g. from ``_is_fresh``).
    """
    global _eff_cache
    now = time.monotonic()
    if _eff_cache is not None and (now - _eff_cache[0]) < _HORIZON_CACHE_TTL:
        return _eff_cache[1]
    owns = session is None
    if owns:
        session = SessionLocal()
    try:
        value = _effective_expire_floor(
            _arp_expire_minutes(), tracking_cycle_minutes(session))
    finally:
        if owns:
            session.close()
    _eff_cache = (now, value)
    return value


def _is_fresh(last_seen) -> bool:
    if last_seen is None:
        return False
    return last_seen >= (utcnow() - timedelta(minutes=effective_expire_minutes()))


def _capacity_of(network) -> int:
    if network.prefixlen <= 30:
        return max(1, network.num_addresses - 2)
    return 2 if network.prefixlen == 31 else 1


# --------------------------------------------------------------------------- #
# Unified address model (ARP ∪ device mgmt ∪ in-network reservations)
# --------------------------------------------------------------------------- #

def _in_network(ip: str, network) -> bool:
    try:
        return ipaddress.ip_address(ip) in network
    except ValueError:
        return False


def _collect_network_maps(session, network) -> tuple[dict, dict, dict, dict]:
    """ARP map, mgmt-IP→device map, reservation map, and all devices by id."""
    devices = {d.id: d for d in session.query(Device).all()}
    arp_map: dict[str, ArpEntry] = {}
    for a in session.query(ArpEntry).all():
        if _in_network(a.ip, network):
            arp_map[a.ip] = a
    mgmt_map: dict[str, Device] = {}
    for d in devices.values():
        if d.mgmt_ip and _in_network(d.mgmt_ip, network):
            mgmt_map[d.mgmt_ip] = d
    res_map: dict[str, IpReservation] = {}
    for r in session.query(IpReservation).all():
        if _in_network(r.ip, network):
            res_map[r.ip] = r
    return arp_map, mgmt_map, res_map, devices


def _known_from_maps(arp_map: dict, mgmt_map: dict) -> set[str]:
    return set(arp_map) | set(mgmt_map)


def _free_count(capacity: int, known: set[str], reserved: set[str]) -> int:
    return max(0, capacity - len(known | reserved))


# --------------------------------------------------------------------------- #
# ARP hygiene
# --------------------------------------------------------------------------- #

def expire_stale_arp(session, minutes: int | None = None) -> int:
    """Delete ARP rows not seen within the effective horizon.

    Default horizon = max(ipam.arp_expire_minutes, 2 × tracking cycle) so the
    global sweep can never outrun the collection cycle (which used to wipe
    every row older than 15 min while a full cycle takes ~50-95 min).
    """
    if minutes is None:
        minutes = effective_expire_minutes(session)
    cutoff = utcnow() - timedelta(minutes=minutes)
    stale = session.query(ArpEntry).filter(ArpEntry.last_seen < cutoff).all()
    for row in stale:
        session.delete(row)
    if stale:
        commit_with_retry(session)
        invalidate_cache()
    return len(stale)


# --------------------------------------------------------------------------- #
# Reservations
# --------------------------------------------------------------------------- #

def list_reservations(session, cidr: str | None = None) -> list[dict]:
    """List reservations; when cidr is set, include any row whose IP is in-network."""
    rows = session.query(IpReservation).order_by(IpReservation.cidr, IpReservation.ip).all()
    if not cidr:
        return [r.to_dict() for r in rows]
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    net_str = str(network)
    return [
        r.to_dict() for r in rows
        if r.cidr == net_str or _in_network(r.ip, network)
    ]


def create_reservation(session, cidr: str, ip: str, reason: str = "manual",
                       reserved_by: str = "system", comment: str | None = None,
                       mac: str | None = None, source: str = "manual",
                       device_id: int | None = None) -> dict:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        addr = ipaddress.ip_address(ip)
    except ValueError as exc:
        return {"error": f"invalid cidr/ip: {exc}"}
    if addr not in net:
        return {"error": f"{ip} is not inside {cidr}"}
    existing = session.query(IpReservation).filter_by(cidr=str(net), ip=str(addr)).first()
    if existing:
        # update manual fields if re-reserving
        if source == "manual":
            existing.reason = reason
            existing.reserved_by = reserved_by
            existing.comment = comment or existing.comment
            existing.mac = mac or existing.mac
            commit_with_retry(session)
            invalidate_cache()
            return existing.to_dict()
        return existing.to_dict()
    row = IpReservation(
        device_id=device_id, cidr=str(net), ip=str(addr), mac=mac,
        reason=reason, reserved_by=reserved_by, comment=comment, source=source,
    )
    session.add(row)
    commit_with_retry(session)
    invalidate_cache()
    return row.to_dict()


def release_reservation(session, reservation_id: int) -> bool:
    row = session.get(IpReservation, reservation_id)
    if not row:
        return False
    session.delete(row)
    commit_with_retry(session)
    invalidate_cache()
    return True


def learn_reservations(session) -> dict:
    """Auto-learn reservations from local /32 routes and FHRP vIPs.

    FHRP virtual IPs → reason `gateway`.
    Local host routes → reason `local_interface` (not gateway).
    Upserts `auto_learned` rows. Manual rows are never overwritten.
    """
    devices = {d.id: d for d in session.query(Device).all()}
    learned = 0
    changed = 0
    seen: set[tuple[str, str]] = set()

    def _upsert(cidr: str, ip: str, reason: str, mac: str | None,
                device_id: int | None, comment: str | None = None):
        nonlocal learned, changed
        key = (cidr, ip)
        if key in seen:
            return
        seen.add(key)
        existing = session.query(IpReservation).filter_by(cidr=cidr, ip=ip).first()
        if existing:
            if existing.source == "auto_learned":
                if existing.reason != reason:
                    existing.reason = reason
                    changed += 1
                if comment and existing.comment != comment:
                    existing.comment = comment
                    changed += 1
                if mac:
                    existing.mac = mac
                if device_id:
                    existing.device_id = device_id
            return
        session.add(IpReservation(
            device_id=device_id, cidr=cidr, ip=ip, mac=mac,
            reason=reason, reserved_by="auto", comment=comment,
            source="auto_learned",
        ))
        learned += 1

    def _parent_for(host: str) -> str:
        parent = _covering_subnet(session, host)
        if parent:
            return parent
        parts = host.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

    # 1) Local /32 routes = interface host addresses (mgmt/SVI — not always gateways)
    for r in session.query(RouteEntry).filter(RouteEntry.protocol == "local").all():
        try:
            net = ipaddress.ip_network(r.prefix, strict=False)
        except ValueError:
            continue
        if net.prefixlen != 32 or net.version != 4:
            continue
        host = str(net.network_address)
        _upsert(_parent_for(host), host, "local_interface", None, r.device_id,
                comment="local host route (interface address)")

    # 2) FHRP virtual IPs — always classified as gateway (overrides local_interface)
    by_ip: dict[str, list[ArpEntry]] = defaultdict(list)
    for a in session.query(ArpEntry).all():
        by_ip[a.ip].append(a)
    for ip, rows in by_ip.items():
        vrows = [r for r in rows if is_virtual_mac(r.mac)]
        if not vrows:
            continue
        _upsert(_parent_for(ip), ip, "gateway", vrows[0].mac, vrows[0].device_id,
                comment="FHRP virtual IP (HSRP/VRRP/GLBP)")

    # one-shot migration: legacy auto rows labeled gateway for plain host routes
    for row in session.query(IpReservation).filter(
            IpReservation.source == "auto_learned",
            IpReservation.reason == "gateway").all():
        if row.comment and "local host route" in (row.comment or ""):
            row.reason = "local_interface"
            changed += 1

    if learned or changed:
        commit_with_retry(session)
        invalidate_cache()
    return {"learned": learned, "changed": changed,
            "total": session.query(IpReservation).count()}


def _covering_subnet(session, ip: str) -> str | None:
    """Most-specific connected/static route (≤ /30) containing this IP."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best: ipaddress.IPv4Network | None = None
    for r in session.query(RouteEntry).filter(
            RouteEntry.protocol.in_(("connected", "static"))).all():
        try:
            net = ipaddress.ip_network(r.prefix, strict=False)
        except ValueError:
            continue
        if net.version != 4 or net.prefixlen > 30:
            continue
        if addr in net:
            if best is None or net.prefixlen > best.prefixlen:
                best = net
    return str(best) if best else None


# --------------------------------------------------------------------------- #
# Subnet derivation (prefix-aware, cached)
# --------------------------------------------------------------------------- #

def _utilization_status(prefixlen: int, used: int, capacity: int) -> str:
    """Risk band for a subnet.

    A /30 point-to-point link has exactly two usable addresses and normally
    uses both, so utilisation alone must not label it critical. Only a
    genuinely oversubscribed link is flagged; everyone else keeps the usual
    >=80% critical / >=50% warning bands.
    """
    if prefixlen >= 30:
        return "critical" if used > capacity else "ok"
    pct = used / capacity * 100 if capacity else 0.0
    if pct >= 80:
        return "critical"
    if pct >= 50:
        return "warning"
    return "ok"


def derive_subnets(session, use_cache: bool = True) -> list[dict]:
    """Group all known IPs into real IPv4 subnets.

    Primary source: RouteEntry prefixes (connected/static/local/ospf) with
    correct capacity. Secondary: ARP IPs not inside any known route → /24
    fallback marked `source: arp_fallback`. Merges routed-only prefixes.
    """
    global _cache_data, _cache_ts
    ttl = _cache_ttl()
    if use_cache and ttl > 0:
        with _cache_lock:
            if _cache_data is not None and (time.time() - _cache_ts) < ttl:
                return list(_cache_data)

    arp_rows = session.query(ArpEntry).all()
    devices = {d.id: d for d in session.query(Device).all()}
    reservations = session.query(IpReservation).all()

    # --- collect real route prefixes (connected/static + useful dynamic) ---
    route_nets: dict[str, dict] = {}
    for r in session.query(RouteEntry).all():
        try:
            net = ipaddress.ip_network(r.prefix, strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        if net.prefixlen < 8 or net.prefixlen > 30:
            continue  # skip /0-/7 aggregates and /31-/32 host routes for subnet list
        cidr = str(net)
        if cidr == "0.0.0.0/0":
            continue
        info = route_nets.setdefault(cidr, {
            "cidr": cidr, "network": str(net.network_address),
            "mask": str(net.netmask), "prefixlen": net.prefixlen,
            "capacity": max(1, net.num_addresses - 2) if net.prefixlen <= 30 else (
                2 if net.prefixlen == 31 else 1),
            "protocol": r.protocol, "admin_distance": r.admin_distance,
            "metric": r.metric, "next_hop": r.next_hop,
            "interface": r.interface, "vrf": r.vrf,
            "via_device": devices[r.device_id].name if r.device_id in devices else None,
            "devices": set(),
            "vlans": set(),
        })
        if r.device_id in devices:
            info["devices"].add(devices[r.device_id].name)
        if r.interface:
            # extract VLAN id from interface name like Vlan25 / vlan 25
            iface = r.interface or ""
            for token in ("Vlan", "VLAN", "vlan"):
                if token in iface:
                    digits = "".join(c for c in iface[iface.find(token) + len(token):] if c.isdigit())
                    if digits:
                        info["vlans"].add(int(digits))
                    break

    # --- place ARP + device mgmt IPs on most-specific covering route, else /24 ---
    route_list = sorted(route_nets.values(), key=lambda x: -x["prefixlen"])
    route_networks = []
    for info in route_list:
        try:
            route_networks.append((ipaddress.ip_network(info["cidr"], strict=False), info["cidr"]))
        except ValueError:
            pass

    def _place(ip_str: str) -> str:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return None  # type: ignore[return-value]
        if addr.version != 4:
            return None  # type: ignore[return-value]
        for net, cidr in route_networks:
            if addr in net:
                return cidr
        parts = ip_str.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

    arp_by_cidr: dict[str, list[ArpEntry]] = defaultdict(list)
    for a in arp_rows:
        cidr = _place(a.ip)
        if cidr:
            arp_by_cidr[cidr].append(a)

    # device management IPs count as known/used even when absent from ARP
    mgmt_by_cidr: dict[str, list[Device]] = defaultdict(list)
    mgmt_ip_by_cidr: dict[str, set[str]] = defaultdict(set)
    for d in devices.values():
        if not d.mgmt_ip:
            continue
        cidr = _place(d.mgmt_ip)
        if cidr:
            mgmt_by_cidr[cidr].append(d)
            mgmt_ip_by_cidr[cidr].add(d.mgmt_ip)

    # reservations may introduce CIDRs not in routes/ARP
    res_by_cidr: dict[str, list[IpReservation]] = defaultdict(list)
    for r in reservations:
        res_by_cidr[r.cidr].append(r)

    all_cidrs = set(route_nets) | set(arp_by_cidr) | set(res_by_cidr) | set(mgmt_by_cidr)
    subnets: list[dict] = []
    for cidr in sorted(all_cidrs, key=_sort_key):
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        rows = arp_by_cidr.get(cidr, [])
        route_info = route_nets.get(cidr)
        arp_ips = {r.ip for r in rows}
        mgmt_ips = set(mgmt_ip_by_cidr.get(cidr, ()))
        known_ips = arp_ips | mgmt_ips
        # in-network reservations (not exact-cidr-only)
        reserved_ips = {
            r.ip for r in reservations
            if _in_network(r.ip, network)
        }
        capacity = _capacity_of(network)
        used = len(known_ips)
        free = _free_count(capacity, known_ips, reserved_ips)
        macs = {r.mac for r in rows}
        devices_seen = sorted({devices[r.device_id].name for r in rows if r.device_id in devices})
        devices_seen = sorted(
            set(devices_seen) | {d.name for d in mgmt_by_cidr.get(cidr, [])}
        )
        if route_info:
            devices_seen = sorted(set(devices_seen) | route_info.get("devices", set()))

        # gateway detection
        gw, gw_source = _detect_gateway(cidr, rows, route_info, session)

        vlan = None
        if route_info and route_info.get("vlans"):
            vlan = sorted(route_info["vlans"])[0]
        elif rows and rows[0].vlan is not None:
            vlan = rows[0].vlan

        source = "routes" if route_info else ("arp" if rows else "reservations")
        if not route_info and rows:
            source = "arp_fallback" if cidr not in route_nets else "arp"
        if not route_info and not rows and mgmt_ips:
            source = "mgmt"

        util_pct = round(used / capacity * 100, 1) if capacity else 0.0
        status = _utilization_status(network.prefixlen, used, capacity)

        arp_last_dt = max((r.last_seen for r in rows if r.last_seen), default=None)
        arp_age = (int((utcnow() - arp_last_dt).total_seconds() // 60)
                   if arp_last_dt else None)

        subnets.append({
            "cidr": str(network),
            "network": str(network.network_address),
            "mask": str(network.netmask),
            "prefixlen": network.prefixlen,
            "capacity": capacity,
            "known_ips": used,
            "free_ips": free,
            "reserved_count": len(reserved_ips),
            "arp_ips": len(arp_ips),
            "arp_last_seen": arp_last_dt.isoformat() if arp_last_dt else None,
            "arp_age_minutes": arp_age,
            "mgmt_ips": len(mgmt_ips),
            "utilization": util_pct,
            "status": status,
            "transit": network.prefixlen >= 30,
            "macs": len(macs),
            "vlan": vlan,
            "gateway": gw,
            "gateway_guess": gw,  # backward-compat alias
            "gateway_source": gw_source,
            "devices": devices_seen,
            "device_count": len(devices_seen),
            "first_ip": str(min(ipaddress.ip_address(i) for i in known_ips)) if known_ips else None,
            "last_ip": str(max(ipaddress.ip_address(i) for i in known_ips)) if known_ips else None,
            "routed_only": used == 0 and bool(route_info),
            "source": source,
            "capacity_source": f"route prefix /{network.prefixlen}" if route_info else "/24 fallback",
            "route_protocol": route_info.get("protocol") if route_info else None,
            "route_next_hop": route_info.get("next_hop") if route_info else None,
            "route_interface": route_info.get("interface") if route_info else None,
            "route_via_device": route_info.get("via_device") if route_info else None,
            "vrf": route_info.get("vrf") if route_info else None,
        })

    subnets.sort(key=lambda s: _sort_key(s["cidr"]))
    if ttl > 0:
        with _cache_lock:
            _cache_data = list(subnets)
            _cache_ts = time.time()
    return subnets


def _detect_gateway(cidr: str, arp_rows: list[ArpEntry],
                    route_info: dict | None, session) -> tuple[str | None, str | None]:
    """Priority: FHRP virtual IP → local /32 in subnet → route next-hop → lowest IP."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None, None

    # 1) FHRP virtual IP
    for a in arp_rows:
        if is_virtual_mac(a.mac):
            try:
                if ipaddress.ip_address(a.ip) in network:
                    return a.ip, "fhrp_virtual"
            except ValueError:
                pass

    # 2) local /32 route inside this subnet
    for r in session.query(RouteEntry).filter(RouteEntry.protocol == "local").all():
        try:
            net = ipaddress.ip_network(r.prefix, strict=False)
        except ValueError:
            continue
        if net.prefixlen == 32 and net.version == 4:
            host = net.network_address
            if host in network:
                return str(host), "local_route"

    # 3) connected route next-hop / interface (often the gateway on the far side)
    if route_info and route_info.get("next_hop"):
        try:
            if ipaddress.ip_address(route_info["next_hop"]) in network:
                return route_info["next_hop"], "route_next_hop"
        except ValueError:
            pass

    # 4) known reservation marked gateway (in-network)
    for res in session.query(IpReservation).filter_by(reason="gateway").all():
        if res.cidr == str(network) or _in_network(res.ip, network):
            return res.ip, "reservation"

    # 5) fallback: lowest known IP
    known = []
    for a in arp_rows:
        try:
            known.append(ipaddress.ip_address(a.ip))
        except ValueError:
            pass
    if known:
        return str(min(known)), "heuristic_lowest"
    return None, None


def _sort_key(cidr: str):
    try:
        return (int(ipaddress.ip_network(cidr, strict=False).network_address),
                ipaddress.ip_network(cidr, strict=False).prefixlen)
    except ValueError:
        return (0, 0)


# --------------------------------------------------------------------------- #
# Free IP / next available
# --------------------------------------------------------------------------- #

def next_free_ips(session, cidr: str, count: int = 5) -> list[str]:
    """Next unused host IPs (ARP ∪ mgmt ∪ any in-network reservation)."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    arp_map, mgmt_map, res_map, _ = _collect_network_maps(session, network)
    taken = set(arp_map) | set(mgmt_map) | set(res_map)
    out: list[str] = []
    for host in _iter_ipv4(network):
        ip = str(host)
        if ip in taken:
            continue
        out.append(ip)
        if len(out) >= count:
            break
    return out


# --------------------------------------------------------------------------- #
# Duplicate detection (severity tiers, FHRP-aware)
# --------------------------------------------------------------------------- #

def find_duplicates(session) -> list[dict]:
    """IPs with conflicting claims, severity-tiered.

    critical: ≥2 fresh non-virtual MACs on different devices
    warning:  multi-device same-MAC flap, or fresh+stale mix
    info:     FHRP virtual gateway (expected) or stale-only
    """
    expire_min = effective_expire_minutes(session)
    cutoff = utcnow() - timedelta(minutes=expire_min)

    rows = session.query(ArpEntry).all()
    by_ip: dict[str, list[ArpEntry]] = defaultdict(list)
    for r in rows:
        by_ip[r.ip].append(r)
    devices = {d.id: d for d in session.query(Device).all()}

    out: list[dict] = []
    for ip, claims in sorted(by_ip.items()):
        macs = {c.mac for c in claims}
        if len(macs) < 2 and len(claims) < 2:
            continue
        # single MAC on multiple devices = normal L3 hop, not a duplicate
        if len(macs) == 1:
            # multi-device same MAC with one IP: only interesting if >2 devices
            if len({c.device_id for c in claims}) <= 2:
                continue

        claim_dicts = []
        for c in claims:
            fresh = c.last_seen is not None and c.last_seen >= cutoff
            claim_dicts.append({
                "mac": c.mac,
                "device": devices[c.device_id].name if c.device_id in devices else f"device {c.device_id}",
                "device_id": c.device_id,
                "interface": c.interface,
                "age_minutes": c.age_minutes,
                "last_seen": c.last_seen.isoformat() if c.last_seen else None,
                "fresh": fresh,
                "virtual": is_virtual_mac(c.mac),
            })

        virtual_macs = [c for c in claim_dicts if c["virtual"]]
        real_macs = [c for c in claim_dicts if not c["virtual"]]
        fresh_real = [c for c in real_macs if c["fresh"]]
        fresh_macs = {c["mac"] for c in fresh_real}

        if virtual_macs and not fresh_real:
            severity = "info"
            kind = "virtual_gateway"
        elif virtual_macs and fresh_real:
            # FHRP + real host on same IP: expected for gateway, info
            severity = "info"
            kind = "virtual_gateway"
        elif len(fresh_macs) >= 2:
            devices_for_fresh = {c["device_id"] for c in fresh_real}
            if len(devices_for_fresh) >= 2:
                severity = "critical"
                kind = "conflict"
            else:
                # same device somehow two fresh MACs (shouldn't happen with UNIQUE)
                severity = "warning"
                kind = "conflict_same_device"
        elif len(fresh_macs) == 1 and len(macs) >= 2:
            severity = "warning"
            kind = "stale_conflict"
        else:
            # all stale
            severity = "info"
            kind = "stale"
            if len(macs) < 2:
                continue

        # only report real multi-claim situations
        if kind in ("conflict", "conflict_same_device", "stale_conflict", "virtual_gateway", "stale"):
            if len(macs) < 2 and kind != "virtual_gateway":
                # virtual gateway can be single MAC multi-device
                if not (virtual_macs and len(claims) >= 2):
                    continue

        out.append({
            "ip": ip,
            "mac_count": len(macs),
            "macs": sorted(macs),
            "claims": claim_dicts,
            "severity": severity,
            "kind": kind,
        })
    return out


FINGERPRINT_PREFIX = "ipam_dup:"


def check_duplicate_alerts(session=None) -> dict:
    """Alert-engine integration: raise severity-tiered alerts per conflicting IP.

    FHRP virtual gateways (info) do NOT raise critical alerts.
    """
    from . import alerts as alertsvc
    own_session = session is None
    if own_session:
        session = SessionLocal()
    try:
        # refresh hygiene first so stale rows don't create phantom alerts
        try:
            expire_stale_arp(session)
        except Exception:
            pass
        duplicates = find_duplicates(session)
        # only alert on warning/critical conflicts, not info/virtual
        alertable = [d for d in duplicates if d["severity"] in ("warning", "critical")]
        dup_ips = {d["ip"] for d in alertable}

        raised = 0
        for d in alertable:
            claims_by_age = sorted(
                d["claims"],
                key=lambda c: c.get("last_seen") or "",
                reverse=True,
            )
            device_id = claims_by_age[0]["device_id"] if claims_by_age else None
            detail = "\n".join(
                f"{c['mac']} @ {c['device']} ({c['interface'] or '?'})"
                + (" [virtual]" if c.get("virtual") else "")
                + (" [stale]" if not c.get("fresh") else "")
                for c in d["claims"]
            )
            existing = (
                session.query(alertsvc.Alert)
                .filter(alertsvc.Alert.fingerprint == FINGERPRINT_PREFIX + d["ip"],
                        alertsvc.Alert.status.in_(("active", "acknowledged")))
                .first()
            )
            alertsvc.raise_alert(
                session, device_id, "ipam_duplicate_ip", d["severity"],
                f"Duplicate IP {d['ip']} claimed by {d['mac_count']} MACs ({d['kind']})",
                detail=detail,
                fingerprint=FINGERPRINT_PREFIX + d["ip"],
            )
            if existing is None:
                raised += 1

        cleared = 0
        active = (
            session.query(alertsvc.Alert)
            .filter(alertsvc.Alert.kind == "ipam_duplicate_ip",
                    alertsvc.Alert.status.in_(("active", "acknowledged")))
            .all()
        )
        for alert in active:
            ip = alert.fingerprint[len(FINGERPRINT_PREFIX):] \
                if alert.fingerprint and alert.fingerprint.startswith(FINGERPRINT_PREFIX) \
                else None
            if ip and ip not in dup_ips:
                if alertsvc.clear_alert(session, alert.fingerprint):
                    cleared += 1

        commit_with_retry(session)
        return {"duplicates": len(alertable), "raised": raised, "cleared": cleared,
                "total_conflicts": len(duplicates)}
    finally:
        if own_session:
            session.close()


# --------------------------------------------------------------------------- #
# Subnet detail + IP grid
# --------------------------------------------------------------------------- #

def subnet_detail(session, cidr: str) -> dict | None:
    """All known IPs inside one subnet (ARP ∪ mgmt), enriched with MAC/port locations."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    devices = {d.id: d for d in session.query(Device).all()}
    arp_map, mgmt_map, res_map, devices = _collect_network_maps(session, network)
    arp_rows = [arp_map[k] for k in sorted(arp_map, key=lambda x: ipaddress.ip_address(x))]

    entries = []
    seen_ips: set[str] = set()
    for a in arp_rows:
        seen_ips.add(a.ip)
        mac_entry = (
            session.query(MacEntry)
            .filter(MacEntry.mac == a.mac)
            .order_by(MacEntry.last_seen.desc())
            .first()
        )
        loc = None
        if mac_entry is not None:
            dev = devices.get(mac_entry.device_id)
            loc = f"{dev.name} {mac_entry.port}" if dev else mac_entry.port
        entries.append({
            "ip": a.ip,
            "mac": a.mac,
            "device": devices[a.device_id].name if a.device_id in devices else f"device {a.device_id}",
            "device_id": a.device_id,
            "interface": a.interface,
            "age_minutes": a.age_minutes,
            "location": loc,
            "last_seen": a.last_seen.isoformat() if a.last_seen else None,
            "vlan": a.vlan,
            "fresh": _is_fresh(a.last_seen),
            "virtual": is_virtual_mac(a.mac),
            "source": "arp",
        })
    # mgmt IPs not present in ARP still count as known/used
    for ip, d in sorted(mgmt_map.items(), key=lambda x: ipaddress.ip_address(x[0])):
        if ip in seen_ips:
            continue
        entries.append({
            "ip": ip,
            "mac": None,
            "device": d.name,
            "device_id": d.id,
            "interface": None,
            "age_minutes": None,
            "location": None,
            "last_seen": None,
            "vlan": None,
            "fresh": False,
            "virtual": False,
            "source": "mgmt",
        })
    try:
        from . import dns
        dns.enrich_rows(entries)
    except Exception:
        pass
    entries.sort(key=lambda e: ipaddress.ip_address(e["ip"]))

    capacity = _capacity_of(network)
    reservations = [r.to_dict() for r in res_map.values()]
    reserved_ips = set(res_map)
    known_ips = set(arp_map) | set(mgmt_map)
    free = _free_count(capacity, known_ips, reserved_ips)

    from .routing import routes_to_subnet, intersubnet_routes
    # find this subnet's meta from derive (gateway, vlan, etc.)
    meta = next((s for s in derive_subnets(session) if s["cidr"] == str(network)), None)
    other_subnets = [
        s for s in derive_subnets(session)
        if s["cidr"] != str(network)
    ]
    reachability = []
    for other in other_subnets[:20]:
        hops = intersubnet_routes(session, other["cidr"], str(network))
        if hops:
            reachability.append({
                "from": other["cidr"],
                "via": hops[0]["device"],
                "protocol": hops[0]["protocol"],
                "next_hop": hops[0]["next_hop"],
            })

    used = len(known_ips)
    util = round(used / capacity * 100, 1) if capacity else 0.0
    arp_last_dt = max((a.last_seen for a in arp_map.values() if a.last_seen), default=None)
    return {
        "cidr": str(network),
        "mask": str(network.netmask),
        "prefixlen": network.prefixlen,
        "capacity": capacity,
        "known_ips": used,
        "free_ips": free,
        "reserved_count": len(reserved_ips),
        "arp_ips": len(arp_map),
        # reuse derive's freshness so list badge and detail page always agree
        "arp_last_seen": (meta.get("arp_last_seen") if meta
                          else (arp_last_dt.isoformat() if arp_last_dt else None)),
        "arp_age_minutes": (meta.get("arp_age_minutes") if meta
                            else (int((utcnow() - arp_last_dt).total_seconds() // 60)
                                  if arp_last_dt else None)),
        "mgmt_ips": len(mgmt_map),
        "utilization": util,
        "status": _utilization_status(network.prefixlen, used, capacity),
        "transit": network.prefixlen >= 30,
        "vlan": meta.get("vlan") if meta else None,
        "gateway": meta.get("gateway") if meta else None,
        "gateway_source": meta.get("gateway_source") if meta else None,
        "source": meta.get("source") if meta else ("arp" if entries else "routes"),
        "routed_only": used == 0 and len(routes_to_subnet(session, str(network))) > 0,
        "has_arp_data": len(entries) > 0,
        "routes": routes_to_subnet(session, str(network)),
        "reachable_from": reachability,
        "entries": entries,
        "reservations": reservations,
    }


def subnet_ips(session, cidr: str) -> list[dict]:
    """IP-grid rows: status precedence duplicate → reserved_used → reserved → virtual → used → free."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    max_hosts = 4096
    arp_map, mgmt_map, res_map, devices = _collect_network_maps(session, network)
    dup_severities = {
        d["ip"]: d["severity"] for d in find_duplicates(session)
        if _in_network(d["ip"], network) and d["severity"] in ("critical", "warning")
    }

    def _row(ip: str) -> dict:
        row = _grid_row(
            ip, arp_map.get(ip), res_map.get(ip), devices, network,
            mgmt_device=mgmt_map.get(ip),
        )
        if ip in dup_severities:
            row["status"] = "duplicate"
            row["duplicate_severity"] = dup_severities[ip]
        return row

    if network.num_addresses > max_hosts:
        rows = []
        for ip in sorted(set(arp_map) | set(res_map) | set(mgmt_map),
                         key=lambda x: ipaddress.ip_address(x)):
            rows.append(_row(ip))
        return rows

    hosts = list(network) if network.prefixlen >= 31 else list(network.hosts())
    return [_row(str(host)) for host in hosts]


def _grid_row(ip: str, arp: ArpEntry | None, res: IpReservation | None,
              devices: dict, network, mgmt_device=None) -> dict:
    virtual = is_virtual_mac(arp.mac) if arp else False
    known = bool(arp) or mgmt_device is not None
    if res and known:
        status = "reserved_used"
    elif res:
        status = "reserved"
    elif arp and virtual:
        status = "virtual"
    elif known:
        status = "used"
    else:
        status = "free"

    if arp is not None:
        device_name = devices[arp.device_id].name if arp.device_id in devices else f"device {arp.device_id}"
        device_id = arp.device_id
        source = "arp"
    elif mgmt_device is not None:
        device_name = mgmt_device.name
        device_id = mgmt_device.id
        source = "mgmt"
    else:
        device_name = None
        device_id = None
        source = None

    return {
        "ip": ip,
        "status": status,
        "mac": arp.mac if arp else (res.mac if res else None),
        "device": device_name,
        "device_id": device_id,
        "source": source,
        "interface": arp.interface if arp else None,
        "vlan": arp.vlan if arp else None,
        "age_minutes": arp.age_minutes if arp else None,
        "last_seen": arp.last_seen.isoformat() if arp and arp.last_seen else None,
        "fresh": _is_fresh(arp.last_seen) if arp else False,
        "hostname": None,
        "reservation": res.to_dict() if res else None,
        "virtual": virtual,
        "subnet": str(network),
    }


# --------------------------------------------------------------------------- #
# VLAN inventory
# --------------------------------------------------------------------------- #

def vlan_inventory(session) -> list[dict]:
    """Aggregate VLANs from ARP, interfaces, and routes → subnet mapping."""
    devices = {d.id: d for d in session.query(Device).all()}
    # VLAN → set of subnets, devices, host counts
    vlan_map: dict[int, dict] = {}

    def _v(v):
        if v is None:
            return None
        try:
            return int(v)
        except (TypeError, ValueError):
            # interface.vlan may be a string like "25" or "trunk"
            digits = "".join(c for c in str(v) if c.isdigit())
            return int(digits) if digits else None

    # preload covering-candidate routes once (was: full RouteEntry query per ARP row)
    cover_nets: list[ipaddress.IPv4Network] = []
    for r in session.query(RouteEntry).filter(
            RouteEntry.protocol.in_(("connected", "static"))).all():
        try:
            net = ipaddress.ip_network(r.prefix, strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen <= 30:
            cover_nets.append(net)

    def _covering(ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        best: ipaddress.IPv4Network | None = None
        for net in cover_nets:
            if addr in net and (best is None or net.prefixlen > best.prefixlen):
                best = net
        return str(best) if best else None

    for a in session.query(ArpEntry).all():
        vid = _v(a.vlan)
        if vid is None:
            # try interface name VlanNN
            if a.interface and any(t in a.interface for t in ("Vlan", "VLAN", "vlan")):
                digits = "".join(c for c in a.interface if c.isdigit())
                vid = int(digits) if digits else None
        if vid is None:
            continue
        entry = vlan_map.setdefault(vid, {
            "vlan": vid, "hosts": 0, "ips": set(), "macs": set(),
            "devices": set(), "subnets": set(),
        })
        entry["hosts"] += 1
        entry["ips"].add(a.ip)
        entry["macs"].add(a.mac)
        if a.device_id in devices:
            entry["devices"].add(devices[a.device_id].name)
        # attach covering subnet if known
        parent = _covering(a.ip)
        if parent:
            entry["subnets"].add(parent)
        else:
            parts = a.ip.split(".")
            if len(parts) == 4:
                entry["subnets"].add(f"{parts[0]}.{parts[1]}.{parts[2]}.0/24")

    for iface in session.query(Interface).all():
        vid = _v(iface.vlan)
        if vid is None and iface.name and any(t in iface.name for t in ("Vlan", "VLAN", "vlan")):
            digits = "".join(c for c in iface.name if c.isdigit())
            vid = int(digits) if digits else None
        if vid is None:
            continue
        entry = vlan_map.setdefault(vid, {
            "vlan": vid, "hosts": 0, "ips": set(), "macs": set(),
            "devices": set(), "subnets": set(),
        })
        if iface.device_id in devices:
            entry["devices"].add(devices[iface.device_id].name)
        if iface.description and not entry.get("name"):
            entry["name"] = iface.description[:64]

    for r in session.query(RouteEntry).all():
        if r.interface and any(t in r.interface for t in ("Vlan", "VLAN", "vlan")):
            digits = "".join(c for c in r.interface if c.isdigit())
            if digits:
                vid = int(digits)
                entry = vlan_map.setdefault(vid, {
                    "vlan": vid, "hosts": 0, "ips": set(), "macs": set(),
                    "devices": set(), "subnets": set(),
                })
                try:
                    net = ipaddress.ip_network(r.prefix, strict=False)
                    if net.version == 4 and 8 <= net.prefixlen <= 30:
                        entry["subnets"].add(str(net))
                except ValueError:
                    pass
                if r.device_id in devices:
                    entry["devices"].add(devices[r.device_id].name)

    out = []
    for vid in sorted(vlan_map):
        e = vlan_map[vid]
        out.append({
            "vlan": vid,
            "name": e.get("name"),
            "hosts": e["hosts"],
            "macs": len(e["macs"]),
            "devices": sorted(e["devices"]),
            "device_count": len(e["devices"]),
            "subnets": sorted(e["subnets"]),
        })
    return out


# --------------------------------------------------------------------------- #
# Search (device-resolved)
# --------------------------------------------------------------------------- #

def search_ips(session, query: str, limit: int = 300) -> list[dict]:
    """Search IP space by IP fragment, exact MAC, hostname, or device name."""
    q = (query or "").strip().lower()
    if not q:
        return []
    devices = {d.id: d for d in session.query(Device).all()}
    out: list[dict] = []
    seen: set[tuple] = set()

    def _add(a: ArpEntry, extra: dict | None = None):
        key = (a.ip, a.mac, a.device_id)
        if key in seen:
            return
        seen.add(key)
        dev = devices.get(a.device_id)
        fresh = _is_fresh(a.last_seen)
        row = {
            "ip": a.ip,
            "mac": a.mac,
            "device": dev.name if dev else f"device {a.device_id}",
            "device_id": a.device_id,
            "interface": a.interface,
            "age_minutes": a.age_minutes,
            "subnet": _subnet_of(a.ip, session),
            "last_seen": a.last_seen.isoformat() if a.last_seen else None,
            "fresh": fresh,
            "virtual": is_virtual_mac(a.mac),
            "hostname": None,
        }
        if extra:
            row.update(extra)
        out.append(row)

    # IP fragment
    for a in session.query(ArpEntry).filter(ArpEntry.ip.contains(q)).limit(limit):
        _add(a)

    # exact MAC (normalized)
    q_mac = q.replace(":", ".").replace("-", ".")
    for a in session.query(ArpEntry).filter(ArpEntry.mac == q_mac).limit(50):
        _add(a)
    for a in session.query(ArpEntry).filter(ArpEntry.mac == q).limit(50):
        _add(a)

    # hostname via DNS cache
    hostname_ips = [
        r[0] for r in session.query(DnsCache.ip)
        .filter(DnsCache.hostname.contains(q)).limit(50).all()
    ]
    if hostname_ips:
        for a in session.query(ArpEntry).filter(ArpEntry.ip.in_(hostname_ips)).limit(50):
            _add(a)

    # device name match → management IP
    for d in session.query(Device).filter(Device.name.ilike(f"%{query.strip()}%")).limit(20):
        for a in session.query(ArpEntry).filter(ArpEntry.ip == d.mgmt_ip).limit(10):
            _add(a, {"matched": "device_name"})

    try:
        from . import dns
        dns.enrich_rows(out)
    except Exception:
        pass
    return out[:limit]


def _subnet_of(ip: str, session=None) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            return None
        if session is not None:
            parent = _covering_subnet(session, ip)
            if parent:
                return parent
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return None
