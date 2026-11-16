"""Discovery & inventory service (CDP walk + IP range scan + seed expansion)."""
from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..db import (
    Device, Credential, Interface, Neighbor, SessionLocal, utcnow, commit_with_retry,
)
from ..drivers import DeviceAccess, close_quietly, get_driver
from .poller import _access_for, record_success

log = logging.getLogger("openlms.discovery")


def add_device(
    name: str, mgmt_ip: str, platform: str = "ios",
    credential_id: int | None = None, driver: str = "auto",
    role: str | None = None, site: str | None = None,
    source: str = "manual",
) -> Device:
    """Register a device (idempotent on mgmt_ip)."""
    with SessionLocal() as session:
        existing = session.query(Device).filter_by(mgmt_ip=mgmt_ip).first()
        if existing:
            return existing
        device = Device(
            name=name, mgmt_ip=mgmt_ip, platform=platform,
            credential_id=credential_id, driver=driver,
            role=role, site=site, source=source, status="unknown",
        )
        session.add(device)
        commit_with_retry(session)
        return device


def sync_device_inventory(device_id: int) -> dict:
    """Pull inventory + interfaces + neighbors from the device into the DB.
    Retries on transient connection failures. Clears backoff on success."""
    max_retries = 3
    retry_delay = 2  # seconds

    for attempt in range(max_retries):
        with SessionLocal() as session:
            device = session.get(Device, device_id)
            if not device:
                return {"status": "error", "error": "no such device"}
            try:
                driver = get_driver(_access_for(device), prefer=device.driver or "auto")
            except KeyError:
                return {"status": "skipped"}
            # The driver owns a live SSH/telnet session; always release it,
            # including on the retry/continue paths below.
            try:
                try:
                    if not driver.reachable():
                        if attempt < max_retries - 1:
                            time.sleep(retry_delay)
                            continue
                        return {"status": "error", "error": "unreachable"}
                    inv = driver.get_inventory()
                except Exception as exc:
                    if attempt < max_retries - 1:
                        time.sleep(2)
                        continue
                    return {"status": "error", "error": str(exc)}

                device.model = inv.model or device.model
                device.serial = inv.serial or device.serial
                device.os_version = inv.os_version or device.os_version
                device.os_image = inv.os_image or device.os_image
                device.uptime = inv.uptime or device.uptime
                device.name = inv.hostname or device.name
                device.status = "up"
                device.last_seen = utcnow()
                device.last_polled = utcnow()

                # interfaces
                try:
                    ifaces = driver.get_interfaces()
                except Exception:
                    ifaces = []
                existing = {i.name: i for i in session.query(Interface).filter_by(device_id=device.id)}
                for info in ifaces:
                    iface = existing.get(info.name)
                    if iface is None:
                        iface = Interface(device_id=device.id, name=info.name)
                        session.add(iface)
                        existing[info.name] = iface
                    iface.admin_status = info.admin_status
                    iface.oper_status = info.oper_status
                    iface.description = info.description or iface.description
                    iface.vlan = info.vlan if info.vlan is not None else iface.vlan
                    iface.mode = info.mode or iface.mode
                    iface.mac = info.mac or iface.mac
                    iface.speed = info.speed or iface.speed
                    iface.duplex = info.duplex or iface.duplex

                # neighbors
                try:
                    nbrs = driver.get_neighbors()
                except Exception:
                    nbrs = []
                for info in nbrs:
                    n = session.query(Neighbor).filter_by(
                        device_id=device.id, local_port=info.local_port,
                        neighbor_name=info.neighbor_name,
                    ).first()
                    if n is None:
                        session.add(Neighbor(
                            device_id=device.id, local_port=info.local_port,
                            neighbor_name=info.neighbor_name,
                            neighbor_ip=info.neighbor_ip,
                            neighbor_port=info.neighbor_port,
                            neighbor_platform=info.neighbor_platform,
                            last_seen=utcnow(),
                        ))
                    else:
                        n.neighbor_ip = info.neighbor_ip or n.neighbor_ip
                        n.neighbor_port = info.neighbor_port or n.neighbor_port
                        n.last_seen = utcnow()
                # Clear backoff on successful sync and persist it with the
                # inventory update in one commit.
                record_success(device)
                commit_with_retry(session)

                # Model + neighbors are fresh now — refresh tiers WE derived.
                # NULL role (unclassified) gets classified; manual and foreign
                # legacy roles (role_source NULL with role set) are left alone.
                if device.role_source == "auto" or device.role is None:
                    try:
                        from .classify import classify_device
                        deg = session.query(Neighbor).filter_by(device_id=device.id).count()
                        role, _reason = classify_device(device, deg)
                        device.role = role
                        device.role_source = "auto"
                        commit_with_retry(session)
                    except Exception as exc:  # pragma: no cover
                        log.warning("tier re-classify after sync failed: %s", exc)

                return {
                    "status": "ok", "name": device.name, "model": device.model,
                    "serial": device.serial, "os_version": device.os_version,
                    "interfaces": len(ifaces), "neighbors": len(nbrs),
                }
            finally:
                close_quietly(driver)
    return {"status": "error", "error": "max retries exceeded"}


def discover_from_seed(seed_device_id: int, max_depth: int = 3) -> dict:
    """CDP-walk: start from a seed device and import unmanaged neighbors."""
    imported: list[str] = []
    visited: set[int] = set()
    frontier: list[int] = [seed_device_id]
    depth = 0
    with SessionLocal() as session:
        default_cred = session.query(Credential).first()

    while frontier and depth < max_depth:
        next_frontier: list[int] = []
        for device_id in frontier:
            if device_id in visited:
                continue
            visited.add(device_id)
            with SessionLocal() as session:
                device = session.get(Device, device_id)
                if not device:
                    continue
                driver = None
                try:
                    driver = get_driver(_access_for(device), prefer=device.driver or "auto")
                    neighbors = driver.get_neighbors()
                except Exception:
                    continue
                finally:
                    close_quietly(driver)
                for n in neighbors:
                    ip = n.neighbor_ip
                    if not ip:
                        continue
                    existing = session.query(Device).filter_by(mgmt_ip=ip).first()
                    if existing:
                        if existing.id not in visited:
                            next_frontier.append(existing.id)
                        continue
                    short = n.neighbor_name.split(".")[0]
                    new_device = Device(
                        name=short, mgmt_ip=ip,
                        platform=_platform_from_cdp(n.neighbor_platform),
                        credential_id=default_cred.id if default_cred else None,
                        source="discovery", status="unknown",
                        role="discovered",
                    )
                    session.add(new_device)
                    session.flush()
                    imported.append(short)
                    next_frontier.append(new_device.id)
                commit_with_retry(session)
        frontier = next_frontier
        depth += 1
    # Newly imported devices have NULL role — classify them immediately.
    try:
        from .classify import classify_all
        classify_all()
    except Exception as exc:  # pragma: no cover - never fail discovery
        log.warning("tier classification after CDP walk failed: %s", exc)
    return {"imported": imported, "visited": len(visited)}


def _platform_from_cdp(platform: str | None) -> str:
    p = (platform or "").lower()
    if "nx" in p or "n9k" in p or "n5k" in p:
        return "nx-os"
    if "asa" in p or "firepower" in p:
        return "asa"
    if "isr" in p or "router" in p:
        return "ios-xe"
    return "ios"


# --------------------------------------------------------------------------- #
# IP range discovery
# --------------------------------------------------------------------------- #

def parse_ip_range(range_str: str, max_hosts: int | None = None) -> list[str]:
    """Parse and validate an IPv4 range into a bounded list of addresses.

    Supports CIDR (``10.145.30.0/24``), inclusive dash ranges
    (``10.145.30.1-10.145.30.50``), comma lists, and single addresses.
    Raises ``ValueError`` for invalid input and for ranges larger than
    ``max_hosts`` (defaults to ``config.MAX_DISCOVERY_HOSTS``).
    """
    from .. import config

    limit = max_hosts if max_hosts is not None else config.MAX_DISCOVERY_HOSTS
    text = (range_str or "").strip()
    if not text:
        raise ValueError("IP range is empty")

    ips: list[str] = []
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR: {text}") from exc
        if network.version != 4:
            raise ValueError("Only IPv4 ranges are supported")
        count = max(network.num_addresses - 2, 0) if network.prefixlen < 31 else network.num_addresses
        if count > limit:
            raise ValueError(
                f"Range {text} contains {count} hosts; the limit is {limit}. "
                "Split it into smaller ranges."
            )
        ips = [str(ip) for ip in network.hosts()]
    elif "-" in text:
        parts = text.split("-")
        if len(parts) != 2:
            raise ValueError(f"Invalid IP range: {text}")
        try:
            start = ipaddress.IPv4Address(parts[0].strip())
            end = ipaddress.IPv4Address(parts[1].strip())
        except ValueError as exc:
            raise ValueError(f"Invalid IP range: {text}") from exc
        if int(start) > int(end):
            raise ValueError("Range start must not be greater than range end")
        count = int(end) - int(start) + 1
        if count > limit:
            raise ValueError(
                f"Range {text} contains {count} hosts; the limit is {limit}. "
                "Split it into smaller ranges."
            )
        ips = [str(ipaddress.IPv4Address(value)) for value in range(int(start), int(end) + 1)]
    elif "," in text:
        seen: set[str] = set()
        for item in text.split(","):
            item = item.strip()
            if not item:
                continue
            try:
                ip = str(ipaddress.IPv4Address(item))
            except ValueError as exc:
                raise ValueError(f"Invalid IP address: {item}") from exc
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
        if not ips:
            raise ValueError("IP list is empty")
        if len(ips) > limit:
            raise ValueError(
                f"List contains {len(ips)} hosts; the limit is {limit}."
            )
    else:
        try:
            ips = [str(ipaddress.IPv4Address(text))]
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {text}") from exc

    return ips


def _parse_ip_range(range_str: str) -> list[str]:
    """Backwards-compatible wrapper: invalid input yields an empty list."""
    try:
        return parse_ip_range(range_str)
    except ValueError:
        return []


def _probe_ip(ip: str, port: int = 23, timeout: float = 1.0) -> bool:
    """Quick TCP probe to check if a device is listening."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            return result == 0
    except (socket.error, OSError):
        return False


def discover_by_range(
    ip_range: str,
    credential_id: int | None = None,
    credential_ids: list[int] | None = None,
    username: str = "",
    password: str = "",
    enable_password: str = "",
    driver: str = "auto",
    protocols: list[str] | None = None,
    batch_size: int = 50,
    timeout: float = 2.0,
    max_workers: int = 20,
    progress_callback: callable | None = None,
) -> dict:
    """Scan an IP range and discover reachable devices.

    Args:
        ip_range: IP range string (CIDR, dash, or comma-separated)
        credential_id: Single credential ID (deprecated, use credential_ids)
        credential_ids: List of credential IDs to try in order
        username: Username for ad-hoc credential
        password: Password for ad-hoc credential
        enable_password: Enable password for ad-hoc credential
        driver: Driver preference ("auto", "ssh", "telnet")
        protocols: List of protocols to try ["ssh", "telnet"]
        batch_size: Number of IPs to process per batch
        timeout: Connection timeout per IP in seconds
        max_workers: Max parallel workers
        progress_callback: Optional callback(progress_dict) for async updates

    Returns:
        Dict with scanned count, discovered count, and device list with detailed results
    """
    ips = _parse_ip_range(ip_range)
    if not ips:
        return {"error": "Invalid IP range format", "devices": []}
    # Defense in depth: the parser already enforces this, but a caller could
    # have been handed a pre-built list by a future code path.
    from .. import config
    if len(ips) > config.MAX_DISCOVERY_HOSTS:
        return {"error": "IP range exceeds the configured host limit", "devices": []}

    # Bound concurrency and per-connection waits so one scan cannot exhaust the
    # process or hold a thread for an unbounded time.
    batch_size = max(1, min(int(batch_size), 200))
    max_workers = max(1, min(int(max_workers), 50))
    timeout = max(0.2, min(float(timeout), 10.0))

    # Default protocols: SSH first, then Telnet
    if protocols is None:
        protocols = ["ssh", "telnet"]

    # Build credential list
    cred_ids = []
    if credential_id:
        cred_ids.append(credential_id)
    if credential_ids:
        cred_ids.extend(credential_ids)

    # Add ad-hoc credential if provided
    if username and password:
        with SessionLocal() as session:
            cred_name = f"discovered-{username}-{int(time.time())}"
            cred = session.query(Credential).filter_by(name=cred_name).first()
            if not cred:
                from ..security import encrypt_secret
                cred = Credential(
                    name=cred_name,
                    username=username,
                    password_encrypted=encrypt_secret(password),
                    enable_password_encrypted=encrypt_secret(enable_password) if enable_password else None,
                )
                session.add(cred)
                commit_with_retry(session)
                cred_ids.insert(0, cred.id)  # Try ad-hoc first

    discovered = []
    scanned_count = 0

    def _probe_ip(ip: str, port: int) -> bool:
        """Quick TCP probe to check if a device is listening."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                return result == 0
        except (socket.error, OSError):
            return False

    def _try_protocols(ip: str) -> tuple[str | None, int | None]:
        """Try each protocol in order, return (protocol, port) if reachable."""
        protocol_ports = {"ssh": 22, "telnet": 23}
        for proto in protocols:
            port = protocol_ports.get(proto)
            if port and _probe_ip(ip, port):
                return proto, port
        return None, None

    def _scan_one(ip: str) -> dict | None:
        """Try to discover a device at the given IP."""
        proto, port = _try_protocols(ip)
        if not proto:
            return {
                "ip": ip,
                "reachable": False,
                "protocol": None,
                "auth_status": "unreachable",
                "error": "No response on SSH (22) or Telnet (23)",
            }

        # Try each credential until one works
        for cred_id in cred_ids:
            with SessionLocal() as session:
                cred = session.get(Credential, cred_id)
                if not cred:
                    continue
                from ..security import decrypt_secret
                access = DeviceAccess(
                    mgmt_ip=ip,
                    username=cred.username,
                    password=decrypt_secret(cred.password_encrypted),
                    enable_password=decrypt_secret(cred.enable_password_encrypted) if cred.enable_password_encrypted else None,
                )

                d = None
                try:
                    d = get_driver(access, prefer=proto, timeout=timeout)
                    inv = d.get_inventory()
                    hostname = inv.hostname or f"device-{ip}"
                    model = inv.model or "unknown"
                    os_version = inv.os_version or ""
                    platform = _detect_platform(model, inv.os_version or "")
                except Exception:
                    # Auth failed or connection error - try next credential
                    continue
                finally:
                    close_quietly(d)

                # Success - add/update device
                with SessionLocal() as session:
                    existing = session.query(Device).filter_by(mgmt_ip=ip).first()
                    if not existing:
                        device = Device(
                            name=hostname,
                            mgmt_ip=ip,
                            platform=platform,
                            credential_id=cred_id,
                            driver=proto,
                            source="range_scan",
                            status="up",
                            model=model,
                            os_version=os_version,
                        )
                        session.add(device)
                        session.commit()
                        added = True
                    else:
                        # Update existing
                        existing.name = hostname
                        existing.model = model
                        existing.os_version = os_version
                        existing.platform = platform
                        existing.credential_id = cred_id
                        existing.driver = proto
                        existing.status = "up"
                        existing.last_seen = utcnow()
                        session.commit()
                        added = False

                return {
                    "ip": ip,
                    "name": hostname,
                    "model": model,
                    "os_version": os_version,
                    "driver": proto,
                    "added": added,
                    "reachable": True,
                    "protocol": proto,
                    "auth_status": "success",
                    "credential_id": cred_id,
                }

        # All credentials failed
        return {
            "ip": ip,
            "reachable": True,
            "protocol": proto,
            "auth_status": "auth_failed",
            "error": "All credentials failed",
        }

    # Process in batches for large ranges
    total_ips = len(ips)
    for batch_start in range(0, total_ips, batch_size):
        batch_ips = ips[batch_start:batch_start + batch_size]
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(_scan_one, ip): ip for ip in batch_ips}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    discovered.append(result)
                scanned_count += 1

        # Report progress if callback provided
        if progress_callback:
            progress_callback({
                "scanned": scanned_count,
                "total": total_ips,
                "discovered": len([d for d in discovered if d.get("added")]),
                "batch": batch_start // batch_size + 1,
                "total_batches": (total_ips + batch_size - 1) // batch_size,
            })

    # Newly imported devices have NULL role — classify them immediately.
    try:
        from .classify import classify_all
        classify_all()
    except Exception as exc:  # pragma: no cover - never fail discovery
        log.warning("tier classification after range scan failed: %s", exc)

    return {
        "scanned": scanned_count,
        "discovered": len([d for d in discovered if d.get("added")]),
        "devices": discovered,
    }


def _detect_platform(model: str, os_version: str = "") -> str:
    """Detect platform from model string and OS version."""
    model_lower = model.lower()
    os_lower = os_version.lower()
    
    # NX-OS detection
    if "n9k" in model_lower or "nexus" in model_lower or "nx-os" in os_lower:
        return "nx-os"
    
    # ASA detection
    if "asa" in model_lower or "firepower" in model_lower:
        return "asa"
    
    # IOS-XE detection
    if "c9" in model_lower or "c3" in model_lower or "c8" in model_lower or "isr" in model_lower or "ios-xe" in os_lower:
        return "ios-xe"
    
    # IOS detection (catalyst switches, etc.)
    if "2960" in model_lower or "3560" in model_lower or "3750" in model_lower or "3850" in model_lower:
        return "ios"
    
    # Default to ios
    return "ios"
