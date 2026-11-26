"""STP / Layer-2 topology service.

Collects per-device spanning-tree state, diffs it against history, records
topology events (root change, priority change, TCN, CDP neighbor changes),
and raises alerts for significant L2 events.
"""
from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..db import (
    Device, Interface, StpInstance, StpHistory, TopologyEvent, Neighbor,
    SessionLocal, utcnow, commit_with_retry,
)
from ..drivers import DeviceAccess, get_driver
from . import alerts as alertsvc
from . import event_bus
from .poller import _access_for, should_skip, record_success
from .locks import _global_service_lock, ServiceLock
from .settings import get_setting_int
from sqlalchemy import func, text

log = logging.getLogger("openlms.topology")

# Serialize reconcile_stp_roots so concurrent collect_all/collect_all_now
# cannot interleave flips and storm duplicate alerts.
_reconcile_lock = __import__("threading").Lock()


def _tc_burst_threshold() -> int:
    return get_setting_int("topology.tc_burst_threshold", 10)


def reconcile_stp_roots(session) -> list[dict]:
    """Signature corrector for StpInstance.is_root.

    collect_stp() writes is_root straight from device output (the parser
    knows: "This bridge is the root" or Bridge ID MAC == Root ID MAC).
    This pass only repairs rows whose stored *signature* contradicts that
    truth:

      - root_cost > 0                          => a bridge with a root cost
                                                  is not the root -> clear
      - root_cost IS NULL AND root_port IS NULL
        AND root_mac present                   => the device printed no
                                                  cost/port (a root prints
                                                  neither) -> set
      - any other signature (ambiguous)        => left untouched

    The old global min(priority, mac) election is gone: this network has
    several real roots per VLAN (islands), so electing one global root
    per VLAN was wrong — and stale rows used to win it.

    Baseline suppression: the first stp_root_change for a VLAN (no prior
    TopologyEvent exists for it) is a silent state set; later flips
    produce events + alerts as normal.
    """
    events_out: list[dict] = []
    now = utcnow()

    # Serialize reconcile passes (threading.Lock, not ServiceLock — this is
    # an in-process data correction, not a VTY-holding operation).
    acquired = _reconcile_lock.acquire(timeout=30.0)
    if not acquired:
        log.warning("reconcile_stp_roots: previous pass still running, skipping")
        return events_out
    try:
        prior_by_vlan: dict[int, int] = {
            vlan: cnt
            for vlan, cnt in (
                session.query(TopologyEvent.vlan, func.count(TopologyEvent.id))
                .filter(TopologyEvent.kind == "stp_root_change")
                .group_by(TopologyEvent.vlan)
            )
            if vlan is not None
        }

        for inst in session.query(StpInstance).all():
            if inst.root_cost is not None and inst.root_cost > 0:
                should_be_root = False
            elif (inst.root_cost is None and inst.root_port is None
                  and inst.root_mac):
                should_be_root = True
            else:
                continue  # ambiguous signature — leave the stored flag alone

            was_root = bool(inst.is_root)
            if should_be_root == was_root:
                continue

            inst.is_root = should_be_root
            inst.last_change = now

            vlan = inst.vlan
            if prior_by_vlan.get(vlan, 0) == 0:
                # Silent baseline — do not alert or emit event
                continue

            ev = TopologyEvent(
                device_id=inst.device_id,
                kind="stp_root_change",
                vlan=vlan,
                summary=(f"Root bridge {'elected' if should_be_root else 'lost'} on VLAN {vlan}: "
                         f"{inst.root_mac} (priority {inst.root_priority})"),
                detail=(f"Device {inst.device_id} {'is now' if should_be_root else 'no longer'} "
                        f"root for VLAN {vlan}"),
                severity="critical" if should_be_root else "warning",
                occurred_at=now,
            )
            session.add(ev)
            events_out.append({"kind": ev.kind, "vlan": vlan, "device_id": inst.device_id,
                               "is_root": should_be_root})

            alertsvc.raise_alert(
                session, inst.device_id, "stp_root_change",
                "critical" if should_be_root else "warning",
                f"STP root {'elected' if should_be_root else 'lost'} on VLAN {vlan}",
                detail=ev.summary, fingerprint=f"stproot:{inst.device_id}:{vlan}",
            )
    finally:
        _reconcile_lock.release()

    return events_out


def _stp_batch_size() -> int:
    return get_setting_int("topology.batch_size", 20)


def _stp_max_workers() -> int:
    return get_setting_int("topology.max_workers", 4)


def _stale_threshold() -> int:
    return get_setting_int("topology.stale_threshold", 3)

# ---------------------------------------------------------------------------
# Background collection state (for "Collect All" fire-and-forget)
# ---------------------------------------------------------------------------
_collect_bg_state: dict = {
    "running": False,
    "started_at": None,
    "progress": {"stp_done": 0, "nbr_done": 0, "total": 0},
    "result": None,
}


def collect_all_now_bg() -> dict:
    """Start collect_all_now in a background thread. Returns immediately."""
    global _collect_bg_state
    if _collect_bg_state["running"]:
        return {"status": "already_running"}
    _collect_bg_state = {
        "running": True,
        "started_at": utcnow().isoformat(),
        "progress": {"stp_done": 0, "nbr_done": 0, "total": 0},
        "result": None,
    }
    import threading
    t = threading.Thread(target=_collect_all_now_worker, daemon=True)
    t.start()
    return {"status": "started"}


def collect_all_now_status() -> dict:
    """Return current status of background collection."""
    return dict(_collect_bg_state)


def _collect_all_now_worker():
    """Worker thread for collect_all_now."""
    global _collect_bg_state
    try:
        result = collect_all_now()
        _collect_bg_state["result"] = result
    except Exception as exc:
        log.exception("collect_all_now failed")
        _collect_bg_state["result"] = {"error": str(exc)}
    finally:
        _collect_bg_state["running"] = False

TC_BURST_THRESHOLD = 10  # topology changes per poll considered a storm

# Batch size for STP collection (reduces VTY pressure)
STP_BATCH_SIZE = 20
STP_MAX_WORKERS = 4


def collect_stp(device_id: int) -> dict:
    """Collect STP state for one device, diff against history, record events."""
    events_out: list[dict] = []
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device or device.state != "managed":
            return {"status": "skipped"}
        if should_skip(device):
            return {"status": "backoff"}
        try:
            driver = get_driver(_access_for(device), prefer=device.driver or "auto")
            infos = driver.get_stp()
        except KeyError:
            return {"status": "skipped"}
        except Exception as exc:
            log.warning("STP collection failed on %s: %s", device.name, exc)
            try:
                driver.close()
            except Exception:
                pass
            return {"status": "error", "error": str(exc)}

        now = utcnow()
        for info in infos:
            # is_root comes from the parser (device said root / own MAC ==
            # root MAC); reconcile_stp_roots only repairs rows whose stored
            # signature (root_cost/root_port/root_mac) contradicts it.
            existing = (
                session.query(StpInstance)
                .filter_by(device_id=device.id, vlan=info.vlan)
                .first()
            )
            prev_root_mac = existing.root_mac if existing else None
            prev_root_prio = existing.root_priority if existing else None
            prev_local_prio = existing.local_priority if existing else None
            prev_tc = (existing.topology_changes or 0) if existing else 0
            prev_tc_count = existing.topology_changes if existing else None

            tc_changed = prev_tc_count is not None and info.topology_changes != prev_tc_count
            last_change_val = now if tc_changed else (existing.last_change if existing else None)

            session.execute(text("""
                INSERT INTO stp_instances
                (device_id, vlan, root_mac, root_priority, root_cost, local_priority,
                 root_port, is_root, topology_changes, last_change, stp_mode, created_at, updated_at)
                VALUES (:device_id, :vlan, :root_mac, :root_priority, :root_cost,
                        :local_priority, :root_port, :is_root, :topology_changes,
                        :last_change, :stp_mode, :now, :now)
                ON CONFLICT(device_id, vlan) DO UPDATE SET
                    root_mac=excluded.root_mac,
                    root_priority=excluded.root_priority,
                    root_cost=excluded.root_cost,
                    local_priority=excluded.local_priority,
                    root_port=excluded.root_port,
                    is_root=excluded.is_root,
                    topology_changes=excluded.topology_changes,
                    last_change=excluded.last_change,
                    stp_mode=excluded.stp_mode,
                    updated_at=excluded.updated_at
            """), {
                "device_id": device.id,
                "vlan": info.vlan,
                "root_mac": info.root_mac,
                "root_priority": info.root_priority,
                "root_cost": info.root_cost,
                "local_priority": info.local_priority,
                "root_port": info.root_port,
                "is_root": 1 if info.is_root else 0,
                "topology_changes": info.topology_changes,
                "last_change": last_change_val,
                "stp_mode": info.stp_mode,
                "now": now,
            })

            current = (
                session.query(StpInstance)
                .filter_by(device_id=device.id, vlan=info.vlan)
                .first()
            )
            if current is None:
                current = StpInstance(device_id=device.id, vlan=info.vlan,
                                      is_root=bool(info.is_root))
                session.add(current)

            # update current state (is_root = parser truth)
            current.root_mac = info.root_mac
            current.root_priority = info.root_priority
            current.root_cost = info.root_cost
            current.local_priority = info.local_priority
            current.root_port = info.root_port
            current.is_root = bool(info.is_root)
            current.topology_changes = info.topology_changes
            current.stp_mode = info.stp_mode
            if tc_changed:
                current.last_change = now

            # history row — record the flag we just wrote (parser truth)
            session.add(StpHistory(
                device_id=device.id, vlan=info.vlan,
                root_mac=info.root_mac, root_priority=info.root_priority,
                local_priority=info.local_priority, is_root=bool(current.is_root),
                topology_changes=info.topology_changes, recorded_at=now,
            ))

            # --- change detection ----------------------------------------- #
            had_prev = prev_root_mac is not None or prev_local_prio is not None
            if had_prev and prev_root_mac != info.root_mac:
                ev = TopologyEvent(
                    device_id=device.id, kind="stp_root_change", vlan=info.vlan,
                    summary=(f"Root bridge changed on VLAN {info.vlan}: "
                             f"{prev_root_mac} -> {info.root_mac}"),
                    detail=(f"root priority {prev_root_prio} -> {info.root_priority}; "
                            f"observed on {device.name}"),
                    severity="critical", occurred_at=now,
                )
                session.add(ev)
                events_out.append({"kind": ev.kind, "vlan": info.vlan})
                alertsvc.raise_alert(
                    session, device.id, "stp_root_change", "critical",
                    f"{device.name}: STP root change on VLAN {info.vlan}",
                    detail=ev.summary, fingerprint=f"stproot:{device.id}:{info.vlan}",
                )
            elif had_prev and prev_local_prio is not None \
                    and info.local_priority is not None \
                    and prev_local_prio != info.local_priority:
                ev = TopologyEvent(
                    device_id=device.id, kind="stp_priority_change", vlan=info.vlan,
                    summary=(f"Bridge priority changed on VLAN {info.vlan} "
                             f"({device.name}): {prev_local_prio} -> {info.local_priority}"),
                    detail=f"observed on {device.name}",
                    severity="warning", occurred_at=now,
                )
                session.add(ev)
                events_out.append({"kind": ev.kind, "vlan": info.vlan})
                alertsvc.raise_alert(
                    session, device.id, "stp_priority_change", "warning",
                    f"{device.name}: STP priority change on VLAN {info.vlan}",
                    detail=ev.summary, fingerprint=f"stpprio:{device.id}:{info.vlan}",
                )

            if info.topology_changes - prev_tc >= _tc_burst_threshold():
                ev = TopologyEvent(
                    device_id=device.id, kind="stp_tcn", vlan=info.vlan,
                    summary=(f"Topology-change burst on VLAN {info.vlan} "
                             f"({device.name}): +{info.topology_changes - prev_tc} changes"),
                    detail="possible flapping link or TC storm",
                    severity="warning", occurred_at=now,
                )
                session.add(ev)
                events_out.append({"kind": ev.kind, "vlan": info.vlan})
                alertsvc.raise_alert(
                    session, device.id, "stp_tcn_burst", "warning",
                    f"{device.name}: TC burst on VLAN {info.vlan}",
                    detail=ev.summary, fingerprint=f"stptcn:{device.id}:{info.vlan}",
                )

        commit_with_retry(session)
        record_success(device)
        try:
            driver.close()
        except Exception:
            pass
        return {"status": "ok", "events": events_out, "vlans": len(infos)}


def collect_neighbors(device_id: int) -> dict:
    """Collect CDP neighbors, detect added/removed neighbors, record events."""
    events_out: list[dict] = []
    stale_thresh = _stale_threshold()

    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device or device.state != "managed":
            return {"status": "skipped"}
        if should_skip(device):
            return {"status": "backoff"}
        try:
            driver = get_driver(_access_for(device), prefer=device.driver or "auto")
            infos = driver.get_neighbors()
        except KeyError:
            return {"status": "skipped"}
        except Exception as exc:
            log.warning("neighbor collection failed on %s: %s", device.name, exc)
            try:
                driver.close()
            except Exception:
                pass
            return {"status": "error", "error": str(exc)}

        now = utcnow()
        existing = {(n.local_port, n.neighbor_name): n
                    for n in session.query(Neighbor).filter_by(device_id=device.id)}
        seen = set()
        for info in infos:
            key = (info.local_port, info.neighbor_name)
            seen.add(key)
            if key in existing:
                n = existing[key]
                n.neighbor_ip = info.neighbor_ip or n.neighbor_ip
                n.neighbor_port = info.neighbor_port or n.neighbor_port
                n.last_seen = now
                n.miss_count = 0  # Reset miss count on successful sighting
            else:
                session.add(Neighbor(
                    device_id=device.id, local_port=info.local_port,
                    neighbor_name=info.neighbor_name,
                    neighbor_ip=info.neighbor_ip,
                    neighbor_port=info.neighbor_port,
                    neighbor_platform=info.neighbor_platform,
                    last_seen=now,
                    miss_count=0,
                ))
                ev = TopologyEvent(
                    device_id=device.id, kind="neighbor_added",
                    summary=f"New CDP neighbor on {device.name}: "
                            f"{info.neighbor_name} via {info.local_port}",
                    severity="info", occurred_at=now,
                )
                session.add(ev)
                events_out.append({"kind": ev.kind, "neighbor": info.neighbor_name})
        for key, n in existing.items():
            if key not in seen:
                n.miss_count = (n.miss_count or 0) + 1
                if n.miss_count >= stale_thresh:
                    ev = TopologyEvent(
                        device_id=device.id, kind="neighbor_removed",
                        summary=f"CDP neighbor lost on {device.name}: "
                                f"{n.neighbor_name} (was via {n.local_port})",
                        severity="warning", occurred_at=now,
                    )
                    session.add(ev)
                    session.delete(n)
                    events_out.append({"kind": ev.kind, "neighbor": n.neighbor_name})
                else:
                    log.debug("neighbor %s on %s missed (%d/%d)",
                              n.neighbor_name, device.name, n.miss_count, stale_thresh)
        commit_with_retry(session)
        record_success(device)
        try:
            driver.close()
        except Exception:
            pass
        return {"status": "ok", "events": events_out}


def collect_all() -> dict:
    """Collect STP + CDP for managed devices in batches."""
    # Use global service lock to prevent VTY exhaustion
    with ServiceLock(_global_service_lock, timeout=10.0, skip_if_locked=True) as svc_lock:
        if not svc_lock.is_acquired():
            log.warning("collect_all skipped: another service running")
            return {"status": "skipped", "reason": "another service running"}
        with SessionLocal() as session:
            ids = [r[0] for r in session.query(Device.id).filter(Device.state == "managed").all()]
    if not ids:
        return {"stp": {}, "neighbors": {}}

    # Round-robin batch
    if not hasattr(collect_all, "_pos"):
        collect_all._pos = 0
    pos = collect_all._pos % len(ids)
    bs = _stp_batch_size()
    batch = ids[pos:pos + bs]
    if len(batch) < bs:
        batch += ids[:bs - len(batch)]
    collect_all._pos = (pos + bs) % len(ids)

    log.info("topology batch: %d devices (pos %d/%d)", len(batch), pos, len(ids))
    out = {"stp": {}, "neighbors": {}}
    with ThreadPoolExecutor(max_workers=_stp_max_workers()) as executor:
        futures = {}
        for did in batch:
            futures[executor.submit(collect_stp, did)] = (did, "stp")
            futures[executor.submit(collect_neighbors, did)] = (did, "neighbors")
        for future in as_completed(futures):
            device_id, kind = futures[future]
            try:
                out[kind][device_id] = future.result()
            except Exception as exc:
                log.exception("%s collection failed for device %s", kind, device_id)
                out[kind][device_id] = {"status": "error", "error": str(exc)}
    # Cross-device STP root election across ALL devices (not just batch)
    with SessionLocal() as session:
        reconcile_stp_roots(session)
        commit_with_retry(session)
    log.info("topology batch finished: %d STP, %d neighbors", len(out["stp"]), len(out["neighbors"]))
    event_bus.publish("topology", {
        "stp_count": len(out["stp"]),
        "neighbor_count": len(out["neighbors"]),
    })
    return out


def collect_all_now() -> dict:
    """Collect STP + CDP for ALL managed devices in one shot."""
    with ServiceLock(_global_service_lock, timeout=10.0, skip_if_locked=True) as svc_lock:
        if not svc_lock.is_acquired():
            return {"status": "skipped", "reason": "another service running"}
        with SessionLocal() as session:
            # Clear backoff for ALL managed devices so none are skipped
            session.query(Device).filter(Device.state == "managed").update(
                {Device.consecutive_failures: 0, Device.next_retry_at: None}
            )
            commit_with_retry(session)
            ids = [r[0] for r in session.query(Device.id)
                   .filter(Device.state == "managed").all()]
    if not ids:
        return {"stp": {}, "neighbors": {}}

    log.info("collect_all_now: processing %d devices (backoff cleared)", len(ids))
    _collect_bg_state["progress"] = {"stp_done": 0, "nbr_done": 0, "total": len(ids)}
    out = {"stp": {}, "neighbors": {}}
    with ThreadPoolExecutor(max_workers=_stp_max_workers()) as executor:
        futures = {}
        for did in ids:
            futures[executor.submit(collect_stp, did)] = (did, "stp")
            futures[executor.submit(collect_neighbors, did)] = (did, "neighbors")
        for future in as_completed(futures):
            device_id, kind = futures[future]
            try:
                out[kind][device_id] = future.result()
            except Exception as exc:
                log.exception("%s failed for device %s", kind, device_id)
                out[kind][device_id] = {"status": "error", "error": str(exc)}
            _collect_bg_state["progress"][kind[:3] + "_done"] = len(out[kind])
    collected = sum(1 for v in out["neighbors"].values() if v.get("status") == "ok")
    log.info("collect_all_now finished: %d/%d devices collected", collected, len(ids))
    # Cross-device STP root election across ALL devices
    with SessionLocal() as session:
        reconcile_stp_roots(session)
        commit_with_retry(session)
    return out


def _resolve_neighbor(neighbor_name: str, neighbor_ip: str,
                      by_name: dict, by_name_lower: dict, by_ip: dict) -> 'Device | None':
    """Resolve a CDP neighbor to a Device using multi-tier matching."""
    # Tier 1: Exact name match
    target = by_name.get(neighbor_name)
    if target:
        return target
    # Tier 2: Strip FQDN suffix and try again
    short = neighbor_name.split(".")[0]
    target = by_name.get(short)
    if target:
        return target
    # Tier 3: Case-insensitive name match
    target = by_name_lower.get(neighbor_name.lower())
    if target:
        return target
    target = by_name_lower.get(short.lower())
    if target:
        return target
    # Tier 4: IP address match
    if neighbor_ip:
        target = by_ip.get(neighbor_ip)
        if target:
            return target
    return None


def build_l2_graph(session) -> dict:
    """Build a nodes/links graph from CDP neighbor tables for UI rendering."""
    devices = session.query(Device).filter(Device.state != "retired").all()
    by_name = {d.name: d for d in devices}
    by_name_lower = {d.name.lower(): d for d in devices}
    by_ip = {d.mgmt_ip: d for d in devices}

    nodes = [{"id": d.id, "name": d.name, "role": d.role or "device",
              "status": d.status, "ip": d.mgmt_ip} for d in devices]
    links: list[dict] = []
    seen_edges: set[tuple[int, int]] = set()
    unresolved: list[dict] = []

    # Track external neighbor IPs we've already created nodes for
    external_nodes: dict[str, int] = {}
    next_external_id = -1  # Negative IDs for external/unmanaged nodes

    for d in devices:
        for n in d.neighbors:
            target = _resolve_neighbor(
                n.neighbor_name, n.neighbor_ip or "",
                by_name, by_name_lower, by_ip,
            )

            if target is None:
                # Create an external/unmanaged node for this neighbor
                ext_ip = n.neighbor_ip or ""
                if ext_ip in external_nodes:
                    target_id = external_nodes[ext_ip]
                else:
                    target_id = next_external_id
                    external_nodes[ext_ip] = target_id
                    next_external_id -= 1
                    nodes.append({
                        "id": target_id,
                        "name": n.neighbor_name.split(".")[0],
                        "role": "external",
                        "status": "unknown",
                        "ip": ext_ip,
                    })
                a, b = sorted((d.id, target_id))
                if (a, b) not in seen_edges:
                    seen_edges.add((a, b))
                    links.append({
                        "source": d.id, "target": target_id,
                        "source_port": n.local_port,
                        "target_port": n.neighbor_port,
                    })
                continue

            if target.id == d.id:
                continue

            a, b = sorted((d.id, target.id))
            if (a, b) in seen_edges:
                continue
            seen_edges.add((a, b))
            links.append({"source": d.id, "target": target.id,
                          "source_port": n.local_port, "target_port": n.neighbor_port})

    return {"nodes": nodes, "links": links}


# --------------------------------------------------------------------------- #
# Render-time event enrichment for timeline widgets
# --------------------------------------------------------------------------- #

_KIND_LABELS: dict[str, str] = {
    "stp_root_change": "STP root change",
    "stp_priority_change": "STP priority change",
    "stp_tcn": "STP topology-change burst",
    "neighbor_added": "Neighbor added",
    "neighbor_removed": "Neighbor lost",
    "link_up": "Link up",
    "link_down": "Link down",
}

# Writers of TopologyEvent summaries (render-time parsing must accept both):
#   collect_stp:        "Root bridge changed on VLAN 19: old_mac -> new_mac"
#   reconcile_stp_roots: "Root bridge elected|lost on VLAN 1: mac (priority 32768)"
_ROOT_CHANGED_RE = re.compile(r"Root bridge changed on VLAN (\d+): (\S+) -> (\S+)")
_ROOT_ELECTED_RE = re.compile(
    r"Root bridge (elected|lost) on VLAN (\d+): (\S+) \(priority (\d+)\)")
_PRIO_CHANGED_RE = re.compile(
    r"Bridge priority changed on VLAN (\d+).*: (\d+) -> (\d+)")
_ROOT_PRIO_DETAIL_RE = re.compile(r"root priority (\d+) -> (\d+)")


def _norm_mac(mac: str | None) -> str:
    """Normalize any MAC format (34a8.4e2b.cc00 / 34:a8:... / 34A8-...) to bare hex."""
    return re.sub(r"[^0-9a-f]", "", (mac or "").lower())


def _mac_display(mac: str, mac_names: dict[str, str]) -> str:
    """`34a8.4e2b.cc00 (core-sw-01)` when the MAC resolves, bare MAC otherwise."""
    name = mac_names.get(_norm_mac(mac))
    return f"{mac} ({name})" if name else mac


def _describe_one(e: TopologyEvent, device_names: dict[int, str],
                  mac_names: dict[str, str]) -> dict:
    kind = e.kind or ""
    summary = e.summary or ""
    row: dict = {
        "id": e.id, "kind": kind,
        "kind_label": _KIND_LABELS.get(kind, kind.replace("_", " ").capitalize()),
        "severity": e.severity or "info",
        "vlan": e.vlan,
        "summary": summary, "detail": e.detail,
        "occurred_at": e.occurred_at,
        "device_id": e.device_id,
        "device": device_names.get(e.device_id) if e.device_id is not None else None,
        "old_root": None, "new_root": None,
        "priority_delta": None, "parsed": False,
        "group": False,
    }

    m = _ROOT_CHANGED_RE.search(summary)
    if m:
        old_mac, new_mac = m.group(2), m.group(3)
        if row["vlan"] is None:
            row["vlan"] = int(m.group(1))
        row["old_root"] = {"mac": old_mac, "name": mac_names.get(_norm_mac(old_mac))}
        row["new_root"] = {"mac": new_mac, "name": mac_names.get(_norm_mac(new_mac))}
        row["parsed"] = True
        text = (f"Root bridge changed on VLAN {row['vlan']}: "
                f"{_mac_display(old_mac, mac_names)} \u2192 "
                f"{_mac_display(new_mac, mac_names)}")
        md = _ROOT_PRIO_DETAIL_RE.search(e.detail or "")
        if md:
            row["priority_delta"] = (md.group(1), md.group(2))
            if md.group(1) == md.group(2):
                text += f" \u00b7 priority {md.group(1)}"
            else:
                text += f" \u00b7 priority {md.group(1)} \u2192 {md.group(2)}"
        row["short"] = text
        return row

    m = _ROOT_ELECTED_RE.search(summary)
    if m:
        verb, vlan, mac, prio = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        if row["vlan"] is None:
            row["vlan"] = vlan
        entry = {"mac": mac, "name": mac_names.get(_norm_mac(mac))}
        if verb == "elected":
            row["new_root"] = entry
            text = (f"Root bridge elected on VLAN {row['vlan']}: "
                    f"{_mac_display(mac, mac_names)} \u00b7 priority {prio}")
        else:
            row["old_root"] = entry
            text = (f"Root bridge lost on VLAN {row['vlan']}: "
                    f"{_mac_display(mac, mac_names)} \u00b7 priority {prio}")
        row["priority_delta"] = (None, prio)
        row["parsed"] = True
        row["short"] = text
        return row

    m = _PRIO_CHANGED_RE.search(summary)
    if m:
        if row["vlan"] is None:
            row["vlan"] = int(m.group(1))
        row["priority_delta"] = (m.group(2), m.group(3))
        row["parsed"] = True
        row["short"] = summary  # already reads "... (device): 4096 -> 32768"
        return row

    row["short"] = summary
    return row


def _group_summary(kind: str, kind_label: str, vlans: list[int], count: int) -> str:
    if vlans:
        vlist = ", ".join(str(v) for v in vlans)
        if kind == "stp_root_change":
            return f"Root bridge changed on {len(vlans)} VLANs ({vlist})"
        if kind == "stp_priority_change":
            return f"Bridge priority changed on {len(vlans)} VLANs ({vlist})"
        return f"{kind_label} on {len(vlans)} VLANs ({vlist})"
    return f"{kind_label} \u2014 {count} events at the same instant"


def _group_rows(rows: list[dict]) -> list[dict]:
    """Collapse same-second bursts: same (kind, severity, observer, second)."""
    buckets: dict[tuple, list[dict]] = {}
    order: list[tuple] = []
    for row in rows:
        ts = row["occurred_at"]
        key = (row["kind"], row["severity"], row["device_id"],
               ts.replace(microsecond=0) if ts else None)
        if key not in buckets:
            buckets[key] = []
            order.append(key)
        buckets[key].append(row)
    out: list[dict] = []
    for key in order:
        members = buckets[key]
        if len(members) == 1:
            out.append(members[0])
            continue
        vlans = sorted({m["vlan"] for m in members if m["vlan"] is not None})
        group = _group_summary(members[0]["kind"], members[0]["kind_label"],
                               vlans, len(members))
        out.append({
            **members[0],
            "group": True,
            "count": len(members),
            "vlans": vlans,
            "members": members,
            "group_summary": group,
            "short": group,
        })
    return out


def root_mac_names(session, device_names: dict[int, str] | None = None,
                   macs: set[str] | None = None) -> dict[str, str]:
    """Normalized root-MAC -> device name map.

    Current roots (StpInstance) and interface MACs are always included; both
    tables are small. ``macs`` is the set of raw MACs found in the events
    being rendered — only those trigger a StpHistory lookup, which is served
    by ix_stp_history_root_mac. Without it the multi-million-row history
    table is never scanned (that scan used to add ~20s per page view).

    Precedence matches the old behaviour: current roots, then past roots,
    then Interface.mac as fallback.
    """
    if device_names is None:
        device_names = {d.id: d.name for d in session.query(Device.id, Device.name)}
    mac_names: dict[str, str] = {}
    for device_id, mac in (session.query(StpInstance.device_id, StpInstance.root_mac)
                           .filter(StpInstance.is_root.is_(True))):
        if mac:
            mac_names.setdefault(_norm_mac(mac),
                                 device_names.get(device_id, f"device {device_id}"))
    if macs:
        # Only resolve MACs the current tables did not answer, and stop at
        # the first matching history row: a root MAC repeats once per poll,
        # so an unbounded IN query would read thousands of rows per MAC.
        pending: dict[str, str] = {}
        for raw in macs:
            key = _norm_mac(raw)
            if key not in mac_names and key not in pending:
                pending[key] = raw
        for key, raw in pending.items():
            row = None
            for candidate in dict.fromkeys((raw, raw.lower(), raw.upper())):
                row = (session.query(StpHistory.device_id)
                       .filter(StpHistory.root_mac == candidate,
                               StpHistory.is_root.is_(True))
                       .limit(1).first())
                if row is not None:
                    break
            if row is not None:
                mac_names[key] = device_names.get(row[0], f"device {row[0]}")
    for device_id, mac in (session.query(Interface.device_id, Interface.mac)
                           .filter(Interface.mac.isnot(None))):
        if mac:
            mac_names.setdefault(_norm_mac(mac),
                                 device_names.get(device_id, f"device {device_id}"))
    return mac_names


def event_macs(events) -> set[str]:
    """Raw root-bridge MACs referenced by topology event summaries."""
    macs: set[str] = set()
    for e in events:
        summary = e.summary or ""
        m = _ROOT_CHANGED_RE.search(summary)
        if m:
            macs.update((m.group(2), m.group(3)))
            continue
        m = _ROOT_ELECTED_RE.search(summary)
        if m:
            macs.add(m.group(3))
    return macs


def describe_events(session, events, device_names: dict[int, str] | None = None,
                    mac_names: dict[str, str] | None = None) -> list[dict]:
    """Enrich TopologyEvent rows for timeline widgets (render-time only).

    Resolves old/new root bridge MACs to device names (StpInstance.is_root
    first, StpHistory.is_root for past roots, Interface.mac as fallback),
    attaches the observer device, extracts
    priority deltas, assigns friendly kind labels, and groups same-second
    bursts of the same kind/observer into a single expandable entry.
    Unparseable summaries fall back to their raw text — never raises.

    Callers that also render the STP table can pass precomputed names so the
    map is built once per request instead of twice.
    """
    if device_names is None:
        device_names = {d.id: d.name for d in session.query(Device.id, Device.name)}
    if mac_names is None:
        mac_names = root_mac_names(session, device_names, macs=event_macs(events))

    rows = [_describe_one(e, device_names, mac_names) for e in events]
    return _group_rows(rows)
