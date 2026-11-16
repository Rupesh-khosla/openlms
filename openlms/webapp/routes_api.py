"""REST API routes (prefix /api)."""
from __future__ import annotations

import json
import ipaddress
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi_csrf_protect import CsrfProtect
from pydantic import BaseModel
from slowapi import Limiter
from slowapi.util import get_remote_address

from .. import config
from ..db import (
    Alert, ComplianceResult, ComplianceRule, ConfigVersion, Credential, Device,
    Job, JobRun, Metric, SessionLocal, SyslogMessage, TopologyEvent, User,
    utcnow, APIKey,
)
from .session_guard import session_is_valid
from ..rca.rules import AlertBusy, rule_engine
from ..security import encrypt_secret, verify_password, hash_password, password_needs_rehash
from ..services import alerts as alertsvc
from ..services import backup, compliance, discovery, poller, reports, topology
from ..services.jobs import run_job, scheduler

router = APIRouter()
limiter = Limiter(key_func=get_remote_address)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def require_user(request: Request) -> User:
    if not session_is_valid(request):
        request.session.clear()
        raise HTTPException(401, "session expired")
    username = request.session.get("user")
    if not username:
        raise HTTPException(401, "not authenticated")
    with SessionLocal() as session:
        user = session.query(User).filter_by(username=username, active=True).first()
    if not user:
        request.session.clear()
        raise HTTPException(401, "not authenticated")
    return user


def require_admin(request: Request) -> User:
    user = require_user(request)
    if user.role != "admin":
        raise HTTPException(403, "admin role required")
    return user


def require_operator(request: Request) -> User:
    """Admin or operator. Viewers are read-only."""
    user = require_user(request)
    if user.role not in ("admin", "operator"):
        raise HTTPException(403, "operator role required")
    return user


@router.get("/csrf-token")
def api_csrf_token(request: Request, response: Response, user: User = Depends(require_user)):
    """Get CSRF token for the current session. Required for POST/PUT/DELETE API calls."""
    from .routes_ui import get_csrf_tokens

    token, signed_token = get_csrf_tokens(request)
    CsrfProtect().set_csrf_cookie(signed_token, response)
    return {"csrf_token": token}


# --------------------------------------------------------------------------- #
# auth
# --------------------------------------------------------------------------- #

class LoginBody(BaseModel):
    username: str
    password: str


@router.post("/auth/login")
@limiter.limit("20/minute")
def api_login(body: LoginBody, request: Request):
    with SessionLocal() as session:
        user = session.query(User).filter_by(username=body.username, active=True).first()
        if not user or not verify_password(body.password, user.password_hash):
            raise HTTPException(401, "invalid credentials")
        if password_needs_rehash(user.password_hash):
            user.password_hash = hash_password(body.password)
        user.last_login = utcnow()
        session.commit()
        request.session["user"] = user.username
        return {"ok": True, "role": user.role}


@router.post("/auth/logout")
def api_logout(request: Request):
    request.session.clear()
    return {"ok": True}


@router.get("/auth/me")
def api_me(user: User = Depends(require_user)):
    return {"username": user.username, "role": user.role}


# --------------------------------------------------------------------------- #
# devices & credentials
# --------------------------------------------------------------------------- #

@router.get("/devices")
def api_devices(request: Request, user: User = Depends(require_user)):
    with SessionLocal() as session:
        devices = session.query(Device).order_by(Device.name).all()
        return [d.to_dict() for d in devices]


@router.get("/devices/{device_id}")
def api_device(device_id: int, user: User = Depends(require_user)):
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device:
            raise HTTPException(404, "no such device")
        data = device.to_dict()
        data["interfaces"] = [i.to_dict() for i in device.interfaces]
        data["neighbors"] = [n.to_dict() for n in device.neighbors]
        data["stp"] = [s.to_dict() for s in device.stp_instances]
        return data


@router.get("/devices/{device_id}/metrics")
def api_device_metrics(
    device_id: int,
    hours: int = 24,
    points: int = 46,
    user: User = Depends(require_user),
):
    """Downsampled CPU% / Memory% series for the NOC board detail charts."""
    hours = max(1, min(hours, 24 * 14))
    points = max(4, min(points, 400))
    with SessionLocal() as session:
        if not session.get(Device, device_id):
            raise HTTPException(404, "no such device")
        since = utcnow() - timedelta(hours=hours)
        rows = (session.query(Metric.recorded_at, Metric.cpu,
                              Metric.mem_used, Metric.mem_total)
                .filter(Metric.device_id == device_id,
                        Metric.recorded_at >= since)
                .order_by(Metric.recorded_at.asc())
                .all())
    stride = max(1, len(rows) // points)
    sampled = rows[::stride]
    if rows and (not sampled or sampled[-1] != rows[-1]):
        sampled = list(sampled) + [rows[-1]]

    def _iso(dt) -> str:
        return dt.isoformat()

    cpu = [[_iso(ts), round(cpu, 1)] for ts, cpu, _, _ in sampled if cpu is not None]
    mem = [[_iso(ts), round(used / total * 100, 1)]
           for ts, _, used, total in sampled
           if used is not None and total]
    return {"device_id": device_id, "hours": hours, "cpu": cpu, "mem": mem}


class DeviceBody(BaseModel):
    name: str
    mgmt_ip: str
    platform: str = "ios"
    credential_id: int | None = None
    driver: str = "auto"
    role: str | None = None
    site: str | None = None


@router.post("/devices")
def api_add_device(body: DeviceBody, user: User = Depends(require_operator)):
    if not body.mgmt_ip or not body.name:
        raise HTTPException(400, "name and mgmt_ip are required")
    try:
        ipaddress.ip_address(body.mgmt_ip)
    except ValueError:
        raise HTTPException(400, "mgmt_ip must be a valid IP address")
    device = discovery.add_device(
        name=body.name, mgmt_ip=body.mgmt_ip, platform=body.platform,
        credential_id=body.credential_id, driver=body.driver,
        role=body.role, site=body.site,
    )
    return device.to_dict()


@router.delete("/devices/{device_id}")
def api_delete_device(device_id: int, user: User = Depends(require_admin)):
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device:
            raise HTTPException(404, "no such device")
        session.delete(device)
        session.commit()
    return {"ok": True}


@router.post("/devices/{device_id}/sync")
def api_sync_device(device_id: int, user: User = Depends(require_operator)):
    result = discovery.sync_device_inventory(device_id)
    if result.get("status") == "error":
        raise HTTPException(502, result.get("error", "sync failed"))
    return result


class CredentialBody(BaseModel):
    name: str
    username: str
    password: str
    enable_password: str | None = None
    snmp_community_ro: str = "public"


@router.post("/credentials")
def api_add_credential(body: CredentialBody, user: User = Depends(require_admin)):
    with SessionLocal() as session:
        if session.query(Credential).filter_by(name=body.name).first():
            raise HTTPException(409, "credential name exists")
        cred = Credential(
            name=body.name, username=body.username,
            password_encrypted=encrypt_secret(body.password),
            enable_password_encrypted=encrypt_secret(body.enable_password) if body.enable_password else None,
            snmp_community_ro=body.snmp_community_ro,
        )
        session.add(cred)
        session.commit()
        return {"id": cred.id, "name": cred.name}


@router.get("/credentials")
def api_list_credentials(user: User = Depends(require_user)):
    with SessionLocal() as session:
        return [
            {"id": c.id, "name": c.name, "username": c.username,
             "snmp_community_ro": c.snmp_community_ro}
            for c in session.query(Credential).all()
        ]


# --------------------------------------------------------------------------- #
# discovery
# --------------------------------------------------------------------------- #

@router.post("/discovery/seed/{device_id}")
def api_discover(device_id: int, depth: int = 3,
                 user: User = Depends(require_operator)):
    depth = max(1, min(depth, 5))
    result = discovery.discover_from_seed(device_id, max_depth=depth)
    return result


class RangeDiscoveryBody(BaseModel):
    ip_range: str  # CIDR, dash, or comma-separated
    username: str = ""
    password: str = ""
    enable_password: str = ""
    credential_id: int | None = None
    credential_ids: list[int] | None = None  # Multiple credentials to try in order
    driver: str = "auto"
    protocols: list[str] | None = None  # ["ssh", "telnet"] or ["ssh"] etc.
    batch_size: int = 50  # Process in chunks
    async_mode: bool = False  # Return job ID for large scans
    timeout: float = 2.0  # Connection timeout per IP
    max_workers: int = 20


@router.post("/discovery/range")
@limiter.limit("3/minute")
def api_discover_range(body: RangeDiscoveryBody, request: Request,
                       user: User = Depends(require_operator)):
    try:
        hosts = discovery.parse_ip_range(body.ip_range)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not hosts:
        raise HTTPException(400, "IP range contains no usable hosts")
    result = discovery.discover_by_range(
        ip_range=body.ip_range,
        credential_id=body.credential_id,
        credential_ids=body.credential_ids,
        username=body.username,
        password=body.password,
        enable_password=body.enable_password,
        driver=body.driver,
        protocols=body.protocols,
        batch_size=body.batch_size,
        timeout=body.timeout,
        max_workers=body.max_workers,
    )
    return result


# --------------------------------------------------------------------------- #
# configs
# --------------------------------------------------------------------------- #

@router.get("/devices/{device_id}/configs")
def api_config_history(device_id: int, user: User = Depends(require_user)):
    with SessionLocal() as session:
        versions = (
            session.query(ConfigVersion)
            .filter_by(device_id=device_id)
            .order_by(ConfigVersion.version.desc())
            .all()
        )
        return [v.to_dict() for v in versions]


@router.get("/configs/{version_id}")
def api_config_text(version_id: int, user: User = Depends(require_user)):
    with SessionLocal() as session:
        v = session.get(ConfigVersion, version_id)
        if not v:
            raise HTTPException(404, "no such version")
        return {"id": v.id, "device_id": v.device_id, "version": v.version,
                "running_text": v.running_text, "startup_text": v.startup_text}


@router.get("/configs/{version_a}/diff/{version_b}")
def api_config_diff(version_a: int, version_b: int, user: User = Depends(require_user)):
    with SessionLocal() as session:
        diff = backup.diff_versions(session, version_a, version_b)
        return {"from": version_a, "to": version_b, "diff": diff}


@router.post("/devices/{device_id}/backup")
def api_backup_now(device_id: int, user: User = Depends(require_operator)):
    result = backup.backup_device(device_id, source="manual")
    if result.get("status") == "error":
        raise HTTPException(502, result.get("error", "backup failed"))
    return result


@router.post("/backup/all")
def api_backup_all(user: User = Depends(require_operator)):
    return backup.backup_all(source="manual")


class DeployBody(BaseModel):
    device_ids: list[int]
    commands: list[str]


@router.post("/deploy")
def api_deploy(body: DeployBody, user: User = Depends(require_operator)):
    if not body.commands:
        raise HTTPException(400, "no commands")
    if len(body.commands) > 100:
        raise HTTPException(400, "too many commands in one deploy")
    if not body.device_ids:
        raise HTTPException(400, "no devices selected")
    return backup.deploy_commands(body.device_ids, body.commands)


# --------------------------------------------------------------------------- #
# monitoring
# --------------------------------------------------------------------------- #

@router.post("/poll")
def api_poll_all(user: User = Depends(require_operator)):
    return poller.poll_all()


@router.post("/devices/{device_id}/poll")
def api_poll_one(device_id: int, user: User = Depends(require_operator)):
    return poller.poll_device(device_id)


@router.get("/alerts")
def api_alerts(
    status: str | None = None,
    severity: str | None = None,
    device_id: int | None = None,
    q: str | None = None,
    user: User = Depends(require_user),
):
    from ..services import alerts as alertsvc
    with SessionLocal() as session:
        rows = alertsvc.list_alerts(
            session,
            status=status,
            severity=severity,
            device_id=device_id,
            q=q,
            limit=500,
        )
        names = {d.id: d.name for d in session.query(Device).all()}
        out = []
        for a in rows:
            d = a.to_dict()
            d["device_name"] = names.get(a.device_id) if a.device_id else None
            out.append(d)
        return out


class AckBody(BaseModel):
    acknowledged_by: str = "admin"


@router.post("/alerts/{alert_id}/ack")
def api_ack_alert(alert_id: int, body: AckBody,
                  user: User = Depends(require_operator)):
    acknowledged_by = (body.acknowledged_by or user.username).strip()[:64]
    with SessionLocal() as session:
        alert = alertsvc.acknowledge(session, alert_id, acknowledged_by)
        if not alert:
            raise HTTPException(404, "no active alert")
        session.commit()
        return alert.to_dict()


# --------------------------------------------------------------------------- #
# RCA (Root Cause Analysis)
# --------------------------------------------------------------------------- #

@router.get("/alerts/{alert_id}/rca")
def api_alert_rca(alert_id: int, user: User = Depends(require_user)):
    """Get RCA finding for an alert."""
    with SessionLocal() as session:
        alert = session.get(Alert, alert_id)
        if not alert:
            raise HTTPException(404, "alert not found")
        
        if alert.finding_status == "pending":
            # Try to process on-demand
            try:
                finding = rule_engine.execute(alert, session)
            except AlertBusy:
                # Worker/realtime/refresh already running RCA for this alert —
                # leave status untouched; the in-flight run will commit.
                finding = None
                busy = True
            else:
                busy = False
            if not busy:
                if finding:
                    alert.enriched_finding = finding.to_dict()
                    alert.finding_status = "complete"
                    session.commit()
                else:
                    alert.finding_status = "skipped"
                    alert.enriched_finding = {
                        "error": "No matching RCA rule",
                        "alert_kind": alert.kind,
                    }
                    session.commit()
        
        return {
            "alert_id": alert.id,
            "finding_status": alert.finding_status,
            "finding": alert.enriched_finding,
        }


@router.post("/alerts/{alert_id}/rca/refresh")
def api_alert_rca_refresh(alert_id: int, user: User = Depends(require_operator)):
    """Force re-run RCA for an alert."""
    with SessionLocal() as session:
        alert = session.get(Alert, alert_id)
        if not alert:
            raise HTTPException(404, "alert not found")
        
        try:
            finding = rule_engine.execute(alert, session)
        except AlertBusy:
            # Another path (worker/realtime/GET) is mid-run for this alert —
            # don't double-run; report current state so the UI can poll.
            return {"status": alert.finding_status, "finding": alert.enriched_finding}
        if finding:
            alert.enriched_finding = finding.to_dict()
            alert.finding_status = "complete"
        else:
            alert.finding_status = "skipped"
            alert.enriched_finding = {
                "error": "No matching RCA rule",
                "alert_kind": alert.kind,
            }

        session.commit()
        return {"status": alert.finding_status, "finding": alert.enriched_finding}


@router.get("/rca/stats")
def api_rca_stats(user: User = Depends(require_user)):
    """Get RCA processing statistics."""
    with SessionLocal() as session:
        total = session.query(Alert).count()
        complete = session.query(Alert).filter(Alert.finding_status == "complete").count()
        pending = session.query(Alert).filter(Alert.finding_status == "pending").count()
        failed = session.query(Alert).filter(Alert.finding_status == "failed").count()
        skipped = session.query(Alert).filter(Alert.finding_status == "skipped").count()
        
        return {
            "total_alerts": total,
            "complete": complete,
            "pending": pending,
            "failed": failed,
            "skipped": skipped,
            "coverage_pct": round(complete / total * 100, 1) if total > 0 else 0,
        }


# --------------------------------------------------------------------------- #
# RCA precedent cases (Phase 3)
# --------------------------------------------------------------------------- #

class ConfirmCaseBody(BaseModel):
    note: str = ""


@router.get("/rca/cases")
def api_rca_cases(
    confirmed: bool | None = None,
    limit: int = 50,
    user: User = Depends(require_user),
):
    """List precedent RCA cases (newest first; optional confirmed filter)."""
    from ..rca.cases import list_cases
    with SessionLocal() as session:
        rows = list_cases(session, confirmed=confirmed, limit=limit)
        return {"cases": [c.to_dict() for c in rows], "total": len(rows)}


@router.post("/rca/cases/{case_id}/confirm")
def api_rca_confirm_case(
    case_id: int,
    body: ConfirmCaseBody | None = None,
    user: User = Depends(require_operator),
):
    """Human-promote a precedent case to confirmed (validated fix)."""
    from ..rca.cases import confirm_case
    with SessionLocal() as session:
        case = confirm_case(session, case_id, note=(body.note if body else ""))
        if not case:
            raise HTTPException(404, "case not found")
        session.commit()
        return case.to_dict()


@router.get("/syslog")
def api_syslog(
    limit: int = 200,
    severity: str | None = None,
    device_id: int | None = None,
    q: str | None = None,
    user: User = Depends(require_user),
):
    from ..services import syslog as syslogsvc
    with SessionLocal() as session:
        msgs = syslogsvc.list_messages(
            session,
            severity=severity,
            device_id=device_id,
            q=q,
            limit=min(max(limit, 1), 1000),
        )
        names = {d.id: d.name for d in session.query(Device).all()}
        out = []
        for m in msgs:
            d = m.to_dict()
            d["device_name"] = names.get(m.device_id) if m.device_id else None
            out.append(d)
        return out


@router.post("/syslog/ingest")
async def api_syslog_ingest(
    request: Request,
    device_id: int | None = None,
    user: User = Depends(require_operator),
):
    """Ingest raw syslog line(s) from a text/plain body (one line per message)."""
    from ..services import syslog as syslogsvc
    text = (await request.body()).decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise HTTPException(400, "empty syslog body")
    if len(lines) > 500:
        raise HTTPException(400, "too many syslog lines in one request (max 500)")
    if device_id is not None:
        with SessionLocal() as session:
            if not session.query(Device).filter(Device.id == device_id).first():
                raise HTTPException(404, f"device {device_id} not found")
    client_ip = request.client.host if request.client else None
    ids = []
    for line in lines:
        msg = syslogsvc.ingest_line(line, source_ip=client_ip, device_id=device_id)
        if msg is None:
            raise HTTPException(422, "could not parse syslog line")
        ids.append(msg.id)
    return {"ingested": len(ids), "ids": ids}


# --------------------------------------------------------------------------- #
# topology / STP
# --------------------------------------------------------------------------- #

@router.get("/topology/graph")
def api_topology_graph(user: User = Depends(require_user)):
    with SessionLocal() as session:
        return topology.build_l2_graph(session)


@router.get("/topology/events")
def api_topology_events(limit: int = 200, user: User = Depends(require_user)):
    with SessionLocal() as session:
        events = (session.query(TopologyEvent)
                  .order_by(TopologyEvent.occurred_at.desc())
                  .limit(min(limit, 1000)).all())
        return [e.to_dict() for e in events]


@router.get("/stp")
def api_stp_instances(user: User = Depends(require_user)):
    from ..db import StpInstance
    with SessionLocal() as session:
        rows = session.query(StpInstance).all()
        out = []
        for s in rows:
            d = s.to_dict()
            device = session.get(Device, s.device_id)
            d["device_name"] = device.name if device else "?"
            out.append(d)
        return out


@router.post("/stp/collect")
def api_stp_collect(all: bool = False, user: User = Depends(require_operator)):
    if all:
        status = topology.collect_all_now_bg()
        return status
    return topology.collect_all()


@router.get("/stp/collect/status")
def api_stp_collect_status(user: User = Depends(require_user)):
    return topology.collect_all_now_status()


# --------------------------------------------------------------------------- #
# user tracking (MAC / ARP)
# --------------------------------------------------------------------------- #

@router.get("/tracking/search")
def api_tracking_search(q: str, user: User = Depends(require_user)):
    from ..services import tracking
    with SessionLocal() as session:
        return tracking.search(session, q)


@router.get("/tracking/endpoints")
def api_tracking_endpoints(limit: int = 500, user: User = Depends(require_user)):
    from ..services import tracking
    with SessionLocal() as session:
        return tracking.active_endpoints(session, limit=min(limit, 2000))


@router.get("/tracking/moves")
def api_tracking_moves(limit: int = 100, user: User = Depends(require_user)):
    from ..services import tracking
    with SessionLocal() as session:
        return tracking.recent_moves(session, limit=min(limit, 500))


@router.get("/tracking/port/{device_name}/{port:path}")
def api_tracking_port(device_name: str, port: str, user: User = Depends(require_user)):
    from ..services import tracking
    with SessionLocal() as session:
        result = tracking.port_view(session, device_name, port)
        if "error" in result:
            raise HTTPException(404, result["error"])
        return result


@router.post("/tracking/collect")
def api_tracking_collect(user: User = Depends(require_operator)):
    from ..services import tracking
    return tracking.collect_all()


# --------------------------------------------------------------------------- #
# IPAM (prefix-aware subnets, reservations, free-IP, VLANs)
# --------------------------------------------------------------------------- #

@router.get("/ipam/subnets")
def api_ipam_subnets(user: User = Depends(require_user)):
    from ..services import ipam
    with SessionLocal() as session:
        return ipam.derive_subnets(session)


@router.get("/ipam/subnet/{cidr:path}/ips")
def api_ipam_subnet_ips(cidr: str, user: User = Depends(require_user)):
    """Full IP-grid data for a subnet (used/free/reserved/virtual/duplicate)."""
    import ipaddress as _ipa
    from ..services import ipam
    try:
        _ipa.ip_network(cidr, strict=False)
    except ValueError:
        raise HTTPException(404, f"invalid subnet {cidr}")
    with SessionLocal() as session:
        return ipam.subnet_ips(session, cidr)


@router.get("/ipam/subnet/{cidr:path}/next-free")
def api_ipam_next_free(cidr: str, count: int = 5, user: User = Depends(require_user)):
    import ipaddress as _ipa
    from ..services import ipam
    try:
        _ipa.ip_network(cidr, strict=False)
    except ValueError:
        raise HTTPException(404, f"invalid subnet {cidr}")
    with SessionLocal() as session:
        return {"cidr": cidr, "free": ipam.next_free_ips(session, cidr, count=min(count, 64))}


@router.get("/ipam/vlans")
def api_ipam_vlans(user: User = Depends(require_user)):
    from ..services import ipam
    with SessionLocal() as session:
        return ipam.vlan_inventory(session)


@router.get("/ipam/reservations")
def api_ipam_reservations(cidr: str | None = None, user: User = Depends(require_user)):
    from ..services import ipam
    with SessionLocal() as session:
        return ipam.list_reservations(session, cidr=cidr)


class ReservationBody(BaseModel):
    cidr: str
    ip: str
    reason: str = "manual"
    reserved_by: str = "admin"
    comment: str | None = None
    mac: str | None = None


@router.post("/ipam/reservations")
def api_ipam_create_reservation(body: ReservationBody,
                                user: User = Depends(require_operator)):
    from ..services import ipam
    with SessionLocal() as session:
        result = ipam.create_reservation(
            session, cidr=body.cidr, ip=body.ip, reason=body.reason,
            reserved_by=body.reserved_by or user.username,
            comment=body.comment, mac=body.mac, source="manual",
        )
        if result.get("error"):
            raise HTTPException(400, result["error"])
        return result


@router.delete("/ipam/reservations/{reservation_id}")
def api_ipam_release_reservation(reservation_id: int,
                                 user: User = Depends(require_operator)):
    from ..services import ipam
    with SessionLocal() as session:
        ok = ipam.release_reservation(session, reservation_id)
        if not ok:
            raise HTTPException(404, "no such reservation")
        return {"ok": True}


@router.get("/routing/collect")
def api_routing_collect(user: User = Depends(require_user)):
    from ..services import routing
    return routing.collect_all()


@router.get("/routing/routes")
def api_routing_routes(device: str | None = None, user: User = Depends(require_user)):
    from ..db import RouteEntry
    with SessionLocal() as session:
        q = session.query(RouteEntry)
        if device:
            dev = session.query(Device).filter_by(name=device).first()
            if not dev:
                raise HTTPException(404, f"no such device {device}")
            q = q.filter(RouteEntry.device_id == dev.id)
        rows = q.order_by(RouteEntry.prefix).limit(2000).all()
        names = {d.id: d.name for d in session.query(Device).all()}
        return [{**r.to_dict(), "device": names.get(r.device_id, "?")} for r in rows]


@router.get("/routing/path")
def api_routing_path(src: str, dst: str, user: User = Depends(require_user)):
    """How does traffic get from subnet src to subnet dst?"""
    from ..services.routing import intersubnet_routes
    with SessionLocal() as session:
        hops = intersubnet_routes(session, src, dst)
        if not hops:
            raise HTTPException(404, f"no route path from {src} to {dst}")
        return {"src": src, "dst": dst, "hops": hops}


@router.get("/ipam/duplicates")
def api_ipam_duplicates(user: User = Depends(require_user)):
    from ..services import ipam
    with SessionLocal() as session:
        return ipam.find_duplicates(session)


@router.get("/ipam/search")
def api_ipam_search(q: str, user: User = Depends(require_user)):
    from ..services import ipam
    with SessionLocal() as session:
        return ipam.search_ips(session, q)


@router.get("/ipam/subnet/{cidr:path}/routes")
def api_ipam_subnet_routes(cidr: str, user: User = Depends(require_user)):
    """Routes pointing at a subnet + inter-subnet reachability into it."""
    import ipaddress as _ipa
    from ..services import ipam
    from ..services.routing import routes_to_subnet, intersubnet_routes
    try:
        _ipa.ip_network(cidr, strict=False)
    except ValueError:
        raise HTTPException(404, f"invalid subnet {cidr}")
    with SessionLocal() as session:
        routes = routes_to_subnet(session, cidr)
        others = [s for s in ipam.derive_subnets(session) if s["cidr"] != cidr]
        reach = []
        for other in others[:20]:
            hops = intersubnet_routes(session, other["cidr"], cidr)
            if hops:
                reach.append({"from": other["cidr"], "hops": hops})
        return {"cidr": cidr, "routes": routes, "reachable_from": reach}


@router.get("/ipam/subnet/{cidr:path}")
def api_ipam_subnet(cidr: str, user: User = Depends(require_user)):
    from ..services import ipam
    with SessionLocal() as session:
        result = ipam.subnet_detail(session, cidr)
        if result is None:
            raise HTTPException(404, f"invalid subnet {cidr}")
        return result


# --------------------------------------------------------------------------- #
# compliance
# --------------------------------------------------------------------------- #

class RuleBody(BaseModel):
    name: str
    pattern: str
    is_regex: bool = False
    mode: str = "must_contain"
    platform: str | None = None
    description: str | None = None


@router.get("/compliance/rules")
def api_rules(user: User = Depends(require_user)):
    with SessionLocal() as session:
        return [r.to_dict() for r in session.query(ComplianceRule).all()]


@router.post("/compliance/rules")
def api_add_rule(body: RuleBody, user: User = Depends(require_operator)):
    if body.mode not in ("must_contain", "must_not_contain"):
        raise HTTPException(400, "invalid mode")
    with SessionLocal() as session:
        rule = ComplianceRule(
            name=body.name, pattern=body.pattern, is_regex=body.is_regex,
            mode=body.mode, platform=body.platform, description=body.description,
        )
        session.add(rule)
        session.commit()
        return rule.to_dict()


@router.delete("/compliance/rules/{rule_id}")
def api_delete_rule(rule_id: int, user: User = Depends(require_operator)):
    with SessionLocal() as session:
        rule = session.get(ComplianceRule, rule_id)
        if not rule:
            raise HTTPException(404, "no such rule")
        session.delete(rule)
        session.commit()
    return {"ok": True}


@router.post("/compliance/run")
def api_compliance_run(user: User = Depends(require_operator)):
    return compliance.run_compliance()


@router.get("/compliance/results")
def api_compliance_results(user: User = Depends(require_user)):
    with SessionLocal() as session:
        return compliance.latest_results(session)


# --------------------------------------------------------------------------- #
# reports
# --------------------------------------------------------------------------- #

@router.get("/reports/{report_type}")
def api_report(report_type: str, format: str = "json", user: User = Depends(require_user)):
    if report_type not in reports.REPORT_TYPES:
        raise HTTPException(404, "unknown report")
    result = reports.generate(report_type)
    if format == "csv":
        return Response(result["csv"], media_type="text/csv",
                        headers={"Content-Disposition":
                                 f'attachment; filename="{report_type}.csv"'})
    return result


# --------------------------------------------------------------------------- #
# jobs
# --------------------------------------------------------------------------- #

@router.get("/jobs")
def api_jobs(user: User = Depends(require_user)):
    with SessionLocal() as session:
        jobs_ = session.query(Job).order_by(Job.id).all()
        out = []
        for j in jobs_:
            out.append({
                "id": j.id, "name": j.name, "kind": j.kind, "schedule": j.schedule,
                "enabled": j.enabled, "requires_approval": j.requires_approval,
                "approved": j.approved,
                "last_run": max((r.started_at for r in j.runs), default=None),
                "last_status": (j.runs[0].status if j.runs else None),
            })
        return out


class JobBody(BaseModel):
    name: str
    kind: str
    schedule: str = "every:3600"
    requires_approval: bool = False
    payload: dict | None = None


@router.post("/jobs")
def api_create_job(body: JobBody, user: User = Depends(require_admin)):
    with SessionLocal() as session:
        job = Job(
            name=body.name, kind=body.kind, schedule=body.schedule,
            requires_approval=body.requires_approval,
            payload=json.dumps(body.payload) if body.payload else None,
            created_by=user.username,
        )
        session.add(job)
        session.commit()
        return {"id": job.id}


@router.post("/jobs/{job_id}/run")
def api_run_job(job_id: int, user: User = Depends(require_operator)):
    run = run_job(job_id)
    return {"run_id": run.id, "status": run.status, "result": run.result}


@router.get("/jobs/{job_id}/runs")
def api_job_runs(job_id: int, user: User = Depends(require_user)):
    with SessionLocal() as session:
        runs = (session.query(JobRun).filter_by(job_id=job_id)
                .order_by(JobRun.started_at.desc()).limit(50).all())
        return [
            {"id": r.id, "status": r.status, "started_at": r.started_at.isoformat(),
             "finished_at": r.finished_at.isoformat() if r.finished_at else None,
             "result": r.result}
            for r in runs
        ]


@router.post("/jobs/{job_id}/approve")
def api_approve_job(job_id: int, user: User = Depends(require_admin)):
    with SessionLocal() as session:
        job = session.get(Job, job_id)
        if not job:
            raise HTTPException(404, "no such job")
        job.approved = True
        session.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- #
# API Key Management
# --------------------------------------------------------------------------- #

class APIKeyCreate(BaseModel):
    name: str
    scopes: str = "read"
    expires_days: int | None = None


class APIKeyResponse(BaseModel):
    id: int
    name: str
    key: str  # only returned on creation
    key_prefix: str
    scopes: str
    expires_at: str | None
    is_active: bool


@router.post("/auth/api-keys", response_model=APIKeyResponse)
@limiter.limit("10/minute")
def create_api_key(body: APIKeyCreate, request: Request, user: User = Depends(require_user)):
    from ..db import APIKey
    raw_key, key_hash = APIKey.generate_key()
    expires_at = None
    if body.expires_days:
        from datetime import timedelta
        from openlms.db import utcnow
        expires_at = utcnow() + timedelta(days=body.expires_days)
    
    api_key = APIKey(
        name=body.name,
        key_hash=key_hash,
        key_prefix=raw_key[:8],
        user_id=user.id,
        scopes=body.scopes,
        expires_at=expires_at,
    )
    with SessionLocal() as session:
        session.add(api_key)
        session.commit()
        session.refresh(api_key)
    return APIKeyResponse(
        id=api_key.id,
        name=api_key.name,
        key=raw_key,  # only returned once!
        key_prefix=api_key.key_prefix,
        scopes=api_key.scopes,
        expires_at=api_key.expires_at.isoformat() if api_key.expires_at else None,
        is_active=api_key.is_active,
    )


@router.get("/auth/api-keys")
def list_api_keys(user: User = Depends(require_user)):
    with SessionLocal() as session:
        keys = session.query(APIKey).filter_by(user_id=user.id, is_active=True).all()
        return [
            {
                "id": k.id,
                "name": k.name,
                "key_prefix": k.key_prefix,
                "scopes": k.scopes,
                "expires_at": k.expires_at.isoformat() if k.expires_at else None,
                "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
                "is_active": k.is_active,
            }
            for k in keys
        ]


@router.delete("/auth/api-keys/{key_id}")
def revoke_api_key(key_id: int, user: User = Depends(require_user)):
    with SessionLocal() as session:
        api_key = session.query(APIKey).filter_by(id=key_id, user_id=user.id).first()
        if not api_key:
            raise HTTPException(404, "API key not found")
        api_key.is_active = False
        session.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- #
# settings
# --------------------------------------------------------------------------- #

@router.get("/settings")
def api_settings(request: Request, user: User = Depends(require_admin),
                 group: str | None = None):
    """Return all settings with current values, optionally filtered by group."""
    from ..services import settings as svc
    if group:
        by_group = svc.get_settings_by_group()
        return by_group.get(group, [])
    return svc.get_all_settings()


@router.get("/settings/groups")
def api_settings_groups(request: Request, user: User = Depends(require_admin)):
    """Return list of setting group names."""
    from ..services import settings as svc
    return svc.get_groups()


@router.put("/settings/{key:path}")
async def api_update_setting(key: str, request: Request,
                             user: User = Depends(require_admin)):
    """Update a single setting value."""
    from ..services import settings as svc

    body = await request.body()
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        raise HTTPException(400, "invalid JSON body")

    value = payload.get("value")
    if value is None:
        raise HTTPException(400, "missing 'value' field")

    # Validate key exists in registry
    if key not in svc.SETTINGS_REGISTRY:
        raise HTTPException(404, f"unknown setting: {key}")

    meta = svc.SETTINGS_REGISTRY[key]
    str_value = str(value)

    # Type validation
    if meta["type"] == "number":
        try:
            num = float(str_value)
        except (ValueError, TypeError):
            raise HTTPException(400, f"{key} must be a number")
        if "min" in meta and num < float(meta["min"]):
            raise HTTPException(400, f"{key} must be >= {meta['min']}")
        if "max" in meta and num > float(meta["max"]):
            raise HTTPException(400, f"{key} must be <= {meta['max']}")
    elif meta["type"] == "boolean":
        if str_value.lower() not in ("true", "false", "1", "0", "yes", "no", "on", "off"):
            raise HTTPException(400, f"{key} must be a boolean value")
    elif meta["type"] == "select":
        if str_value not in meta.get("options", []):
            raise HTTPException(400, f"{key} must be one of: {', '.join(meta['options'])}")

    svc.set_setting(key, str_value)
    return {"key": key, "value": svc.get_setting(key), "updated": True}


# --------------------------------------------------------------------------- #
# SSE — live alert stream
# --------------------------------------------------------------------------- #

import asyncio as _asyncio
import json as _json
import threading as _threading
import time as _time
from typing import AsyncGenerator

from fastapi.responses import StreamingResponse
from ..services import event_bus

_SSE_LOCK = _threading.Lock()
_sse_active = 0
_SSE_POLL_SECONDS = 0.5
_SSE_HEARTBEAT_SECONDS = 15


def _claim_sse_slot() -> bool:
    global _sse_active
    with _SSE_LOCK:
        if _sse_active >= config.SSE_MAX_CONNECTIONS:
            return False
        _sse_active += 1
        return True


def _release_sse_slot() -> None:
    global _sse_active
    with _SSE_LOCK:
        _sse_active = max(0, _sse_active - 1)


async def _stream_events(request: Request, since: int, alerts_only: bool
                         ) -> AsyncGenerator[str, None]:
    last_seq = since
    last_emit = _time.monotonic()
    try:
        while True:
            if await request.is_disconnected():
                break
            events = event_bus.snapshot_since(last_seq)
            for event in events:
                last_seq = max(last_seq, int(event.get("seq") or 0))
                if event.get("type") == "heartbeat":
                    continue
                if alerts_only:
                    payload = _json.dumps({
                        "action": event.get("action"),
                        "id": event.get("id"),
                        "device_id": event.get("device_id"),
                        "device_name": event.get("device_name", ""),
                        "kind": event.get("kind"),
                        "severity": event.get("severity"),
                        "message": event.get("message"),
                        "status": event.get("status"),
                        "opened_at": event.get("opened_at"),
                    }, default=str)
                else:
                    payload = _json.dumps({
                        "seq": event.get("seq"),
                        "type": event.get("type"),
                        **{k: v for k, v in event.items() if k not in ("seq", "type", "ts")},
                    }, default=str)
                yield f"data: {payload}\n\n"
                last_emit = _time.monotonic()
            if not events and _time.monotonic() - last_emit >= _SSE_HEARTBEAT_SECONDS:
                yield ": heartbeat\n\n"
                last_emit = _time.monotonic()
            await _asyncio.sleep(_SSE_POLL_SECONDS)
    except _asyncio.CancelledError:
        raise
    finally:
        _release_sse_slot()


@router.get("/events/live")
async def stream_live(request: Request, since: int = 0,
                      user: User = Depends(require_user)):
    """SSE endpoint — streams ALL event types in real-time (authenticated)."""
    if not _claim_sse_slot():
        raise HTTPException(503, "too many live event connections")
    return StreamingResponse(
        _stream_events(request, since, alerts_only=False),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/events/alerts")
async def stream_alerts(request: Request, since: int = 0,
                        user: User = Depends(require_user)):
    """SSE endpoint — streams alert events in real-time (legacy)."""
    if not _claim_sse_slot():
        raise HTTPException(503, "too many live event connections")
    return StreamingResponse(
        _stream_events(request, since, alerts_only=True),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )

