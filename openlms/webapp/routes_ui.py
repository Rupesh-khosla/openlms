from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi_csrf_protect import CsrfProtect
from itsdangerous import BadData, URLSafeTimedSerializer
from slowapi import Limiter
from slowapi.util import get_remote_address
from collections import defaultdict
from datetime import timedelta
import hashlib
import logging
import re
import time
from pathlib import Path

from sqlalchemy import func

from .. import config
from ..db import (
    Alert, ComplianceRule, ConfigVersion, Device, Job, JobRun, Metric,
    SessionLocal, SyslogMessage, TopologyEvent, User, StpInstance, Credential,
    commit_with_retry, utcnow,
)
from ..security import verify_password, password_needs_rehash
from ..services import alerts as alertsvc
from ..services import backup, compliance, discovery, reports, topology
from ..services import board
from ..services.device_search import build_device_search
from ..services.jobs import run_job, scheduler
from ..drivers.base import parse_speed_mbps
from .app import templates, current_user, login_required, HTTPExceptionRedirect
from .session_guard import mark_login

router = APIRouter()
limiter = Limiter(key_func=get_remote_address)
log = logging.getLogger("openlms.webapp")


def _is_operator(user: User) -> bool:
    """Admin or operator may change state; viewers are read-only."""
    return user.role in ("admin", "operator")


_DEVICE_TABS = ("overview", "interfaces", "neighbors", "spanning-tree",
                "config", "syslog", "alerts")
_SYSLOG_BANDS = ("", "critical", "warning", "info", "debug")
_SEVERITY_RANK = {"critical": 0, "warning": 1, "info": 2}


def _natural_key(value: str):
    """Sort port names naturally: Gi1/0/2 before Gi1/0/10."""
    return [int(part) if part.isdigit() else part.lower()
            for part in re.split(r"(\d+)", value or "")]


def _port_number(name: str):
    """Trailing numeric part of an interface name, or None (e.g. Fa0 -> 0)."""
    match = re.search(r"(\d+)$", name or "")
    return int(match.group(1)) if match else None


_PORT_NAME_RE = re.compile(r"^([A-Za-z]+)(\d+)(?:/(\d+))?(?:/(\d+))?$")
_LOGICAL_PORT_PREFIXES = ("Po", "Vl", "Lo", "Tu", "St", "Se", "Nu", "Mu")
_MGMT_PORT_NAMES = ("Fa0", "Mg0")
# Fa0/Mg0 are rear-panel service ports; they are not jacks on the front plate.
_REAR_PORT_NAMES = {"fa0", "mg0"}


def _port_group(name: str):
    """Module key shared by ports on one physical bank (Gi1/0/7 -> Gi1/0)."""
    match = _PORT_NAME_RE.match(name or "")
    if not match:
        return None
    prefix, first, second, third = match.groups()
    if third is not None:
        return f"{prefix}{first}/{second}"
    if second is not None:
        return f"{prefix}{first}"
    return f"{prefix}{first}"


def _port_member(name: str):
    """Stack member for three-part names (Gi2/0/1 -> 2), else None."""
    match = _PORT_NAME_RE.match(name or "")
    if not match:
        return None
    _prefix, first, _second, third = match.groups()
    return int(first) if third is not None else None


def _port_prefix(name: str):
    match = _PORT_NAME_RE.match(name or "")
    return match.group(1) if match else ""


def _is_physical_port(name: str):
    """Logical interfaces (port-channels, SVIs, loops) have no faceplate jack."""
    return not (name or "").startswith(_LOGICAL_PORT_PREFIXES)


def _is_mgmt_port(interface):
    """Only the out-of-band service port is management; routed front ports
    are still physical jacks and keep their number."""
    name = interface.name or ""
    return name in _MGMT_PORT_NAMES or name.lower().startswith("mg")


def _is_rear_port(name: str) -> bool:
    """Out-of-band service ports live on the back panel, not the faceplate."""
    return (name or "").lower() in _REAR_PORT_NAMES


def _speed_bucket(value) -> str:
    """Cisco LED speed colour: 1G+ green, 100M amber, 10M red."""
    mbps = parse_speed_mbps(value)
    if mbps is None:
        return ""
    if mbps >= 1000:
        return "1g"
    if mbps >= 100:
        return "100m"
    return "10m"


# Catalyst model names encode the copper front-port count (C2960S-24TD-L,
# C9200L-24T-4X, C3750X-24). Ports past that block (25-26, 25-28) are the
# SFP/SFP+ cages even when the SNMP inventory names them Gi1/0/25+.
_MODEL_COPPER_RE = re.compile(r"-(\d{2})(?=[A-Z-]|$)")
_COPPER_PREFIXES = ("Fa", "Gi")


def _model_copper_ports(model):
    match = _MODEL_COPPER_RE.search(model or "")
    return int(match.group(1)) if match else None


def _is_copper_port(name, copper_count):
    """True when a port is a copper RJ45 jack within the model's copper block."""
    if _port_prefix(name) not in _COPPER_PREFIXES:
        return False
    number = _port_number(name)
    return number is None or number <= copper_count


# Front-panel hardware families. Each family carries a chassis finish and
# fixed front-panel furniture (status cluster, module bay, port-block style)
# so the rendered faceplate matches the real Cisco model instead of one
# generic switch.
_FACEPLATE_FAMILY_PATTERNS = (
    ("c2960x", re.compile(r"(?:^|[^0-9])C?2960X", re.I)),
    ("c2960s", re.compile(r"(?:^|[^0-9])C?2960S", re.I)),
    ("c2960", re.compile(r"(?:^|[^0-9])C?2960(?!X|S)", re.I)),
    ("c3750x", re.compile(r"(?:^|[^0-9])C?(?:3750X|3560X)", re.I)),
    ("c3750", re.compile(r"(?:^|[^0-9])C?(?:3750|3560)(?!X)", re.I)),
    ("c4500x", re.compile(r"(?:^|[^0-9])C?4500X?", re.I)),
    ("c9200", re.compile(r"(?:^|[^0-9])C?(?:9200|9300)", re.I)),
)


def _faceplate_family(model) -> str:
    text = (model or "").strip()
    for family, pattern in _FACEPLATE_FAMILY_PATTERNS:
        if pattern.search(text):
            return family
    return "generic"


def _is_copper_uplink_model(model) -> bool:
    """Catalyst 2960-24TT has two copper RJ45 Gigabit uplinks, not SFP."""
    return bool(re.search(r"2960-\d{2}TT", (model or "").upper()))


# C3KX-NM-10G physical cage slots. SNMP exposes six logical interfaces
# (Gi1/1/1-4 + Te1/1/1-2) because slots 2 and 4 accept either 1G SFP or
# 10G SFP+; a cage can only hold one module, so render four cages and show
# the active logical member of each shared slot.
_MODULE_BAY_SLOTS = (
    ("G1", ("Gi", 1)),
    ("G2/TE1", ("Gi", 2), ("Te", 1)),
    ("G3", ("Gi", 3)),
    ("G4/TE2", ("Gi", 4), ("Te", 2)),
)


def _merge_module_bay_cages(side_tiles):
    """Collapse shared 1G/10G uplink interfaces into four physical cages."""
    if len(side_tiles) < 4:
        return None
    parsed = {}
    for tile in side_tiles:
        if not tile.get("cage"):
            return None
        match = _PORT_NAME_RE.match(tile["port"].name or "")
        if not match:
            return None
        prefix, _first, second, third = match.groups()
        if third is None or second != "1":
            return None
        slot = int(third)
        if prefix == "Gi" and slot in (1, 2, 3, 4):
            parsed.setdefault(("Gi", slot), tile)
        elif prefix == "Te" and slot in (1, 2):
            parsed.setdefault(("Te", slot), tile)
        else:
            return None
    gi_slots = {key[1] for key in parsed if key[0] == "Gi"}
    te_slots = {key[1] for key in parsed if key[0] == "Te"}
    if gi_slots != {1, 2, 3, 4} or not te_slots <= {1, 2}:
        return None
    if len(parsed) not in (4, 6):
        return None

    def rank(tile):
        port = tile["port"]
        is_up = getattr(port, "oper_status", "") == "up"
        admin_down = getattr(port, "admin_status", "") == "down"
        is_te = _port_prefix(port.name) == "Te"
        return (0 if is_up else 1, 0 if not admin_down else 1,
                0 if is_te else 1)

    merged = []
    for label, *members in _MODULE_BAY_SLOTS:
        tiles = [parsed[m] for m in members if m in parsed]
        if not tiles:
            continue
        chosen = dict(min(tiles, key=rank))
        chosen["label"] = label
        chosen["cage"] = True
        merged.append(chosen)
    return merged if len(merged) == 4 else None


def _faceplate_blocks(tiles, family):
    """Split the main port field into hardware-accurate blocks of columns."""
    count = len(tiles)
    if count == 0:
        return []
    if family == "c4500x" and count >= 16 and count % 16 == 0:
        chunk_size = 16
    elif count >= 12 and count % 12 == 0 and count % 24 != 0:
        chunk_size = 12
    elif count >= 24 and count % 12 == 0:
        chunk_size = 12
    else:
        chunk_size = count
    blocks = []
    for start in range(0, count, chunk_size):
        chunk = tiles[start:start + chunk_size]
        blocks.append({
            "tiles": chunk,
            "columns": max(1, (len(chunk) + 1) // 2),
        })
    return blocks


def _side_caption(tiles, merged):
    if merged is not None:
        return "UPLINK MODULE"
    if tiles and not any(tile["cage"] for tile in tiles):
        return "RJ45 UPLINK"
    if any(_port_prefix(tile["port"].name) == "Te" for tile in tiles):
        return "SFP+"
    if any(tile["cage"] for tile in tiles):
        return "SFP"
    return "UPLINK"


def _faceplate_bank(bank_ifaces, label, copper_count=None, model=None):
    """Split one physical bank into its copper plate and uplink stack."""
    family = _faceplate_family(model)
    groups = {}
    for interface in bank_ifaces:
        key = _port_group(interface.name) or interface.name
        groups.setdefault(key, []).append(interface)

    def group_rank(key):
        items = groups[key]
        return (
            all(i.mode == "routed" for i in items),
            -len(items),
            -sum(1 for i in items if i.mode == "access"),
            _natural_key(key),
        )

    access_group = min(groups, key=group_rank)
    if all(_is_mgmt_port(i) for i in bank_ifaces):
        access_ports = []
    elif copper_count is not None:
        # The model's copper block is fixed hardware. A trunk role does not
        # turn a copper jack into an SFP cage, and multiple copper trunks
        # (common on edge switches) must not collapse the access plate.
        access_ports = [
            i for i in groups[access_group]
            if _is_copper_port(i.name, copper_count)
        ]
    else:
        access_ports = list(groups[access_group])
        trunk_numbers = [
            _port_number(i.name) for i in access_ports
            if i.mode == "trunk" and _port_number(i.name) is not None
        ]
        if trunk_numbers:
            split_at = min(trunk_numbers)
            kept = [
                i for i in access_ports
                if _port_number(i.name) is None
                or _port_number(i.name) < split_at
            ]
            # A trunk in the middle of the copper block must not collapse the
            # access plate; only honour the split when most ports remain.
            if kept and len(kept) * 2 >= len(access_ports):
                access_ports = kept

    access_names = {i.name for i in access_ports}
    access = [i for i in bank_ifaces if i.name in access_names]
    side = [i for i in bank_ifaces if i.name not in access_names]
    side.sort(key=lambda i: (_is_mgmt_port(i), _natural_key(i.name)))

    access_tiles = [
        {"port": i, "label": str(_port_number(i.name))
         if _port_number(i.name) is not None else i.name,
         "cage": False,
         "speed": _speed_bucket(getattr(i, "speed", None))}
        for i in access
    ]
    access_prefixes = {
        _port_prefix(i.name) for i in access if not _is_mgmt_port(i)
    }
    side_prefixes = {
        _port_prefix(i.name) for i in side if not _is_mgmt_port(i)
    }
    multi_prefix = len(side_prefixes) > 1
    copper_uplinks = _is_copper_uplink_model(model)
    side_tiles = []
    for i in side:
        number = _port_number(i.name)
        if _is_mgmt_port(i):
            side_label = "MGMT"
        elif number is not None and (
            multi_prefix
            or _port_prefix(i.name) not in _COPPER_PREFIXES
            or (_port_prefix(i.name) not in access_prefixes and access_prefixes)
        ):
            side_label = f"{_port_prefix(i.name)} {number}"
        else:
            side_label = str(number) if number is not None else i.name
        is_cage = not (
            _port_prefix(i.name) in ("Fa", "Mg")
            or (copper_uplinks and _port_prefix(i.name) == "Gi")
        )
        side_tiles.append({
            "port": i,
            "label": side_label,
            "cage": is_cage,
            "speed": _speed_bucket(getattr(i, "speed", None)),
        })
    # Two module groups can share a prefix (Te1/0/1 and Te1/1/1); fall back to
    # full names when the short labels would collide.
    labels = [tile["label"] for tile in side_tiles]
    if len(labels) != len(set(labels)):
        for tile in side_tiles:
            tile["label"] = tile["port"].name

    merged = _merge_module_bay_cages(side_tiles)
    if merged is not None:
        side_tiles = merged

    # Fibre-only fixed switches (Catalyst 4500-X): all front jacks are cages.
    if not access_tiles and side_tiles and all(t["cage"] for t in side_tiles):
        for tile in side_tiles:
            number = _port_number(tile["port"].name)
            tile["label"] = str(number) if number is not None else tile["port"].name
            tile["cage"] = True
        access_tiles = side_tiles
        access = [tile["port"] for tile in access_tiles]
        side_tiles = []
        side = []

    side_layout = ""
    if side_tiles:
        if merged is not None:
            side_layout = "bay2x2"
        elif len(side_tiles) == 4 and family in ("c3750", "c3750x"):
            side_layout = "bay2x2"
        elif len(side_tiles) == 4:
            side_layout = "row4"
        elif len(side_tiles) == 2:
            side_layout = "row2"
        elif len(side_tiles) <= 1:
            side_layout = "row"
        else:
            side_layout = "grid"

    blocks = _faceplate_blocks(access_tiles, family)
    profile = {
        "family": family,
        "model": (model or "").strip() or "Catalyst Switch",
        "side_layout": side_layout,
        "side_caption": _side_caption(side_tiles, merged),
        "module_bay": family == "c4500x",
        "column_total": sum(block["columns"] for block in blocks),
    }
    return {
        "label": label,
        "access": access_tiles,
        "side": side_tiles,
        "access_ports": access,
        "side_ports": side,
        "blocks": blocks,
        "profile": profile,
    }


def _build_faceplate(interfaces, model=None):
    """Physical faceplate banks: one chassis per stack member, else one."""
    copper_count = _model_copper_ports(model)
    physical = [i for i in interfaces if _is_physical_port(i.name)]
    front = [i for i in physical if not _is_rear_port(i.name)]
    # A device that only exposes a service port still needs one honest jack.
    physical = front or physical
    members = sorted({
        member for member in (_port_member(i.name) for i in physical)
        if member is not None
    })
    banks = []
    if len(members) > 1:
        for index, member in enumerate(members):
            bank_ifaces = [
                i for i in physical
                if _port_member(i.name) == member
                or (index == 0 and _port_member(i.name) is None)
            ]
            banks.append(_faceplate_bank(
                bank_ifaces, f"Member {member}", copper_count, model))
    elif physical:
        banks.append(_faceplate_bank(
            physical, "Access", copper_count, model))
    return [bank for bank in banks if bank["access"] or bank["side"]]


_SPARK_RANGES = {"24h": 24, "7d": 168, "30d": 720}
_SPARK_WIDTH = 100.0
_SPARK_HEIGHT = 34.0


def _downsample(pairs, limit=110):
    """Keep a representative subset while preserving the newest sample."""
    if len(pairs) <= limit:
        return pairs
    step = (len(pairs) - 1) / (limit - 1)
    sampled = [pairs[round(i * step)] for i in range(limit)]
    if sampled[-1] is not pairs[-1]:
        sampled[-1] = pairs[-1]
    return sampled


def _series_stats(pairs):
    if not pairs:
        return {"avg": None, "min": None, "max": None}
    values = [float(value) for _, value in pairs]
    return {
        "avg": round(sum(values) / len(values), 1),
        "min": round(min(values), 1),
        "max": round(max(values), 1),
    }


def _spark_series(pairs, percent=False):
    """Tiny inline sparkline geometry; the template only renders the paths.

    Percent series share a fixed 0-100 axis so a nearly flat memory line is
    not autoscaled into fake drama; plain series still fit their own range.
    """
    if not pairs:
        return {"path": "", "area": ""}
    values = [float(value) for _, value in pairs]
    if percent:
        lo, hi = 0.0, 100.0
    else:
        lo, hi = min(values), max(values)
        if hi - lo < 1.0:
            lo, hi = lo - 1.0, hi + 1.0
        else:
            pad = (hi - lo) * 0.12
            lo, hi = lo - pad, hi + pad
    start, end = pairs[0][0], pairs[-1][0]
    span = max((end - start).total_seconds(), 1.0)
    if len(pairs) == 1:
        y = _SPARK_HEIGHT - (min(max(values[0], lo), hi) - lo) / (hi - lo) * _SPARK_HEIGHT
        line = f"M0 {y:.2f} L{_SPARK_WIDTH:.2f} {y:.2f}"
    else:
        points = []
        for recorded_at, value in pairs:
            x = (recorded_at - start).total_seconds() / span * _SPARK_WIDTH
            v = min(max(float(value), lo), hi)
            y = _SPARK_HEIGHT - (v - lo) / (hi - lo) * _SPARK_HEIGHT
            points.append(f"{x:.2f} {y:.2f}")
        line = "M" + " L".join(points)
    area = line + f" L{_SPARK_WIDTH:.2f} {_SPARK_HEIGHT:.2f} L0 {_SPARK_HEIGHT:.2f} Z"
    return {"path": line, "area": area}


def _metric_history(session, device_id: int, range_key: str) -> dict:
    hours = _SPARK_RANGES[range_key]
    cutoff = utcnow() - timedelta(hours=hours)
    rows = (session.query(Metric)
            .filter(Metric.device_id == device_id, Metric.recorded_at >= cutoff)
            .order_by(Metric.recorded_at.asc()).all())
    cpu_pairs = [(m.recorded_at, float(m.cpu)) for m in rows if m.cpu is not None]
    mem_pairs = []
    for m in rows:
        if m.mem_used and m.mem_total:
            mem_pairs.append((m.recorded_at, m.mem_used / m.mem_total * 100.0))

    latest = (session.query(Metric)
              .filter(Metric.device_id == device_id)
              .order_by(Metric.recorded_at.desc()).first())
    current_cpu = float(latest.cpu) if latest and latest.cpu is not None else None
    current_mem = None
    used_mb = total_mb = None
    if latest and latest.mem_used and latest.mem_total:
        current_mem = latest.mem_used / latest.mem_total * 100.0
        used_mb = latest.mem_used / (1024 * 1024)
        total_mb = latest.mem_total / (1024 * 1024)

    return {
        "range": range_key,
        "hours": hours,
        "samples": len(rows),
        "latest_at": latest.recorded_at if latest else None,
        "cpu": {
            "current": current_cpu,
            "spark": _spark_series(_downsample(cpu_pairs), percent=True),
            "window_points": len(cpu_pairs),
            **_series_stats(cpu_pairs),
        },
        "mem": {
            "current": current_mem,
            "used_mb": used_mb,
            "total_mb": total_mb,
            "spark": _spark_series(_downsample(mem_pairs), percent=True),
            "window_points": len(mem_pairs),
            **_series_stats(mem_pairs),
        },
    }


_WEBAPP_DIR = Path(__file__).resolve().parent


def compute_app_revision(
    static_dir: Path | None = None, base_html: Path | None = None
) -> str:
    """Fingerprint of assets the soft refresh cannot swap into an open tab
    (static files live in <head>/end of body; base.html head-level markup).
    A change means open tabs need a full reload to pick up new CSS/JS."""
    static_dir = static_dir if static_dir is not None else _WEBAPP_DIR / "static"
    base_html = base_html if base_html is not None else (
        _WEBAPP_DIR / "templates" / "base.html"
    )
    h = hashlib.sha1()
    if static_dir.is_dir():
        for path in sorted(static_dir.iterdir()):
            if path.is_file():
                st = path.stat()
                h.update(f"{path.name}:{st.st_mtime_ns}:{st.st_size}\n".encode())
    if base_html.is_file():
        st = base_html.stat()
        h.update(f"base.html:{st.st_mtime_ns}:{st.st_size}\n".encode())
    return h.hexdigest()[:12]


_CSRF_SERIALIZER = URLSafeTimedSerializer(config.SECRET_KEY, salt="fastapi-csrf-token")


def get_csrf_tokens(request: Request):
    """Return (token, signed_token), reusing a still-valid cookie.

    Multi-tab browsing shares one csrf cookie. Minting a new token on every
    render would invalidate a form that is already open in another tab, so a
    valid signed cookie is reused until it expires.
    """
    signed = request.cookies.get("csrf_token")
    if signed:
        try:
            token = _CSRF_SERIALIZER.loads(
                signed, max_age=config.SESSION_TTL_SECONDS
            )
        except BadData:
            token = None
        if token:
            return token, signed
    csrf_protect = CsrfProtect()
    return csrf_protect.generate_csrf_tokens()


def render(request: Request, template: str, context: dict,
           user: User | None = None, status_code: int = 200):
    context.setdefault("request", request)
    context.setdefault("user", user)
    context.setdefault("version", "1.0.0")
    context.setdefault("app_revision", compute_app_revision())
    if "event_seq" not in context:
        try:
            from ..services import event_bus
            context["event_seq"] = event_bus.current_seq()
        except Exception:
            context["event_seq"] = 0
    token, signed_token = get_csrf_tokens(request)
    context.setdefault("csrf_token", token)
    if "auto_refresh_seconds" not in context:
        try:
            from ..services import settings as settings_svc
            context["auto_refresh_seconds"] = settings_svc.get_setting_int(
                "ui.auto_refresh_seconds", 30
            )
        except Exception:
            context["auto_refresh_seconds"] = 30
    if "active_nav_count" not in context:
        try:
            with SessionLocal() as session:
                context["active_nav_count"] = (
                    session.query(Alert).filter(Alert.status == "active").count()
                )
        except Exception:
            context["active_nav_count"] = 0
    response = templates.TemplateResponse(
        request, template, context, status_code=status_code
    )
    csrf_protect = CsrfProtect()
    csrf_protect.set_csrf_cookie(signed_token, response)
    return response


# --------------------------------------------------------------------------- #
# auth pages
# --------------------------------------------------------------------------- #

@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if current_user(request):
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html", {})


# In-memory store for progressive lockout (resets on server restart)
_failed_attempts = defaultdict(lambda: {"count": 0, "first_attempt": 0, "locked_until": 0})

def _check_rate_limit(ip: str) -> tuple[bool, int]:
    """Check if IP is rate limited. Returns (allowed, seconds_until_retry)."""
    now = time.time()
    data = _failed_attempts[ip]
    
    # Clean expired locks
    if data["locked_until"] and now > data["locked_until"]:
        data["count"] = 0
        data["locked_until"] = 0
        data["first_attempt"] = 0
    
    if data["locked_until"] and now < data["locked_until"]:
        return False, int(data["locked_until"] - now)
    
    return True, 0

def _record_failed_attempt(ip: str):
    """Record a failed attempt and apply progressive lockout."""
    now = time.time()
    data = _failed_attempts[ip]
    
    if data["first_attempt"] == 0:
        data["first_attempt"] = now
    
    data["count"] += 1
    
    # Progressive lockout: 5 attempts -> 5 min, 10 -> 15 min, 20 -> 60 min
    if data["count"] >= 20:
        data["locked_until"] = time.time() + 3600  # 1 hour
    elif data["count"] >= 10:
        data["locked_until"] = time.time() + 900   # 15 min
    elif data["count"] >= 5:
        data["locked_until"] = time.time() + 300   # 5 min

@router.post("/login")
@limiter.limit("10/minute")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    client_ip = get_remote_address(request)
    
    # Check progressive rate limit
    allowed, retry_after = _check_rate_limit(client_ip)
    if not allowed:
        return render(
            request, "login.html",
            {"error": f"Too many failed attempts. Try again in {retry_after} seconds."},
            status_code=429,
        )
    
    with SessionLocal() as session:
        user = session.query(User).filter_by(username=username, active=True).first()
        if not user or not verify_password(password, user.password_hash):
            _record_failed_attempt(client_ip)
            return render(
                request, "login.html",
                {"error": "Invalid username or password"},
                status_code=401,
            )
        # Success - reset failed attempts for this IP
        if client_ip in _failed_attempts:
            del _failed_attempts[client_ip]
        if password_needs_rehash(user.password_hash):
            from ..security import hash_password as _hp
            user.password_hash = _hp(password)
        user.last_login = utcnow()
        # last_login is bookkeeping, not authentication: never turn a busy
        # database into a failed login. commit_with_retry returns False
        # instead of raising when the write lock is unavailable.
        if not commit_with_retry(session):
            log.warning("login: could not record last_login for %s (database busy)",
                        username)
    # Rotate the signed session cookie on login to prevent fixation.
    request.session.clear()
    request.session["user"] = username
    mark_login(request)
    return RedirectResponse("/", status_code=303)


@router.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# --------------------------------------------------------------------------- #
# dashboard
# --------------------------------------------------------------------------- #

@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    user = login_required(request)
    with SessionLocal() as session:
        return render(request, "dashboard.html", {
            "board": board.build_board_payload(session),
        }, user)


# --------------------------------------------------------------------------- #
# devices
# --------------------------------------------------------------------------- #

DEVICE_PAGE_SIZES = (50, 100)


@router.get("/devices", response_class=HTMLResponse)
def devices_page(request: Request, sort: str = "name", order: str = "asc",
                 page: int = 1, per_page: int = 50, q: str = ""):
    user = login_required(request)
    sort_columns = {
        "name": Device.name,
        "ip": Device.mgmt_ip,
        "model": Device.model,
        "version": Device.os_version,
        "status": Device.status,
        "source": Device.source,
        "backup": Device.last_backup,
    }
    sort = sort if sort in sort_columns else "name"
    order = "desc" if order == "desc" else "asc"
    per_page = per_page if per_page in DEVICE_PAGE_SIZES else DEVICE_PAGE_SIZES[0]
    page = max(page, 1)
    q = q.strip()

    with SessionLocal() as session:
        search = build_device_search(q)
        query = session.query(Device)
        if search.clause is not None:
            query = query.filter(search.clause)
        total = query.count()
        pages = max(1, (total + per_page - 1) // per_page)
        page = min(page, pages)

        sort_col = sort_columns[sort]
        if order == "desc":
            sort_col = sort_col.desc()
        # Device.id keeps equal sort keys stable across page boundaries.
        devices = (
            query
            .order_by(sort_col, Device.id)
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )
        start = (page - 1) * per_page + 1 if total else 0
        end = min(page * per_page, total)
        return render(request, "devices.html", {
            "devices": devices,
            "current_sort": sort, "current_order": order,
            "page": page, "pages": pages, "per_page": per_page,
            "page_sizes": DEVICE_PAGE_SIZES, "total": total,
            "range_start": start, "range_end": end,
            "q": q, "search_warnings": search.warnings,
        }, user)


@router.post("/devices/add")
def device_add(request: Request, name: str = Form(...), mgmt_ip: str = Form(...),
              platform: str = Form("ios"), driver: str = Form("telnet"),
              username: str = Form(...), password: str = Form(...),
              enable_password: str = Form("")):
    user = login_required(request)
    if user.role == "viewer":
        return RedirectResponse("/devices", status_code=303)
    from ..security import encrypt_secret as es
    # Create a per-device credential
    cred_name = f"device-{mgmt_ip}"
    with SessionLocal() as session:
        cred = session.query(Credential).filter_by(name=cred_name).first()
        if not cred:
            cred = Credential(
                name=cred_name, username=username,
                password_encrypted=es(password),
                enable_password_encrypted=es(enable_password) if enable_password else None,
            )
            session.add(cred)
            session.commit()
    discovery.add_device(
        name=name, mgmt_ip=mgmt_ip, platform=platform,
        credential_id=cred.id, driver=driver,
    )
    return RedirectResponse("/devices", status_code=303)


@router.post("/devices/sync-all")
def devices_sync_all(request: Request):
    user = login_required(request)
    if user.role == "viewer":
        return Response(content="", status_code=403)
    with SessionLocal() as session:
        devices = session.query(Device).all()
        for device in devices:
            discovery.sync_device_inventory(device.id)
    return Response(content="", status_code=200)


@router.post("/devices/reset-backoff-all")
def devices_reset_backoff_all(request: Request):
    user = login_required(request)
    if user.role == "viewer":
        return Response(content="", status_code=403)
    with SessionLocal() as session:
        session.query(Device).update({
            Device.consecutive_failures: 0,
            Device.next_retry_at: None
        })
        session.commit()
    return Response(content="", status_code=200)


@router.post("/devices/classify")
def devices_classify(request: Request):
    """Force tier re-derivation (auto roles only; manual overrides kept)."""
    user = login_required(request)
    if user.role == "viewer":
        return Response(content="", status_code=403)
    from ..services.classify import classify_all
    result = classify_all(force=True)
    # The NOC board rebuilds its payload on the next auto-refresh (or page
    # load); role changes are data, not asset revisions.
    return Response(
        content=f"classified={result['classified']} "
                f"manual_kept={result['skipped_manual']} "
                f"core={result['by_role'].get('core', 0)} "
                f"distribution={result['by_role'].get('distribution', 0)} "
                f"edge={result['by_role'].get('edge', 0)} "
                f"router={result['by_role'].get('router', 0)}",
        status_code=200,
    )


@router.post("/devices/{device_id}/role")
def device_update_role(request: Request, device_id: int, role: str = Form("")):
    """Manual tier override (blank = clear, auto-refills on next classify)."""
    user = login_required(request)
    if user.role == "viewer":
        return Response(content="", status_code=403)
    from ..services.classify import ROLES
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device:
            return Response(content="", status_code=404)
        if role:
            if role not in ROLES:
                return Response(content="invalid role", status_code=400)
            device.role = role
            device.role_source = "manual"
        else:
            device.role = None
            device.role_source = None
        session.commit()
        # Keep the board consistent with the new tier immediately.
        try:
            from ..services.classify import classify_all
            classify_all()
        except Exception:  # pragma: no cover - never fail the override
            pass
        # classify_all() committed via its own session — reload so the
        # partial shows the post-refill state (blank = auto-refilled role).
        try:
            session.refresh(device)
        except Exception:  # pragma: no cover
            pass
        return templates.TemplateResponse(
            request, "partials/device_role.html",
            {"device": device, "user": user},
        )


@router.post("/devices/{device_id}/sync")
def device_sync(request: Request, device_id: int):
    user = login_required(request)
    if user.role == "viewer":
        return Response(content="", status_code=403)
    discovery.sync_device_inventory(device_id)
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device:
            return Response(content="", status_code=404)
        return templates.TemplateResponse(request, "partials/device_row.html", {"d": device})


@router.post("/devices/{device_id}/credentials")
def device_update_credentials(request: Request, device_id: int,
                              username: str = Form(...), password: str = Form(""),
                              enable_password: str = Form(""),
                              driver: str = Form("auto")):
    user = login_required(request)
    if user.role not in ("admin", "operator"):
        return RedirectResponse(f"/devices/{device_id}", status_code=303)
    from ..security import encrypt_secret as es
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device:
            return RedirectResponse("/devices", status_code=303)
        # Update driver
        if driver in ("auto", "ssh", "telnet"):
            device.driver = driver
        # Update or create the device's own credential. Blank password fields
        # mean "keep the current secret"; secrets are never echoed back.
        cred = device.credential
        if cred is None:
            cred = session.query(Credential).filter_by(
                name=f"device-{device.mgmt_ip}").first()
        if cred:
            cred.username = username
            if password:
                cred.password_encrypted = es(password)
            if enable_password:
                cred.enable_password_encrypted = es(enable_password)
        else:
            if not password:
                return RedirectResponse(
                    f"/devices/{device_id}?tab=overview&cred=password_required",
                    status_code=303,
                )
            cred = Credential(
                name=f"device-{device.mgmt_ip}", username=username,
                password_encrypted=es(password),
                enable_password_encrypted=es(enable_password) if enable_password else None,
            )
            session.add(cred)
            session.flush()
        device.credential_id = cred.id
        session.commit()
    return RedirectResponse(
        f"/devices/{device_id}?tab=overview&cred=saved", status_code=303)


@router.post("/devices/{device_id}/delete")
def device_delete(request: Request, device_id: int):
    user = login_required(request)
    if user.role != "admin":
        return Response(content="", status_code=403)
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if device:
            session.delete(device)
            session.commit()
    return Response(content="", status_code=200)


@router.get("/devices/{device_id}", response_class=HTMLResponse)
def device_detail(request: Request, device_id: int, tab: str = "overview",
                  sev: str = "", iface: str = "all",
                  range_key: str = Query("7d", alias="range")):
    user = login_required(request)
    active_tab = tab if tab in _DEVICE_TABS else "overview"
    sev = sev if sev in _SYSLOG_BANDS else ""
    iface = iface if iface in ("all", "up", "down") else "all"
    range_key = range_key if range_key in _SPARK_RANGES else "7d"

    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device:
            return RedirectResponse("/devices", status_code=303)

        versions = (session.query(ConfigVersion)
                    .filter_by(device_id=device.id)
                    .order_by(ConfigVersion.version.desc()).limit(20).all())
        version_count = (session.query(func.count(ConfigVersion.id))
                         .filter_by(device_id=device.id).scalar() or 0)
        stp = sorted(device.stp_instances, key=lambda s: s.vlan or 0)
        interfaces = sorted(device.interfaces, key=lambda i: _natural_key(i.name))
        neighbors = sorted(device.neighbors, key=lambda n: _natural_key(n.local_port))
        metric = _metric_history(session, device.id, range_key)

        # Build the front panel from physical port order. Ports at or above the
        # lowest trunk/CDP port are grouped to the side like the real faceplate
        # (typically the SFP uplinks and management interface).
        neighbor_map = {}
        long_prefixes = (
            ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"),
            ("TenGigabitEthernet", "Te"), ("TwentyFiveGigE", "Twe"),
        )
        for neighbor in neighbors:
            neighbor_map[neighbor.local_port] = neighbor
            for long_name, short_name in long_prefixes:
                if neighbor.local_port.startswith(long_name):
                    neighbor_map[short_name + neighbor.local_port[len(long_name):]] = neighbor
                    break
        # Build the physical faceplate. Stacks get one bank per member so
        # member 2's copper ports are not mistaken for 37 uplinks, and logical
        # interfaces (port-channels, SVIs) are left off the panel entirely.
        faceplate_banks = _build_faceplate(interfaces, model=device.model)
        edge_ports = [p for bank in faceplate_banks for p in bank["access_ports"]]
        side_ports = [p for bank in faceplate_banks for p in bank["side_ports"]]
        featured_port = (
            next((i for i in side_ports if i.name in neighbor_map), None)
            or (side_ports[0] if side_ports else None)
            or next((i for i in edge_ports if i.name in neighbor_map), None)
            or (edge_ports[0] if edge_ports else None)
        )
        featured_neighbor = neighbor_map.get(featured_port.name) if featured_port else None
        stp_root_macs = {s.root_mac for s in stp if s.root_mac}
        stp_root_mac = next(iter(stp_root_macs)) if len(stp_root_macs) == 1 else None

        if_total = len(interfaces)
        if_up = sum(1 for i in interfaces if i.oper_status == "up")
        if_down = if_total - if_up
        if_admin_down = sum(1 for i in interfaces if i.admin_status == "down")
        if iface == "up":
            shown_interfaces = [i for i in interfaces if i.oper_status == "up"]
        elif iface == "down":
            shown_interfaces = [i for i in interfaces if i.oper_status != "up"]
        else:
            shown_interfaces = interfaces

        from ..services import syslog as syslogsvc
        syslog_base = (session.query(func.count(SyslogMessage.id))
                       .filter(SyslogMessage.device_id == device.id))
        syslog_counts = {
            "total": syslog_base.scalar() or 0,
            "critical": syslog_base.filter(
                SyslogMessage.severity.isnot(None),
                SyslogMessage.severity <= 2).scalar() or 0,
            "warning": syslog_base.filter(
                SyslogMessage.severity >= 3,
                SyslogMessage.severity <= 4).scalar() or 0,
            "info": syslog_base.filter(
                SyslogMessage.severity >= 5,
                SyslogMessage.severity <= 6).scalar() or 0,
            "debug": syslog_base.filter(SyslogMessage.severity == 7).scalar() or 0,
            "last_24h": syslog_base.filter(
                SyslogMessage.received_at >= utcnow() - timedelta(hours=24)
            ).scalar() or 0,
        }
        syslog_preview = syslogsvc.list_messages(
            session, device_id=device.id, limit=8)
        syslog_messages = []
        if active_tab == "syslog":
            syslog_messages = syslogsvc.list_messages(
                session, device_id=device.id, severity=sev or None, limit=50)

        open_alerts = (session.query(Alert)
                       .filter(Alert.device_id == device.id,
                               Alert.status.in_(("active", "acknowledged")))
                       .order_by(Alert.opened_at.desc()).limit(50).all())
        # Stable sort: critical first, then the query's newest-first order.
        open_alerts.sort(key=lambda a: _SEVERITY_RANK.get(a.severity, 3))
        cleared_alerts = (session.query(Alert)
                          .filter(Alert.device_id == device.id,
                                  Alert.status == "cleared")
                          .order_by(Alert.opened_at.desc()).limit(15).all())
        open_alert_count = (session.query(func.count(Alert.id))
                            .filter(Alert.device_id == device.id,
                                    Alert.status.in_(("active", "acknowledged")))
                            .scalar() or 0)
        open_critical_count = (session.query(func.count(Alert.id))
                               .filter(Alert.device_id == device.id,
                                       Alert.status.in_(("active", "acknowledged")),
                                       Alert.severity == "critical")
                               .scalar() or 0)

        ifdown_alerts = [a for a in open_alerts if a.kind == "interface_down"]
        ifdown_ports = []
        for alert in ifdown_alerts:
            match = re.search(r"interface\s+(\S+)\s+down", alert.message or "")
            if match and match.group(1) not in ifdown_ports:
                ifdown_ports.append(match.group(1))
        ifdown_ports.sort(key=_natural_key)
        alert_summary = {
            "ifdown_count": len(ifdown_alerts),
            "ifdown_ports": ifdown_ports[:8],
            "ifdown_since": min(
                (a.opened_at for a in ifdown_alerts if a.opened_at), default=None),
            "others": [a for a in open_alerts if a.kind != "interface_down"][:3],
        }

        stp_updated = max(
            (s.updated_at for s in stp if s.updated_at), default=None)

        notice = request.query_params.get("cred")
        if notice not in ("saved", "password_required"):
            notice = ""

        return render(request, "device_detail.html", {
            "device": device,
            "credential": device.credential,
            "versions": versions,
            "version_count": version_count,
            "stp": stp,
            "stp_updated": stp_updated,
            "stp_roots": sum(1 for s in stp if s.is_root),
            "interfaces": shown_interfaces,
            "if_total": if_total,
            "if_up": if_up,
            "if_down": if_down,
            "if_admin_down": if_admin_down,
            "iface": iface,
            "neighbors": neighbors,
            "neighbor_map": neighbor_map,
            "edge_ports": edge_ports,
            "side_ports": side_ports,
            "faceplate_banks": faceplate_banks,
            "featured_port": featured_port,
            "featured_neighbor": featured_neighbor,
            "metric": metric,
            "range_key": range_key,
            "alert_summary": alert_summary,
            "stp_root_mac": stp_root_mac,
            "syslog_messages": syslog_messages,
            "syslog_preview": syslog_preview,
            "syslog_counts": syslog_counts,
            "syslog_port": config.SYSLOG_PORT,
            "sev": sev,
            "open_alerts": open_alerts,
            "cleared_alerts": cleared_alerts,
            "open_alert_count": open_alert_count,
            "open_critical_count": open_critical_count,
            "active_tab": active_tab,
            "cred_notice": notice,
        }, user)


# --------------------------------------------------------------------------- #
# configs
# --------------------------------------------------------------------------- #

@router.get("/configs", response_class=HTMLResponse)
def configs_page(request: Request):
    user = login_required(request)
    with SessionLocal() as session:
        devices = session.query(Device).order_by(Device.name).all()
        device_options = [(d.id, d.name) for d in devices]
        selected_id = request.query_params.get("device_id")
        versions = []
        selected_name = None
        if selected_id:
            versions = (session.query(ConfigVersion)
                        .filter_by(device_id=int(selected_id))
                        .order_by(ConfigVersion.version.desc()).limit(50).all())
            selected_name = next((n for i, n in device_options if i == int(selected_id)), None)
        return render(request, "configs.html", {
            "device_options": device_options,
            "selected_id": selected_id, "selected_name": selected_name,
            "versions": versions,
        }, user)


@router.get("/configs/diff", response_class=HTMLResponse)
def diff_page(request: Request):
    user = login_required(request)
    a_id = request.query_params.get("a")
    b_id = request.query_params.get("b")
    if not a_id or not b_id:
        return RedirectResponse("/configs", status_code=303)
    with SessionLocal() as session:
        a = session.get(ConfigVersion, int(a_id))
        b = session.get(ConfigVersion, int(b_id))
        if not a or not b:
            return RedirectResponse("/configs", status_code=303)
        device = session.get(Device, a.device_id)
        diff_text = backup.diff_versions(session, a.id, b.id)
        return render(request, "diff.html", {
            "device": device, "a": a, "b": b, "diff_text": diff_text,
        }, user)


@router.get("/configs/view", response_class=HTMLResponse)
def view_config(request: Request, version_id: int):
    user = login_required(request)
    with SessionLocal() as session:
        v = session.get(ConfigVersion, version_id)
        if not v:
            return RedirectResponse("/configs", status_code=303)
        device = session.get(Device, v.device_id)
        return render(request, "config_view.html", {
            "device": device, "v": v,
            "running_text": v.running_text, "startup_text": v.startup_text,
        }, user)


# --------------------------------------------------------------------------- #
# topology & STP
# --------------------------------------------------------------------------- #

def _stp_age(dt, now):
    """Human age of an STP collect timestamp: ("3h ago", stale>24h)."""
    if dt is None:
        return "—", False
    secs = (now - dt).total_seconds()
    if secs < 0:
        secs = 0
    stale = secs > 86400
    if secs < 60:
        return "just now", stale
    if secs < 3600:
        return f"{int(secs // 60)}m ago", stale
    if secs < 86400:
        return f"{int(secs // 3600)}h ago", stale
    return f"{int(secs // 86400)}d ago", stale


def _stp_vlan_summary(stp_rows, now, mac_names, last_changes):
    """Collapse per-device STP readings into one row per VLAN.

    ``primary`` is the root MAC the most devices report (ties break on MAC,
    so the page is deterministic). A VLAN with several roots is a real
    Layer-2 island split, not an error — ``other_roots`` keeps that visible
    instead of hiding it behind a single fake winner.
    """
    by_vlan = defaultdict(list)
    for row in stp_rows:
        by_vlan[row.vlan].append(row)

    out = []
    for vlan in sorted(by_vlan):
        rows = by_vlan[vlan]
        root_counts: dict[str, int] = {}
        raw_mac: dict[str, str] = {}
        stale = 0
        newest = None
        for s in rows:
            if s.updated_at and (newest is None or s.updated_at > newest):
                newest = s.updated_at
            if _stp_age(s.updated_at, now)[1]:
                stale += 1
            if s.root_mac:
                key = topology._norm_mac(s.root_mac)
                root_counts[key] = root_counts.get(key, 0) + 1
                raw_mac.setdefault(key, s.root_mac)

        reported = sum(root_counts.values())
        primary = None
        if root_counts:
            key, count = min(root_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            primary = {"mac": raw_mac[key], "name": mac_names.get(key), "count": count}
        updated_age, _ = _stp_age(newest, now)
        out.append({
            "vlan": vlan,
            "device_count": len(rows),
            "reported_roots": reported,
            "primary": primary,
            "other_roots": max(len(root_counts) - 1, 0),
            "stale_count": stale,
            "updated_age": updated_age,
            "last_change": last_changes.get(vlan),
        })
    return out


def _stp_vlan_detail(stp_rows, vlan, now, device_names, mac_names):
    """Per-device readings for one VLAN, grouped by the root they report."""
    rows = [s for s in stp_rows if s.vlan == vlan]
    if not rows:
        return None

    grouped: dict[str, list] = {}
    for s in rows:
        key = topology._norm_mac(s.root_mac) if s.root_mac else ""
        grouped.setdefault(key, []).append(s)

    groups = []
    for key, members in grouped.items():
        stale = 0
        devices = []
        for s in members:
            age, is_stale = _stp_age(s.updated_at, now)
            if is_stale:
                stale += 1
            devices.append({
                "device": device_names.get(s.device_id, "?"),
                "device_id": s.device_id,
                "root_cost": s.root_cost,
                "root_port": s.root_port,
                "local_priority": s.local_priority,
                "topology_changes": s.topology_changes,
                "is_root": s.is_root,
                "updated_age": age,
                "stale": is_stale,
            })
        devices.sort(key=lambda d: (0 if d["is_root"] else 1, d["device"].lower()))
        groups.append({
            "mac": members[0].root_mac if key else None,
            "name": mac_names.get(key) if key else None,
            "count": len(members),
            "stale_count": stale,
            "rows": devices,
        })

    groups.sort(key=lambda g: (-g["count"], g["mac"] or ""))
    return {
        "vlan": vlan,
        "device_count": len(rows),
        "root_count": sum(1 for g in groups if g["mac"]),
        "stale_count": sum(g["stale_count"] for g in groups),
        "groups": groups,
    }


@router.get("/topology", response_class=HTMLResponse)
def topology_page(request: Request, vlan: str = "", changes: str = ""):
    user = login_required(request)
    selected_vlan = None
    if vlan:
        try:
            selected_vlan = int(vlan)
        except (TypeError, ValueError):
            return RedirectResponse("/topology", status_code=303)
        if not 0 < selected_vlan <= 4094:
            return RedirectResponse("/topology", status_code=303)
    show_all_changes = changes == "all"

    with SessionLocal() as session:
        device_names = {d.id: d.name for d in session.query(Device.id, Device.name)}
        device_total = session.query(func.count(Device.id)).scalar() or 0
        now = utcnow()
        stp_rows = session.query(StpInstance).all()

        last_change_rows = (
            session.query(TopologyEvent.vlan, func.max(TopologyEvent.occurred_at))
            .filter(TopologyEvent.kind == "stp_root_change")
            .group_by(TopologyEvent.vlan)
        )
        last_changes = {v: ts for v, ts in last_change_rows if v is not None}

        change_query = session.query(TopologyEvent).filter(
            TopologyEvent.kind == "stp_root_change")
        changes_total = change_query.count()
        change_limit = 500 if show_all_changes else 120
        change_events = (change_query
                         .order_by(TopologyEvent.occurred_at.desc(),
                                   TopologyEvent.id.desc())
                         .limit(change_limit).all())
        # Resolve current roots + only the MACs referenced by these events;
        # never scan the full STP history on a page render.
        mac_names = topology.root_mac_names(
            session, device_names, macs=topology.event_macs(change_events))

        vlan_rows = _stp_vlan_summary(stp_rows, now, mac_names, last_changes)
        detail = (_stp_vlan_detail(stp_rows, selected_vlan, now,
                                   device_names, mac_names)
                  if selected_vlan is not None else None)
        change_groups = topology.describe_events(
            session, change_events, device_names, mac_names)
        visible_changes = change_groups if show_all_changes else change_groups[:8]

        stale_devices = {
            s.device_id for s in stp_rows if _stp_age(s.updated_at, now)[1]
        }
        summary = {
            "vlan_count": len(vlan_rows),
            "device_total": device_total,
            "devices_reporting": len({s.device_id for s in stp_rows}),
            "stale_devices": len(stale_devices),
            "root_changes_7d": change_query.filter(
                TopologyEvent.occurred_at >= now - timedelta(days=7)).count(),
            "split_vlans": sum(1 for r in vlan_rows if r["other_roots"]),
        }
        return render(request, "topology.html", {
            "summary": summary,
            "vlan_rows": vlan_rows,
            "selected_vlan": selected_vlan,
            "detail": detail,
            "changes": visible_changes,
            "changes_total": changes_total,
            "has_more_changes": (
                not show_all_changes
                and (len(change_groups) > 8 or changes_total > len(change_events))
            ),
            "show_all_changes": show_all_changes,
            "changes_truncated": show_all_changes and changes_total > len(change_events),
            "change_limit": change_limit,
        }, user)


# --------------------------------------------------------------------------- #
# alerts & syslog
# --------------------------------------------------------------------------- #

@router.get("/tracking", response_class=HTMLResponse)
def tracking_page(request: Request, q: str = ""):
    user = login_required(request)
    from ..services import tracking as tracking_svc
    with SessionLocal() as session:
        if q:
            result = tracking_svc.search(session, q)
            entries = result["entries"]
        else:
            entries = tracking_svc.active_endpoints(session)
        moves = tracking_svc.recent_moves(session, limit=25)
        return render(request, "tracking.html", {
            "entries": entries, "moves": moves, "q": q,
        }, user)


@router.get("/tracking/port/{device_name}/{port:path}", response_class=HTMLResponse)
def tracking_port_page(request: Request, device_name: str, port: str):
    user = login_required(request)
    from ..services import tracking as tracking_svc
    with SessionLocal() as session:
        result = tracking_svc.port_view(session, device_name, port)
        if "error" in result:
            return RedirectResponse("/tracking", status_code=303)
        return render(request, "port_view.html", {"view": result}, user)


_SUBNET_STATUS_ORDER = {"critical": 0, "warning": 1, "ok": 2}

_GATEWAY_SOURCE_LABELS = {
    "fhrp_virtual": "FHRP virtual",
    "local_route": "local route",
    "route_next_hop": "next hop",
    "reservation": "reserved",
    "heuristic_lowest": "lowest IP",
}


def _duplicate_view(dup: dict) -> dict:
    """Add the groupings the IPAM page renders, without duplicating claims."""
    claims = dup["claims"]
    return {
        **dup,
        "virtual_macs": sorted({c["mac"] for c in claims if c["virtual"]}),
        "real_macs": sorted({c["mac"] for c in claims if not c["virtual"]}),
        "device_names": sorted({c["device"] for c in claims}),
    }


@router.get("/ipam", response_class=HTMLResponse)
def ipam_page(request: Request, q: str = ""):
    user = login_required(request)
    q = q.strip()
    from ..services import ipam as ipam_svc
    with SessionLocal() as session:
        subnets = ipam_svc.derive_subnets(session)
        duplicates = ipam_svc.find_duplicates(session)
        results = ipam_svc.search_ips(session, q, limit=301) if q else []
        search_capped = len(results) > 300
        results = results[:300]
        reservations = ipam_svc.list_reservations(session)
        vlans = ipam_svc.vlan_inventory(session)

        serious = sorted(
            (_duplicate_view(d) for d in duplicates
             if d["severity"] in ("critical", "warning")),
            key=lambda d: (0 if d["severity"] == "critical" else 1, d["ip"]),
        )
        expected = [_duplicate_view(d) for d in duplicates
                    if d["severity"] == "info" and d["kind"] == "virtual_gateway"]
        stale = [_duplicate_view(d) for d in duplicates
                 if d["severity"] == "info" and d["kind"] != "virtual_gateway"]

        # Risk-first inventory: full, then watch, then healthy; within a band,
        # highest utilisation first. Point-to-point links sit below ordinary
        # healthy subnets because their 100% is structural, not growth.
        subnets = sorted(
            subnets,
            key=lambda s: (
                _SUBNET_STATUS_ORDER.get(s["status"], 3),
                bool(s.get("transit")),
                -s["utilization"],
                s["cidr"],
            ),
        )

        return render(request, "ipam.html", {
            "subnets": subnets,
            "results": results,
            "q": q,
            "search_capped": search_capped,
            "total_known": sum(s["known_ips"] for s in subnets),
            "vlans": vlans,
            "serious_conflicts": serious,
            "expected_overlaps": expected,
            "stale_duplicates": stale,
            "watch_count": sum(1 for s in subnets if s["status"] == "warning"),
            "full_count": sum(1 for s in subnets if s["status"] == "critical"),
            "no_arp_count": sum(1 for s in subnets if not s["arp_last_seen"]),
            "manual_reservations": [r for r in reservations
                                    if r["source"] != "auto_learned"],
            "auto_reservations": [r for r in reservations
                                  if r["source"] == "auto_learned"],
            "gateway_labels": _GATEWAY_SOURCE_LABELS,
        }, user)


@router.get("/ipam/vlans", response_class=HTMLResponse)
def ipam_vlans_page(request: Request):
    user = login_required(request)
    from ..services import ipam as ipam_svc
    with SessionLocal() as session:
        return render(request, "ipam_vlans.html", {
            "vlans": ipam_svc.vlan_inventory(session),
        }, user)


@router.get("/ipam/subnet/{cidr:path}", response_class=HTMLResponse)
def ipam_subnet_page(request: Request, cidr: str):
    user = login_required(request)
    from ..services import ipam as ipam_svc
    with SessionLocal() as session:
        detail = ipam_svc.subnet_detail(session, cidr)
        if detail is None:
            return RedirectResponse("/ipam", status_code=303)
        grid = ipam_svc.subnet_ips(session, cidr)
        free = ipam_svc.next_free_ips(session, cidr, count=8)
        reservations = ipam_svc.list_reservations(session, cidr=cidr)
        return render(request, "ipam_subnet.html", {
            "detail": detail, "grid": grid, "free_ips": free,
            "reservations": reservations,
        }, user)


ALERT_PAGE_SIZE = 50
ALERT_STATUSES = ("active", "acknowledged", "cleared")


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(
    request: Request,
    status: str = "",
    severity: str = "",
    device_id: int | None = None,
    q: str = "",
    page: int = 1,
):
    user = login_required(request)
    from ..services import alerts as alertsvc

    q = q.strip()
    explicit_status = status if status in ALERT_STATUSES else ""
    # A search without an explicit state looks across the whole history, so
    # an operator can still find a cleared alert by message or fingerprint.
    search_all = bool(q.strip()) and not explicit_status
    query_status = None if search_all else (explicit_status or "active")
    page = max(page, 1)

    with SessionLocal() as session:
        total = alertsvc.count_alerts(
            session,
            status=query_status,
            severity=severity or None,
            device_id=device_id,
            q=q or None,
        )
        pages = max((total + ALERT_PAGE_SIZE - 1) // ALERT_PAGE_SIZE, 1)
        page = min(page, pages)
        start = (page - 1) * ALERT_PAGE_SIZE
        rows = alertsvc.list_alerts(
            session,
            status=query_status,
            severity=severity or None,
            device_id=device_id,
            q=q or None,
            limit=ALERT_PAGE_SIZE,
            offset=start,
            open_first=search_all,
        )
        devices = session.query(Device).order_by(Device.name).all()
        device_names = {d.id: d.name for d in devices}
        alerts = []
        for alert in rows:
            device = device_names.get(alert.device_id, "—")
            message = alert.message or ""
            # The device column already names the device; drop the repeated
            # prefix the alert builders embed in the message.
            prefix = f"{device}: "
            if device != "—" and message.startswith(prefix):
                message = message[len(prefix):]
            alerts.append({"obj": alert, "device": device, "message": message})
        # The summary tiles are hidden while searching, so skip their
        # aggregate queries on the page where latency matters most.
        counts = None if q else alertsvc.alert_counts(session)
        active_nav_count = (
            counts["active"] if counts is not None else
            session.query(func.count(Alert.id))
            .filter(Alert.status == "active")
            .scalar() or 0
        )
        filtered = bool(severity or device_id or q)
        return render(request, "alerts.html", {
            "alerts": alerts,
            "status": explicit_status,
            "scope": "all" if search_all else (explicit_status or "active"),
            "search_all": search_all,
            "severity": severity,
            "device_id": device_id,
            "q": q,
            "page": page,
            "pages": pages,
            "page_size": ALERT_PAGE_SIZE,
            "total": total,
            "range_start": start + 1 if total else 0,
            "range_end": min(start + ALERT_PAGE_SIZE, total),
            "counts": counts,
            "devices": devices,
            "filtered": filtered,
            "active_nav_count": active_nav_count,
        }, user)


@router.post("/alerts/{alert_id}/ack")
def ack_alert(request: Request, alert_id: int):
    user = login_required(request)
    if not _is_operator(user):
        return Response(content="", status_code=403)
    with SessionLocal() as session:
        alertsvc.acknowledge(session, alert_id, user.username)
        session.commit()
    # preserve filters after redirect
    ref = request.headers.get("referer") or "/alerts"
    from urllib.parse import urlparse, urlunparse
    parsed = urlparse(ref)
    if parsed.path.startswith("/alerts"):
        return RedirectResponse(urlunparse(("", "", parsed.path, parsed.params, parsed.query, "")), status_code=303)
    return RedirectResponse("/alerts", status_code=303)


@router.get("/syslog", response_class=HTMLResponse)
def syslog_page(
    request: Request,
    severity: str = "",
    device_id: int | None = None,
    q: str = "",
    limit: int = 300,
):
    user = login_required(request)
    from ..services import syslog as syslogsvc
    with SessionLocal() as session:
        msgs = syslogsvc.list_messages(
            session,
            severity=severity or None,
            device_id=device_id,
            q=q or None,
            limit=min(max(limit, 1), 1000),
        )
        devices = {d.id: d for d in session.query(Device).all()}
        device_list = session.query(Device).order_by(Device.name).all()
        counts = syslogsvc.syslog_counts(session)
        filtered = bool(severity or device_id or q)
        from ..services.settings import get_setting_int
        archive_dir = config.SYSLOG_ARCHIVE_DIR
        try:
            archive_path = archive_dir.relative_to(config.BASE_DIR).as_posix()
        except ValueError:
            archive_path = archive_dir.as_posix()
        return render(request, "syslog.html", {
            "messages": msgs,
            "devices": devices,
            "device_list": device_list,
            "severity": severity,
            "device_id": device_id,
            "q": q,
            "counts": counts,
            "filtered": filtered,
            "syslog_port": config.SYSLOG_PORT,
            "archive_path": archive_path,
            "archive_full_path": str(archive_dir),
            "archive_days": get_setting_int("retention.syslog_archive_days", 120),
            "archive_compress_days": get_setting_int(
                "retention.syslog_compress_after_days", 7),
        }, user)


# --------------------------------------------------------------------------- #
# compliance
# --------------------------------------------------------------------------- #

@router.get("/compliance", response_class=HTMLResponse)
def compliance_page(request: Request):
    user = login_required(request)
    with SessionLocal() as session:
        rules = session.query(ComplianceRule).all()
        results = compliance.latest_results(session)
        return render(request, "compliance.html", {
            "rules": rules, "results": results,
        }, user)


@router.post("/compliance/rules/add")
def add_rule(request: Request, name: str = Form(...), pattern: str = Form(...),
             mode: str = Form("must_contain"), is_regex: str = Form(""),
             platform: str = Form("")):
    user = login_required(request)
    if not _is_operator(user):
        return RedirectResponse("/compliance", status_code=303)
    with SessionLocal() as session:
        session.add(ComplianceRule(
            name=name, pattern=pattern, mode=mode,
            is_regex=bool(is_regex), platform=platform or None,
        ))
        session.commit()
    return RedirectResponse("/compliance", status_code=303)


@router.post("/compliance/rules/{rule_id}/delete")
def delete_rule(request: Request, rule_id: int):
    user = login_required(request)
    if not _is_operator(user):
        return RedirectResponse("/compliance", status_code=303)
    from ..db import ComplianceRule as R
    with SessionLocal() as session:
        rule = session.get(R, rule_id)
        if rule:
            session.delete(rule)
            session.commit()
    return RedirectResponse("/compliance", status_code=303)


@router.post("/compliance/run")
def run_compliance_now(request: Request):
    user = login_required(request)
    if not _is_operator(user):
        return RedirectResponse("/compliance", status_code=303)
    compliance.run_compliance()
    return RedirectResponse("/compliance", status_code=303)


# --------------------------------------------------------------------------- #
# reports
# --------------------------------------------------------------------------- #

@router.get("/reports", response_class=HTMLResponse)
def reports_page(request: Request, type: str = "inventory"):
    user = login_required(request)
    types = reports.REPORT_TYPES
    if type not in types:
        type = "inventory"
    result = reports.generate(type)
    return render(request, "reports.html", {
        "types": types, "current": type, "result": result,
    }, user)


# --------------------------------------------------------------------------- #
# jobs
# --------------------------------------------------------------------------- #

@router.get("/jobs", response_class=HTMLResponse)
def jobs_page(request: Request):
    user = login_required(request)
    with SessionLocal() as session:
        jobs = session.query(Job).order_by(Job.id).all()
        job_data = []
        for j in jobs:
            last_run = (session.query(JobRun).filter_by(job_id=j.id)
                        .order_by(JobRun.started_at.desc()).first())
            job_data.append({"job": j, "last_run": last_run})
        runs = (session.query(JobRun)
                .order_by(JobRun.started_at.desc()).limit(25).all())
        job_names = {j.id: j.name for j in jobs}
        return render(request, "jobs.html", {
            "job_data": job_data, "runs": runs, "job_names": job_names,
        }, user)


@router.post("/jobs/{job_id}/run")
def run_job_now(request: Request, job_id: int):
    user = login_required(request)
    if not _is_operator(user):
        return RedirectResponse("/jobs", status_code=303)
    try:
        run_job(job_id)
    except ValueError:
        pass
    return RedirectResponse("/jobs", status_code=303)


@router.post("/jobs/{job_id}/approve")
def approve_job(request: Request, job_id: int):
    user = login_required(request)
    if user.role != "admin":
        return RedirectResponse("/jobs", status_code=303)
    from ..db import Job as J
    with SessionLocal() as session:
        job = session.get(J, job_id)
        if job:
            job.approved = True
            session.commit()
    return RedirectResponse("/jobs", status_code=303)


# --------------------------------------------------------------------------- #
# design system reference
# --------------------------------------------------------------------------- #

@router.get("/design", response_class=HTMLResponse)
def design_page(request: Request):
    user = login_required(request)
    return render(request, "design_system.html", {}, user)


# --------------------------------------------------------------------------- #
# admin
# --------------------------------------------------------------------------- #

@router.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request, tab: str = "", updated: str = ""):
    user = login_required(request)
    if user.role != "admin":
        return RedirectResponse("/", status_code=303)
    from ..services import dns as dns_svc
    from ..services import settings as settings_svc
    from .. import config
    with SessionLocal() as session:
        users = session.query(User).all()
        creds = session.query(Credential).all()
        stats = dns_svc.cache_stats()
        settings_by_group = settings_svc.get_settings_by_group()
        updated_count = int(updated) if updated.isdigit() else None
        return render(request, "admin.html", {
            "users": users, "creds": creds,
            "dns_enabled": dns_svc.dns_enabled(),
            "dns_ttl_min": config.DNS_CACHE_TTL_MINUTES,
            "dns_neg_ttl_min": max(1, config.DNS_CACHE_TTL_MINUTES // 4),
            "dns_timeout_s": config.DNS_TIMEOUT_SECONDS,
            "dns_max_lookups": dns_svc.MAX_LOOKUPS_PER_CALL,
            "dns_cache_entries": stats["entries"],
            "settings_groups": settings_by_group,
            "settings_groups_list": settings_svc.get_groups(),
            "active_tab": tab or "settings",
            "updated_count": updated_count,
        }, user)


@router.post("/admin/settings/dns")
def set_dns_setting(request: Request, enabled: str = Form("")):
    user = login_required(request)
    if user.role != "admin":
        return RedirectResponse("/admin", status_code=303)
    from ..services import dns as dns_svc
    dns_svc.set_dns_enabled(enabled == "1")
    return RedirectResponse("/admin?tab=settings", status_code=303)


@router.post("/admin/settings/dns/cache/clear")
def clear_dns_cache(request: Request):
    user = login_required(request)
    if user.role != "admin":
        return RedirectResponse("/admin", status_code=303)
    from ..services import dns as dns_svc
    dns_svc.clear_cache()
    return RedirectResponse("/admin?tab=settings", status_code=303)


@router.post("/admin/settings/update")
async def update_settings(request: Request):
    """Handle bulk settings update from the admin form."""
    user = login_required(request)
    if user.role != "admin":
        return RedirectResponse("/admin", status_code=303)
    from ..services import settings as svc

    form = await request.form()
    updated = 0
    for key, value in form.items():
        if not key.startswith("setting_"):
            continue
        setting_key = key[len("setting_"):]
        if setting_key in svc.SETTINGS_REGISTRY:
            svc.set_setting(setting_key, str(value))
            updated += 1

    return RedirectResponse(f"/admin?tab=settings&updated={updated}", status_code=303)


@router.post("/admin/users/add")
def add_user(request: Request, username: str = Form(...), password: str = Form(...),
             role: str = Form("viewer")):
    admin = login_required(request)
    if admin.role != "admin" or role not in ("admin", "operator", "viewer"):
        return RedirectResponse("/admin", status_code=303)
    from ..security import hash_password as hp
    with SessionLocal() as session:
        if not session.query(User).filter_by(username=username).first():
            session.add(User(username=username, password_hash=hp(password), role=role))
            session.commit()
    return RedirectResponse("/admin", status_code=303)


@router.post("/admin/users/delete")
def delete_user(request: Request, user_id: int = Form(...)):
    admin = login_required(request)
    if admin.role != "admin":
        return RedirectResponse("/admin", status_code=303)
    with SessionLocal() as session:
        target = session.query(User).filter_by(id=user_id).first()
        if target and target.id != admin.id:
            session.delete(target)
            session.commit()
    return RedirectResponse("/admin", status_code=303)


@router.post("/admin/users/change-password")
def change_password(request: Request, user_id: int = Form(...), new_username: str = Form(""),
                    new_password: str = Form(""), role: str = Form("")):
    admin = login_required(request)
    if admin.role != "admin":
        return RedirectResponse("/admin", status_code=303)
    from ..security import hash_password as hp
    with SessionLocal() as session:
        target = session.query(User).filter_by(id=user_id).first()
        if not target:
            return RedirectResponse("/admin", status_code=303)
        if new_username and new_username != target.username:
            if session.query(User).filter_by(username=new_username).first():
                return RedirectResponse("/admin", status_code=303)
            target.username = new_username
        if new_password:
            target.password_hash = hp(new_password)
            if target.username == "admin":
                try:
                    from .. import config as _config
                    _config.INITIAL_ADMIN_PASSWORD_FILE.unlink(missing_ok=True)
                except OSError:  # pragma: no cover - best effort
                    pass
        if role and role in ("admin", "operator", "viewer"):
            target.role = role
        session.commit()
    return RedirectResponse("/admin", status_code=303)


@router.post("/admin/credentials/add")
def add_credential(request: Request, name: str = Form(...), username: str = Form(...),
                   password: str = Form(...), enable_password: str = Form(""),
                   snmp_community: str = Form("public")):
    admin = login_required(request)
    if admin.role != "admin":
        return RedirectResponse("/admin", status_code=303)
    from ..security import encrypt_secret as es
    with SessionLocal() as session:
        if not session.query(Credential).filter_by(name=name).first():
            session.add(Credential(
                name=name, username=username,
                password_encrypted=es(password),
                enable_password_encrypted=es(enable_password) if enable_password else None,
                snmp_community_ro=snmp_community,
            ))
            session.commit()
    return RedirectResponse("/admin", status_code=303)
