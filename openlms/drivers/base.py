"""Abstract device driver interface.

Every capability (config collection, inventory, CDP neighbors, STP state,
metrics, command execution) is expressed against this interface.  Concrete
drivers: SSHDriver (real Cisco devices via Netmiko).
"""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class InventoryInfo:
    model: str | None = None
    serial: str | None = None
    os_version: str | None = None
    os_image: str | None = None
    uptime: str | None = None
    hostname: str | None = None


@dataclass
class InterfaceInfo:
    name: str
    description: str | None = None
    mac: str | None = None
    speed: str | None = None
    duplex: str | None = None
    admin_status: str = "up"
    oper_status: str = "down"
    vlan: str | None = None
    mode: str = "access"


@dataclass
class NeighborInfo:
    local_port: str
    neighbor_name: str
    neighbor_ip: str | None = None
    neighbor_port: str | None = None
    neighbor_platform: str | None = None


@dataclass
class StpInfo:
    vlan: int
    root_mac: str | None = None
    root_priority: int | None = None
    root_cost: int | None = None
    local_priority: int | None = None
    root_port: str | None = None
    own_mac: str | None = None    # this bridge's MAC (Bridge ID Address)
    is_root: bool = False
    topology_changes: int = 0
    stp_mode: str | None = None  # "pvst", "rapid-pvst", "mst"


@dataclass
class MetricInfo:
    cpu: float | None = None
    mem_used: float | None = None
    mem_total: float | None = None
    temp_c: float | None = None


@dataclass
class InterfaceCounterInfo:
    """One port's counter snapshot (cumulative since boot/clear)."""
    name: str
    errors_total: int = 0
    crc_errors: int = 0
    in_util_pct: float | None = None
    out_util_pct: float | None = None


@dataclass
class MacEntryInfo:
    """One MAC-address-table learning."""
    vlan: int
    mac: str
    port: str


@dataclass
class ArpEntryInfo:
    """One IP->MAC binding from the ARP table."""
    ip: str
    mac: str
    interface: str | None = None
    vlan: int | None = None
    age_minutes: int | None = None


@dataclass
class RouteInfo:
    """One route from the IP routing table."""
    prefix: str                      # canonical CIDR "10.10.0.0/24"
    protocol: str | None = None      # connected|static|ospf|eigrp|bgp|rip|isis|local
    admin_distance: int | None = None
    metric: int | None = None
    next_hop: str | None = None
    interface: str | None = None
    vrf: str = "global"


@dataclass
class CommandResult:
    ok: bool
    command: str
    output: str = ""
    error: str = ""


@dataclass
class DeviceAccess:
    """Everything needed to reach a device."""
    mgmt_ip: str
    platform: str = "ios"
    username: str | None = None
    password: str | None = None
    enable_password: str | None = None
    snmp_community: str = "public"


class DeviceDriver(ABC):
    """Contract every transport must fulfil."""

    def __init__(self, access: DeviceAccess):
        self.access = access

    @abstractmethod
    def reachable(self) -> bool:
        """Cheap liveness check."""

    @abstractmethod
    def get_inventory(self) -> InventoryInfo:
        """Model/serial/version/uptime from `show version`."""

    @abstractmethod
    def get_interfaces(self) -> list[InterfaceInfo]:
        """Interface table from `show interfaces status` / `show ip interface brief`."""

    @abstractmethod
    def get_neighbors(self) -> list[NeighborInfo]:
        """CDP neighbor table."""

    @abstractmethod
    def get_stp(self) -> list[StpInfo]:
        """Per-VLAN spanning-tree state."""

    @abstractmethod
    def get_mac_table(self) -> list[MacEntryInfo]:
        """MAC address table entries (switches; empty on L3-only devices)."""

    @abstractmethod
    def get_arp_table(self) -> list[ArpEntryInfo]:
        """ARP table IP->MAC bindings (L3 devices; empty on pure L2)."""

    @abstractmethod
    def get_routes(self) -> list[RouteInfo]:
        """IP routing table (L3 devices; empty on pure L2)."""

    @abstractmethod
    def get_metrics(self) -> MetricInfo:
        """CPU / memory / temperature snapshot."""

    def get_interface_counters(self) -> list["InterfaceCounterInfo"]:
        """Best-effort interface counter snapshot.

        Not abstract: platforms without counter support simply return [].
        """
        return []

    @abstractmethod
    def get_running_config(self) -> str: ...

    @abstractmethod
    def get_startup_config(self) -> str: ...

    @abstractmethod
    def run_commands(self, commands: list[str]) -> list[CommandResult]:
        """Execute show-mode commands (read-only usage)."""

    @abstractmethod
    def close(self) -> None: ...


def close_quietly(driver: "DeviceDriver | None") -> None:
    """Close *driver* without masking the caller's original exception."""
    if driver is None:
        return
    try:
        driver.close()
    except Exception:  # pragma: no cover - cleanup must never raise
        pass


# --------------------------------------------------------------------------- #
# Shared text-parsing helpers
# --------------------------------------------------------------------------- #

def parse_speed_mbps(raw: str | None) -> int | None:
    """Normalise a `show interfaces status` Speed cell to Mbps.

    Cisco prints ``a-1000``/``a-100`` for autonegotiated links,
    ``1000``/``100``/``10`` for fixed ones and a ``G`` suffix for
    ten-gigabit or faster optics (``10G``). ``auto``/``unknown`` means the
    link is not negotiated yet and has no usable speed.
    """
    if not raw:
        return None
    text = str(raw).strip().lower()
    if text in {"auto", "unknown"}:
        return None
    match = re.search(r"(\d+(?:\.\d+)?)\s*([gmk])?", text)
    if not match:
        return None
    value = float(match.group(1))
    unit = match.group(2)
    if unit == "g":
        value *= 1000
    elif unit == "k":
        value /= 1000
    return int(round(value))


def parse_show_version(text: str) -> InventoryInfo:
    info = InventoryInfo()
    m = re.search(r"Cisco IOS Software.*?, Version (\S+)", text)
    if not m:
        m = re.search(r"Version (\S+)", text)
    if m:
        info.os_version = m.group(1).rstrip(",")
    m = re.search(r'^(\S+) uptime is (.+)$', text, re.M)
    if m:
        info.hostname = m.group(1)
        info.uptime = m.group(2).strip()
    m = re.search(r"cisco (?:WS-)?(\S+?) \(.*?\) processor", text)
    if not m:
        m = re.search(r"[Cc]isco (\S+) \(", text)
    if m:
        info.model = m.group(1)
    m = re.search(r"Processor board ID (\S+)", text)
    if m:
        info.serial = m.group(1)
    m = re.search(r"System image file is \"(.+?)\"", text)
    if m:
        info.os_image = m.group(1)
    return info


def parse_stp_summary(text: str, stp_mode: str | None = None) -> list[StpInfo]:
    """Parse `show spanning-tree vlan X` output (per-instance blocks).

    Section-scoped parsing: the Root ID block owns root priority/MAC/cost/
    port, the Bridge ID block owns local priority + this bridge's MAC.
    A device is root when it prints "This bridge is the root" or when its
    Bridge ID address equals the Root ID address. Root devices print no
    Cost/Port lines at all (cost/port describe distance *to* the root).
    """
    results: list[StpInfo] = []
    current: StpInfo | None = None
    section = ""  # "" (unscoped) | "root" | "bridge"

    def _mac_eq(a: str | None, b: str | None) -> bool:
        if not a or not b:
            return False
        strip = lambda m: re.sub(r"[^0-9a-f]", "", (m or "").lower())
        return strip(a) == strip(b)

    for line in text.splitlines():
        m2 = re.search(r"VLAN(\d+)", line)
        if m2:
            current = StpInfo(vlan=int(m2.group(1)), stp_mode=stp_mode)
            results.append(current)
            section = ""
            continue
        if current is None:
            continue

        # --- section headers (priority lives on the header line) ----------
        if re.match(r"\s*Root ID\b", line):
            section = "root"
            m3 = re.search(r"Priority\s+(\d+)", line)
            if m3 and current.root_priority is None:
                current.root_priority = int(m3.group(1))
        elif re.match(r"\s*Bridge ID\b", line):
            section = "bridge"
            m4 = re.search(r"Priority\s+(\d+)", line)
            if m4 and current.local_priority is None:
                current.local_priority = int(m4.group(1))

        # --- addresses (continuation lines under Root/Bridge ID) ----------
        ma = re.search(r"Address\s+([0-9a-fA-F.]+)", line)
        if ma:
            if section == "bridge":
                if current.own_mac is None:
                    current.own_mac = ma.group(1)
            elif current.root_mac is None:
                # Root ID section, or headerless formats: first address wins
                current.root_mac = ma.group(1)

        if "This bridge is the root" in line:
            current.is_root = True

        # --- root cost / root port (root section only, first match wins) --
        if section == "root":
            mc = re.search(r"Cost\s+(\d+)", line)
            if mc and current.root_cost is None:
                current.root_cost = int(mc.group(1))
            mp2 = re.search(r"Port\s+\d+\s+\((\S+)\)", line)
            if mp2:
                if current.root_port is None:
                    current.root_port = mp2.group(1)
            else:
                mp = re.search(r"Root Port\s+(\S+)", line)
                if mp and current.root_port is None:
                    current.root_port = mp.group(1)

        # Topology changes: "Topology Changes  5"
        m_tc = re.search(r"Topology Changes\s+(\d+)", line)
        if m_tc:
            current.topology_changes = int(m_tc.group(1))

    # Root by MAC identity even when the platform omits "This bridge is
    # the root" (Bridge ID Address == Root ID Address means *we* are root).
    for info in results:
        if info.own_mac and _mac_eq(info.own_mac, info.root_mac):
            info.is_root = True
    return results


def parse_cdp_neighbors(text: str) -> list[NeighborInfo]:
    """Parse `show cdp neighbors detail` into NeighborInfo entries."""
    out: list[NeighborInfo] = []
    name = ip = platform = None
    for line in text.splitlines():
        lm = re.match(r"Device ID:?\s*\(?(\S+?)\)?$", line.strip())
        if lm:
            name = lm.group(1)
            continue
        im = re.search(r"(?:IP(?:v4)? [Aa]ddress|\sIP address):\s+(\d+\.\d+\.\d+\.\d+)", line)
        if im:
            ip = im.group(1)
            continue
        pm = re.search(r"Platform:\s+(.+?),\s+Capabilities", line)
        if pm:
            platform = pm.group(1).strip()
            continue
        im2 = re.match(r"Interface:\s+(\S+),\s+Port ID \(outgoing port\):\s+(\S+)", line.strip())
        if im2 and name:
            out.append(NeighborInfo(
                local_port=im2.group(1).replace(",", ""),
                neighbor_name=name,
                neighbor_ip=ip,
                neighbor_port=im2.group(2).replace(",", ""),
                neighbor_platform=platform,
            ))
            name = ip = platform = None
    return out


def parse_cpu(text: str) -> float | None:
    m = re.search(r"CPU utilization for five seconds:\s*(\d+)%", text)
    return float(m.group(1)) if m else None


MAC_RE = re.compile(
    r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"
    r"|[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}"
    r"|[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}"
    r"|[0-9a-fA-F]{12}"
)


def normalize_mac(raw: str) -> str:
    """Canonical form: lowercase dotted-triple (Cisco style)."""
    hexdig = re.sub(r"[^0-9a-fA-F]", "", raw)
    h = hexdig.lower()
    return f"{h[0:4]}.{h[4:8]}.{h[8:12]}" if len(h) == 12 else raw.lower()


def parse_mac_address_table(text: str) -> list[MacEntryInfo]:
    """Parse `show mac address-table` (IOS/IOS-XE) or `show mac address-table dynamic`
    (NX-OS uses `show mac address-table` with similar columns).

    Handles the classic formats:
      IOS:      1    0023.04ee.8801    DYNAMIC     Gi1/0/1
      IOS-XE:     1      0023.04ee.8801    static   No      --
      NX-OS:   1     0023.04ee.8801   dynamic  Eth1/1
    """
    out: list[MacEntryInfo] = []
    for line in text.splitlines():
        # Skip header/footer noise
        low = line.lower()
        if not line.strip():
            continue
        if low.startswith(("legend", "mac address", "total mac", "vlan", "vpc")) \
                or "displaying" in low or "----" in line:
            continue
        m = MAC_RE.search(line)
        if not m:
            continue
        mac = normalize_mac(m.group(0))
        # VLAN: first standalone integer column (1-4094) before the MAC
        vlan = None
        for tok in line.split():
            if tok.isdigit() and 1 <= int(tok) <= 4094:
                vlan = int(tok)
                break
        # Port: trailing interface-looking token
        port = None
        for tok in reversed(line.split()):
            if re.match(r"^(Gi|Te|Fa|Eth|Ethernet|Po|Port-channel|Ten|Twe|Hu|Vlan)\d", tok, re.I):
                port = tok
                break
        if port and vlan is not None:
            out.append(MacEntryInfo(vlan=vlan, mac=mac, port=port))
    return out


def parse_arp_table(text: str) -> list[ArpEntryInfo]:
    """Parse `show ip arp` / `show ip arp vrf all` style output:

      Protocol  Address  Age (min)  Hardware Addr   Type   Interface
      Internet  10.10.0.2        3   0023.04ee.8801  ARPA   Vlan10
      NX-OS: 10.10.0.2  00:23:04:ee:88:01  vlan10  Gi1/0/1
    """
    out: list[ArpEntryInfo] = []
    for line in text.splitlines():
        low = line.lower()
        if not line.strip() or low.startswith(("protocol", "address", "total")) \
                or "----" in line:
            continue
        ipm = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
        macm = MAC_RE.search(line)
        if not ipm or not macm:
            continue
        age = None
        am = re.search(r"\s(\d+)\s+", line)
        if am:
            age = int(am.group(1))
        iface = None
        for tok in reversed(line.split()):
            if re.match(r"^(Vlan|Gi|Te|Fa|Eth|Ethernet|Po|Lo|Twe|Hu)\S*\d", tok, re.I):
                iface = tok
                break
        vm = re.search(r"[Vv]lan(\d+)", line)
        vlan = int(vm.group(1)) if vm else None
        out.append(ArpEntryInfo(
            ip=ipm.group(1), mac=normalize_mac(macm.group(0)),
            interface=iface, vlan=vlan, age_minutes=age,
        ))
    return out


def parse_mem(text: str) -> tuple[float | None, float | None]:
    m = re.search(r"Processor Pool Total:\s*(\d+)\s+Used:\s*(\d+)", text)
    if m:
        return float(m.group(2)), float(m.group(1))
    return None, None


def _map_route_protocol(code_token: str) -> str:
    """Map a route-source code (IOS code letter or NX-OS protocol name) to a canonical name."""
    c = code_token.strip("*").strip()
    low = c.lower()
    if low.startswith("direct"):
        return "connected"
    if low == "c":
        return "connected"
    if low == "l":
        return "local"
    if low == "s":
        return "static"
    if low == "static":
        return "static"
    if low == "r":
        return "rip"
    if low.startswith("o"):
        return "ospf"          # O, O IA, O E1, O E2
    if low.startswith("d"):
        return "eigrp"         # D, D EX
    if low.startswith("b"):
        return "bgp"
    if low == "i":
        return "isis"
    return low or "unknown"


_IFACE_TOKEN_RE = re.compile(
    r"^(Vlan|Gi|Te|Fa|Eth|Ethernet|Po|Lo|Twe|Hu|Se|Tu|Bu|Nu)\S*\d", re.I)


def parse_ip_route(text: str) -> list[RouteInfo]:
    """Parse `show ip route` from IOS/IOS-XE or NX-OS.

    IOS style:
      C       10.10.0.0/24 is directly connected, GigabitEthernet0/0/0
      S       192.168.5.0/24 [1/0] via 10.10.0.1
      O       172.16.20.0/24 [110/20] via 10.10.0.3, 01:23:45, Vlan20
    NX-OS style:
      10.10.0.0/24, ubest/mbest: 1/0, attached
          *via 10.10.0.2, Vlan10, [0/0], 1y12w, direct
    """
    out: list[RouteInfo] = []
    pending_nxos_prefix: str | None = None
    for line in text.splitlines():
        low = line.lower()
        if not line.strip() or low.startswith(("codes:", "gateway of last",
                                               "route source", "ip route table",
                                               "total route")):
            pending_nxos_prefix = None
            continue
        if "variably subnetted" in low or "denotes best" in low:
            continue

        # --- NX-OS top-level: prefix, ubest/mbest: n/m[, attached] ---
        nx = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+/\d+),\s+ubest/mbest:", line)
        if nx:
            if "attached" in low:
                out.append(RouteInfo(prefix=_canonical_prefix(nx.group(1)),
                                     protocol="connected"))
            else:
                pending_nxos_prefix = nx.group(1)
            continue

        # --- NX-OS next-hop line under a non-attached prefix ---
        vm = re.match(
            r"^\s*\*?via\s+(\d+\.\d+\.\d+\.\d+),\s*([^,\s]+),?\s*"
            r"\[(\d+)/(\d+)\],\s*\S+,\s*(\S+)", line)
        if vm and pending_nxos_prefix:
            out.append(RouteInfo(
                prefix=_canonical_prefix(pending_nxos_prefix),
                protocol=_map_route_protocol(vm.group(5)),
                admin_distance=int(vm.group(3)), metric=int(vm.group(4)),
                next_hop=vm.group(1), interface=vm.group(2),
            ))
            pending_nxos_prefix = None
            continue

        # --- IOS style route line ---
        rm = re.match(r"^\s*([A-Za-z*]{1,4})\s+(\d+\.\d+\.\d+\.\d+/\d+)(.*)$", line)
        if rm:
            prefix = _canonical_prefix(rm.group(2))
            if prefix is None:
                continue
            rest = rm.group(3)
            ad = metric = None
            bm = re.search(r"\[(\d+)/(\d+)\]", rest)
            if bm:
                ad, metric = int(bm.group(1)), int(bm.group(2))
            nh = None
            nm = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", rest)
            if nm:
                nh = nm.group(1)
            iface = None
            for tok in reversed(rest.replace(",", " ").split()):
                if _IFACE_TOKEN_RE.match(tok):
                    iface = tok
                    break
            out.append(RouteInfo(prefix=prefix,
                                 protocol=_map_route_protocol(rm.group(1)),
                                 admin_distance=ad, metric=metric,
                                 next_hop=nh, interface=iface))
            continue
    return out


def _canonical_prefix(raw: str) -> str | None:
    import ipaddress
    try:
        return str(ipaddress.ip_network(raw, strict=False))
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# Interface counters (`show interfaces counters errors` / `... utilization`)
# --------------------------------------------------------------------------- #

def parse_interface_counters_errors(text: str) -> dict[str, InterfaceCounterInfo]:
    """Parse `show interfaces counters errors` into {port: partial info}.

    Column meaning is derived from the *order of labels in the header line*
    and applied to data-row token indexes (robust to spacing); falls back to
    the classic IOS positional layout (Total, Runts, Giants, CRC) when no
    usable header exists.
    """
    out: dict[str, InterfaceCounterInfo] = {}
    header: str | None = None
    for line in text.splitlines():
        if "crc" in line.lower() and not (line.split() and _IFACE_TOKEN_RE.match(line.split()[0])):
            header = line
            break
    # Ordered (label, index) pairs: index within the data row's number tokens
    col_idx: dict[str, int] = {}
    if header:
        labels = ["Total Errors", "Runts", "Giants", "CRC", "Alignment",
                  "Overflow", "Internal", "Overrun", "Ignored", "Other",
                  "No Buffer"]
        found = sorted(
            ((header.find(lab), lab) for lab in labels if header.find(lab) >= 0),
            key=lambda t: t[0],
        )
        for i, (_, lab) in enumerate(found):
            col_idx[lab] = i

    for line in text.splitlines():
        toks = line.split()
        if not toks or not _IFACE_TOKEN_RE.match(toks[0]):
            continue
        port = toks[0]
        nums = [t for t in toks[1:] if t.isdigit()]
        if not nums:
            continue
        total = crc = None
        if "Total Errors" in col_idx:
            i_total = col_idx["Total Errors"]
            if i_total < len(nums):
                total = int(nums[i_total])
        if "CRC" in col_idx:
            i_crc = col_idx["CRC"]
            if i_crc < len(nums):
                crc = int(nums[i_crc])
        if total is None or crc is None:
            # Classic fallback: Total, Runts, Giants, CRC
            total = int(nums[0])
            crc = int(nums[3]) if len(nums) > 3 else 0
        out[port] = InterfaceCounterInfo(
            name=port, errors_total=total, crc_errors=crc,
        )
    return out


def parse_interface_counters_util(text: str) -> dict[str, InterfaceCounterInfo]:
    """Parse `show interfaces counters utilization` into {port: util pct}.

    Output columns: In Uti  Out Uti  In Busy  Out Busy (percent values).
    Unsupported platforms return an error text — no rows parse out.
    """
    out: dict[str, InterfaceCounterInfo] = {}

    def _pct(raw: str) -> float | None:
        try:
            return float(raw.rstrip("%"))
        except ValueError:
            return None

    for line in text.splitlines():
        toks = line.split()
        if not toks or not _IFACE_TOKEN_RE.match(toks[0]):
            continue
        nums: list[float] = []
        for t in toks[1:]:
            v = _pct(t)
            if v is not None:
                nums.append(v)
        if not nums:
            continue
        out[toks[0]] = InterfaceCounterInfo(
            name=toks[0],
            in_util_pct=nums[0],
            out_util_pct=nums[1] if len(nums) > 1 else None,
        )
    return out
