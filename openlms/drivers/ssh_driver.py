"""SSH driver for real Cisco devices (Netmiko) with optional SNMP fallback."""
from __future__ import annotations

import logging
import socket

log = logging.getLogger("openlms.ssh_driver")

from .base import (
    DeviceDriver, DeviceAccess, InventoryInfo, InterfaceInfo,
    NeighborInfo, StpInfo, MetricInfo, CommandResult,
    MacEntryInfo, ArpEntryInfo, RouteInfo, InterfaceCounterInfo,
    parse_show_version, parse_stp_summary, parse_cdp_neighbors,
    parse_cpu, parse_mem, parse_mac_address_table, parse_arp_table,
    parse_ip_route, parse_speed_mbps, parse_interface_counters_errors,
    parse_interface_counters_util,
)


class SSHDriver(DeviceDriver):
    """Talks to real Cisco devices over SSH or Telnet (Netmiko).

    Falls back gracefully: if connection fails, `reachable()` returns False so the
    poller can mark the device down and raise an alert.
    """

    def __init__(self, access: DeviceAccess, use_telnet: bool = False, timeout: float = 5.0):
        super().__init__(access)
        self._conn = None
        self._netmiko_type = None
        self._use_telnet = use_telnet
        self._timeout = timeout

    # ----- connection management ------------------------------------------ #

    def _device_type(self) -> str:
        from ..config import NETMIKO_SSH_DEVICE_TYPES, NETMIKO_TELNET_DEVICE_TYPES
        table = NETMIKO_TELNET_DEVICE_TYPES if self._use_telnet else NETMIKO_SSH_DEVICE_TYPES
        return table.get(self.access.platform) or (
            "cisco_ios_telnet" if self._use_telnet else "cisco_ios"
        )

    def _connect(self):
        if self._conn is not None:
            return self._conn
        try:
            from netmiko import ConnectHandler
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("netmiko is not installed") from exc
        self._conn = ConnectHandler(
            device_type=self._device_type(),
            host=self.access.mgmt_ip,
            port=23 if self._use_telnet else 22,
            username=self.access.username or "",
            password=self.access.password or "",
            secret=self.access.enable_password,
            conn_timeout=int(self._timeout),
            timeout=int(self._timeout),
            fast_cli=True,
        )
        return self._conn

    def _enable(self) -> None:
        conn = self._connect()
        if not conn.check_enable_mode() and self.access.enable_password:
            conn.enable()

    def _send(self, command: str) -> str:
        try:
            conn = self._connect()
            self._enable()
            return conn.send_command(command, read_timeout=int(self._timeout))
        except Exception as exc:
            self.close()
            proto = "Telnet" if self._use_telnet else "SSH"
            raise ConnectionError(f"{proto} to {self.access.mgmt_ip} failed: {exc}") from exc

    # ----- DeviceDriver implementation ------------------------------------ #

    def reachable(self) -> bool:
        port = 23 if self._use_telnet else 22
        try:
            with socket.create_connection((self.access.mgmt_ip, port), timeout=5):
                return True
        except OSError:
            return False

    def get_inventory(self) -> InventoryInfo:
        return parse_show_version(self._send("show version"))

    def get_interfaces(self) -> list[InterfaceInfo]:
        if self.access.platform not in ("ios", "ios-xe"):
            text = self._send("show ip interface brief")
            return self._parse_brief_interfaces(text)

        status_text = self._send("show interfaces status")
        desc_text = self._send("show interfaces description")

        status_map = self._parse_status_output(status_text)
        desc_map = self._parse_description_output(desc_text)

        out: list[InterfaceInfo] = []
        for port, info in status_map.items():
            desc = desc_map.get(port, {})
            oper = "up" if info["status"].lower() == "connected" else "down"
            admin = desc.get("admin", "").lower()
            admin_status = "up" if admin == "up" else "down" if admin == "down" else "down"
            oper_status = "up" if desc.get("proto", "").lower() == "up" else oper

            vlan = info["vlan"]
            mode = "trunk" if vlan and vlan.lower() == "trunk" else "routed" if vlan and vlan.lower() == "routed" else "access"
            mbps = parse_speed_mbps(info.get("speed"))

            out.append(InterfaceInfo(
                name=port,
                description=info.get("desc", ""),
                admin_status=admin_status,
                oper_status=oper_status,
                vlan=None if mode != "access" else vlan,
                mode=mode,
                speed=str(mbps) if mbps is not None else None,
                duplex=info.get("duplex") or None,
            ))
        return out

    def _parse_status_output(self, text: str) -> dict:
        lines = text.splitlines()
        if not lines:
            return {}
        header = None
        header_idx = 0
        for i, line in enumerate(lines):
            if "Port" in line and ("Status" in line or "Vlan" in line):
                header = line
                header_idx = i
                break
        if not header:
            return {}
        col_starts = {}
        for col_name in ["Port", "Name", "Status", "Vlan", "Duplex", "Speed", "Type"]:
            pos = header.find(col_name)
            if pos >= 0:
                col_starts[col_name] = pos

        result = {}
        for line in lines[header_idx + 1:]:
            if not line.strip():
                continue
            def get_col(col_name):
                start = col_starts.get(col_name)
                if start is None:
                    return ""
                next_cols = sorted([col_starts[c] for c in col_starts if col_starts[c] > start])
                end = min(start + 30, len(line))
                if next_cols:
                    end = min(end, next_cols[0])
                return line[start:end].strip()

            port = get_col("Port")
            if not port:
                continue
            desc = get_col("Name")
            status = get_col("Status")
            vlan = get_col("Vlan")
            result[port] = {
                "desc": desc, "status": status, "vlan": vlan,
                "speed": get_col("Speed"), "duplex": get_col("Duplex"),
            }
        return result

    def _parse_description_output(self, text: str) -> dict:
        lines = text.splitlines()
        if not lines:
            return {}
        header = None
        header_idx = 0
        for i, line in enumerate(lines):
            if "Interface" in line and "Status" in line and "Protocol" in line:
                header = line
                header_idx = i
                break
        if not header:
            return {}
        col_starts = {}
        for col_name in ["Interface", "Status", "Protocol", "Description"]:
            pos = header.find(col_name)
            if pos >= 0:
                col_starts[col_name] = pos

        result = {}
        for line in lines[header_idx + 1:]:
            if not line.strip():
                continue
            def get_col(col_name):
                start = col_starts.get(col_name)
                if start is None:
                    return ""
                next_cols = sorted([col_starts[c] for c in col_starts if col_starts[c] > start])
                end = min(start + 30, len(line))
                if next_cols:
                    end = min(end, next_cols[0])
                return line[start:end].strip()

            port = get_col("Interface")
            if not port or port.startswith("Vl") or port == "Fa0":
                continue
            admin = get_col("Status")
            proto = get_col("Protocol")
            description = get_col("Description")
            result[port] = {"admin": admin, "proto": proto, "desc": description}
        return result

    def _parse_brief_interfaces(self, text: str) -> list[InterfaceInfo]:
        lines = text.splitlines()
        out = []
        for line in lines:
            parts = line.split()
            if len(parts) >= 6 and parts[1] in ("up", "down"):
                port = parts[0]
                admin = parts[1]
                proto = parts[2]
                out.append(InterfaceInfo(
                    name=port,
                    admin_status=admin,
                    oper_status=proto,
                    vlan=None,
                    mode="access",
                ))
        return out

    def get_neighbors(self) -> list[NeighborInfo]:
        try:
            return parse_cdp_neighbors(self._send("show cdp neighbors detail"))
        except ConnectionError:
            raise
        except Exception as exc:
            log.warning("CDP neighbor parse failed for %s: %s", self.access.mgmt_ip, exc)
            return []

    def get_stp(self) -> list[StpInfo]:
        infos: list[StpInfo] = []
        try:
            summary = self._send("show spanning-tree summary")
            import re
            # Detect STP mode from summary
            stp_mode = None
            if "rapid-pvst" in summary.lower():
                stp_mode = "rapid-pvst"
            elif "mst" in summary.lower():
                stp_mode = "mst"
            elif "pvst" in summary.lower():
                stp_mode = "pvst"
            
            vlan_ids = [int(m) for m in re.findall(r"VLAN(\d+)", summary)]
            if not vlan_ids:
                # Try MST instances
                mst_ids = [int(m) for m in re.findall(r"MST(\d+)", summary)]
                if mst_ids:
                    vlan_ids = mst_ids
                else:
                    vlan_ids = [1, 10, 20]  # fallback
            
            for v in vlan_ids:
                output = self._send(f"show spanning-tree vlan {v}")
                # For MST, try "show spanning-tree mst X" if VLAN query fails
                if "Invalid" in output or "%" in output:
                    if stp_mode == "mst":
                        output = self._send(f"show spanning-tree mst {v}")
                infos.extend(parse_stp_summary(output, stp_mode=stp_mode))
        except Exception:
            pass
        return infos

    def get_metrics(self) -> MetricInfo:
        cpu = parse_cpu(self._send("show processes cpu"))
        if self.access.platform == "nx-os":
            used, total = parse_mem(self._send("show system resources"))
        else:
            # Use 'show processes memory' instead of 'show memory' - much faster
            # and returns the same Processor pool total/used/free info
            used, total = parse_mem(self._send("show processes memory"))
        return MetricInfo(cpu=cpu, mem_used=used, mem_total=total)

    def get_interface_counters(self) -> list[InterfaceCounterInfo]:
        """Best-effort error/CRC + utilization snapshot (merged per port).

        Counter commands are unsupported on some platforms — those failures
        degrade to a partial (or empty) result, never a poll failure.
        """
        errors_cmd = ("show interface counters errors"
                      if self.access.platform == "nx-os"
                      else "show interfaces counters errors")
        util_cmd = ("show interface counters utilization"
                    if self.access.platform == "nx-os"
                    else "show interfaces counters utilization")
        out: dict[str, InterfaceCounterInfo] = {}
        try:
            out.update(parse_interface_counters_errors(self._send(errors_cmd)))
        except ConnectionError:
            raise
        except Exception as exc:
            log.debug("counter errors unsupported on %s: %s", self.access.mgmt_ip, exc)
        try:
            util = parse_interface_counters_util(self._send(util_cmd))
            for port, u in util.items():
                info = out.get(port) or InterfaceCounterInfo(name=port)
                info.in_util_pct = u.in_util_pct
                info.out_util_pct = u.out_util_pct
                out[port] = info
        except ConnectionError:
            raise
        except Exception as exc:
            log.debug("counter utilization unsupported on %s: %s", self.access.mgmt_ip, exc)
        return list(out.values())

    def get_mac_table(self) -> list[MacEntryInfo]:
        # L2 table exists on switches; routers/ASAs return an error or empty.
        if self.access.platform == "asa":
            return []
        try:
            return parse_mac_address_table(self._send("show mac address-table dynamic"))
        except ConnectionError:
            raise
        except Exception:
            return []

    def get_arp_table(self) -> list[ArpEntryInfo]:
        # ARP is meaningful on L3 devices: routers, L3 switches, NX-OS, ASA.
        if self.access.platform in ("ios", "ios-xe", "nx-os", "asa"):
            try:
                return parse_arp_table(self._send("show ip arp" if self.access.platform != "asa"
                                                 else "show arp"))
            except ConnectionError:
                raise
            except Exception:
                return []
        return []

    def get_routes(self) -> list[RouteInfo]:
        """IP routing table (L3 devices).  ASA has no `show ip route` in IOS form;
        its `show route` output differs enough that we skip it for now."""
        if self.access.platform in ("ios", "ios-xe"):
            command = "show ip route"
        elif self.access.platform == "nx-os":
            command = "show ip route"
        else:
            return []
        try:
            return parse_ip_route(self._send(command))
        except ConnectionError:
            raise
        except Exception:
            return []

    def get_running_config(self) -> str:
        return self._send("show running-config")

    def get_startup_config(self) -> str:
        return self._send("show startup-config")

    def run_commands(self, commands: list[str]) -> list[CommandResult]:
        results: list[CommandResult] = []
        for cmd in commands:
            try:
                results.append(CommandResult(True, cmd, self._send(cmd)))
            except Exception as exc:
                results.append(CommandResult(False, cmd, "", str(exc)))
                self.close()
        return results

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.disconnect()
            except Exception:  # pragma: no cover
                pass
            self._conn = None


# --------------------------------------------------------------------------- #
# Driver factory
# --------------------------------------------------------------------------- #

def get_driver(access: DeviceAccess, prefer: str = "auto", timeout: float = 5.0):
    """Return the right driver for a device access record.

    prefer: auto | ssh | telnet
    Auto-detects based on port reachability (SSH preferred).
    """
    
    if prefer == "ssh":
        return SSHDriver(access, use_telnet=False, timeout=timeout)
    elif prefer == "telnet":
        return SSHDriver(access, use_telnet=True, timeout=timeout)
    
    # Auto: try SSH first (port 22), fallback to Telnet (port 23)
    for port, use_telnet in [(22, False), (23, True)]:
        try:
            with socket.create_connection((access.mgmt_ip, port), timeout=2):
                return SSHDriver(access, use_telnet=use_telnet, timeout=timeout)
        except (OSError, socket.timeout):
            continue
    
    # Default to SSH when neither port responds; the poller will mark the
    # device unreachable rather than silently downgrading to Telnet.
    return SSHDriver(access, use_telnet=False, timeout=timeout)
