"""Driver layer tests: parsers."""
from __future__ import annotations

from openlms.drivers import (
    parse_show_version, parse_stp_summary,
    parse_cdp_neighbors, parse_cpu,
    parse_speed_mbps,
    parse_interface_counters_errors, parse_interface_counters_util,
)


def test_parse_speed_mbps_handles_autoneg_values():
    assert parse_speed_mbps("a-1000") == 1000
    assert parse_speed_mbps("1000") == 1000
    assert parse_speed_mbps("a-100") == 100
    assert parse_speed_mbps("10") == 10
    assert parse_speed_mbps("10G") == 10000
    assert parse_speed_mbps("1G") == 1000
    assert parse_speed_mbps("auto") is None
    assert parse_speed_mbps("unknown") is None
    assert parse_speed_mbps(None) is None


def test_parse_show_version():
    text = """Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.6.5, RELEASE SOFTWARE (fc3)
core-sw-01 uptime is 5 weeks, 2 days, 3 hours, 11 minutes
System image file is "flash:cat9k_iosxe.17.06.05.SPA.bin"
cisco C9300-48P (X86) processor with 2015362K/6147K bytes of memory.
Processor board ID FCW2233A1AB
"""
    info = parse_show_version(text)
    assert info.os_version == "17.6.5"
    assert info.hostname == "core-sw-01"
    assert info.model == "C9300-48P"
    assert info.serial == "FCW2233A1AB"


def test_parse_cdp_neighbors():
    text = """Device ID: core-sw-01.lab.local
Entry address(es):
  IP address: 10.10.0.2
Platform: cisco C9300-48P,  Capabilities: Switch IGMP
Interface: GigabitEthernet0/1,  Port ID (outgoing port): GigabitEthernet1/0/2
"""
    nbrs = parse_cdp_neighbors(text)
    assert len(nbrs) == 1
    assert nbrs[0].local_port == "GigabitEthernet0/1"
    assert nbrs[0].neighbor_name == "core-sw-01.lab.local"
    assert nbrs[0].neighbor_ip == "10.10.0.2"


def test_parse_cpu():
    text = "CPU utilization for five seconds: 34%/12%; one minute: 30%; five minutes: 28%"
    assert parse_cpu(text) == 34.0


_ERRORS_TEXT = """\
                   Total Errors    Runts    Giants    CRC    Alignment    Overflow   Internal
Port
Gi1/0/1         0              0        0         0      0           0          0
Gi1/0/8         4822           0        0         4822   0           0          0
Gi1/0/24        3              1        0         2      0           0          0
"""


def test_parse_interface_counters_errors_with_header():
    rows = parse_interface_counters_errors(_ERRORS_TEXT)
    assert rows["Gi1/0/1"].errors_total == 0
    assert rows["Gi1/0/1"].crc_errors == 0
    assert rows["Gi1/0/8"].errors_total == 4822
    assert rows["Gi1/0/8"].crc_errors == 4822
    assert rows["Gi1/0/24"].errors_total == 3
    assert rows["Gi1/0/24"].crc_errors == 2


def test_parse_interface_counters_errors_positional_fallback():
    # No header line at all: Total, Runts, Giants, CRC column order
    text = "Gi1/0/9         17             2        0         15      0           0\n"
    rows = parse_interface_counters_errors(text)
    assert rows["Gi1/0/9"].errors_total == 17
    assert rows["Gi1/0/9"].crc_errors == 15


def test_parse_interface_counters_errors_ignores_junk():
    rows = parse_interface_counters_errors(
        "% Invalid input detected at '^' marker.\nSome footer text 123\n"
    )
    assert rows == {}


_UTIL_TEXT = """\
       In Uti    Out Uti   In Busy    Out Busy
Port
Gi1/0/1     1        2          1          2
Gi1/0/8    42       17         42         17
"""


def test_parse_interface_counters_util():
    rows = parse_interface_counters_util(_UTIL_TEXT)
    assert rows["Gi1/0/1"].in_util_pct == 1.0
    assert rows["Gi1/0/1"].out_util_pct == 2.0
    assert rows["Gi1/0/8"].in_util_pct == 42.0
    assert rows["Gi1/0/8"].out_util_pct == 17.0


def test_parse_interface_counters_util_unsupported_output():
    rows = parse_interface_counters_util("% Invalid input detected at '^' marker.\n")
    assert rows == {}
