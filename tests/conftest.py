"""Shared pytest fixtures: isolated temp database + test client with mock driver."""
from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

# Ensure a clean, isolated data directory for the test run BEFORE importing openlms
_TMP = Path(__file__).resolve().parent.parent / ".test-data"
import shutil
if _TMP.exists():
    shutil.rmtree(_TMP, ignore_errors=True)
os.environ["OPENLMS_DATA_DIR"] = str(_TMP)
os.environ["OPENLMS_POLL_INTERVAL"] = "3600"
os.environ["OPENLMS_STP_POLL_INTERVAL"] = "3600"
# Tests assert the documented bootstrap flow; opt in explicitly instead of
# relying on a shipped default password.
os.environ.setdefault("OPENLMS_ADMIN_PASSWORD", "admin123")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


# --------------------------------------------------------------------------- #
# Mock driver for tests - returns mock data without connecting to real devices
# --------------------------------------------------------------------------- #
class MockDriver:
    """Mock driver that returns canned responses for testing."""
    
    def __init__(self, access):
        self.access = access
    
    def reachable(self) -> bool:
        return True
    
    def get_inventory(self):
        from openlms.drivers.base import InventoryInfo
        return InventoryInfo(
            model="WS-C2960X-48FPD-L",
            serial="FOC12345678",
            os_version="15.2(7)E3",
            os_image="c2960x-universalk9-mz.152-7.E3.bin",
            uptime="5 weeks, 3 days, 2 hours, 15 minutes",
            hostname=self.access.mgmt_ip.replace(".", "-"),
        )
    
    def get_interfaces(self):
        from openlms.drivers.base import InterfaceInfo
        return [
            InterfaceInfo(name="Gi1/0/1", description="Uplink to core",
                          admin_status="up", oper_status="up", vlan="1", mode="trunk", speed="1000"),
            InterfaceInfo(name="Gi1/0/2", description="Access port",
                          admin_status="up", oper_status="up", vlan="10", mode="access", speed="1000"),
            InterfaceInfo(name="Gi1/0/3", description="Server connection",
                          admin_status="up", oper_status="up", vlan="20", mode="access", speed="1000"),
            # Add Fa0/1, Fa0/2 for tracking tests
            InterfaceInfo(name="Fa0/1", description="PC port",
                          admin_status="up", oper_status="up", vlan="10", mode="access", speed="100"),
            InterfaceInfo(name="Fa0/2", description="PC port",
                          admin_status="up", oper_status="up", vlan="10", mode="access", speed="100"),
        ]
    
    def get_neighbors(self):
        from openlms.drivers.base import NeighborInfo
        return [
            NeighborInfo(local_port="Gi1/0/1",
                         neighbor_name="core-sw-01.lab.local", neighbor_ip="10.10.0.2",
                         neighbor_port="Gi1/0/24", neighbor_platform="cisco WS-C2960X"),
            NeighborInfo(local_port="Gi1/0/2",
                         neighbor_name="server-01.lab.local", neighbor_ip="10.10.0.101",
                         neighbor_port="eth0", neighbor_platform="Linux"),
        ]
    
    def get_stp(self):
        from openlms.drivers.base import StpInfo
        return [
            # vlan 1: root device — a root prints no cost/port
            StpInfo(vlan=1, root_mac="0023.04ee.8801", root_priority=32769,
                    root_cost=None, local_priority=32769, root_port=None, is_root=True, topology_changes=5),
            StpInfo(vlan=10, root_mac="0023.04ee.8801", root_priority=32778,
                    root_cost=4, local_priority=32778, root_port="Gi1/0/1", is_root=False, topology_changes=2),
            StpInfo(vlan=20, root_mac="0023.04ee.8801", root_priority=32788,
                    root_cost=4, local_priority=32788, root_port="Gi1/0/1", is_root=False, topology_changes=1),
        ]
    
    def get_mac_table(self):
        from openlms.drivers.base import MacEntryInfo
        # Return device-specific MAC tables based on mgmt_ip
        ip = self.access.mgmt_ip
        if ip == "10.10.0.11":  # acc-sw-01 - primary access switch for endpoints
            return [
                MacEntryInfo(vlan=10, mac="0050.56aa.0102", port="Fa0/1"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0101", port="Fa0/1"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0104", port="Fa0/2"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0105", port="Fa0/2"),
            ]
        elif ip == "10.10.0.12":  # acc-sw-02 - different endpoints
            return [
                MacEntryInfo(vlan=10, mac="0050.56aa.0103", port="Fa0/2"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0201", port="Fa0/1"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0202", port="Fa0/1"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0203", port="Fa0/2"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0204", port="Fa0/2"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0205", port="Fa0/2"),
            ]
        elif ip == "10.10.0.2":  # core-sw-01 - trunk/uplink learnings
            return [
                MacEntryInfo(vlan=1, mac="0023.04ee.8801", port="Gi1/0/1"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0101", port="Gi1/0/2"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0102", port="Gi1/0/2"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0104", port="Gi1/0/3"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0105", port="Gi1/0/3"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0201", port="Gi1/0/3"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0202", port="Gi1/0/3"),
            ]
        elif ip == "10.10.0.3":  # core-sw-02
            return [
                MacEntryInfo(vlan=1, mac="0023.04ee.8802", port="Gi1/0/1"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0101", port="Gi1/0/2"),
            ]
        elif ip == "10.10.0.4":  # core-sw-03
            return [
                MacEntryInfo(vlan=1, mac="0023.04ee.8803", port="Gi1/0/1"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0101", port="Gi1/0/2"),
            ]
        elif ip == "10.30.0.99":  # dist-sw-01
            return [
                MacEntryInfo(vlan=1, mac="0023.04ee.8899", port="Gi1/0/1"),
                MacEntryInfo(vlan=10, mac="0050.56aa.0155", port="Gi1/0/2"),
            ]
        elif ip == "10.10.0.1":  # edge-rtr-01
            return []
        elif ip == "10.10.0.101":  # server-01
            return []
        elif ip == "10.30.0.1":  # fw-asa-01
            return []
        return [
            MacEntryInfo(vlan=10, mac="0050.56aa.0101", port="Gi1/0/2"),
            MacEntryInfo(vlan=10, mac="0050.56aa.0102", port="Gi1/0/2"),
            MacEntryInfo(vlan=10, mac="0050.56aa.0103", port="Gi1/0/2"),
            MacEntryInfo(vlan=20, mac="0050.56bb.0101", port="Gi1/0/3"),
        ]
    
    def get_arp_table(self):
        from openlms.drivers.base import ArpEntryInfo
        # Return device-specific ARP tables
        ip = self.access.mgmt_ip
        if ip == "10.10.0.1":  # edge-rtr-01
            return [
                ArpEntryInfo(ip="10.10.0.1", mac="0023.04ee.8800", interface="Vlan1", vlan=1, age_minutes=5),
                ArpEntryInfo(ip="10.10.0.2", mac="0023.04ee.8801", interface="Vlan1", vlan=1, age_minutes=2),
                ArpEntryInfo(ip="10.10.0.11", mac="0023.04ee.8811", interface="Vlan1", vlan=1, age_minutes=1),
                ArpEntryInfo(ip="10.10.0.12", mac="0023.04ee.8812", interface="Vlan1", vlan=1, age_minutes=1),
                ArpEntryInfo(ip="10.10.0.101", mac="0050.56aa.0101", interface="Vlan1", vlan=1, age_minutes=0),
                ArpEntryInfo(ip="10.10.0.102", mac="0050.56aa.0102", interface="Vlan1", vlan=1, age_minutes=0),
                ArpEntryInfo(ip="10.10.0.103", mac="0050.56aa.0103", interface="Vlan1", vlan=1, age_minutes=0),
                ArpEntryInfo(ip="10.10.0.104", mac="0050.56aa.0104", interface="Vlan1", vlan=1, age_minutes=0),
                ArpEntryInfo(ip="10.10.0.105", mac="0050.56aa.0105", interface="Vlan1", vlan=1, age_minutes=0),
                ArpEntryInfo(ip="10.10.0.106", mac="0050.56aa.0106", interface="Vlan1", vlan=1, age_minutes=0),
            ]
        elif ip == "10.30.0.1":  # fw-asa-01 - exclude test IPs to avoid UNIQUE conflicts
            return [
                ArpEntryInfo(ip="10.30.0.1", mac="0023.04ee.8830", interface="inside", vlan=1, age_minutes=5),
            ]
        elif ip == "10.30.0.99":  # dist-sw-01 - empty ARP to avoid UNIQUE conflicts with tests
            return []
        return [
            ArpEntryInfo(ip="10.10.0.1", mac="0023.04ee.8800", interface="Vlan1", vlan=1, age_minutes=5),
            ArpEntryInfo(ip="10.10.0.2", mac="0023.04ee.8801", interface="Vlan1", vlan=1, age_minutes=2),
            ArpEntryInfo(ip="10.10.0.101", mac="0050.56aa.0101", interface="Vlan10", vlan=10, age_minutes=1),
            ArpEntryInfo(ip="10.10.0.102", mac="0050.56aa.0102", interface="Vlan10", vlan=10, age_minutes=0),
            ArpEntryInfo(ip="10.10.0.103", mac="0050.56aa.0103", interface="Vlan10", vlan=10, age_minutes=0),
        ]
    
    def get_routes(self):
        from openlms.drivers.base import RouteInfo
        ip = self.access.mgmt_ip
        if ip == "10.10.0.1":  # edge-rtr-01 (router)
            return [
                RouteInfo(prefix="10.10.0.0/24", protocol="connected", interface="Vlan1"),
                RouteInfo(prefix="10.10.10.0/24", protocol="connected", interface="Vlan10"),
                RouteInfo(prefix="10.10.20.0/24", protocol="connected", interface="Vlan20"),
                RouteInfo(prefix="10.20.0.0/24", protocol="ospf", next_hop="10.10.0.2", interface="Vlan1"),
                RouteInfo(prefix="10.30.0.0/24", protocol="static", next_hop="10.10.0.1", interface="Vlan1"),
                RouteInfo(prefix="172.16.99.0/24", protocol="ospf", next_hop="10.10.0.2", interface="Vlan1"),
                RouteInfo(prefix="0.0.0.0/0", protocol="static", next_hop="10.10.0.1", interface="Vlan1"),
            ]
        elif ip == "10.10.0.2":  # core-sw-01 (L3 core switch)
            return [
                RouteInfo(prefix="10.10.0.0/24", protocol="connected", interface="Vlan1"),
                RouteInfo(prefix="10.10.10.0/24", protocol="connected", interface="Vlan10"),
                RouteInfo(prefix="10.10.20.0/24", protocol="connected", interface="Vlan20"),
                RouteInfo(prefix="10.20.0.0/24", protocol="ospf", next_hop="10.10.0.3", interface="Vlan1"),
                RouteInfo(prefix="172.16.99.0/24", protocol="ospf", next_hop="10.10.0.3", interface="Vlan1"),
            ]
        elif ip == "10.10.0.3":  # core-sw-02 (L3 core switch)
            return [
                RouteInfo(prefix="10.10.0.0/24", protocol="connected", interface="Vlan1"),
                RouteInfo(prefix="10.10.10.0/24", protocol="connected", interface="Vlan10"),
                RouteInfo(prefix="10.20.0.0/24", protocol="connected", interface="Vlan20"),
                # No route to 172.16.99.0/24 - it's beyond this switch
            ]
        elif ip == "10.10.0.4":  # core-sw-03 (L3 core switch)
            return [
                RouteInfo(prefix="10.10.0.0/24", protocol="connected", interface="Vlan1"),
                RouteInfo(prefix="10.10.10.0/24", protocol="connected", interface="Vlan10"),
            ]
        elif ip in ("10.10.0.11", "10.10.0.12"):  # acc-sw-01, acc-sw-02 (L2 access switches) - no L3 routing
            return []
        elif ip == "10.10.0.101":  # server-01 (server, no routing)
            return []
        elif ip == "10.30.0.1":  # fw-asa-01 (firewall, platform=asa - skipped by routing service)
            return []
        return [
            RouteInfo(prefix="10.10.0.0/24", protocol="connected", interface="Vlan1"),
            RouteInfo(prefix="10.10.10.0/24", protocol="connected", interface="Vlan10"),
            RouteInfo(prefix="10.10.20.0/24", protocol="connected", interface="Vlan20"),
        ]
    
    def get_metrics(self):
        from openlms.drivers.base import MetricInfo
        return MetricInfo(cpu=25.0, mem_used=128000000, mem_total=512000000, temp_c=35.0)

    def get_interface_counters(self):
        from openlms.drivers.base import InterfaceCounterInfo
        return [
            InterfaceCounterInfo(name="Gi1/0/1", errors_total=0, crc_errors=0,
                                 in_util_pct=1.0, out_util_pct=2.0),
            InterfaceCounterInfo(name="Gi1/0/24", errors_total=4822, crc_errors=4822,
                                 in_util_pct=3.0, out_util_pct=4.0),
            InterfaceCounterInfo(name="Gi1/0/2", errors_total=0, crc_errors=0,
                                 in_util_pct=57.0, out_util_pct=12.0),
        ]
    
    def get_running_config(self) -> str:
        return MOCK_RUNNING_CONFIG
    
    def get_startup_config(self) -> str:
        return MOCK_RUNNING_CONFIG
    
    def run_commands(self, commands: list[str]):
        from openlms.drivers.base import CommandResult
        return [CommandResult(True, cmd, f"Mock output for: {cmd}") for cmd in commands]
    
    def close(self) -> None:
        pass


def get_mock_driver(access, prefer="auto"):
    """Factory function to return MockDriver for tests."""
    return MockDriver(access)


# Apply the mock driver patch globally for all tests
@pytest.fixture(autouse=True, scope="session")
def strip_llm_env():
    """Remove LLM environment credentials for the test session so RCA paths
    never run a real inference call.

    Ollama vars are stripped too, then OLLAMA_MODEL is forced to a
    non-existent model: a resident local model (e.g. qwen3:0.6b) would
    otherwise make is_available True and tests could block on a real
    ~30s inference call."""
    keys = ("OLLAMA_URL", "OLLAMA_MODEL", "OLLAMA_TIMEOUT")
    saved = {k: os.environ.pop(k) for k in keys if k in os.environ}
    os.environ["OLLAMA_MODEL"] = "__disabled__"
    yield
    os.environ.pop("OLLAMA_MODEL", None)
    os.environ.update(saved)


@pytest.fixture(autouse=True, scope="session")
def mock_driver_patch():
    """Patch get_driver to return MockDriver for all tests."""
    with patch("openlms.drivers.get_driver", get_mock_driver):
        with patch("openlms.services.poller.get_driver", get_mock_driver):
            with patch("openlms.services.backup.get_driver", get_mock_driver):
                with patch("openlms.services.topology.get_driver", get_mock_driver):
                    with patch("openlms.services.tracking.get_driver", get_mock_driver):
                        with patch("openlms.services.routing.get_driver", get_mock_driver):
                            yield


def _populate_mock_device_data():
    """Populate mock interface/neighbor data for demo devices so tests work."""
    from openlms.db import SessionLocal, Device, Interface, Neighbor
    from openlms.db import utcnow
    
    with SessionLocal() as session:
        demo_devices = session.query(Device).filter(Device.mgmt_ip.like("10.10.%")).all()
        for device in demo_devices:
            # Add mock interfaces
            if not session.query(Interface).filter_by(device_id=device.id).first():
                interfaces = [
                    Interface(device_id=device.id, name="Gi1/0/1", description="Uplink to core",
                              admin_status="up", oper_status="up", vlan="1", mode="trunk", speed="1000"),
                    Interface(device_id=device.id, name="Gi1/0/2", description="Access port",
                              admin_status="up", oper_status="up", vlan="10", mode="access", speed="1000"),
                    Interface(device_id=device.id, name="Gi1/0/3", description="Server connection",
                              admin_status="up", oper_status="up", vlan="20", mode="access", speed="1000"),
                ]
                session.add_all(interfaces)
            
            # Add mock neighbors
            if not session.query(Neighbor).filter_by(device_id=device.id).first():
                neighbors = [
                    Neighbor(device_id=device.id, local_port="Gi1/0/1",
                             neighbor_name="core-sw-01.lab.local", neighbor_ip="10.10.0.2",
                             neighbor_port="Gi1/0/24", neighbor_platform="cisco WS-C2960X", last_seen=utcnow()),
                    Neighbor(device_id=device.id, local_port="Gi1/0/2",
                             neighbor_name="server-01.lab.local", neighbor_ip="10.10.0.101",
                             neighbor_port="eth0", neighbor_platform="Linux", last_seen=utcnow()),
                ]
                session.add_all(neighbors)
        
        session.commit()


@pytest.fixture(scope="session")
def database():
    """Import models against the temp DB and create all tables."""
    from openlms import config
    from openlms.db import init_db
    init_db()
    return config


@pytest.fixture(scope="session", autouse=True)
def default_jobs(database):
    """Seed the standard job set once for the test session."""
    from openlms.services.jobs import seed_default_jobs
    seed_default_jobs()
    from openlms.db import Job, SessionLocal
    with SessionLocal() as session:
        if not session.query(Job).filter_by(kind="tracking").first():
            session.add(Job(name="User tracking collection", kind="tracking",
                            schedule="every:300", enabled=True, created_by="system"))
            session.commit()


@pytest.fixture()
def client(database):
    """FastAPI TestClient with a fresh app (background services disabled-ish)."""
    from fastapi.testclient import TestClient
    from openlms.webapp.app import create_app
    app = create_app()
    app.state.testing = True  # Disable CSRF in tests
    # Disable rate limiting on ALL limiter instances
    from openlms.webapp.app import limiter as _api_limiter
    from openlms.webapp.routes_api import limiter as _routes_api_limiter
    from openlms.webapp.routes_ui import limiter as _routes_ui_limiter
    _api_limiter.enabled = False
    _routes_api_limiter.enabled = False
    _routes_ui_limiter.enabled = False
    app.state.limiter = _api_limiter
    # Stop background scheduler to prevent it holding the service lock
    from openlms.services.jobs import scheduler
    scheduler.stop()
    # Reset tracking collect_all position counter to ensure full collection
    from openlms.services import tracking
    if hasattr(tracking.collect_all, "_pos"):
        del tracking.collect_all._pos
    with TestClient(app) as tc:
        # log in as admin
        resp = tc.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert resp.status_code == 200, resp.text
        yield tc


@pytest.fixture()
def seeded(database):
    """Full demo seed: configs, metrics, STP."""
    from openlms.services.seeder import seed_demo
    # Clear STP data before seeding to avoid UNIQUE constraint conflicts
    from openlms.db import SessionLocal, Device, StpInstance, ArpEntry, MacEntry, Credential
    # Remove dist-sw-01 if left over from a previous test (keeps device count at 8)
    with SessionLocal() as session:
        dist = session.query(Device).filter_by(name="dist-sw-01").first()
        if dist:
            session.delete(dist)
        dist_cred = session.query(Credential).filter_by(name="device-10.30.0.99").first()
        if dist_cred:
            session.delete(dist_cred)
        session.query(StpInstance).filter(
            StpInstance.device_id.in_(
                session.query(Device.id).filter(Device.mgmt_ip.like("10.10.%"))
            )
        ).delete(synchronize_session=False)
        session.commit()
    result = seed_demo()
    # Clear ARP/MAC entries to give tests a clean slate
    # (tracking.collect_all() in tests will repopulate from mock driver)
    with SessionLocal() as session:
        session.query(ArpEntry).delete()
        session.query(MacEntry).delete()
        session.commit()
    # Reset tracking position counter so tests always collect all devices
    from openlms.services import tracking
    if hasattr(tracking.collect_all, "_pos"):
        del tracking.collect_all._pos
    # Populate mock interface/neighbor data for demo devices so tests work
    _populate_mock_device_data()
    # Also populate mock STP data
    _populate_mock_stp_data()
    # Populate mock config versions for compliance checks
    _populate_mock_config_versions()
    return result


@pytest.fixture()
def seeded_with_dist(seeded):
    """Seeded fixture with additional dist-sw-01 device for IPAM duplicate tests."""
    from openlms.db import SessionLocal, Device, Credential
    from openlms.security import encrypt_secret
    with SessionLocal() as session:
        if not session.query(Device).filter_by(name="dist-sw-01").first():
            cred = Credential(
                name="device-10.30.0.99",
                username="rupesh",
                password_encrypted=encrypt_secret("Rk@6782"),
                enable_password_encrypted=encrypt_secret("Rk@6782"),
                snmp_community_ro="public",
            )
            session.add(cred)
            session.flush()
            device = Device(
                name="dist-sw-01",
                mgmt_ip="10.30.0.99",
                platform="ios",
                driver="telnet",
                role="switch",
                site="lab",
                state="managed",
                credential_id=cred.id,
            )
            session.add(device)
            session.commit()
    return seeded


# Auto-use dist-sw-01 for test modules that need it
@pytest.fixture(autouse=True)
def _auto_dist_sw(request, seeded):
    """Automatically add dist-sw-01 for test modules that need it."""
    module_name = request.module.__name__
    if module_name in ("test_ipam", "test_duplicate_alerts", "test_reports_ipam"):
        from openlms.db import SessionLocal, Device, Credential
        from openlms.security import encrypt_secret
        with SessionLocal() as session:
            if not session.query(Device).filter_by(name="dist-sw-01").first():
                cred = Credential(
                    name="device-10.30.0.99",
                    username="rupesh",
                    password_encrypted=encrypt_secret("Rk@6782"),
                    enable_password_encrypted=encrypt_secret("Rk@6782"),
                    snmp_community_ro="public",
                )
                session.add(cred)
                session.flush()
                device = Device(
                    name="dist-sw-01",
                    mgmt_ip="10.30.0.99",
                    platform="ios",
                    driver="telnet",
                    role="switch",
                    site="lab",
                    state="managed",
                    credential_id=cred.id,
                )
                session.add(device)
                session.commit()


@pytest.fixture()
def fleet(seeded):
    """Alias for seeded fixture for backward compatibility."""
    return seeded


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


# Fixed mock config - starts with hostname, no "community private"
MOCK_RUNNING_CONFIG = """hostname core-sw-01
!
version 15.2
service timestamps debug datetime msec
service timestamps log datetime msec
!
enable secret 5 $1$abc$defghijklmnopqrstuvwxy
!
ip domain-name lab.local
!
crypto key generate rsa modulus 2048
!
ip ssh version 2
!
line vty 0 15
 transport input ssh
!
logging host 10.10.0.100
!
snmp-server community public RO
snmp-server community public RW
!
vlan 1,10,20
!
interface GigabitEthernet1/0/1
 description Uplink to core
 switchport trunk encapsulation dot1q
 switchport mode trunk
!
interface GigabitEthernet1/0/2
 description Access port
 switchport access vlan 10
 switchport mode access
!
interface GigabitEthernet1/0/3
 description Server connection
 switchport access vlan 20
 switchport mode access
!
end
"""


def _populate_mock_config_versions():
    """Populate mock config versions for demo devices so compliance checks work."""
    from openlms.db import SessionLocal, Device, ConfigVersion
    from openlms.db import utcnow
    
    with SessionLocal() as session:
        demo_devices = session.query(Device).filter(Device.mgmt_ip.like("10.10.%")).all()
        for device in demo_devices:
            if not session.query(ConfigVersion).filter_by(device_id=device.id).first():
                config = ConfigVersion(
                    device_id=device.id,
                    version=1,
                    running_text=MOCK_RUNNING_CONFIG,
                    startup_text=MOCK_RUNNING_CONFIG,
                    source="initial",
                    created_at=utcnow(),
                )
                session.add(config)
        session.commit()


def _populate_mock_stp_data():
    """Populate mock STP data for demo devices."""
    from openlms.db import SessionLocal, Device, StpInstance
    from openlms.db import utcnow
    
    with SessionLocal() as session:
        # Clear existing STP data to avoid UNIQUE constraint conflicts
        session.query(StpInstance).filter(
            StpInstance.device_id.in_(
                session.query(Device.id).filter(Device.mgmt_ip.like("10.10.%"))
            )
        ).delete(synchronize_session=False)
        
        demo_devices = session.query(Device).filter(Device.mgmt_ip.like("10.10.%")).all()
        for device in demo_devices:
            # Add mock STP instances for VLANs 1, 10, 20
            # Using Cisco dot notation for MAC (0023.04ee.8801)
            for vlan in [1, 10, 20]:
                stp = StpInstance(
                    device_id=device.id,
                    vlan=vlan,
                    root_mac="0023.04ee.8801",
                    root_priority=32768 + vlan,
                    # root signature: a root prints no cost/port (vlan 1 mock
                    # marks every demo device as root, matching the parser)
                    root_cost=None if vlan == 1 else 4,
                    local_priority=32768 + vlan,
                    root_port=None,
                    is_root=(vlan == 1),
                    topology_changes=5,
                    last_change=utcnow(),
                )
                session.add(stp)
        session.commit()
