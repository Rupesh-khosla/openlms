"""Routing table tests: parser, collection, IPAM merge, inter-subnet paths."""
from __future__ import annotations

from openlms.db import Device, RouteEntry, SessionLocal
from openlms.drivers.base import RouteInfo, parse_ip_route
from openlms.services import ipam, routing


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #

IOS_ROUTE_OUTPUT = """
Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2
Gateway of last resort is 203.0.113.1 to network 0.0.0.0

     10.0.0.0/8 is variably subnetted, 3 subnets, 2 masks
C       10.10.0.0/24 is directly connected, GigabitEthernet0/0/0
L       10.10.0.1/32 is directly connected, GigabitEthernet0/0/0
S       10.20.0.0/24 [1/0] via 10.10.0.2
O       172.16.99.0/24 [110/20] via 10.10.0.2, 01:23:45, Vlan20
B       192.168.77.0/24 [20/0] via 10.10.0.9, 00:11:22, Vlan30
S*      0.0.0.0/0 [1/0] via 203.0.113.1
"""

NXOS_ROUTE_OUTPUT = """
IP Route Table for VRF "default"
Total number of routes: 3
10.20.0.0/24, ubest/mbest: 1/0, attached
    *via 10.20.0.1, Vlan20, [0/0], 1y12w, direct
10.10.0.0/24, ubest/mbest: 1/0
    *via 10.20.0.1, Eth1/1, [110/20], 1y12w, ospf
172.16.5.0/24, ubest/mbest: 1/0
    *via 10.20.0.9, Eth1/2, [1/0], 3d02h, static
"""


def test_parse_ios_route():
    routes = parse_ip_route(IOS_ROUTE_OUTPUT)
    by_prefix = {r.prefix: r for r in routes}
    assert "10.10.0.0/24" in by_prefix
    conn = by_prefix["10.10.0.0/24"]
    assert conn.protocol == "connected"
    assert conn.interface == "GigabitEthernet0/0/0"
    assert conn.next_hop is None

    local = by_prefix["10.10.0.1/32"]
    assert local.protocol == "local"

    static = by_prefix["10.20.0.0/24"]
    assert static.protocol == "static"
    assert static.admin_distance == 1 and static.metric == 0
    assert static.next_hop == "10.10.0.2"

    ospf = by_prefix["172.16.99.0/24"]
    assert ospf.protocol == "ospf"
    assert ospf.admin_distance == 110 and ospf.metric == 20
    assert ospf.next_hop == "10.10.0.2"
    assert ospf.interface == "Vlan20"

    bgp = by_prefix["192.168.77.0/24"]
    assert bgp.protocol == "bgp"
    assert bgp.interface == "Vlan30"


def test_parse_nxos_route():
    routes = parse_ip_route(NXOS_ROUTE_OUTPUT)
    by_prefix = {r.prefix: r for r in routes}
    attached = by_prefix["10.20.0.0/24"]
    assert attached.protocol == "connected"
    ospf = by_prefix["10.10.0.0/24"]
    assert ospf.protocol == "ospf"
    assert ospf.admin_distance == 110 and ospf.metric == 20
    assert ospf.next_hop == "10.20.0.1"
    assert ospf.interface == "Eth1/1"
    static = by_prefix["172.16.5.0/24"]
    assert static.protocol == "static"
    assert static.next_hop == "10.20.0.9"


# --------------------------------------------------------------------------- #
# collection
# --------------------------------------------------------------------------- #

def _collect_routes() -> None:
    routing.collect_all()


def test_collect_routes(seeded):
    _collect_routes()
    with SessionLocal() as session:
        rtr = session.query(Device).filter_by(name="edge-rtr-01").first()
        entries = session.query(RouteEntry).filter_by(device_id=rtr.id).all()
        prefixes = {e.prefix for e in entries}
        # routed-only subnets discovered beyond ARP reach
        assert "10.20.0.0/24" in prefixes
        assert "172.16.99.0/24" in prefixes
        # connected + default route stored
        assert "0.0.0.0/0" in prefixes
        ospf = next(e for e in entries if e.prefix == "172.16.99.0/24")
        assert ospf.protocol == "ospf" and ospf.next_hop == "10.10.0.2"


def test_collect_skips_l2_and_asa(seeded):
    _collect_routes()
    with SessionLocal() as session:
        asa = session.query(Device).filter_by(name="fw-asa-01").first()
        acc = session.query(Device).filter_by(name="acc-sw-01").first()
        assert session.query(RouteEntry).filter_by(device_id=asa.id).count() == 0
        assert session.query(RouteEntry).filter_by(device_id=acc.id).count() == 0


# --------------------------------------------------------------------------- #
# IPAM merge
# --------------------------------------------------------------------------- #

def test_ipam_merges_routed_only_subnets(seeded):
    from openlms.services import tracking
    tracking.collect_all()
    _collect_routes()
    with SessionLocal() as session:
        subnets = ipam.derive_subnets(session)
    by_cidr = {s["cidr"]: s for s in subnets}
    # 172.16.99.0/24 has no ARP data — must appear as routed-only
    routed = by_cidr.get("172.16.99.0/24")
    assert routed is not None
    assert routed["routed_only"] is True
    assert routed["source"] == "routes"
    assert routed["route_protocol"] == "ospf"
    # ARP subnet now also has connected routes → source is "routes"
    assert by_cidr["10.10.0.0/24"]["routed_only"] is False
    assert by_cidr["10.10.0.0/24"]["source"] == "routes"
    # routed-only subnet is not duplicated by ARP view
    assert sum(1 for s in subnets if s["cidr"] == "10.10.0.0/24") == 1


def test_subnet_detail_includes_routes(seeded):
    from openlms.services import tracking
    tracking.collect_all()
    _collect_routes()
    with SessionLocal() as session:
        detail = ipam.subnet_detail(session, "10.10.0.0/24")
    assert len(detail["routes"]) >= 2  # edge-rtr-01 connected + core-sw-01 connected
    devices_with_routes = {r["device"] for r in detail["routes"]}
    assert "edge-rtr-01" in devices_with_routes
    assert detail["routed_only"] is False


def test_intersubnet_paths(seeded):
    from openlms.services import tracking
    tracking.collect_all()
    _collect_routes()
    with SessionLocal() as session:
        hops = routing.intersubnet_routes(session, "10.10.0.0/24", "172.16.99.0/24")
    assert hops, "must find at least one inter-subnet hop"
    # edge-rtr-01 (static to 172.16.99) and core-sw-01 (ospf) both route there
    devices = {h["device"] for h in hops}
    assert "edge-rtr-01" in devices
    assert "core-sw-01" in devices
    # connected-preference ordering: the ospf/connected path ranks first
    assert hops[0]["device"] in ("edge-rtr-01", "core-sw-01")


def test_intersubnet_no_self_path(seeded):
    with SessionLocal() as session:
        assert routing.intersubnet_routes(session, "10.10.0.0/24", "10.10.0.0/24") == []


def test_routes_to_subnet(seeded):
    _collect_routes()
    with SessionLocal() as session:
        rows = routing.routes_to_subnet(session, "172.16.99.0/24")
    assert {r["device"] for r in rows} >= {"edge-rtr-01", "core-sw-01"}


# --------------------------------------------------------------------------- #
# API + UI
# --------------------------------------------------------------------------- #

def test_routing_api(seeded, client):
    _collect_routes()
    routes = client.get("/api/routing/routes").json()
    assert any(r["prefix"] == "172.16.99.0/24" for r in routes)
    by_device = client.get("/api/routing/routes?device=edge-rtr-01").json()
    assert by_device and all(r["device"] == "edge-rtr-01" for r in by_device)
    assert client.get("/api/routing/routes?device=nope").status_code == 404
    # collect endpoint
    resp = client.get("/api/routing/collect").json()
    assert isinstance(resp, dict)


def test_ipam_subnet_routes_api(seeded, client):
    _collect_routes()
    data = client.get("/api/ipam/subnet/172.16.99.0/24/routes").json()
    assert data["cidr"] == "172.16.99.0/24"
    assert len(data["routes"]) >= 2
    assert client.get("/api/ipam/subnet/garbage/routes").status_code == 404


def test_routing_path_api(seeded, client):
    _collect_routes()
    resp = client.get("/api/routing/path?src=10.10.0.0/24&dst=172.16.99.0/24")
    assert resp.status_code == 200
    data = resp.json()
    assert data["hops"]
    assert client.get(
        "/api/routing/path?src=10.10.0.0/24&dst=198.51.100.0/24").status_code == 404


def test_ipam_ui_shows_routed_subnets(seeded, client):
    from openlms.services import tracking
    tracking.collect_all()
    _collect_routes()
    r = client.get("/ipam")
    assert r.status_code == 200
    assert b"172.16.99.0/24" in r.content
    assert b"routed only" in r.content  # source badge


def test_ipam_subnet_ui_shows_routes(seeded, client):
    from openlms.services import tracking
    tracking.collect_all()
    _collect_routes()
    r = client.get("/ipam/subnet/10.10.0.0/24")
    assert r.status_code == 200
    assert b"edge-rtr-01" in r.content
    assert b"Routes to this subnet" in r.content
