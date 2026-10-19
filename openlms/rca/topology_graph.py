"""Topology causal graph for RCA.

Builds a live device dependency graph from Neighbor + Device + Interface data,
computes blast radius (forward BFS), and ranks reverse-propagation candidates
for root-cause localization — inspired by Dynatrace Davis / NetAI GraphIQ /
G-RCA spatial correlation, implemented dependency-free (stdlib + SQLAlchemy).
"""
from __future__ import annotations

import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from ..db import Device, Interface, Neighbor, SessionLocal

log = logging.getLogger("openlms.rca.topology")

MAX_BLAST_RADIUS = 3
MAX_BLAST_NODES = 50


@dataclass
class TopologyGraph:
    """Undirected device adjacency + interface health overlay."""

    nodes: dict[int, dict[str, Any]] = field(default_factory=dict)
    # adjacency: device_id -> set of neighbor device_ids
    adj: dict[int, set[int]] = field(default_factory=lambda: defaultdict(set))
    # edge metadata: frozenset({a,b}) -> list of link dicts
    edges: dict[frozenset, list[dict]] = field(default_factory=lambda: defaultdict(list))
    # device_id -> list of down/flapping interfaces
    down_ifaces: dict[int, list[dict]] = field(default_factory=lambda: defaultdict(list))
    name_to_id: dict[str, int] = field(default_factory=dict)
    built_at: str | None = None

    @property
    def device_count(self) -> int:
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        return sum(len(v) for v in self.adj.values()) // 2

    def neighbors_of(self, device_id: int) -> set[int]:
        return set(self.adj.get(device_id, set()))

    def hops(self, source: int, max_hops: int = MAX_BLAST_RADIUS) -> dict[int, int]:
        """BFS distances from source within max_hops. {device_id: hop}."""
        if source not in self.adj and source not in self.nodes:
            return {}
        dist = {source: 0}
        q: deque[int] = deque([source])
        while q:
            cur = q.popleft()
            d = dist[cur]
            if d >= max_hops:
                continue
            for nb in self.adj.get(cur, ()):
                if nb not in dist:
                    dist[nb] = d + 1
                    if len(dist) >= MAX_BLAST_NODES:
                        return dist
                    q.append(nb)
        return dist

    def blast_radius(self, source: int, max_hops: int = MAX_BLAST_RADIUS) -> list[dict]:
        """Forward impact set from source (excluding source). Ranked by hop distance."""
        dist = self.hops(source, max_hops)
        out: list[dict] = []
        for dev_id, hop in sorted(dist.items(), key=lambda kv: kv[1]):
            if dev_id == source or hop == 0:
                continue
            node = self.nodes.get(dev_id, {})
            out.append({
                "device_id": dev_id,
                "name": node.get("name"),
                "hops": hop,
                "role": node.get("role"),
                "down_interfaces": len(self.down_ifaces.get(dev_id, [])),
            })
            if len(out) >= MAX_BLAST_NODES:
                break
        return out

    def reverse_candidates(
        self,
        seed_ids: list[int],
        max_hops: int = 2,
    ) -> list[dict]:
        """Nodes that could have caused failures at seeds (propagation reverse).

        Score = sum over seeds of 1/(hop+1); ties broken by having down ifaces
        and higher degree (more central = more likely single point of failure).
        """
        scores: dict[int, float] = defaultdict(float)
        min_hop: dict[int, int] = {}
        for seed in seed_ids:
            dist = self.hops(seed, max_hops)
            for nid, hop in dist.items():
                if nid in seed_ids and nid == seed and hop == 0:
                    continue
                if hop == 0 and len(seed_ids) == 1:
                    # seed itself is always a candidate (self)
                    scores[nid] += 1.0
                    min_hop[nid] = 0
                    continue
                if hop == 0:
                    continue
                scores[nid] += 1.0 / (hop + 1)
                min_hop[nid] = min(min_hop.get(nid, 99), hop)

        out: list[dict] = []
        for nid, sc in scores.items():
            node = self.nodes.get(nid, {})
            degree = len(self.adj.get(nid, ()))
            down = len(self.down_ifaces.get(nid, []))
            # central + unhealthy + close to seeds → higher score
            bonus = 0.15 * min(degree, 8) / 8 + (0.25 if down else 0.0)
            if nid in seed_ids:
                bonus += 0.2
            out.append({
                "device_id": nid,
                "name": node.get("name"),
                "role": node.get("role"),
                "score": round(sc + bonus, 4),
                "min_hop_to_seed": min_hop.get(nid, 0),
                "degree": degree,
                "down_interfaces": down,
                "is_seed": nid in seed_ids,
            })
        out.sort(key=lambda x: (-x["score"], x["min_hop_to_seed"], x["name"] or ""))
        return out

    def spatial_context(self, device_id: int) -> dict:
        """Compact spatial context for conclusions / LLM prompts."""
        dist = self.hops(device_id, 2)
        nearby = []
        for nid, hop in sorted(dist.items(), key=lambda kv: kv[1]):
            if nid == device_id:
                continue
            n = self.nodes.get(nid, {})
            nearby.append({"id": nid, "name": n.get("name"), "hops": hop})
            if len(nearby) >= 12:
                break
        down_here = self.down_ifaces.get(device_id, [])
        return {
            "device_id": device_id,
            "device_name": (self.nodes.get(device_id) or {}).get("name"),
            "neighbors": nearby,
            "down_interfaces": down_here[:8],
            "degree": len(self.adj.get(device_id, ())),
            "graph_size": self.device_count,
        }


def build_topology_graph(session=None) -> TopologyGraph:
    """Build graph from current DB (neighbors + interface oper status)."""
    own = False
    if session is None:
        session = SessionLocal()
        own = True
    g = TopologyGraph()
    try:
        devices = session.query(Device).filter(Device.state != "retired").all()
        name_map: dict[str, int] = {}
        for d in devices:
            g.nodes[d.id] = {
                "id": d.id,
                "name": d.name,
                "role": d.role,
                "status": d.status,
                "site": d.site,
            }
            if d.name:
                name_map[d.name.lower()] = d.id
            g.adj.setdefault(d.id, set())
        g.name_to_id = name_map

        # Interfaces: mark down / flapping for overlay
        down_rows = (
            session.query(Interface)
            .filter(Interface.oper_status == "down")
            .limit(500)
            .all()
        )
        for i in down_rows:
            if i.admin_status == "up":  # operational down while admin up
                g.down_ifaces[i.device_id].append({
                    "name": i.name,
                    "vlan": i.vlan,
                    "last_flap": i.last_flap.isoformat() if i.last_flap else None,
                })

        # Neighbors → undirected edges
        neighbors = session.query(Neighbor).limit(5000).all()
        for n in neighbors:
            peer_id = None
            if n.neighbor_name and n.neighbor_name.lower() in name_map:
                peer_id = name_map[n.neighbor_name.lower()]
            elif n.neighbor_ip:
                # try match mgmt_ip
                peer = session.query(Device.id).filter(Device.mgmt_ip == n.neighbor_ip).first()
                if peer:
                    peer_id = peer[0]
            if peer_id is None or peer_id == n.device_id:
                continue
            g.adj[n.device_id].add(peer_id)
            g.adj[peer_id].add(n.device_id)
            key = frozenset((n.device_id, peer_id))
            g.edges[key].append({
                "local_device_id": n.device_id,
                "local_port": n.local_port,
                "neighbor_device_id": peer_id,
                "neighbor_port": n.neighbor_port,
                "neighbor_name": n.neighbor_name,
            })

        from ..db import utcnow
        g.built_at = utcnow().isoformat()
        log.debug("Topology graph built: %d nodes, %d edges", g.device_count, g.edge_count)
    finally:
        if own:
            session.close()
    return g


# Cache: rebuilt on demand, invalidated by TTL
_graph_cache: TopologyGraph | None = None
_graph_cache_at: float = 0.0
_GRAPH_TTL_SEC = 60.0


def get_topology_graph(force: bool = False) -> TopologyGraph:
    """Cached topology graph (60s TTL)."""
    global _graph_cache, _graph_cache_at
    import time
    now = time.time()
    if force or _graph_cache is None or (now - _graph_cache_at) > _GRAPH_TTL_SEC:
        try:
            _graph_cache = build_topology_graph()
            _graph_cache_at = now
        except Exception as e:
            log.warning("Topology graph rebuild failed: %s", e)
            if _graph_cache is None:
                _graph_cache = TopologyGraph()
    return _graph_cache


def invalidate_topology_cache() -> None:
    global _graph_cache, _graph_cache_at
    _graph_cache = None
    _graph_cache_at = 0.0
