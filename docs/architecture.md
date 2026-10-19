# Architecture Overview

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              OpenLMS                                         │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────────┐   │
│  │   Web UI    │  │  REST API   │  │   Syslog    │  │   API Keys      │   │
│  │  (HTMX)     │  │  (FastAPI)  │  │  (UDP/5140) │  │  (Bearer Auth)  │   │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └────────┬────────┘   │
├─────────┼────────────────┼────────────────┼──────────────────┼────────────┤
│         │                │                │                  │            │
│  ┌──────▼────────────────▼────────────────▼──────────────────▼────────┐  │
│  │                    Core Service Layer                                │  │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌─────────┐  │  │
│  │  │  Poller  │ │Topology  │ │ Tracking │ │   IPAM   │ │ Backup  │  │  │
│  │  │ Service  │ │ Service  │ │ Service  │ │ Service  │ │ Service │  │  │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └─────────┘  │  │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌─────────────────────┐  │  │
│  │  │Compliance│ │  Syslog  │ │  DNS     │ │      Reports        │  │  │
│  │  │ Service  │ │ Service  │ │ Service  │ │                     │  │  │
│  │  └──────────┘ └──────────┘ └──────────┘ └─────────────────────┘  │  │
│  └──────────────────────────────────────────────────────────────────┘  │
├────────────────────────────────────────────────────────────────────────┤
│                        Data Access Layer                                │
│         SQLAlchemy ORM  │  SQLite (dev)  │  PostgreSQL (prod)         │
└────────────────────────────────────────────────────────────────────────┘
```

## Component Diagram

```
                    ┌─────────────────────────────────────┐
                    │           FastAPI App                │
                    └──────────────┬──────────────────────┘
                                   │
          ┌────────────────────────┼────────────────────┐
          ▼                        ▼                    ▼
    ┌───────────┐           ┌─────────────┐     ┌──────────────┐
    │  Web UI   │             │  REST API   │     │   Syslog     │
    │  (HTMX)   │             │  (FastAPI)  │     │  (UDP/5140)  │
    └─────┬─────┘             └──────┬──────┘     └──────┬───────┘
          │                          │                    │
          │         ┌────────────────┼────────────────────┘
          │         ▼                ▼
          │  ┌─────────────────────────────────┐
          │  │        Service Layer             │
          │  │  ┌─────┐ ┌─────┐ ┌─────┐ ┌────┐ │
          │  │  │Poll │ │STP  │ │Track│ │IPAM│ │
          │  │  │    │ │    │ │  ing│ │    │ │
          │  │  └─────┘ └─────┘ └─────┘ └────┘ │
          │  └─────────────────────────────────┘
          │
          ▼
    ┌─────────────────────────────────────┐
    │        Data Access Layer             │
    │  SQLAlchemy ORM  │  SQLite/Postgres  │
    └─────────────────────────────────────┘
```

## Core Services

### Poller Service
- **Purpose**: Device health polling (CPU, memory, interfaces)
- **Interval**: Configurable (default 60s)
- **Batch Size**: 12 devices per cycle (configurable)
- **Concurrency**: ThreadPoolExecutor (3 workers)
- **Backoff**: Exponential backoff on failures (5m, 15m, 1h, 6h)

### Topology Service (STP/CDP)
- **STP Collection**: `show spanning-tree` per VLAN
- **Neighbor Discovery**: CDP/LLDP neighbor collection
- **Graph Building**: NetworkX-based topology graph
- **Event Detection**: Root changes, topology changes, port state changes

### Tracking Service (MAC/ARP)
- **MAC Table Collection**: `show mac address-table dynamic`
- **ARP Table Collection**: `show ip arp`
- **MAC Move Detection**: Port change detection
- **IP-MAC-Port Correlation**: Cross-device correlation

### IPAM Service
- **Subnet Derivation**: From ARP tables + device mgmt IPs + routed prefixes
- **Gateway Detection**: FHRP virtual IP → local /32 → route next-hop → gateway reservation → lowest known IP
- **Known/Free Model**: known = ARP ∪ mgmt; free = capacity − |known ∪ reserved|
- **Duplicate Detection**: MAC/IP conflicts (severity-tiered; FHRP = info)
- **Routed Prefixes**: From routing tables

### Backup Service
- **Config Collection**: `show running-config`, `show startup-config`
- **Change Detection**: Diff against last version
- **Deployment**: Manual approval required
- **Archive**: Versioned config storage

### Compliance Service
- **Rule Engine**: Regex/string matching on configs
- **Platform Scoping**: Rules per platform (ios, ios-xe, nx-os, asa)
- **Evaluation**: Scheduled + on-demand
- **Violation Tracking**: History + alerts

### Tracking Service
- **MAC Table**: Per-device, per-VLAN
- **ARP Tables**: Per-device, per-VRF
- **Move Detection**: Port changes, new MACs
- **Search**: MAC, IP, hostname, vendor

### Compliance Engine
- **Rule Types**: `must_contain`, `must_not_contain`
- **Platform Scoping**: Per-platform rules
- **Evaluation**: Scheduled + on-demand
- **Results**: Per-device, per-rule tracking

### Syslog Service
- **UDP Listener**: Port 5140 (non-root)
- **Parsing**: Cisco IOS format + RFC5424
- **Alert Rules**: Interface, config, STP, CPU, memory
- **Severity Mapping**: RFC5424 → internal levels

### DNS Service
- **PTR Cache**: TTL-based (default 60 min)
- **Negative Caching**: 15 min for NXDOMAIN
- **Batch Resolution**: Parallel with timeout
- **Cache Invalidation**: Admin-triggered

## Data Flow

### Device Polling
```
Scheduler (60s) → Poller Service → ThreadPool (3 workers)
    │
    ├── reachable()  ──→ TCP connect port 23
    ├── get_inventory() ──→ show version
    ├── get_metrics() ──→ show processes cpu/memory
    └── get_interfaces() ──→ show interfaces status
         │
         ▼
    Database Update ──→ Device Status ──→ Metrics ──→ Interfaces
         │
         ▼
    Alert Evaluation ──→ Alert Service ──→ Webhooks/Email
```

### Topology Collection
```
STP Collector (120s) ──→ ThreadPool (2 workers)
    │
    ├── show spanning-tree summary ──→ VLAN list
    ├── show spanning-tree vlan X ──→ Root, Cost, Ports
    ├── show cdp neighbors detail ──→ Neighbors
    └── show lldp neighbors detail ──→ Neighbors
         │
         ▼
    Graph Builder (NetworkX) ──→ Topology Events ──→ Alerts
```

### Config Backup
```
Scheduler (daily 02:00) ──→ Backup Service
    │
    ├── Device List ──→ Parallel (5 workers)
    │   │
    │   ├── show running-config
    │   ├── show startup-config
    │   └── Diff vs last version
    │
    ▼
ConfigVersion Store ──→ Diff Engine ──→ ConfigChange Alert
```

## Data Models

### Device
```python
Device:
  - id, name, mgmt_ip, platform, model, serial
  - os_version, os_image, uptime
  - role (switch|router|firewall|server)
  - location, site, state (managed|suspended|retired)
  - status (up/down/unknown)
  - driver (telnet), credential_id
  - last_polled, last_backup, last_seen
  - consecutive_failures, next_retry_at
```

### Interface
```python
Interface:
  - device_id, name, description
  - admin_status (up/down), oper_status (up/down)
  - vlan, mode (access/trunk/routed)
  - speed, duplex, mac
  - last_flap
```

### STP Instance
```python
StpInstance:
  device_id, vlan
  root_mac, root_priority, root_cost
  local_priority, root_port, is_root
  topology_changes, last_change
```

### Interface/Neighbor
```python
Neighbor:
  device_id, local_port
  neighbor_name, neighbor_ip
  neighbor_port, neighbor_platform
  last_seen
```

## Concurrency Model

```
┌─────────────────────────────────────────────────────────────┐
│                    Request Flow                              │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  HTTP Request → CSRF Middleware → Rate Limiter             │
│         │                                                  │
│         ▼                                                  │
│  Authentication (Session or API Key)                       │
│         │                                                  │
│         ▼                                                  │
│  Dependency Injection (DB Session per request)             │
│         │                                                  │
│         ▼                                                  │
│  Route Handler → Service Layer → DB Session                │
│         │                                                  │
│         ▼                                                  │
│  Response → Metrics Middleware → CSRF Header              │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

## Concurrency Controls

| Resource | Mechanism | Limit |
|----------|-----------|-------|
| Poller | ThreadPoolExecutor | 3 workers |
| Topology | ThreadPoolExecutor | 2 workers |
| Tracking | ThreadPoolExecutor | 2 workers |
| Routing | ThreadPoolExecutor | 2 workers |
| DB Connections | SQLAlchemy Pool | 5/10 (size/overflow) |
| API Rate Limit | SlowAPI | 100/min default |

## Deployment Architecture

```
                    ┌─────────────────┐
                    │   Load Balancer  │
                    │    (nginx)       │
                    └────────┬────────┘
                             │
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
        ┌──────────┐   ┌──────────┐   ┌──────────┐
        │ OpenLMS  │   │ OpenLMS  │   │ OpenLMS  │
        │ Pod 1    │   │ Pod 2    │   │ Pod N    │
        └────┬─────┘   └────┬─────┘   └────┬─────┘
             │              │              │
             └──────────────┼──────────────┘
                            ▼
                    ┌───────────────┐
                    │  PostgreSQL   │
                    │  (Primary)    │
                    └───────┬───────┘
                            │
                    ┌───────┴───────┐
                    ▼               ▼
            ┌─────────────┐ ┌─────────────┐
            │   Redis     │ │  Syslog     │
            │  (Sessions) │ │  (UDP)      │
            └─────────────┘ └─────────────┘
```

## Security Boundaries

```
┌────────────────────────────────────────────────────────────┐
│                     Network Segmentation                    │
├────────────────────────────────────────────────────────────┤
│                                                            │
│  Internet ──► WAF/SSL ──► Nginx (SSL Termination)         │
│                                      │                     │
│                                      ▼                     │
│  ┌─────────────────────────────────────────────────────┐   │
│  │              DMZ: Nginx + OpenLMS Pods               │   │
│  │  - Rate Limiting (100/min)                           │   │
│  │  - CSRF Protection                                   │   │
│  │  - CSP Headers                                       │   │
│  └─────────────────────┬────────────────────────────────┘   │
│                        │                                    │
│                        ▼                                    │
│  ┌─────────────────────────────────────────────────────┐   │
│  │           Internal Network (VPC)                      │   │
│  │  - PostgreSQL (5432) - Private subnet                │   │
│  │  - Redis (6379) - Session cache                      │   │
│  │  - Syslog UDP (5140) - Internal only                 │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                            │
│  Management Plane (Separate VPC/VPN):                     │
│  - SSH Access (Bastion)                                    │
│  - Admin API (Internal only)                               │
│  - Monitoring/Metrics (Prometheus)                         │
└────────────────────────────────────────────────────────────┘
```