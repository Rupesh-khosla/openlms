# API Reference

## Base URL
```
http://localhost:8000/api
```

## Authentication

### Session Authentication
```bash
# Login
curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"your-password"}'

# Use cookie for subsequent requests
```

### API Key Authentication
```bash
# Create API key
curl -X POST http://localhost:8000/api/auth/api-keys \
  -H "Content-Type: application/json" \
  -H "Cookie: session=..." \
  -d '{"name":"monitoring","scopes":"read","expires_days":30}'

# Use API key
curl -H "Authorization: Bearer omsk_xxxxxxxxxxxx" \
  http://localhost:8000/api/devices
```

## Devices

### List Devices
```http
GET /api/devices
```

**Query Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| `status` | string | Filter by status (up/down/unknown) |
| `platform` | string | Filter by platform |
| `site` | string | Filter by site |
| `limit` | int | Max results (default: 100) |
| `offset` | int | Pagination offset |

**Response:**
```json
[
  {
    "id": 1,
    "name": "core-sw-01",
    "mgmt_ip": "10.10.0.2",
    "platform": "ios",
    "model": "WS-C2960X-48FPD-L",
    "os_version": "12.2(55)SE10",
    "status": "up",
    "source": "manual",
    "last_polled": "2026-09-09T10:30:00Z",
    "last_backup": "2026-09-09T02:00:00Z"
  }
]
```

### Get Device Details
```http
GET /api/devices/{device_id}
```

**Response:**
```json
{
  "id": 1,
  "name": "core-sw-01",
  "mgmt_ip": "10.10.0.2",
  "platform": "ios",
  "model": "WS-C2960X-48FPD-L",
  "serial": "FOC12345678",
  "os_version": "12.2(55)SE10",
  "uptime": "123 days, 4 hours",
  "role": "switch",
  "site": "datacenter",
  "status": "up",
  "interfaces": [...],
  "neighbors": [...],
  "stp": [...]
}
```

### Add Device
```http
POST /api/devices
Content-Type: application/json

{
  "name": "access-sw-01",
  "mgmt_ip": "10.10.0.50",
  "platform": "ios",
  "credential_id": 1,
  "driver": "telnet",
  "role": "switch",
  "site": "branch-office"
}
```

### Update Device
```http
PUT /api/devices/{device_id}
```

### Delete Device
```http
DELETE /api/devices/{device_id}
```

### Sync Device
```http
POST /api/devices/{device_id}/sync
```

**Response:**
```json
{
  "status": "ok",
  "device_id": 1,
  "interfaces_synced": 48,
  "neighbors_found": 3,
  "stp_vlans": 4
}
```

## Credentials

### List Credentials
```http
GET /api/credentials
```

### Add Credential
```http
POST /api/credentials
Content-Type: application/json

{
  "name": "prod-credentials",
  "username": "netadmin",
  "password": "secure-password",
  "enable_password": "enable-password",
  "snmp_community_ro": "public"
}
```

### Update Credential
```http
PUT /api/credentials/{credential_id}
```

### Delete Credential
```http
DELETE /api/credentials/{credential_id}
```

## Credentials (Device-level)

```http
POST /api/devices/{device_id}/credentials
{
  "username": "netadmin",
  "password": "password",
  "enable_password": "enable-secret",
  "driver": "telnet"
}
```

## Configuration Backup

### List Config Versions
```http
GET /api/devices/{device_id}/configs
```

### Get Config Version
```http
GET /api/configs/{version_id}
```

### View Config Diff
```http
GET /api/configs/{version_a}/diff/{version_b}
```

### Trigger Backup
```http
POST /api/devices/{device_id}/backup
```

### Backup All Devices
```http
POST /api/backup/all
```

### Deploy Config
```http
POST /api/deploy
Content-Type: application/json

{
  "device_ids": [1, 2, 3],
  "commands": [
    "interface Gi1/0/1",
    " description Updated by OpenLMS"
  ]
}
```

## Compliance

### Run Compliance Check
```http
POST /api/compliance/run
```

### Get Results
```http
GET /api/compliance/results
```

**Query Parameters:**
| Parameter | Type | Description |
|-----------|------|-------------|
| `device_id` | int | Filter by device |
| `rule_id` | int | Filter by rule |
| `compliant` | bool | Filter by compliance status |

### List Rules
```http
GET /api/rules
```

### Add Rule
```http
POST /api/rules
Content-Type: application/json

{
  "name": "SSH Only",
  "mode": "must_contain",
  "pattern": "transport input ssh",
  "platform": "ios",
  "description": "VTY must use SSH only"
}
```

### Run Compliance Check
```http
POST /api/compliance/run
```

## Device Discovery

### Discover from Seed
```http
POST /api/discovery/seed/{device_id}
```
**Query Parameters:**
- `depth`: Discovery depth (default: 3)

### Discover by Range
```http
POST /api/discovery/range
Content-Type: application/json

{
  "ip_range": "10.10.0.0/24",
  "username": "netadmin",
  "password": "password",
  "enable_password": "enable-secret",
  "driver": "telnet",
  "credential_id": 1
}
```

## Topology & STP

### Topology Graph
```http
GET /api/topology/graph
```

### STP Instances
```http
GET /api/stp
```

### Collect STP
```http
POST /api/stp/collect
```

### Topology Events
```http
GET /api/topology/events
```

## User Tracking (MAC/ARP)

### Search Endpoints
```http
GET /api/tracking/search?q=00:50:56:aa:01:02
```

### Active Endpoints
```http
GET /api/tracking/active
```

### Port View
```http
GET /api/tracking/port/{device_id}/{port}
```

### MAC Moves
```http
GET /api/tracking/moves?limit=100
```

### Collect Tracking Data
```http
POST /api/tracking/collect
```

## IPAM

### Subnets
Prefix-aware subnet inventory derived from device routing tables (real CIDR), device management IPs, and ARP fallback. Each row includes capacity, known/free/reserved counts, utilization, status, gateway (+ detection source), VRF, and route protocol.

**Counting model**: `known = ARP ∪ device.mgmt_ip`; `free = capacity − |known ∪ reserved|`; `utilization = |known| / capacity`. Reservations match in-network (IP ∈ CIDR), not exact CIDR string only.

```http
GET /api/ipam/subnets
```

### Subnet Detail
Full metadata for one subnet: capacity/utilization summary, gateway, routes to/from it, known addresses (ARP + mgmt, enriched with DNS hostnames and FHRP/virtual flags), free IPs, and reservations. Freshness uses settings key `ipam.arp_expire_minutes` (default 15).

```http
GET /api/ipam/subnet/{cidr}
```

### Subnet IP Grid
IP grid for the subnet UI (capped at 4096 hosts; larger nets return known+reserved only). Status precedence: `duplicate` → `reserved_used` → `reserved` → `virtual` → `used` (ARP or mgmt) → `free`. Cells include `source` (`arp` | `mgmt`) for management-only addresses.

```http
GET /api/ipam/subnet/{cidr}/ips
```

### Next Free IPs
Returns the next available addresses (not in known ∪ reserved) in a subnet. Skips network/broadcast for prefix ≤ 30.

```http
GET /api/ipam/subnet/{cidr}/next-free?count=5
```

### Search IPs
Search by IP fragment, MAC, or device name. Results are enriched with DNS hostnames and FHRP/virtual flags.

```http
GET /api/ipam/search?q=10.10.0.1
```

### Duplicate IPs
Severity-tiered conflict detection. FHSRP/HSRP/VRRP/GLBP virtual MACs are classified as `virtual_gateway` (info) and excluded from critical alerts. Fresh multi-device real-MAC conflicts are `critical`; fresh+stale mixes are `warning`.

```http
GET /api/ipam/duplicates
```

### VLAN Inventory
VLAN table built from interface and ARP data, grouped by VLAN ID with host counts and associated subnets.

```http
GET /api/ipam/vlans
```

### Reservations (list)
Manual + auto-learned IP reservations. Auto-learned entries come from local /32 routes (`reason=local_interface`) and FHRP virtual gateways (`reason=gateway`). When `cidr` is supplied, rows match if the reservation IP is inside that network (or the exact CIDR key matches).

```http
GET /api/ipam/reservations?cidr=10.10.0.0/24
```

### Create Reservation
Reserve an IP inside a subnet (must be a valid address in the given CIDR).

```http
POST /api/ipam/reservations
Content-Type: application/json

{
  "cidr": "10.10.0.0/24",
  "ip": "10.10.0.50",
  "reason": "manual",
  "reserved_by": "admin",
  "comment": "printer",
  "mac": "0050.56aa.0105"
}
```

### Release Reservation
```http
DELETE /api/ipam/reservations/{id}
```

### Subnet Detail with Routes
```http
GET /api/ipam/subnet/{cidr}/routes
```

### UI Pages
```http
GET /ipam                 # overview: tiles, subnets, conflicts, search, reservations
GET /ipam?q=10.10.0.102   # search view
GET /ipam/subnet/{cidr}   # IP grid + next-free + routes + reservations
GET /ipam/vlans           # VLAN inventory
```

### Settings
| Key | Default | Description |
|-----|---------|-------------|
| `ipam.arp_expire_minutes` | 15 | Delete ARP rows not seen for this many minutes |
| `ipam.cache_ttl_seconds`  | 30  | TTL for derived-subnet cache |

## Routing

### Collect Routes
```http
POST /api/routing/collect
```

### Get Routes
```http
GET /api/routing/routes
```

### Routes to Subnet
```http
GET /api/routing/subnet/{cidr}/routes
```

### Intersubnet Paths
```http
GET /api/routing/path?src=10.10.0.0/24&dst=10.20.0.0/24
```

## Syslog

### Messages
```http
GET /api/syslog?limit=100&severity=critical&device_id=3&q=LINK
```
| Param | Type | Description |
|-------|------|-------------|
| `limit` | int | Max rows (default 200, max 1000) |
| `severity` | string | Band: `critical` (0–2), `warning` (3–4), `info` (5–6), `debug` (7), or exact int 0–7 |
| `device_id` | int | Filter by device |
| `q` | string | Substring match on message, mnemonic, or facility |

### Ingest Syslog
```http
POST /api/syslog/ingest
Content-Type: text/plain

<189>1 2026-09-09T10:30:00.123Z switch1 LINK-3-UPDOWN Interface Gi1/0/5, changed state to down
```
| Param | Type | Description |
|-------|------|-------------|
| `device_id` | int (query) | Attribute messages to this device explicitly; otherwise the device is resolved from the request's source IP matching a `mgmt_ip` |

Multiple lines in one body are ingested as separate messages.

## Alerts

### List Alerts
```http
GET /api/alerts?status=active&severity=critical&device_id=3&q=interface
```
| Param | Type | Description |
|-------|------|-------------|
| `status` | string | `active`, `acknowledged`, or `cleared` |
| `severity` | string | `critical`, `warning`, or `info` |
| `device_id` | int | Filter by device |
| `q` | string | Substring match on message, kind, detail, or fingerprint |

Each alert includes `acknowledged_by`, `finding_status`, and `device_name`.

### Acknowledge Alert
```http
POST /api/alerts/{alert_id}/ack
Content-Type: application/json

{"acknowledged_by": "admin"}
```

### Alert RCA
```http
GET /api/alerts/{alert_id}/rca
POST /api/alerts/{alert_id}/rca/refresh
```

### Alert Types
| Kind | Severity | Description |
|------|----------|-------------|
| `device_down` | critical | Device unreachable |
| `interface_down` | warning | Interface down |
| `high_cpu` | warning | CPU > threshold |
| `high_memory` | warning | Memory > threshold |
| `config_change` | info | Config changed |
| `stp_root_change` | critical | STP root changed |
| `stp_tcn` | warning | Topology change |
| `config_change` | info | Config version changed |
| `duplicate_ip` | critical | IP conflict |
| `syslog_error` | warning | Syslog error |

## Reports

### Inventory Report
```http
GET /api/reports/inventory?format=json
```

### OS Versions
```http
GET /api/reports/os_versions
```

### STP Roots
```http
GET /api/reports/stp_roots
```

### Config Changes
```http
GET /api/reports/config_changes
```

### Subnet Utilization
```http
GET /api/reports/subnet_utilization
```

### Duplicate IPs
```http
GET /api/reports/duplicate_ips
```

### Export Formats
```bash
# CSV
curl "http://localhost:8000/api/reports/inventory?format=csv" -o inventory.csv

# JSON
curl "http://localhost:8000/api/reports/inventory?format=json" -o inventory.json
```

## Jobs

### List Jobs
```http
GET /api/jobs
```

### Run Job
```http
POST /api/jobs/{job_id}/run
```

### Job Runs
```http
GET /api/jobs/{job_id}/runs
```

### Approve Job
```http
POST /api/jobs/{job_id}/approve
```

## Webhooks

### Configure Webhook
```bash
# Set environment variable
OPENLMS_WEBHOOK_URL=https://hooks.slack.com/services/xxx/yyy/zzz
```

### Payload Format
```json
{
  "event": "device_down",
  "timestamp": "2026-09-09T10:30:00Z",
  "device": {
    "id": 1,
    "name": "core-sw-01",
    "mgmt_ip": "10.10.0.2"
  },
  "details": "Device unreachable for 3 consecutive polls"
}
```

## Rate Limits

| Endpoint | Limit |
|----------|-------|
| `/api/auth/login` | 20/min |
| `/api/auth/api-keys` | 10/min |
| `/api/devices/*/sync` | 30/min |
| `/api/poll` | 30/min |
| `/api/discovery/*` | 10/min |
| `/api/backup/*` | 5/min |
| `/api/deploy` | 5/min |
| Default | 100/min |

## Error Responses

```json
{
  "detail": "Error description",
  "error_code": "ERROR_CODE"
}
```

### Common Error Codes
| Code | HTTP Status | Description |
|------|-------------|-------------|
| `NOT_AUTHENTICATED` | 401 | Missing/invalid auth |
| `NOT_AUTHORIZED` | 403 | Insufficient permissions |
| `NOT_FOUND` | 404 | Resource not found |
| `VALIDATION_ERROR` | 422 | Request validation failed |
| `DEVICE_UNREACHABLE` | 502 | Device connection failed |
| `CONFIG_CONFLICT` | 409 | Resource conflict |
| `RATE_LIMITED` | 429 | Too many requests |

## WebSocket (Real-time)

```javascript
const ws = new WebSocket('ws://localhost:8000/ws');
ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  console.log(data);
};

// Message types:
// { "type": "device_status", "device_id": 1, "status": "down" }
// { "type": "alert", "alert": {...} }
// { "type": "config_change", "device_id": 1, "version": 5 }
```

## SDK Examples

### Python
```python
import httpx

client = httpx.Client(base_url="http://localhost:8000/api")

# Login
resp = client.post("/auth/login", json={"username": "admin", "password": "pass"})
token = resp.cookies.get("session")

# Use session cookie
client.cookies.set("session", token)

# Get devices
devices = client.get("/devices").json()

# Sync device
resp = client.post(f"/devices/{device_id}/sync")
```

### Python with API Key
```python
headers = {"Authorization": "Bearer omsk_xxxxxxxxxxxx"}
client = httpx.Client(base_url="http://localhost:8000/api", headers=headers)

devices = client.get("/devices").json()
```

### JavaScript
```javascript
const api = axios.create({
  baseURL: 'http://localhost:8000/api',
  withCredentials: true
});

// Login
await api.post('/auth/login', { username: 'admin', password: 'pass' });

// Get devices
const { data } = await api.get('/devices');

// With API key
const apiKeyClient = axios.create({
  baseURL: 'http://localhost:8000/api',
  headers: { 'Authorization': 'Bearer omsk_xxxxxxxxxxxx' }
});
```