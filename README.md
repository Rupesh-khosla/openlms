# OpenLMS

An open, self-contained re-implementation of **Cisco Prime LAN Management Solution (LMS 4.2)** — device discovery & inventory, configuration backup with diffs, health & fault monitoring, **spanning-tree / Layer-2 topology tracking**, compliance checks, reports, and a job scheduler — as a web app with a REST API.

Works fully offline against **8 built-in simulated Cisco devices**; point it at real Cisco gear (IOS/IOS-XE/NX-OS/IOS-XR/ASA) whenever you're ready.

## Feature map (LMS → OpenLMS)

| Cisco Prime LMS feature | OpenLMS |
|---|---|
| Common Services (DCR, discovery, groups) | Device & credential repository, CDP discovery, manual add |
| RME Inventory | `show version`-based inventory, interfaces, uptime, serials |
| RME Config Archive | Scheduled versioned backups, unified diff viewer, disk+DB storage |
| RME NetConfig | Bulk command deployment with per-device results |
| RME Change Audit | Config version history + change alerts |
| RME Syslog Analyzer | UDP syslog collector with parsing and alert rules |
| DFM / HUM | SNMP-style polling (CPU/mem/interfaces), threshold & down alerts, ack lifecycle |
| Campus Manager L2 topology | CDP neighbor graph, neighbor add/lost events |
| Campus Manager STP | **Per-VLAN root tracking, priority-change and root-change detection, TCN burst alerts** |
| Campus Manager User Tracking | **MAC + ARP table polling, searchable who-is-on-which-port, IP→MAC→port correlation, MAC-move (roaming/spoofing) detection** |
| IPAM | **Live subnet discovery from ARP data (/24 aggregation) + routed-only subnets from routing tables, utilization vs. capacity, gateway guess, duplicate-IP conflict flagging with critical alerting (ack/clear lifecycle, scheduled check), subnet detail with switch-port locations and inter-subnet reachability** |
| Compliance engine | must-contain / must-not-contain config rules with results table |
| Reports | Inventory, OS versions, config changes, alerts, topology events, STP roots, compliance, **subnet utilization, duplicate IPs** — CSV/JSON |
| Job Scheduler + Approval | Interval/daily jobs, run history, admin approval gate |
| RBAC | admin / operator / viewer roles |

## Quickstart

```bash
pip install -r requirements.txt
python -m openlms.run
# open http://localhost:8000  (login: admin / admin123)
```

First start seeds the simulator fleet, collects inventory, backs up configs, gathers STP state, and pre-populates the reverse-DNS cache with demo hostnames — the dashboard is alive immediately. The DNS toggle lives under **Admin → Reverse-DNS enrichment**; it's on by default for fresh installs so User Tracking and IPAM show hostnames alongside MACs/IPs.

> The syslog listener binds to UDP **5140** by default (514 usually requires root on Linux/macOS). Configure devices with `logging host <server> 5140` or set `OPENLMS_SYSLOG_PORT=514`.

## The 60-second demo

1. Log in → **Dashboard**: devices up, recent config versions, STP events.
2. **Topology & STP** page: circular L2 map of CDP neighbors + STP root table per VLAN.
3. **Simulator** page → *STP root-change demo*: pick `acc-sw-01`, VLAN 1, priority `20480`, click **Change priority**.
4. Wait for the STP collection job (or Jobs → *STP & topology collection* → **Run now**) → a **critical root-change alert** and topology event appear, with the new root in the STP table.
5. **User Tracking** page: every endpoint with its MAC, IP, exact switch and port. Search `10.10.0.102` → pc-01 on `acc-sw-01 Fa0/1`.
6. **Simulator** → *Host roaming demo* (move pc-01 to `Fa0/2`) → Jobs → *User tracking collection* → **Run now** → search again: the host now shows on `Fa0/2`, and the MAC move is logged with the IP correlated from ARP.
7. **IPAM** page: subnets derived live from ARP with utilization badges — click a subnet for the full known-address table with switch-port locations; the duplicates panel flags any IP claimed with conflicting MACs. Subnets with an `ARP` source have live hosts; `ROUTE`-sourced ones (e.g. `172.16.99.0/24`, `10.20.0.0/24`) exist only in routing tables — discovered by the *Routing table collection* job. Each subnet detail page shows the routes pointing at it and which other subnets can reach it (`10.10.0.0/24 → 172.16.99.0/24` via core-sw-01/edge-rtr-01 over OSPF in the demo).
8. **Simulator** → *Link flap demo* → interface-down alert + syslog + topology change.
9. **Configs** → pick a device → **Diff** between two versions after a *Config change demo*.
10. **Reports** → export inventory / STP roots / compliance to CSV. The **subnet utilization** report lists every subnet (ARP-derived and routed-only) with known IPs vs. capacity; **duplicate IPs** lists any conflicting claims with the MACs/devices involved. Each conflict also raises a **critical `ipam_duplicate_ip` alert** (deduplicated per IP, auto-cleared when the conflict resolves) via the *Duplicate IP check* job (every 10 min).

## Using real Cisco devices

1. **Admin** → add a credential (SSH username/password/enable + SNMP RO community).
2. **Devices** → add device: management IP, platform (`ios`, `ios-xe`, `nx-os`, `ios-xr`, `asa`), driver `ssh`, credential.
3. Click **Sync** to pull inventory, interfaces, and CDP neighbors.
4. On the device, enable the basics:
   ```
   ip domain-name lab.local
   crypto key generate rsa modulus 2048
   username netadmin secret <password>
   line vty 0 4
    transport input ssh
    login local
   snmp-server community <ro-community> RO
   logging host <openlms-server>
   ```

## REST API (interactive docs at `/api/docs`)

| Area | Endpoints |
|---|---|
| Auth | `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` |
| Devices | `GET/POST /api/devices`, `GET/DELETE /api/devices/{id}`, `POST /api/devices/{id}/sync`, `POST /api/devices/{id}/backup` |
| Discovery | `POST /api/discovery/seed/{id}`, `POST /api/discovery/simulator` |
| Configs | `GET /api/devices/{id}/configs`, `GET /api/configs/{id}`, `GET /api/configs/{a}/diff/{b}`, `POST /api/deploy` |
| Monitoring | `POST /api/poll`, `GET /api/alerts`, `POST /api/alerts/{id}/ack`, `GET /api/syslog` |
| Topology/STP | `GET /api/topology/graph`, `GET /api/topology/events`, `GET /api/stp`, `POST /api/stp/collect` |
| User Tracking | `GET /api/tracking/endpoints`, `GET /api/tracking/search?q=`, `GET /api/tracking/moves`, `GET /api/tracking/port/{device}/{port}`, `POST /api/tracking/collect` |
| IPAM | `GET /api/ipam/subnets`, `GET /api/ipam/subnet/{cidr}`, `GET /api/ipam/subnet/{cidr}/routes`, `GET /api/ipam/duplicates`, `GET /api/ipam/search?q=` |
| Routing | `GET /api/routing/routes?device=`, `GET /api/routing/path?src={cidr}&dst={cidr}`, `GET /api/routing/collect` |
| Compliance | `GET/POST /api/compliance/rules`, `POST /api/compliance/run`, `GET /api/compliance/results` |
| Reports | `GET /api/reports/{type}?format=json|csv` |
| Jobs | `GET /api/jobs`, `POST /api/jobs`, `POST /api/jobs/{id}/run`, `GET /api/jobs/{id}/runs` |
| Demo | `POST /api/simulator/event` (stp_priority_change / flap_link / device_down / config_change) |

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `OPENLMS_PORT` | `8000` | Web server port |
| `OPENLMS_SYSLOG_PORT` | `5140` | Syslog UDP listener port |
| `OPENLMS_POLL_INTERVAL` | `60` | Health poll interval (s) |
| `OPENLMS_STP_POLL_INTERVAL` | `120` | STP/CDP collection interval (s) |
| `OPENLMS_TRACKING_INTERVAL` | `300` | MAC/ARP (user tracking) collection interval (s) |
| `OPENLMS_DNS_TTL_MIN` | `60` | PTR cache lifetime for reverse-DNS enrichment |
| `OPENLMS_DNS_TIMEOUT` | `1.5` | Per-lookup timeout (s) |
| `OPENLMS_SIMULATOR` | `1` | Enable device simulator |
| `OPENLMS_ADMIN_PASSWORD` | `admin123` | Initial admin password |
| `OPENLMS_SMTP_HOST` / `OPENLMS_WEBHOOK_URL` | — | Alert notifications |
| `OPENLMS_DATA_DIR` | `./data` | DB, config archive, keys |

## Architecture

```
openlms/
├── config.py            # env-driven settings
├── db.py                # SQLAlchemy models (devices, configs, alerts, STP, jobs…)
├── security.py          # PBKDF2 passwords, Fernet-encrypted credentials
├── drivers/
│   ├── base.py          # driver contract + output parsers
│   ├── simulated.py     # 8-device fleet with STP/CDP state + scripted events
│   └── ssh_driver.py    # real devices via Netmiko
├── services/
│   ├── discovery.py     # CDP walk, inventory sync
│   ├── backup.py        # config archive, diff, bulk deploy
│   ├── poller.py        # health/metrics polling + alerts
│   ├── topology.py      # STP snapshots, root/TCN change detection, L2 graph
│   ├── syslog.py        # UDP listener + parsing + rules
│   ├── alerts.py        # dedup, ack/clear, email/webhook
│   ├── compliance.py    # rule evaluation
│   ├── reports.py       # report generation (CSV/JSON)
│   └── jobs.py          # scheduler thread, approval gating
└── webapp/              # FastAPI: REST API + Jinja2 UI (no build step)
```

**Storage:** SQLite in `data/` (swap to PostgreSQL via `OPENLMS_DATABASE_URL`). Config versions also land as files under `data/configs/device_<id>/vN.cfg`.

## Tests

```bash
python -m pytest tests/ -v
```

The suite runs entirely against the simulator: drivers, parsing, discovery, backup+diff, poller→alert flow, STP root-change detection, compliance, and the web API.

## Security notes

- Device credentials are encrypted at rest (Fernet, key in `data/.credential_key` — back it up).
- Default admin password should be changed immediately (Admin → add a new admin, then restrict).
- The bulk-deploy endpoint pushes real CLI to devices — treat it with the same care as `ssh` + `conf t`.

## Roadmap (v2 candidates)

IOS image distribution (SWIM-style), SNMPv3 discovery, per-port user tracking (MAC table polling), approval chains, RANCID-style email diffs, HA pair.
