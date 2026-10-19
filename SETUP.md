# OpenLMS Setup Guide

An open, self-contained re-implementation of **Cisco Prime LAN Management Solution (LMS 4.2)** — device discovery & inventory, configuration backup with diffs, health & fault monitoring, spanning-tree / Layer-2 topology tracking, compliance checks, reports, and a job scheduler — as a web app with a REST API.

Works fully offline against **8 built-in simulated Cisco devices**; point it at real Cisco gear (IOS/IOS-XE/NX-OS/IOS-XR/ASA) whenever you're ready.

---

## Quickstart

```bash
pip install -r requirements.txt
python -m openlms.run
# open http://localhost:8000  (login: admin / admin123)
```

First start seeds the simulator fleet, collects inventory, backs up configs, gathers STP state, and pre-populates the reverse-DNS cache with demo hostnames — the dashboard is alive immediately. The DNS toggle lives under **Admin → Reverse-DNS enrichment**; it's on by default for fresh installs so User Tracking and IPAM show hostnames alongside MACs/IPs.

> The syslog listener binds to UDP **5140** by default (514 usually requires root on Linux/macOS). Configure devices with `logging host <server> 5140` or set `OPENLMS_SYSLOG_PORT=514`.

---

## Disabling the simulator and demo data

The simulator creates 8 fake devices with dummy MAC tables, ARP tables, STP state, and configs. If you want **only your real devices** with **zero test/dummy data**, do this:

### Option 1: One-time skip (recommended for first real-device run)

```bash
python -m openlms.run --no-demo
```

This starts the server without seeding any simulator data. The database will contain only the admin user. No fake switches, no dummy MACs, no test ARP entries.

### Option 2: Permanently disable the simulator

```bash
export OPENLMS_SIMULATOR=0
python -m openlms.run --no-demo
```

The `OPENLMS_SIMULATOR=0` flag prevents the simulator engine from starting at all (no background tick thread, no event endpoints). Combined with `--no-demo`, you get a completely clean instance.

### Verifying nothing fake was created

After starting with `--no-demo`, check the devices page at `http://localhost:8000/devices` or use the API:

```bash
# Login first (session cookie), then list devices:
curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -c cookies.txt -d '{"username":"admin","password":"admin123"}'

curl http://localhost:8000/api/devices -b cookies.txt
# Should return: []  (empty — no devices)
```

Or log in via the UI — the dashboard should show **0 devices**, **0 alerts**, **0 config versions**.

### Cleaning up old test data

If you previously ran with the simulator and want to start fresh:

```bash
# Stop the server, then remove the database and data directory:
rm -rf data/
python -m openlms.run --no-demo
```

The `.test-data*`, `.debug-data` directories in the project root are leftover artifacts from running `pytest` and are **not** used by the running server. They can be safely deleted:

```bash
rm -rf .test-data .test-data-fix1 .test-data-fix2 .test-data10 .test-data11 .test-data12 .test-data13 .test-data14 .test-data15 .test-data16 .test-data2 .test-data3 .test-data4 .test-data5 .test-data6 .test-data7 .test-data8 .test-data9 .debug-data
```

---

## Installation

### Prerequisites

- Python 3.9+
- pip
- Network access to your Cisco devices (SSH for IOS/IOS-XE/NX-OS/IOS-XR/ASA, SNMP RO for inventory)

### Install

```bash
pip install -r requirements.txt
```

This installs:
- **FastAPI + Uvicorn** — web server and API framework
- **Jinja2** — server-rendered UI templates
- **SQLAlchemy** — ORM and SQLite database
- **cryptography** — Fernet credential encryption
- **python-multipart** — form handling
- **itsdangerous** — session signing
- **netmiko** — SSH driver for real Cisco devices
- **pysnmp** — SNMP polling (optional, for advanced monitoring)
- **pytest + httpx** — testing (only needed if you run the test suite)

### Data directory

By default, OpenLMS stores everything under `./data/` relative to where you launch it:

- `data/openlms.db` — SQLite database (devices, configs, alerts, STP, jobs, etc.)
- `data/configs/device_<id>/vN.cfg` — archived config versions on disk
- `data/backups/` — backup artifacts
- `data/logs/` — application logs
- `data/.credential_key` — Fernet key for encrypting device credentials at rest (back this up)
- `data/.secret_key` — session signing key

Change the data directory with:

```bash
export OPENLMS_DATA_DIR=/path/to/data
```

Or point the database to PostgreSQL:

```bash
export OPENLMS_DATABASE_URL=postgresql://user:pass@host:5432/openlms
```

---

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `OPENLMS_PORT` | `8000` | Web server port |
| `OPENLMS_HOST` | `0.0.0.0` | Bind address |
| `OPENLMS_SYSLOG_PORT` | `5140` | Syslog UDP listener port |
| `OPENLMS_SYSLOG_BIND` | `0.0.0.0` | Syslog bind address |
| `OPENLMS_POLL_INTERVAL` | `60` | Health poll interval (seconds) |
| `OPENLMS_STP_POLL_INTERVAL` | `120` | STP/CDP collection interval (seconds) |
| `OPENLMS_TRACKING_INTERVAL` | `300` | MAC/ARP (user tracking) collection interval (seconds) |
| `OPENLMS_ROUTE_INTERVAL` | `600` | Routing table collection interval (seconds) |
| `OPENLMS_DNS_TTL_MIN` | `60` | PTR cache lifetime for reverse-DNS enrichment |
| `OPENLMS_DNS_TIMEOUT` | `1.5` | Per-lookup timeout (seconds) |
| `OPENLMS_SIMULATOR` | `1` | Enable device simulator (set to `0` to disable) |
| `OPENLMS_SIM_TICK` | `5.0` | Simulator tick interval (seconds) |
| `OPENLMS_ADMIN_PASSWORD` | `admin123` | Initial admin password |
| `OPENLMS_SECRET_KEY` | (auto-generated) | Session signing key (persisted to `data/.secret_key`) |
| `OPENLMS_DATA_DIR` | `./data` | Database, config archive, keys |
| `OPENLMS_DATABASE_URL` | `sqlite:///data/openlms.db` | Database connection string |
| `OPENLMS_SMTP_HOST` | — | Alert email notifications |
| `OPENLMS_WEBHOOK_URL` | — | Alert webhook notifications |

---

## Adding real devices

### 1. Add a credential (Admin → Credentials)

You need at minimum an SSH username/password. Optionally add an enable password and an SNMP RO community.

**Via UI:** Admin → Add credential
**Via API:**
```bash
# Login first
curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -c cookies.txt -d '{"username":"admin","password":"admin123"}'

curl -X POST http://localhost:8000/api/credentials \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{
    "name": "lab-creds",
    "username": "netadmin",
    "password": "your-password",
    "enable_password": "your-enable-password",
    "snmp_community_ro": "public"
  }'
```

### 2. Add a device (Admin → Devices → Add device)

**Via UI:** Enter name, management IP, platform, select credential, click Add.

**Via API:**
```bash
curl -X POST http://localhost:8000/api/devices \
  -H "Content-Type: application/json" \
  -b cookies.txt \
  -d '{
    "name": "core-sw-01",
    "mgmt_ip": "10.10.0.2",
    "platform": "ios-xe",
    "credential_id": 1,
    "driver": "ssh",
    "role": "switch",
    "site": "HQ"
  }'
```

### 3. Sync device (pull inventory, interfaces, neighbors)

**Via UI:** Click the **Sync** button on the device page.

**Via API:**
```bash
curl -X POST http://localhost:8000/api/devices/1/sync -b cookies.txt
```

This pulls:
- `show version` → model, serial, OS version, image, uptime
- `show interfaces status` → interfaces with descriptions, VLANs, speeds
- `show cdp neighbors detail` → CDP neighbors (for topology)

### 4. Discovery (optional — CDP walk)

If your devices have CDP enabled, you can discover neighboring devices automatically:

**Via UI:** Devices → pick a seed device → Discover (CDP walk)

**Via API:**
```bash
curl -X POST "http://localhost:8000/api/discovery/seed/1?depth=3" -b cookies.txt
```

This walks CDP from the seed device up to 3 hops deep, adding any unmanaged neighbors it finds.

### 5. Required device configuration

For real Cisco devices to work with OpenLMS, ensure:

```
ip domain-name lab.local
crypto key generate rsa modulus 2048
username netadmin secret <password>
line vty 0 4
 transport input ssh
 login local
snmp-server commu
