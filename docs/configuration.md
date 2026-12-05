# Configuration Reference

## Environment Variables

All configuration is done via environment variables with `OPENLMS_` prefix.

## Core Settings

| Variable | Description | Default | Required |
|----------|-------------|---------|----------|
| `OPENLMS_SECRET_KEY` | Secret key for sessions/JWT | Auto-generated | No* |
| `OPENLMS_ADMIN_PASSWORD` | Admin password | `admin123` | No* |
| `OPENLMS_ADMIN_EMAIL` | Admin email | `admin@localhost` | No |
| `OPENLMS_HOST` | Bind address | `0.0.0.0` | No |
| `OPENLMS_PORT` | HTTP port | `8000` | No |

*Required in production

## Database

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_DATABASE_URL` | Database connection string | `sqlite:///data/openlms.db` |
| `OPENLMS_DB_POOL_SIZE` | Connection pool size (PostgreSQL) | `5` |
| `OPENLMS_DB_MAX_OVERFLOW` | Max overflow connections | `10` |
| `OPENLMS_DB_POOL_TIMEOUT` | Pool timeout (seconds) | `30` |
| `OPENLMS_DB_POOL_RECYCLE` | Connection recycle (seconds) | `1800` |

### Database URL Formats

```bash
# SQLite (development)
sqlite:///data/openlms.db

# PostgreSQL
postgresql://user:pass@host:5432/dbname

# PostgreSQL with SSL
postgresql://user:pass@host:5432/dbname?sslmode=require
```

## Networking

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_HOST` | Bind address | `0.0.0.0` |
| `OPENLMS_PORT` | HTTP port | `8000` |
| `OPENLMS_SYSLOG_PORT` | Syslog UDP port | `5140` |
| `OPENLMS_SYSLOG_BIND` | Syslog bind address | `0.0.0.0` |

## Polling Intervals (seconds)

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_POLL_INTERVAL` | Health poll interval | `60` |
| `OPENLMS_STP_POLL_INTERVAL` | STP/Topology collection | `120` |
| `OPENLMS_TRACKING_INTERVAL` | MAC/ARP collection | `300` |
| `OPENLMS_ROUTE_INTERVAL` | Routing table collection | `600` |
| `OPENLMS_DISCOVERY_DEPTH` | CDP/LLDP discovery depth | `3` |

## Syslog & DNS

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_SYSLOG_BIND` | Syslog bind address | `0.0.0.0` |
| `OPENLMS_SYSLOG_PORT` | Syslog UDP port | `5140` |
| `OPENLMS_SYSLOG_ARCHIVE_DIR` | On-disk syslog archive | `data/syslog` |
| `OPENLMS_DNS_TTL_MIN` | PTR cache TTL (minutes) | `60` |
| `OPENLMS_DNS_TIMEOUT` | DNS timeout (seconds) | `1.5` |

### Syslog archive

Every received datagram is appended to a per-device daily file before the
database row is written. The database is the searchable UI layer (30-day
default); the files are the long-term record:

```
data/syslog/<mgmt-ip>/YYYY-MM-DD.log
data/syslog/<mgmt-ip>/YYYY-MM-DD.log.gz
data/syslog/_unmatched/<source-ip>/YYYY-MM-DD.log
```

Each line is tab-separated: received time, device name, source IP, severity,
facility, mnemonic, then the raw datagram. Filenames use the `syslog.timezone`
setting (default `UTC+5:30`).

Two retention settings control the files (Settings → Retention):

| Setting | Default | Meaning |
|---------|---------|---------|
| `retention.syslog_archive_days` | `120` | Delete daily files older than this. Keep at least 90 for a 3-month record. |
| `retention.syslog_compress_after_days` | `7` | Gzip files older than this; `0` keeps plain text. |

Compression and deletion run as part of the scheduled retention job, so keep
**Enable Automatic Pruning** (`retention.enabled`) on. With it off, archive
files are kept indefinitely.

The archive lives on the same disk as the database. Include
`data/syslog` (or the configured `OPENLMS_SYSLOG_ARCHIVE_DIR`) in the
server/NAS backup; it is not a backup by itself.

## Notifications

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_SMTP_HOST` | SMTP server | `` |
| `OPENLMS_SMTP_PORT` | SMTP port | `587` |
| `OPENLMS_SMTP_USER` | SMTP username | `` |
| `OPENLMS_SMTP_PASSWORD` | SMTP password | `` |
| `OPENLMS_SMTP_FROM` | From address | `openlms@localhost` |
| `OPENLMS_WEBHOOK_URL` | Webhook URL | `` |

## Security

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_SECRET_KEY` | Session/JWT secret | Auto-generated |
| `OPENLMS_ADMIN_PASSWORD` | Admin password | `admin123` |
| `OPENLMS_ADMIN_EMAIL` | Admin email | `admin@localhost` |
| `OPENLMS_SESSION_TTL` | Idle session lifetime (seconds) | `604800` (7 days) |
| `OPENLMS_SESSION_REFRESH` | Renew an in-use session at most this often (seconds); `0` enforces a fixed lifetime from login | `3600` (1h) |

## Feature Flags

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_DNS_ENABLED` | Enable DNS enrichment | `true` |
| `OPENLMS_COMPLIANCE_ENABLED` | Enable compliance checks | `true` |
| `OPENLMS_TRACKING_ENABLED` | Enable user tracking | `true` |
| `OPENLMS_DISCOVERY_ENABLED` | Enable auto-discovery | `true` |

## Data Directories

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_DATA_DIR` | Data directory | `./data` |
| `OPENLMS_CONFIG_ARCHIVE_DIR` | Config archive | `data/configs` |
| `OPENLMS_SYSLOG_ARCHIVE_DIR` | Syslog archive | `data/syslog` |
| `OPENLMS_BACKUP_DIR` | Backup directory | `data/backups` |
| `OPENLMS_LOG_DIR` | Log directory | `data/logs` |

## Feature-Specific

### Polling

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_POLL_INTERVAL` | Device health poll (seconds) | `60` |
| `OPENLMS_STP_POLL_INTERVAL` | STP collection (seconds) | `120` |
| `OPENLMS_TRACKING_INTERVAL` | MAC/ARP collection (seconds) | `300` |
| `OPENLMS_ROUTE_INTERVAL` | Routing table collection | `600` |

### Discovery

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_DISCOVERY_DEPTH` | CDP/LLDP depth | `3` |
| `OPENLMS_DISCOVERY_TIMEOUT` | Per-device timeout (s) | `30` |

### Compliance

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_COMPLIANCE_SCHEDULE` | Cron schedule | `0 2 * * *` |
| `OPENLMS_COMPLIANCE_AUTO_REMEDIATE` | Auto-remediate | `false` |

### DNS

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_DNS_TTL_MIN` | PTR cache TTL (minutes) | `60` |
| `OPENLMS_DNS_TIMEOUT` | DNS lookup timeout (s) | `1.5` |

## Example Production Config

```bash
# .env.production
OPENLMS_SECRET_KEY=your-256-bit-secret-key-here
OPENLMS_ADMIN_PASSWORD=SuperSecurePassword123!
OPENLMS_ADMIN_EMAIL=admin@company.com

OPENLMS_DATABASE_URL=postgresql://openlms:securepass@db:5432/openlms
OPENLMS_DB_POOL_SIZE=20
OPENLMS_DB_MAX_OVERFLOW=10
OPENLMS_DB_POOL_TIMEOUT=30
OPENLMS_DB_POOL_RECYCLE=1800

OPENLMS_HOST=0.0.0.0
OPENLMS_PORT=8000

OPENLMS_POLL_INTERVAL=60
OPENLMS_STP_POLL_INTERVAL=120
OPENLMS_TRACKING_INTERVAL=300
OPENLMS_ROUTE_INTERVAL=600

OPENLMS_SYSLOG_PORT=514
OPENLMS_SYSLOG_BIND=0.0.0.0
OPENLMS_SYSLOG_ARCHIVE_DIR=./data/syslog

OPENLMS_SMTP_HOST=smtp.company.com
OPENLMS_SMTP_PORT=587
OPENLMS_SMTP_USER=alerts@company.com
OPENLMS_SMTP_PASSWORD=smtp-password
OPENLMS_SMTP_FROM=openlms@company.com
OPENLMS_WEBHOOK_URL=https://hooks.slack.com/services/xxx/yyy/zzz

OPENLMS_SECRET_KEY=your-256-bit-secret-key-here
OPENLMS_ADMIN_PASSWORD=VerySecurePassword123!
OPENLMS_ADMIN_EMAIL=admin@company.com
OPENLMS_SECRET_KEY=your-256-bit-secret-key-here

OPENLMS_DNS_ENABLED=true
OPENLMS_COMPLIANCE_ENABLED=true
OPENLMS_TRACKING_ENABLED=true
OPENLMS_DISCOVERY_ENABLED=true

OPENLMS_POLL_INTERVAL=60
OPENLMS_STP_POLL_INTERVAL=120
OPENLMS_TRACKING_INTERVAL=300
OPENLMS_ROUTE_INTERVAL=600
OPENLMS_DISCOVERY_DEPTH=5
```