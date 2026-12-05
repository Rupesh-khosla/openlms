# Installation Guide

## Prerequisites

- Python 3.13+
- SQLite (default) or PostgreSQL 14+
- Telnet access to network devices
- 2GB RAM minimum, 4GB recommended
- 5GB disk space minimum

## Quick Installation

### Option 1: Docker (Recommended)

```bash
# Clone repository
git clone https://github.com/yourorg/openlms.git
cd openlms

# Configure environment
cp .env.example .env
# Edit .env with your settings

# Start with Docker Compose
docker-compose up -d

# Access at http://localhost:8000
# Default login: admin / admin123
```

### Option 2: Direct Python Installation

```bash
# Install Python 3.13+
# Ubuntu/Debian: apt install python3.13 python3.13-venv
# macOS: brew install python@3.13

# Clone and setup
git clone https://github.com/yourorg/openlms.git
cd openlms

# Install dependencies
pip install -r requirements.txt

# Initialize database
python -m openlms.db.init_db

# Run server
python -m openlms.run --no-demo
```

### Option 3: Docker Development

```bash
# Build and run with live reload
docker-compose -f docker-compose.yml -f docker-compose.dev.yml up --build

# Access at http://localhost:8000
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `OPENLMS_SECRET_KEY` | Secret key for sessions/JWT | Auto-generated |
| `OPENLMS_ADMIN_PASSWORD` | Admin password | `admin123` |
| `OPENLMS_DATABASE_URL` | Database connection string | `sqlite:///data/openlms.db` |
| `OPENLMS_HOST` | Bind address | `0.0.0.0` |
| `OPENLMS_PORT` | HTTP port | `8000` |
| `OPENLMS_POLL_INTERVAL` | Device poll interval (seconds) | `60` |
| `OPENLMS_SYSLOG_PORT` | Syslog UDP port | `5140` |
| `OPENLMS_SYSLOG_ARCHIVE_DIR` | On-disk syslog archive | `data/syslog` |

### Database Configuration

#### SQLite (Development)
```bash
OPENLMS_DATABASE_URL=sqlite:///data/openlms.db
```

#### PostgreSQL (Production)
```bash
OPENLMS_DATABASE_URL=postgresql://user:pass@host:5432/openlms
OPENLMS_DB_POOL_SIZE=10
OPENLMS_DB_MAX_OVERFLOW=20
OPENLMS_DB_POOL_TIMEOUT=30
```

## Post-Installation

### 1. Change Default Password
```bash
# Via CLI
python -c "
from openlms.db import init_db, SessionLocal, User
from openlms.security import hash_password
init_db()
with SessionLocal() as s:
    u = s.query(User).filter_by(username='admin').first()
    u.password_hash = hash_password('your-secure-password')
    s.commit()
"
```

### 2. Add Network Devices
```bash
# Via API
curl -X POST http://localhost:8000/api/devices \
  -H "Content-Type: application/json" \
  -d '{"name":"core-sw-01","mgmt_ip":"10.0.0.1","platform":"ios"}'

# Or via UI: Devices → Add Device
```

### 3. Configure Syslog on Devices
```cisco
! Cisco IOS
logging host 10.0.0.100 transport udp port 5140
logging trap informational
logging source-interface Vlan100
```

Every datagram is stored in the database (searchable for 30 days by default)
and appended to `data/syslog/<mgmt-ip>/YYYY-MM-DD.log`. The archive defaults
to 120 days and is compressed after 7 days. Include `data/syslog` in the
server backup alongside `data/openlms.db` and `data/configs`.

### 4. Configure SNMP (Optional)
```cisco
snmp-server community public RO
snmp-server community private RW
snmp-server enable traps
snmp-server host 10.0.0.100 version 2c public
```

## Docker Production Deployment

```bash
# Build image
docker build -t openlms:latest .

# Run with docker-compose
docker-compose up -d

# View logs
docker-compose logs -f openlms

# Scale workers (if using Celery)
docker-compose up -d --scale worker=3
```

## Upgrading

```bash
# Backup database first!
docker-compose exec openlms python -m openlms.scripts.backup_restore backup

# Also back up the physical archives (config versions + syslog)
docker-compose exec openlms tar czf /app/data/backups/archives-$(date +%F).tgz \
  -C /app/data configs syslog

# Pull latest code
git pull origin main

# Rebuild and restart
docker-compose build openlms
docker-compose up -d openlms

# Run migrations
docker-compose exec openlms python -m alembic upgrade head
```

## Verification

```bash
# Health check
curl http://localhost:8000/health
# {"status":"healthy","database":"healthy","scheduler":"running"}

# API test
curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"your-password"}'
```