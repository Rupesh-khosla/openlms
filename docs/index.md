# OpenLMS Documentation

Welcome to OpenLMS - an open-source Network Management System re-implementation of Cisco Prime LMS 4.2.

## Quick Links

- [Installation Guide](installation.md)
- [Configuration Reference](configuration.md)
- [API Reference](api-reference.md)
- [Architecture Overview](architecture.md)
- [Troubleshooting Guide](troubleshooting.md)
- [Contributing Guide](contributing.md)

## Quick Start

```bash
# Clone the repository
git clone https://github.com/yourorg/openlms.git
cd openlms

# Install dependencies
pip install poetry
poetry install --no-interaction

# Run the server
poetry run python -m openlms.run --no-demo

# Access the UI at http://localhost:8000
# Default login: admin / admin123
```

## Docker Deployment

```bash
# Using docker-compose
docker-compose up -d

# Or with environment variables
OPENLMS_SECRET_KEY=your-secret OPENLMS_ADMIN_PASSWORD=secure123 docker-compose up -d
```

## Features

- **Device Discovery**: CDP/LLDP-based network discovery
- **Configuration Management**: Backup, diff, and deploy configurations
- **Health Monitoring**: Device polling, STP, interface tracking
- **IPAM**: Subnet management, IP tracking, duplicate detection
- **User Tracking**: MAC/ARP tables, endpoint location
- **Syslog Collection**: Centralized logging with alerting
- **Compliance**: Configuration policy enforcement
- **RBAC**: Role-based access control (admin/operator/viewer)
- **API Keys**: Token-based authentication for integrations

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        OpenLMS                                │
├─────────────────────────────────────────────────────────────┤
│  Web UI (HTMX)  │  REST API  │  Syslog UDP  │  API Keys    │
├─────────────────────────────────────────────────────────────┤
│                    Core Services Layer                        │
│  Poller │ Topology │ Tracking │ IPAM │ Backup │ Compliance  │
├─────────────────────────────────────────────────────────────┤
│                    Data Access Layer                          │
│              SQLAlchemy  │  SQLite  │  PostgreSQL            │
└─────────────────────────────────────────────────────────────┘
```

## Requirements

- Python 3.13+
- SQLite (default) or PostgreSQL 14+
- Telnet access to network devices
- 2GB RAM minimum, 4GB recommended

## Support

- GitHub Issues: [Report bugs](https://github.com/yourorg/openlms/issues)
- Discussions: [Community](https://github.com/yourorg/openlms/discussions)
- Security: security@openlms.example.com