# Contributing Guide

## Getting Started

### Development Setup

```bash
# Fork and clone
git clone https://github.com/yourusername/openlms.git
cd openlms

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# Install Poetry
pip install poetry

# Install dependencies
poetry install --with dev,test --no-interaction

# Initialize database
poetry run python -m openlms.db.init_db

# Run tests
poetry run pytest tests/ -v

# Start server
poetry run python -m openlms.run --no-demo
```

## Code Style

### Formatting
```bash
# Format with Black
poetry run black .

# Sort imports
poetry run isort .

# Lint with Ruff
poetry run ruff check .
```

### Type Hints
```bash
# Type check
poetry run mypy openlms/
```

### Pre-commit Hooks
```bash
# Install hooks
pre-commit install

# Run manually
pre-commit run --all-files
```

## Project Structure

```
openlms/
├── openlms/
│   ├── __init__.py
├── config.py              # Configuration
├── db.py                  # Database models
├── security.py            # Auth & encryption
├── webapp/
│   ├── app.py             # FastAPI factory
│   ├── routes_api.py      # REST API
│   ├── routes_ui.py       # HTMX pages
│   └── templates/         # Jinja2 templates
├── services/
│   ├── poller.py          # Device polling
│   ├── topology.py        # STP/CDP
│   ├── tracking.py        # MAC/ARP tracking
│   ├── ipam.py            # IPAM
│   ├── backup.py          # Config backup
│   ├── compliance.py      # Compliance engine
│   ├── syslog.py          # Syslog listener
│   ├── dns.py             # DNS cache
│   ├── alerts.py          # Alerting
│   ├── backup.py          # Config backup
│   ├── discovery.py       # Device discovery
│   ├── routing.py         # Routing tables
│   ├── seeder.py          # Demo data
│   ├── dns.py             # DNS cache
│   ├── alerts.py          # Alerting
│   ├── jobs.py            # Job scheduler
│   └── ipam.py            # IPAM
├── db.py                  # SQLAlchemy models
├── security.py            # Auth/crypto
└── run.py                 # Entry point
tests/
├── conftest.py            # Pytest fixtures
├── test_webapp.py         # Webapp tests
├── test_services.py       # Service tests
├── test_drivers.py        # Driver tests
├── test_dns.py
├── test_ipam.py
├── test_routing.py
├── test_tracking.py
├── test_duplicate_alerts.py
├── test_reports_ipam.py
├── test_routing.py
└── test_tracking.py
```

## Coding Standards

### Python Style
- Follow PEP 8 (enforced by Black + Ruff)
- Type hints required for all public functions
- Docstrings for all public classes/functions (Google style)
- Max line length: 100 chars

### Type Hints
```python
# Good
def get_device(device_id: int) -> Device | None:
    ...

# Avoid
def get_device(device_id):
    ...
```

### Async/Await
```python
# Use async for I/O bound operations
async def fetch_device_data(device_id: int) -> DeviceInfo:
    async with httpx.AsyncClient() as client:
        resp = await client.get(f"/api/devices/{device_id}")
        return resp.json()

# Sync for CPU-bound
def parse_config(config_text: str) -> ConfigInfo:
    ...
```

### Database Sessions
```python
# Always use context manager
with SessionLocal() as session:
    device = session.get(Device, device_id)
    # session auto-commits on success, rolls back on exception
```

### Error Handling
```python
# Custom exceptions
class DeviceUnreachableError(Exception):
    pass

# Use specific exceptions
try:
    device = poll_device(device_id)
except ConnectionError as e:
    raise DeviceUnreachableError(f"Device {device_id} unreachable") from e
```

## Testing

### Running Tests
```bash
# All tests
poetry run pytest

# Specific file
pytest tests/test_webapp.py -v

# With coverage
pytest --cov=openlms --cov-report=html

# Parallel
pytest -n auto
```

### Writing Tests

#### Unit Test
```python
def test_device_poll_success():
    with SessionLocal() as session:
        device = Device(name="test", mgmt_ip="10.0.0.1", platform="ios")
        session.add(device)
        session.commit()
        
        result = poller.poll_device(device.id)
        assert result["status"] == "up"
```

#### Integration Test
```python
def test_device_sync(client, seeded):
    dev_id = _device_id("core-sw-01")
    resp = client.post(f"/api/devices/{dev_id}/sync")
    assert resp.status_code == 200
    assert resp.json()["interfaces"] > 0
```

#### API Test
```python
def test_api_login(client):
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert resp.status_code == 401
    
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert resp.status_code == 200
```

### Fixtures
```python
# conftest.py
@pytest.fixture()
def client(database):
    app = create_app()
    app.state.testing = True  # Disable CSRF
    with TestClient(app) as tc:
        tc.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        yield tc

@pytest.fixture()
def seeded(database):
    from openlms.services.seeder import seed_demo
    result = seed_demo()
    _populate_mock_device_data()
    _populate_mock_stp_data()
    _populate_mock_config_versions()
    return result
```

## Code Review Checklist

- [ ] Type hints on all public functions
- [ ] Docstrings for public classes/functions
- [ ] Tests for new functionality
- [ ] No raw SQL (use SQLAlchemy ORM)
- [ ] No bare `except:` clauses
- [ ] Proper error handling with custom exceptions
- [ ] Logging for important operations
- [ ] No hardcoded secrets/credentials
- [ ] SQL injection safe (use ORM/parameters)
- [ ] CSRF protection on state-changing endpoints
- [ ] Rate limiting on auth endpoints
- [ ] Proper logging (no print statements)

## Git Workflow

### Branch Naming
```
feature/short-description    # New features
fix/short-description        # Bug fixes
refactor/short-description   # Refactoring
docs/short-description       # Documentation
```

### Commit Messages
```
feat: add API key authentication

- Add APIKey model with scopes
- Implement Bearer token authentication
- Add CRUD endpoints for API keys

Closes #123
```

### PR Requirements
- [ ] All tests pass
- [ ] Code coverage > 80%
- [ ] Type hints on new code
- [ ] Docstrings updated
- [ ] CHANGELOG.md updated
- [ ] No lint/type errors

## Release Process

```bash
# 1. Update version
poetry version patch|minor|major

# 2. Update CHANGELOG.md

# 3. Create release PR

# 4. After merge, tag release
git tag v1.2.3
git push origin v1.2.3

# 4. GitHub Actions builds and publishes Docker image
```

## Architecture Decision Records (ADR)

Create `docs/adr/NNNN-title.md` for significant decisions:

```markdown
# ADR 0001: Use Telnet over SSH

## Status
Accepted

## Context
Network devices in target environment only support Telnet.

## Decision
Use Telnet-only mode with Netmiko's cisco_ios_telnet driver.

## Consequences
- Simpler credential management
- No SSH key management
- Security: Telnet is unencrypted (mitigate with management VLAN)
```

## Getting Help

- **Issues**: GitHub Issues
- **Discussions**: GitHub Discussions
- **Security**: security@openlms.example.com
- **Discord**: #openlms on Freenode