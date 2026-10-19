# OpenLMS Production Readiness Implementation Plan

**Target:** Production-ready in 6-8 weeks  
**Approach:** Phased, incremental delivery with continuous validation  
**Methodology:** Test-driven, security-first, incremental deployment

---

## Phase 0: Immediate Security Fixes (Week 1, Days 1-2)

### 0.1 Patch Critical Vulnerabilities
- [ ] Upgrade `ply` from 3.11 → ≥3.12 (fixes CVE-2025-56005)
- [ ] Upgrade `paramiko` from 4.0.0 → ≥4.0.1 (fixes CVE-2026-44405)
- [ ] Run `py -m safety scan` to verify

### 0.2 Add CSRF Protection
- [ ] Install `fastapi-csrf-protect` or implement middleware
- [ ] Add CSRF token to all forms (login, device add/edit, credentials, delete)
- [ ] Verify CSRF tokens in templates

### 0.3 Add Rate Limiting
- [ ] Install `slowapi` or implement custom middleware
- [ ] Apply to `/login`, `/api/auth/*`, `/api/devices/*` (write ops)
- [ ] Configure: 10 req/min for auth, 100 req/min for API

---

## Phase 1: Test Infrastructure Repair (Week 1, Days 3-5)

### 1.1 Fix Test Data Seeding
- [ ] Ensure `seed_demo()` runs in test fixtures
- [ ] Create proper test data factories
- [ ] Verify all 97 unit tests pass (>90% target)

### 1.2 Add Test Coverage Enforcement
- [ ] Install `pytest-cov`
- [ ] Configure `--cov-fail-under=80`
- [ ] Add coverage to CI pipeline

### 1.3 Fix Existing Test Failures
- [ ] Fix device lookup tests (core-sw-01, acc-sw-01, etc.)
- [ ] Fix IPAM/routing/tracking tests
- [ ] Fix webapp API tests

---

## Phase 2: Core Production Features (Week 2-3)

### 2.1 Database Migrations (Alembic)
- [ ] Initialize Alembic
- [ ] Create initial migration from current schema
- [ ] Add migration scripts to deployment

### 2.2 Health Checks & Monitoring
- [ ] Add `/health` endpoint (liveness + readiness)
- [ ] Add Prometheus metrics (`/metrics`)
- [ ] Export: request latency, error rate, active connections, poller status

### 2.3 Structured Logging
- [ ] JSON log format with correlation IDs
- [ ] Log levels: DEBUG, INFO, WARNING, ERROR
- [ ] Structured fields: timestamp, level, service, trace_id, message

### 2.4 Health Check Endpoint
```python
GET /health
Response: { "status": "healthy", "checks": { "database": true, "poller": true } }
```

---

## Phase 3: Security Hardening (Week 3-4)

### 3.1 Authentication Enhancements
- [ ] Session timeout configuration
- [ ] Secure cookie flags (HttpOnly, Secure, SameSite)
- [ ] Password strength requirements
- [ ] Account lockout after failed attempts

### 3.2 API Security
- [ ] API key authentication for external integrations
- [ ] Request validation (Pydantic models)
- [ ] Input sanitization on all endpoints

### 3.3 Audit Logging
- [ ] Log all config changes (who, what, when)
- [ ] Log authentication events
- [ ] Log admin actions

---

## Phase 4: Operational Excellence (Week 4-5)

### 4.1 Database Improvements
- [ ] Add PostgreSQL support (asyncpg)
- [ ] Connection pooling (asyncpg pool)
- [ ] Read replicas support
- [ ] Automated backup/restore procedures

### 4.2 Backup & Disaster Recovery
- [ ] Automated daily SQLite/PostgreSQL backups
- [ ] Point-in-time recovery
- [ ] Backup verification tests

### 4.3 Containerization
- [ ] Multi-stage Dockerfile
- [ ] docker-compose.yml for local dev
- [ ] Production docker-compose with nginx reverse proxy
- [ ] Health checks in container

### 4.4 Reverse Proxy (Nginx)
- [ ] SSL/TLS termination
- [ ] Rate limiting at proxy level
- [ ] Static file caching
- [ ] WebSocket support for future real-time features

---

## Phase 5: Observability & CI/CD (Week 5-6)

### 5.1 CI/CD Pipeline
- [ ] GitHub Actions workflow
- [ ] Lint (ruff), type-check (mypy), test, security scan
- [ ] Build Docker image on push
- [ ] Deploy to staging on main branch

### 5.2 Monitoring Stack
- [ ] Prometheus + Grafana dashboards
- [ ] Alert rules: high error rate, poller lag, disk space
- [ ] Log aggregation (Loki or ELK)

### 5.3 API Documentation
- [ ] OpenAPI/Swagger UI at `/docs`
- [ ] API versioning strategy
- [ ] Example requests/responses

---

## Phase 6: Polish & Documentation (Week 6-7)

### 6.1 Documentation
- [ ] Architecture decision records (ADRs)
- [ ] Deployment guide (Docker, K8s, bare metal)
- [ ] Configuration reference (all env vars)
- [ ] API reference (auto-generated from OpenAPI)
- [ ] Troubleshooting guide

### 6.2 Operational Runbooks
- [ ] Adding new device
- [ ] Poller troubleshooting
- [ ] Backup/restore procedures
- [ ] Scaling guide

### 6.3 Load Testing
- [ ] Locust test scenarios
- [ ] Baseline: 1000 devices, 60s poll interval
- [ ] Identify bottlenecks

---

## Phase 7: Final Validation (Week 7-8)

### 7.1 Security Audit
- [ ] OWASP Top 10 review
- [ ] Dependency audit (safety scan)
- [ ] Penetration test (basic)

### 7.2 Performance Validation
- [ ] 1000 device simulation
- [ ] 60s poll interval stress test
- [ ] Memory/CPU profiling

### 7.3 Production Deployment
- [ ] Staging deployment
- [ ] Smoke tests
- [ ] Production deploy with rollback plan

---

## Implementation Tracking

| Phase | Week | Status | Blockers |
|-------|------|--------|----------|
| 0: Security | 1 | 🔄 In Progress | — |
| 1: Tests | 1 | ⏳ Pending | Phase 0 |
| 2: Core Features | 2-3 | ⏳ Pending | Phase 1 |
| 3: Security | 3-4 | ⏳ Pending | Phase 2 |
| 4: Operations | 4-5 | ⏳ Pending | Phase 3 |
| 5: CI/CD | 5-6 | ⏳ Pending | Phase 4 |
| 6: Docs | 6-7 | ⏳ Pending | Phase 5 |
| 7: Validation | 7-8 | ⏳ Pending | Phase 6 |

---

## Success Criteria

| Metric | Target |
|--------|--------|
| Unit test pass rate | >95% |
| Test coverage | >80% |
| E2E test pass rate | 100% |
| Security vulnerabilities | 0 critical/high |
| API response time (p95) | <200ms |
| Poller cycle (1000 devices) | <60s |
| Deployment time | <5min |
| MTTR (mean time to recovery) | <15min |

---

## Required Resources

| Resource | Purpose |
|----------|---------|
| Python 3.11+ | Runtime |
| PostgreSQL 15+ | Production DB |
| Redis | Session/cache (optional) |
| Nginx | Reverse proxy, SSL |
| Docker | Containerization |
| GitHub Actions | CI/CD |
| Prometheus + Grafana | Monitoring |
| Loki | Log aggregation |

---

## Risk Mitigation

| Risk | Mitigation |
|------|------------|
| Breaking changes during refactor | Feature flags, comprehensive tests |
| Data migration failure | Test migrations on copy, rollback plan |
| Performance regression | Continuous benchmarking in CI |
| Security regression | Dependency scanning in CI |
| Deployment failure | Blue-green deployment, instant rollback |