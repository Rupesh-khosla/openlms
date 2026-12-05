# Troubleshooting Guide

## Common Issues

### Device Shows "Down" but Is Actually Up

**Symptoms**: Device status shows "down" in UI but device is reachable via telnet.

**Possible Causes:**
1. **Wrong credentials** - Verify credentials in UI (Devices → Edit)
2. **Telnet disabled** - Device must have telnet enabled (`line vty 0 15 transport input telnet`)
3. **VTY lines exhausted** - Max VTY sessions reached on device
4. **Firewall/ACL** - Management IP blocked by ACL
5. **Wrong driver** - Device platform mismatch (ios vs ios-xe vs nx-os)

**Debug Steps:**
```bash
# Test connectivity manually
telnet 10.10.0.2 23

# Test with Netmiko directly
python -c "
from netmiko import ConnectHandler
conn = ConnectHandler(
    device_type='cisco_ios_telnet',
    host='10.10.0.2',
    username='rupesh',
    password='Rk@6782'
)
print(conn.send_command('show version'))
"
```

### Device Stuck in "Backoff" State

**Symptoms**: Device shows "backoff" status, not being polled.

**Cause**: Device failed polling 4+ times, exponential backoff triggered.

**Resolution:**
```bash
# Via API
curl -X POST http://localhost:8000/api/devices/{device_id}/reset-backoff \
  -H "Cookie: session=..."

# Or reset in database
sqlite3 data/openlms.db "UPDATE devices SET consecutive_failures=0, next_retry_at=NULL WHERE mgmt_ip='10.10.0.2'"
```

### Compliance Check Returns 0 Checked

**Symptoms**: Compliance run returns `{"checked": 0, "violations": 0}`

**Causes:**
1. No compliance rules defined
2. Rules exist but platform mismatch (rule platform ≠ device platform)
3. No device configs archived yet

**Fix:**
```bash
# Run seeder to create rules
python -c "
from openlms.db import init_db, SessionLocal
from openlms.services.seeder import seed_demo
init_db()
seed_demo()
"

# Verify rules exist
sqlite3 data/openlms.db "SELECT * FROM compliance_rules"
```

### STP Collection Fails with UNIQUE Constraint

**Error**: `UNIQUE constraint failed: stp_instances.device_id, stp_instances.vlan`

**Cause**: STP collection runs multiple times before previous run completes, or mock data conflicts.

**Fix:**
```python
# In tests/conftest.py - clear before populating
def _populate_mock_stp_data():
    with SessionLocal() as session:
        # Clear first
        session.query(StpInstance).filter(
            StpInstance.device_id.in_(
                session.query(Device.id).filter(Device.mgmt_ip.like("10.10.%"))
            )
        ).delete(synchronize_session=False)
        # Then populate...
```

### Devices Not Showing in Topology

**Symptoms**: Topology graph shows no nodes/links.

**Checks:**
1. STP collection ran successfully (`GET /api/stp`)
2. CDP/LLDP enabled on devices (`cdp run`, `lldp run`)
3. Neighbors collected (`GET /api/devices/{id}` → neighbors)

### Config Backup Fails

**Error**: `backup failed: SSH to 10.10.0.2 failed: Authentication failed`

**Fixes:**
1. Verify credentials in UI (Devices → Edit → Credentials)
2. Test manually: `telnet <ip> 23`
3. Check device has `line vty 0 15 transport input telnet`

### Compliance Returns 0 Checked

**Issue**: Compliance run returns `{"checked": 0}`

**Debug:**
```bash
# Check rules exist
sqlite3 data/openlms.db "SELECT * FROM compliance_rules"

# Check devices have configs
sqlite3 data/openlms.db "SELECT d.name, cv.running_text IS NOT NULL as has_config FROM devices d LEFT JOIN config_versions cv ON cv.device_id = d.id WHERE d.mgmt_ip LIKE '10.10.%'"

# Check rule platform matches device
sqlite3 data/openlms.db "
SELECT r.name, r.platform, d.platform, d.name
FROM compliance_rules r
JOIN devices d ON r.platform = d.platform OR r.platform IS NULL
WHERE d.mgmt_ip LIKE '10.10.%'
"
```

### Syslog Not Receiving Messages

**Checks:**
1. Listener port open: `netstat -ulnp | grep <OPENLMS_SYSLOG_PORT>` (default `5140`)
2. Device config: `logging host <openlms-ip> transport udp port <OPENLMS_SYSLOG_PORT>`
3. Firewall: `ufw allow 5140/udp` (or the configured port)
4. Recent files exist under `data/syslog/<device-mgmt-ip>/`

### Syslog Archive Not Growing

The database and the file archive are written independently. If rows appear in
`/syslog` but no files appear under `data/syslog`:

1. Check that the service account can create files under
   `OPENLMS_SYSLOG_ARCHIVE_DIR` (default `data/syslog`).
2. Look for `syslog archive write failed` in `data/logs/openlms.log`; ingestion
   continues even when the archive write fails.
3. Run retention manually to compress/delete old files:
   `python -m openlms.services.retention`

Files older than `retention.syslog_compress_after_days` become `.log.gz`;
files older than `retention.syslog_archive_days` are deleted.

### Rate Limited Errors

**Error**: `{"detail": "Rate limit exceeded", "error_code": "RATE_LIMITED"}`

**Solution:**
- Check `OPENLMS_POLL_INTERVAL` not too low
- Increase rate limits in `slowapi` config
- Check for runaway loops in custom code

### Device Sync Fails

**Error**: `sync failed: Pattern not detected: 'PHHC_EDGE_18_19#'`

**Cause**: Netmiko prompt detection failed. Device prompt doesn't match expected pattern.

**Fix**: Check device prompt format, may need custom `expect_string` in driver.

### Database Locked Errors

**Error**: `sqlite3.OperationalError: database is locked`

**Cause**: Multiple processes accessing SQLite simultaneously.

**Fixes:**
1. Use PostgreSQL for production
2. Ensure only one worker process
3. Add `pool_pre_ping=True` to engine config

### Migration Errors

**Error**: `alembic.util.exc.CommandError: Can't locate revision`

**Fixes:**
```bash
# Stamp current state
alembic stamp head

# Or reset migrations
rm -rf alembic/versions/*
alembic revision --autogenerate -m "initial"
alembic upgrade head
```

### Performance Issues

**Slow Polling:**
- Reduce `MAX_POLL_WORKERS` in poller.py
- Increase `POLL_INTERVAL`
- Check device response times

**High Memory:**
- Reduce `MAX_POLL_WORKERS`
- Enable `pool_pre_ping=True`
- Check for connection leaks

### Log Analysis

```bash
# View recent errors
grep -i error /app/data/logs/openlms.log | tail -20

# Watch live logs
tail -f /app/data/logs/openlms.log | jq .

# Filter by device
grep "core-sw-01" /app/data/logs/openlms.log | tail -20
```

## Log Levels

```bash
# Set log level
export LOG_LEVEL=DEBUG  # DEBUG, INFO, WARNING, ERROR

# In Docker
docker-compose exec openlms python -c "
import logging
logging.getLogger('openlms').setLevel(logging.DEBUG)
"
```

## Device-Specific Issues

### Cisco IOS/IOS-XE
- Use `cisco_ios_telnet` driver
- Enable: `line vty 0 15 transport input telnet`
- For SSH: Use `cisco_ios` driver (not supported in Telnet-only mode)

### Cisco NX-OS
- Use `cisco_nxos_telnet` driver
- Enable: `feature telnet`
- Different prompt patterns

### Cisco ASA
- Use `cisco_asa_telnet` driver
- Different prompt patterns (`ciscoasa>` vs `hostname>`)
- Different command syntax

### Arista EOS
- Not officially supported in Telnet mode
- Use SSH with netmiko `arista_eos`

## Log Locations

| Component | Location |
|-----------|----------|
| Application | `data/logs/openlms.log` |
| Syslog (searchable) | `syslog_messages` table in the database |
| Syslog archive | `data/syslog/<mgmt-ip>/YYYY-MM-DD.log(.gz)` |
| Nginx | `/var/log/nginx/access.log` |
| PostgreSQL | `/var/lib/postgresql/data/log/` |

## Support Checklist

Before filing issue, collect:
- [ ] OpenLMS version (`git describe --tags`)
- [ ] Python version (`python --version`)
- [ ] Database type/version
- [ ] Device platform/OS version
- [ ] Full error traceback
- [ ] Relevant log snippets
- [ ] Steps to reproduce