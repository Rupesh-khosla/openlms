"""Demo data seeder: populate a full working dataset."""
from __future__ import annotations

from ..db import ComplianceRule, DnsCache, SessionLocal, commit_with_retry
from . import backup, poller, topology


# PTR records for the demo fleet, so User Tracking / IPAM show hostnames
# without needing a real resolver (and stay deterministic in the preview).
DEMO_PTR_RECORDS = {
    "10.10.0.1": "edge-rtr-01.lab.local",
    "10.10.0.2": "core-sw-01.lab.local",
    "10.10.0.3": "core-sw-02.lab.local",
    "10.10.0.11": "acc-sw-01.lab.local",
    "10.10.0.12": "acc-sw-02.lab.local",
    "10.10.0.101": "server-01.lab.local",
    "10.10.0.102": "pc-01.lab.local",
    "10.10.0.103": "pc-02.lab.local",
    "10.10.0.104": "phone-03.lab.local",
    "10.10.0.104": "printer-01.lab.local",
    "10.10.0.105": "printer-01.lab.local",
    "10.10.0.106": "wap-01.lab.local",
    "10.30.0.1": "fw-asa-01.lab.local",
}


DEMO_DEVICES = [
    {"name": "edge-rtr-01", "mgmt_ip": "10.10.0.1", "platform": "ios", "driver": "telnet", "username": "rupesh", "password": "Rk@6782", "enable_password": "Rk@6782", "role": "router", "site": "lab"},
    {"name": "core-sw-01", "mgmt_ip": "10.10.0.2", "platform": "ios", "driver": "telnet", "username": "rupesh", "password": "Rk@6782", "enable_password": "Rk@6782", "role": "switch", "site": "lab"},
    {"name": "core-sw-02", "mgmt_ip": "10.10.0.3", "platform": "ios", "driver": "telnet", "username": "rupesh", "password": "Rk@6782", "enable_password": "Rk@6782", "role": "switch", "site": "lab"},
    {"name": "acc-sw-01", "mgmt_ip": "10.10.0.11", "platform": "ios", "driver": "telnet", "username": "rupesh", "password": "Rk@6782", "enable_password": "Rk@6782", "role": "switch", "site": "lab"},
    {"name": "acc-sw-02", "mgmt_ip": "10.10.0.12", "platform": "ios", "driver": "telnet", "username": "rupesh", "password": "Rk@6782", "enable_password": "Rk@6782", "role": "switch", "site": "lab"},
    {"name": "server-01", "mgmt_ip": "10.10.0.101", "platform": "ios", "driver": "telnet", "username": "rupesh", "password": "Rk@6782", "enable_password": "Rk@6782", "role": "server", "site": "lab"},
    {"name": "fw-asa-01", "mgmt_ip": "10.30.0.1", "platform": "asa", "driver": "telnet", "username": "rupesh", "password": "Rk@6782", "enable_password": "Rk@6782", "role": "firewall", "site": "lab"},
    {"name": "core-sw-03", "mgmt_ip": "10.10.0.4", "platform": "ios", "driver": "telnet", "username": "rupesh", "password": "Rk@6782", "enable_password": "Rk@6782", "role": "switch", "site": "lab"},
]


def _ensure_demo_devices():
    """Ensure the 8 demo devices exist in the database."""
    from ..db import SessionLocal, Device, Credential
    from ..security import encrypt_secret
    
    with SessionLocal() as session:
        for demo in DEMO_DEVICES:
            existing = session.query(Device).filter_by(mgmt_ip=demo["mgmt_ip"]).first()
            if not existing:
                # Check if credential already exists
                cred_name = f"device-{demo['mgmt_ip']}"
                cred = session.query(Credential).filter_by(name=cred_name).first()
                if not cred:
                    cred = Credential(
                        name=f"device-{demo['mgmt_ip']}",
                        username=demo["username"],
                        password_encrypted=encrypt_secret(demo["password"]),
                        enable_password_encrypted=encrypt_secret(demo["enable_password"]),
                        snmp_community_ro="public",
                    )
                    session.add(cred)
                    session.flush()
                # Device might not exist but credential does
                existing = session.query(Device).filter_by(mgmt_ip=demo["mgmt_ip"]).first()
                if not existing:
                    device = Device(
                        name=demo["name"],
                        mgmt_ip=demo["mgmt_ip"],
                        platform=demo["platform"],
                        driver=demo["driver"],
                        role=demo["role"],
                        site=demo["site"],
                        state="managed",
                        credential_id=cred.id,
                    )
                    session.add(device)
        commit_with_retry(session)


def seed_demo() -> dict:
    """Full demo bootstrap: configs, metrics, STP, events."""
    # First, ensure demo devices exist
    _ensure_demo_devices()
    
    poll_result = poller.poll_all()
    
    # Topology/STP collection may fail due to UNIQUE constraint on stp_instances
    # (mock data conflicts with real data). Catch and log, don't abort.
    try:
        topo_result = topology.collect_all()
    except Exception as e:
        import logging
        logging.getLogger("openlms.seeder").warning("Topology/STP collection failed: %s", e)
        topo_result = {"stp": {}, "neighbors": {}}
    
    backup_result = backup.backup_all(source="initial")

    # baseline compliance rules (switch-platform rules are platform-scoped so
    # routers / firewalls / WLCs without switch-style vty config are not flagged)
    with SessionLocal() as session:
        if session.query(ComplianceRule).count() == 0:
            session.add_all([
                ComplianceRule(
                    name="SSH-only vty access (switches)", mode="must_contain",
                    pattern="transport input ssh", platform="ios",
                    description="vty lines must restrict to SSH",
                ),
                ComplianceRule(
                    name="SSH-only vty access (IOS-XE switches)", mode="must_contain",
                    pattern="transport input ssh", platform="ios-xe",
                    description="vty lines must restrict to SSH",
                ),
                ComplianceRule(
                    name="Logging configured", mode="must_contain",
                    pattern="logging host",
                    description="devices must send syslog to the collector",
                ),
                ComplianceRule(
                    name="No plaintext community 'private'", mode="must_not_contain",
                    pattern="community private",
                    description="default RW SNMP community must not appear",
                ),
            ])
            commit_with_retry(session)

    # demo PTR cache (only when empty, so an Admin "clear cache" stays clear
    # until the resolver repopulates it)
    dns_seeded = seed_dns_cache()

    return {
        "poll": poll_result,
        "topology": topo_result,
        "backup": backup_result,
        "dns_seeded": dns_seeded,
    }


def seed_dns_cache() -> int:
    """Pre-populate the reverse-DNS cache with demo fleet PTR records.

    Only runs when the cache is empty so real resolution results are never
    overwritten.  Returns the number of records written.
    """
    from ..db import utcnow
    from ..services.settings import set_setting, DNS_ENABLED_KEY
    with SessionLocal() as session:
        if session.query(DnsCache).count() > 0:
            return 0
        now = utcnow()
        for ip, hostname in DEMO_PTR_RECORDS.items():
            session.add(DnsCache(ip=ip, hostname=hostname, resolved_at=now))
        commit_with_retry(session)
    # ship with the feature on for demo installs (fresh DB only)
    set_setting(DNS_ENABLED_KEY, "1")
    return len(DEMO_PTR_RECORDS)
