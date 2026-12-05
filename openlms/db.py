"""Database layer: engine, session factory, and all ORM models."""
from __future__ import annotations

import logging
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, String, Text,
    UniqueConstraint, create_engine, event, JSON, text,
)
from sqlalchemy.orm import DeclarativeBase, relationship, sessionmaker

from . import config

SEVERITY_NAMES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


# --------------------------------------------------------------------------- #
# User tracking (Campus Manager-style MAC / ARP tables)
# --------------------------------------------------------------------------- #

class MacEntry(Base, TimestampMixin):
    """One (device, vlan, mac) -> port learning from the CAM/MAC address table."""
    __tablename__ = "mac_entries"
    __table_args__ = (UniqueConstraint("device_id", "vlan", "mac"),)
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    vlan = Column(Integer, nullable=False, index=True)
    mac = Column(String(32), nullable=False, index=True)
    port = Column(String(64), nullable=False)
    first_seen = Column(DateTime, default=utcnow, nullable=False)
    last_seen = Column(DateTime, default=utcnow, nullable=False, index=True)

    device = relationship("Device", foreign_keys=[device_id])

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id, "vlan": self.vlan,
            "mac": self.mac, "port": self.port,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class ArpEntry(Base, TimestampMixin):
    """One IP->MAC binding from a device's ARP table (L3 point of view)."""
    __tablename__ = "arp_entries"
    __table_args__ = (UniqueConstraint("device_id", "ip"),)
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    ip = Column(String(45), nullable=False, index=True)
    mac = Column(String(32), nullable=False, index=True)
    interface = Column(String(64))
    vlan = Column(Integer, nullable=True)
    age_minutes = Column(Integer)
    last_seen = Column(DateTime, default=utcnow, nullable=False, index=True)

    device = relationship("Device", foreign_keys=[device_id])

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id, "ip": self.ip,
            "mac": self.mac, "interface": self.interface, "vlan": self.vlan,
            "age_minutes": self.age_minutes,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class MacMoveEvent(Base, TimestampMixin):
    """A MAC seen moving between ports/devices — possible roaming or spoofing."""
    __tablename__ = "mac_move_events"
    id = Column(Integer, primary_key=True)
    mac = Column(String(32), nullable=False, index=True)
    vlan = Column(Integer, nullable=True)
    from_device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    from_port = Column(String(64))
    to_device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    to_port = Column(String(64))
    ip = Column(String(45))
    occurred_at = Column(DateTime, default=utcnow, index=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "mac": self.mac, "vlan": self.vlan,
            "from_device_id": self.from_device_id, "from_port": self.from_port,
            "to_device_id": self.to_device_id, "to_port": self.to_port,
            "ip": self.ip,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
        }


# --------------------------------------------------------------------------- #
# Routing tables (L3 reachability beyond ARP reach)
# --------------------------------------------------------------------------- #

class RouteEntry(Base, TimestampMixin):
    """One route from a device's routing table (`show ip route`)."""
    __tablename__ = "route_entries"
    __table_args__ = (UniqueConstraint("device_id", "prefix", "vrf"),)
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    prefix = Column(String(45), nullable=False, index=True)  # canonical CIDR, e.g. 10.10.0.0/24
    protocol = Column(String(32))      # connected|local|static|ospf|eigrp|bgp|rip|isis
    admin_distance = Column(Integer)
    metric = Column(Integer)
    next_hop = Column(String(45))
    interface = Column(String(64))
    vrf = Column(String(64), default="global")
    first_seen = Column(DateTime, default=utcnow, nullable=False)
    last_seen = Column(DateTime, default=utcnow, nullable=False, index=True)

    device = relationship("Device", foreign_keys=[device_id])

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id, "prefix": self.prefix,
            "protocol": self.protocol, "admin_distance": self.admin_distance,
            "metric": self.metric, "next_hop": self.next_hop,
            "interface": self.interface, "vrf": self.vrf,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


# --------------------------------------------------------------------------- #
# IP reservations (IPAM)
# --------------------------------------------------------------------------- #

class IpReservation(Base, TimestampMixin):
    """Reserved IP address inside a subnet (manual or auto-learned)."""
    __tablename__ = "ip_reservations"
    __table_args__ = (UniqueConstraint("cidr", "ip"),)
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    cidr = Column(String(45), nullable=False, index=True)
    ip = Column(String(45), nullable=False, index=True)
    mac = Column(String(32))
    reason = Column(String(32), default="manual")  # static_config|manual|dhcp_reservation|gateway|anycast
    reserved_by = Column(String(64), default="system")
    comment = Column(Text)
    source = Column(String(16), default="manual")  # auto_learned|manual
    expires_at = Column(DateTime, nullable=True)

    device = relationship("Device", foreign_keys=[device_id])

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id, "cidr": self.cidr,
            "ip": self.ip, "mac": self.mac, "reason": self.reason,
            "reserved_by": self.reserved_by, "comment": self.comment,
            "source": self.source,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


# --------------------------------------------------------------------------- #
# Settings & DNS cache
# --------------------------------------------------------------------------- #

class Setting(Base):
    """Simple key/value application setting (Admin-editable)."""
    __tablename__ = "settings"
    key = Column(String(64), primary_key=True)
    value = Column(String(255), nullable=False, default="")
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class DnsCache(Base):
    """Reverse-DNS (PTR) result cache: hostname per IP, or empty for NXDOMAIN.

    Storing empty-string hostnames negative-caches failed lookups so offline
    labs don't re-query dead records on every page view.
    """
    __tablename__ = "dns_cache"
    ip = Column(String(45), primary_key=True)
    hostname = Column(String(255), nullable=False, default="")  # "" = negative
    resolved_at = Column(DateTime, default=utcnow, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip, "hostname": self.hostname or None,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }


# --------------------------------------------------------------------------- #
# Devices & credentials
# --------------------------------------------------------------------------- #

class User(Base, TimestampMixin):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(16), nullable=False, default="viewer")  # admin|operator|viewer
    active = Column(Boolean, default=True, nullable=False)
    last_login = Column(DateTime, nullable=True)
    failed_login_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    password_changed_at = Column(DateTime, nullable=True)

    def check_password(self, raw: str) -> bool:
        from .security import verify_password
        return verify_password(raw, self.password_hash)

    def is_locked(self) -> bool:
        if self.locked_until and self.locked_until > utcnow():
            return True
        return False

    def record_failed_login(self):
        self.failed_login_attempts += 1
        if self.failed_login_attempts >= 5:
            self.locked_until = utcnow() + timedelta(minutes=15)

    def record_successful_login(self):
        self.failed_login_attempts = 0
        self.locked_until = None
        self.last_login = utcnow()


# --------------------------------------------------------------------------- #
# Devices & credentials
# --------------------------------------------------------------------------- #

class Credential(Base, TimestampMixin):
    __tablename__ = "credentials"
    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False)
    username = Column(String(64), nullable=False)
    password_encrypted = Column(Text, nullable=False)          # encrypted at rest
    enable_password_encrypted = Column(Text, nullable=True)    # encrypted at rest
    snmp_community_ro = Column(String(128), default="public")
    devices = relationship("Device", back_populates="credential")


class APIKey(Base, TimestampMixin):
    """API keys for external integrations."""
    __tablename__ = "api_keys"
    id = Column(Integer, primary_key=True)
    name = Column(String(64), nullable=False)
    key_hash = Column(String(256), nullable=False)  # hashed with SHA-256
    key_prefix = Column(String(8), nullable=False)  # first 8 chars for identification
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    scopes = Column(String(256), default="read")  # comma-separated: read,write,admin
    expires_at = Column(DateTime, nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    user = relationship("User", backref="api_keys")

    def verify_key(self, raw_key: str) -> bool:
        from .security import verify_password
        return verify_password(raw_key, self.key_hash)

    @staticmethod
    def generate_key() -> tuple[str, str]:
        """Generate a new API key. Returns (raw_key, key_hash)."""
        import secrets
        from .security import hash_password
        prefix = "omsk"
        raw = f"{prefix}_{secrets.token_urlsafe(32)}"
        key_hash = hash_password(raw)
        prefix_part = raw[:8]  # first 8 chars as prefix
        return raw, key_hash


class Device(Base, TimestampMixin):
    __tablename__ = "devices"
    id = Column(Integer, primary_key=True)
    name = Column(String(128), nullable=False, index=True)
    mgmt_ip = Column(String(45), unique=True, nullable=False, index=True)
    platform = Column(String(64), default="ios")  # ios|ios-xe|ios-xr|nx-os|asa
    model = Column(String(128))
    serial = Column(String(128))
    os_version = Column(String(64))
    os_image = Column(String(128))
    uptime = Column(String(128))
    role = Column(String(64))  # core|distribution|edge|router|firewall (tier); legacy: switch
    role_source = Column(String(8))  # auto (classified from model+CDP) | manual (admin override)
    location = Column(String(128))
    site = Column(String(64))
    state = Column(String(16), default="managed")  # managed|suspended|retired
    status = Column(String(16), default="unknown")  # up|down|unknown
    source = Column(String(16), default="manual")  # manual|discovery
    driver = Column(String(16), default="telnet")  # telnet (SSH disabled)
    last_polled = Column(DateTime, nullable=True)
    last_backup = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    consecutive_failures = Column(Integer, default=0)
    # Success streak used by the ping service's recovery hysteresis so a
    # single reply after an outage does not instantly flap the device back up.
    consecutive_successes = Column(Integer, default=0)
    next_retry_at = Column(DateTime, nullable=True)
    credential_id = Column(Integer, ForeignKey("credentials.id"), nullable=True)
    credential = relationship("Credential", back_populates="devices")
    interfaces = relationship("Interface", back_populates="device", cascade="all, delete-orphan")
    neighbors = relationship("Neighbor", back_populates="device", cascade="all, delete-orphan")
    stp_instances = relationship("StpInstance", back_populates="device", cascade="all, delete-orphan")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "mgmt_ip": self.mgmt_ip,
            "platform": self.platform, "model": self.model, "serial": self.serial,
            "os_version": self.os_version, "os_image": self.os_image,
            "uptime": self.uptime, "role": self.role, "location": self.location,
            "role_source": self.role_source,
            "site": self.site, "state": self.state, "status": self.status,
            "source": self.source, "driver": self.driver,
            "last_polled": self.last_polled.isoformat() if self.last_polled else None,
            "last_backup": self.last_backup.isoformat() if self.last_backup else None,
        }


class Interface(Base, TimestampMixin):
    __tablename__ = "interfaces"
    __table_args__ = (UniqueConstraint("device_id", "name"),)
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(64), nullable=False, index=True)
    description = Column(String(255))
    mac = Column(String(32))
    speed = Column(String(32))
    duplex = Column(String(16))
    admin_status = Column(String(16), default="up")
    oper_status = Column(String(16), default="down")
    vlan = Column(String(32))
    mode = Column(String(16), default="access")  # access|trunk
    last_flap = Column(DateTime, nullable=True)

    device = relationship("Device", back_populates="interfaces")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "description": self.description,
            "mac": self.mac, "speed": self.speed, "duplex": self.duplex,
            "admin_status": self.admin_status, "oper_status": self.oper_status,
            "vlan": self.vlan, "mode": self.mode,
        }


class Neighbor(Base, TimestampMixin):
    __tablename__ = "neighbors"
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    local_port = Column(String(64), nullable=False)
    neighbor_name = Column(String(128), nullable=False)
    neighbor_ip = Column(String(45))
    neighbor_port = Column(String(64))
    neighbor_platform = Column(String(64))
    last_seen = Column(DateTime, default=utcnow)
    miss_count = Column(Integer, default=0)  # Consecutive collection misses

    device = relationship("Device", back_populates="neighbors")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id,
            "local_port": self.local_port, "neighbor_name": self.neighbor_name,
            "neighbor_ip": self.neighbor_ip, "neighbor_port": self.neighbor_port,
            "neighbor_platform": self.neighbor_platform,
        }


class StpInstance(Base, TimestampMixin):
    """Per-(device, vlan) spanning-tree state."""
    __tablename__ = "stp_instances"
    __table_args__ = (UniqueConstraint("device_id", "vlan"),)
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    vlan = Column(Integer, nullable=False, index=True)
    root_mac = Column(String(32))
    root_priority = Column(Integer)
    root_cost = Column(Integer)
    local_priority = Column(Integer)
    root_port = Column(String(64))
    is_root = Column(Boolean, default=False)
    topology_changes = Column(Integer, default=0)
    last_change = Column(DateTime, nullable=True)
    stp_mode = Column(String(32))

    device = relationship("Device", back_populates="stp_instances")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id, "vlan": self.vlan,
            "root_mac": self.root_mac, "root_priority": self.root_priority,
            "root_cost": self.root_cost, "local_priority": self.local_priority,
            "root_port": self.root_port, "is_root": self.is_root,
            "topology_changes": self.topology_changes,
            "stp_mode": self.stp_mode,
        }


class StpHistory(Base, TimestampMixin):
    """Point-in-time snapshot of STP state, used for change detection."""
    __tablename__ = "stp_history"
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    vlan = Column(Integer, nullable=False)
    root_mac = Column(String(32), index=True)
    root_priority = Column(Integer)
    local_priority = Column(Integer)
    is_root = Column(Boolean, default=False)
    topology_changes = Column(Integer, default=0)
    recorded_at = Column(DateTime, default=utcnow, index=True)


class TopologyEvent(Base, TimestampMixin):
    """L2 topology change-log entries (link up/down, CDP add/remove, STP events)."""
    __tablename__ = "topology_events"
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=True, index=True)
    kind = Column(String(32), nullable=False)
    # kind: stp_root_change|stp_priority_change|stp_tcn|link_down|link_up|neighbor_added|neighbor_removed
    vlan = Column(Integer, nullable=True)
    summary = Column(String(255), nullable=False)
    detail = Column(Text)
    severity = Column(String(16), default="info")  # info|warning|critical
    occurred_at = Column(DateTime, default=utcnow, index=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id, "kind": self.kind,
            "vlan": self.vlan, "summary": self.summary, "detail": self.detail,
            "severity": self.severity,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
        }


class RcaCase(Base, TimestampMixin):
    """Precedent RCA case — one row per (alert_kind, root_cause, platform).

    Recorded automatically when an alerted incident clears with a completed
    finding; humans promote rows to `confirmed` via the confirm API so the
    matcher can prefer human-validated precedents.
    """
    __tablename__ = "rca_cases"
    id = Column(Integer, primary_key=True)
    fingerprint = Column(String(255), nullable=False, unique=True, index=True)
    alert_kind = Column(String(64), nullable=False, index=True)
    root_cause = Column(String(64), nullable=False, index=True)
    device_platform = Column(String(32))
    device_name = Column(String(128))
    summary = Column(String(500))
    resolution = Column(Text)
    confidence = Column(Float)
    occurrences = Column(Integer, default=1, nullable=False)
    confirmed = Column(Boolean, default=False, nullable=False)
    confirm_note = Column(String(500))
    first_seen_at = Column(DateTime, index=True)
    last_seen_at = Column(DateTime, index=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "alert_kind": self.alert_kind,
            "root_cause": self.root_cause,
            "device_platform": self.device_platform,
            "device_name": self.device_name,
            "summary": self.summary,
            "resolution": self.resolution,
            "confidence": self.confidence,
            "occurrences": self.occurrences,
            "confirmed": bool(self.confirmed),
            "confirm_note": self.confirm_note,
            "first_seen_at": self.first_seen_at.isoformat() if self.first_seen_at else None,
            "last_seen_at": self.last_seen_at.isoformat() if self.last_seen_at else None,
        }


# --------------------------------------------------------------------------- #
# Config archive
# --------------------------------------------------------------------------- #

class ConfigVersion(Base, TimestampMixin):
    __tablename__ = "config_versions"
    __table_args__ = (
        Index("uq_config_versions_device_version", "device_id", "version", unique=True),
    )
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    version = Column(Integer, nullable=False)  # 1..n per device
    running_text = Column(Text, nullable=False)
    startup_text = Column(Text)
    size = Column(Integer, default=0)
    source = Column(String(16), default="scheduled")  # scheduled|manual|pre-change|initial
    changed_lines = Column(Integer, default=0)
    recorded_at = Column(DateTime, default=utcnow, index=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id, "version": self.version,
            "size": self.size, "source": self.source,
            "changed_lines": self.changed_lines,
            "recorded_at": self.recorded_at.isoformat() if self.recorded_at else None,
        }


# --------------------------------------------------------------------------- #
# Metrics / syslog / alerts
# --------------------------------------------------------------------------- #

class Metric(Base, TimestampMixin):
    __tablename__ = "metrics"
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    cpu = Column(Float)
    mem_used = Column(Float)
    mem_total = Column(Float)
    temp_c = Column(Float)
    recorded_at = Column(DateTime, default=utcnow, index=True)


class InterfaceCounter(Base, TimestampMixin):
    """Point-in-time interface counter snapshot.

    Only "interesting" rows are stored (nonzero errors/CRC or utilization
    above the configured threshold) — see services/poller.py. Counters are
    cumulative since boot/clear; RCA computes deltas between samples.
    """
    __tablename__ = "interface_counters"
    __table_args__ = (
        Index("ix_interface_counters_lookup", "device_id", "interface_name", "recorded_at"),
    )
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    interface_name = Column(String(64), nullable=False)
    errors_total = Column(Integer, default=0)
    crc_errors = Column(Integer, default=0)
    in_util_pct = Column(Float)
    out_util_pct = Column(Float)
    recorded_at = Column(DateTime, default=utcnow, index=True)


class SyslogMessage(Base, TimestampMixin):
    __tablename__ = "syslog_messages"
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    facility = Column(String(32))
    severity = Column(Integer)  # 0-7
    mnemonic = Column(String(64))
    message = Column(Text, nullable=False)
    received_at = Column(DateTime, default=utcnow, index=True)

    def to_dict(self) -> dict[str, Any]:
        sev = self.severity
        return {
            "id": self.id, "device_id": self.device_id,
            "facility": self.facility, "severity": sev,
            "severity_name": SEVERITY_NAMES[sev] if sev is not None and 0 <= sev <= 7 else str(sev),
            "mnemonic": self.mnemonic, "message": self.message,
            "received_at": self.received_at.isoformat() if self.received_at else None,
        }


class Alert(Base, TimestampMixin):
    __tablename__ = "alerts"
    __table_args__ = (
        # One active/acknowledged alert per fingerprint — enforced at the DB
        # level so raise_alert's SELECT-then-INSERT cannot race into duplicates.
        Index(
            "uq_alerts_active_fingerprint",
            "fingerprint",
            unique=True,
            sqlite_where=text("status IN ('active', 'acknowledged')"),
            postgresql_where=text("status IN ('active', 'acknowledged')"),
        ),
        Index("ix_alerts_status_opened", "status", "opened_at"),
        Index("ix_alerts_status_severity", "status", "severity"),
        # The "all states" alert view and pager order by opened_at alone.
        Index("ix_alerts_opened_at", "opened_at"),
    )
    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=True, index=True)
    kind = Column(String(32), nullable=False)
    # kind: device_down|interface_down|high_cpu|high_mem|config_change|
    #       stp_root_change|stp_priority_change|stp_tcn_burst|syslog_error|
    #       ipam_duplicate_ip
    severity = Column(String(16), default="warning")  # info|warning|critical
    message = Column(String(255), nullable=False)
    detail = Column(Text)
    status = Column(String(16), default="active")  # active|acknowledged|cleared
    fingerprint = Column(String(255), index=True)  # dedup key
    opened_at = Column(DateTime, default=utcnow)
    acknowledged_at = Column(DateTime, nullable=True)
    acknowledged_by = Column(String(64), nullable=True)
    cleared_at = Column(DateTime, nullable=True)
    enriched_finding = Column(JSON, nullable=True)  # RCA structured finding
    finding_status = Column(String(16), default="pending")  # pending|complete|failed|skipped

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "device_id": self.device_id, "kind": self.kind,
            "severity": self.severity, "message": self.message, "detail": self.detail,
            "status": self.status, "fingerprint": self.fingerprint,
            "opened_at": self.opened_at.isoformat() if self.opened_at else None,
            "acknowledged_at": self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            "acknowledged_by": self.acknowledged_by,
            "cleared_at": self.cleared_at.isoformat() if self.cleared_at else None,
            "finding_status": self.finding_status,
        }


# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #

class Job(Base, TimestampMixin):
    __tablename__ = "jobs"
    id = Column(Integer, primary_key=True)
    name = Column(String(128), nullable=False)
    kind = Column(String(32), nullable=False)
    # kind: backup|poll|discovery|stp_poll|compliance|report|deploy|tracking|routes|duplicate_ip_check
    schedule = Column(String(64))  # e.g. "every:3600" or "daily:02:00"
    enabled = Column(Boolean, default=True)
    requires_approval = Column(Boolean, default=False)
    approved = Column(Boolean, default=True)
    payload = Column(Text)  # JSON payload (e.g., commands for deploy)
    created_by = Column(String(64), default="system")
    runs = relationship("JobRun", back_populates="job", cascade="all, delete-orphan")


class JobRun(Base, TimestampMixin):
    __tablename__ = "job_runs"
    __table_args__ = (
        Index("ix_job_runs_job_status_started", "job_id", "status", "started_at"),
    )
    id = Column(Integer, primary_key=True)
    job_id = Column(Integer, ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    started_at = Column(DateTime, default=utcnow)
    finished_at = Column(DateTime, nullable=True)
    status = Column(String(16), default="running")  # running|success|failed|skipped
    result = Column(Text)  # JSON detail
    job = relationship("Job", back_populates="runs")


# --------------------------------------------------------------------------- #
# Compliance
# --------------------------------------------------------------------------- #

class ComplianceRule(Base, TimestampMixin):
    __tablename__ = "compliance_rules"
    id = Column(Integer, primary_key=True)
    name = Column(String(128), nullable=False)
    pattern = Column(Text, nullable=False)  # regex or plain substring
    is_regex = Column(Boolean, default=False)
    mode = Column(String(16), default="must_contain")  # must_contain|must_not_contain
    platform = Column(String(32), nullable=True)  # optional platform filter
    description = Column(String(255))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "pattern": self.pattern,
            "is_regex": self.is_regex, "mode": self.mode,
            "platform": self.platform, "description": self.description,
        }


class ComplianceResult(Base, TimestampMixin):
    __tablename__ = "compliance_results"
    id = Column(Integer, primary_key=True)
    rule_id = Column(Integer, ForeignKey("compliance_rules.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    compliant = Column(Boolean, nullable=False)
    detail = Column(String(255))
    checked_at = Column(DateTime, default=utcnow, index=True)


# --------------------------------------------------------------------------- #
# Groups
# --------------------------------------------------------------------------- #

class DeviceGroup(Base, TimestampMixin):
    __tablename__ = "device_groups"
    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False)
    description = Column(String(255))


class DeviceGroupMember(Base):
    __tablename__ = "device_group_members"
    group_id = Column(Integer, ForeignKey("device_groups.id", ondelete="CASCADE"), primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)


# --------------------------------------------------------------------------- #
# Engine / session helpers
# --------------------------------------------------------------------------- #

engine = create_engine(
    config.DATABASE_URL,
    connect_args={"check_same_thread": False, "timeout": 30} if config.DATABASE_URL.startswith("sqlite") else {},
    # SQLite connections are cheap and WAL allows many concurrent readers.
    # A 15-connection ceiling was exhausted by the pollers plus web requests
    # during a busy period, turning logins into pool-timeout 500s.
    pool_size=config.DB_POOL_SIZE if config.DATABASE_URL.startswith("postgresql") else 10,
    max_overflow=config.DB_MAX_OVERFLOW if config.DATABASE_URL.startswith("postgresql") else 20,
    pool_timeout=config.DB_POOL_TIMEOUT if config.DATABASE_URL.startswith("postgresql") else 15,
    pool_recycle=config.DB_POOL_RECYCLE if config.DATABASE_URL.startswith("postgresql") else 1800,
    pool_pre_ping=True,
)


@event.listens_for(engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):  # pragma: no cover
    if config.DATABASE_URL.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=60000")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

_COMMIT_MAX_RETRIES = 8
_COMMIT_RETRY_DELAY = 0.1  # seconds — SQLite busy_timeout handles the heavy waiting
_COMMIT_SLOW_SECS = 2.0
_commit_log = logging.getLogger("openlms.db.commit")


def commit_with_retry(session) -> bool:
    """Commit with automatic retry on SQLite busy/locked errors.

    Does NOT use a Python-level lock — SQLite WAL mode already serializes
    writes at the database level.

    Retries are made honest: SQLAlchemy poisons the transaction after a
    failed flush, so each retry fully resets the session and re-attaches the
    pending INSERTs captured before the first attempt — otherwise the retry
    would commit an empty transaction and report success (silent data loss).
    Dirty (modified-object) state cannot survive a rollback; when it would
    be lost, this returns False with an ERROR log so callers re-apply instead
    of pretending the commit succeeded.

    Returns True on success, False after all retries exhausted or when a
    retry would silently drop uncommitted changes.
    """
    import sys
    import time

    frame = sys._getframe(1)
    caller = f"{frame.f_code.co_name}:{frame.f_lineno}"
    pending_new = list(session.new)
    had_dirty = bool(session.dirty or session.deleted)
    blocked_total = 0.0

    for attempt in range(_COMMIT_MAX_RETRIES):
        if attempt and pending_new:
            session.add_all(pending_new)
        t0 = time.monotonic()
        try:
            session.commit()
            blocked = time.monotonic() - t0
            if blocked > _COMMIT_SLOW_SECS:
                _commit_log.warning("slow commit %.2fs (caller %s)", blocked, caller)
            return True
        except Exception as exc:
            blocked = time.monotonic() - t0
            blocked_total += blocked
            msg = str(exc).lower()
            if "database is locked" not in msg and "database is busy" not in msg:
                raise
            try:
                session.rollback()
            except Exception as rb_exc:
                try:
                    session.close()
                except Exception:
                    pass
                _commit_log.error("rollback after busy commit failed (%s) — giving up "
                                  "(caller %s, attempt %d, blocked %.2fs)",
                                  rb_exc, caller, attempt + 1, blocked)
                if pending_new or had_dirty:
                    return False
            if had_dirty and not pending_new:
                _commit_log.error(
                    "busy commit discarded attribute changes — a retry would commit "
                    "nothing, failing instead (caller %s, attempt %d, blocked %.2fs)",
                    caller, attempt + 1, blocked)
                return False
            if had_dirty and pending_new:
                _commit_log.warning(
                    "busy commit: attribute changes lost, retrying pending inserts only "
                    "(caller %s, attempt %d)", caller, attempt + 1)
            if attempt + 1 >= _COMMIT_MAX_RETRIES:
                break
            delay = _COMMIT_RETRY_DELAY * (2 ** min(attempt, 5))
            _commit_log.warning(
                "database busy (attempt %d/%d), blocked %.2fs, retrying in %.2fs (caller %s)",
                attempt + 1, _COMMIT_MAX_RETRIES, blocked, delay, caller)
            time.sleep(delay)

    _commit_log.error("commit failed after %d attempts (%.1fs blocked, caller %s)",
                      _COMMIT_MAX_RETRIES, blocked_total, caller)
    return False


def _ensure_column(table: str, column: str, ddl_type: str) -> None:
    """Add *column* to *table* when it is missing (SQLite and PostgreSQL).

    ``Base.metadata.create_all`` never alters an existing table, so databases
    created by older releases need an explicit additive migration. Only
    nullable / defaulted columns are supported, which is all this app uses.
    """
    from sqlalchemy import inspect

    try:
        columns = {c["name"] for c in inspect(engine).get_columns(table)}
        if column in columns:
            return
        with engine.begin() as conn:
            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_type}"))
        logging.getLogger("openlms.db").info("added column %s.%s", table, column)
    except Exception as exc:  # pragma: no cover - legacy data may block ALTER
        logging.getLogger("openlms.db").warning(
            "could not ensure %s.%s: %s", table, column, exc,
        )


def _ensure_indexes() -> None:
    """Create indexes that ``create_all`` cannot add to existing tables.

    ``IF NOT EXISTS`` keeps this safe to run on every start and on both
    SQLite and PostgreSQL. A failing index (for example the partial unique
    alert index on legacy duplicate data) is logged and skipped so it never
    blocks startup.
    """
    statements = (
        # One active/acknowledged alert per fingerprint.
        (
            "uq_alerts_active_fingerprint",
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_active_fingerprint "
            "ON alerts (fingerprint) WHERE status IN ('active', 'acknowledged')",
        ),
        # One version number per device; backup_device retries on a race.
        (
            "uq_config_versions_device_version",
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_config_versions_device_version "
            "ON config_versions (device_id, version)",
        ),
        # Alert list / pruning queries.
        (
            "ix_alerts_status_opened",
            "CREATE INDEX IF NOT EXISTS ix_alerts_status_opened "
            "ON alerts (status, opened_at)",
        ),
        (
            "ix_alerts_status_severity",
            "CREATE INDEX IF NOT EXISTS ix_alerts_status_severity "
            "ON alerts (status, severity)",
        ),
        (
            "ix_alerts_opened_at",
            "CREATE INDEX IF NOT EXISTS ix_alerts_opened_at "
            "ON alerts (opened_at)",
        ),
        # Stuck-run reconciliation and "is this job already running?" lookups.
        (
            "ix_job_runs_job_status_started",
            "CREATE INDEX IF NOT EXISTS ix_job_runs_job_status_started "
            "ON job_runs (job_id, status, started_at)",
        ),
        # Topology timeline resolves a handful of past root MACs without
        # scanning the multi-million-row STP history table.
        (
            "ix_stp_history_root_mac",
            "CREATE INDEX IF NOT EXISTS ix_stp_history_root_mac "
            "ON stp_history (root_mac)",
        ),
    )
    for name, ddl in statements:
        try:
            with engine.begin() as conn:
                conn.execute(text(ddl))
        except Exception as exc:  # pragma: no cover - legacy data may block index
            logging.getLogger("openlms.db").warning(
                "could not ensure index %s: %s", name, exc,
            )


def init_db() -> None:
    """Create all tables and seed the default admin user."""
    Base.metadata.create_all(engine)
    # Additive migrations for databases created before these columns existed.
    _ensure_column("devices", "role_source", "VARCHAR(8)")
    _ensure_column("devices", "consecutive_successes", "INTEGER DEFAULT 0")
    # Indexes added after the original release (create_all only creates
    # indexes for newly created tables).
    _ensure_indexes()
    # ip_reservations table is created by create_all above (new model).
    from .security import hash_password, verify_password
    with SessionLocal() as session:
        if not session.query(User).first():
            raw_password = config.DEFAULT_ADMIN_PASSWORD
            generated = False
            if not raw_password:
                raw_password = secrets.token_urlsafe(24)
                generated = True
            session.add(User(
                username="admin",
                password_hash=hash_password(raw_password),
                role="admin",
            ))
            session.commit()
            if generated:
                try:
                    config.INITIAL_ADMIN_PASSWORD_FILE.parent.mkdir(parents=True, exist_ok=True)
                    config.INITIAL_ADMIN_PASSWORD_FILE.write_text(raw_password + "\n")
                    try:
                        config.INITIAL_ADMIN_PASSWORD_FILE.chmod(0o600)
                    except OSError:  # pragma: no cover - Windows ACLs
                        pass
                except OSError as exc:  # pragma: no cover
                    logging.getLogger("openlms.db").error(
                        "admin password generated but could not be persisted: %s", exc)
                logging.getLogger("openlms.db").warning(
                    "No OPENLMS_ADMIN_PASSWORD set. Generated a one-time admin "
                    "password in %s — log in and change it, then delete that file.",
                    config.INITIAL_ADMIN_PASSWORD_FILE,
                )
        else:
            admin = session.query(User).filter_by(username="admin").first()
            if admin and verify_password("admin123", admin.password_hash):
                logging.getLogger("openlms.db").warning(
                    "SECURITY: the 'admin' account still uses the legacy default "
                    "password. Change it now via Admin → Users."
                )
