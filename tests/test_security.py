"""Security regressions: password hashing, role matrix, discovery bounds, SSE."""
from __future__ import annotations

import time

import pytest

from openlms.db import Device, SessionLocal, User
from openlms.security import (
    hash_password, password_needs_rehash, verify_password,
)


# --------------------------------------------------------------------------- #
# password hashing
# --------------------------------------------------------------------------- #

def test_password_hash_is_salted_and_verified():
    first = hash_password("correct horse battery staple")
    second = hash_password("correct horse battery staple")
    assert first != second, "identical passwords must not share a hash"
    assert first.startswith("pbkdf2_sha256$")
    assert verify_password("correct horse battery staple", first)
    assert not verify_password("wrong password", first)
    assert not verify_password("", first)
    assert not verify_password("anything", "not-a-hash")
    assert not password_needs_rehash(first)


def test_legacy_password_hash_still_verifies_and_is_upgraded():
    # Format produced by the pre-hardening implementation.
    import base64
    import hashlib
    salt = base64.b64encode(hashlib.sha256(b"legacy-pass" + b"openlms").digest()[:16]).decode()
    digest = hashlib.pbkdf2_hmac("sha256", b"legacy-pass", salt.encode(), 100_000).hex()
    stored = f"pbkdf2${salt}${digest}"
    assert verify_password("legacy-pass", stored)
    assert not verify_password("other", stored)
    assert password_needs_rehash(stored), "legacy hashes must be rehashed on login"


# --------------------------------------------------------------------------- #
# role matrix
# --------------------------------------------------------------------------- #

def _make_user(role: str) -> str:
    username = f"test-{role}-{int(time.time() * 1000)}"
    with SessionLocal() as session:
        session.add(User(
            username=username,
            password_hash=hash_password("TestPass!123"),
            role=role,
        ))
        session.commit()
    return username


def _login(client, username: str) -> None:
    resp = client.post("/api/auth/login", json={
        "username": username, "password": "TestPass!123",
    })
    assert resp.status_code == 200, resp.text


def test_viewer_is_read_only_and_operator_can_mutate(client):
    viewer = _make_user("viewer")
    operator = _make_user("operator")
    ip = f"10.250.{int(time.time()) % 250}.77"
    try:
        _login(client, viewer)
        assert client.post("/api/devices", json={
            "name": "viewer-denied", "mgmt_ip": ip,
        }).status_code == 403
        assert client.post("/api/poll").status_code == 403

        _login(client, operator)
        created = client.post("/api/devices", json={
            "name": "operator-created", "mgmt_ip": ip,
        })
        assert created.status_code == 200, created.text
        assert created.json()["name"] == "operator-created"

        # Destructive admin-only actions stay admin-only.
        assert client.delete(f"/api/devices/{created.json()['id']}").status_code == 403
    finally:
        with SessionLocal() as session:
            device = session.query(Device).filter_by(mgmt_ip=ip).first()
            if device:
                session.delete(device)
            session.query(User).filter(User.username.in_([viewer, operator])).delete(
                synchronize_session=False)
            session.commit()


def test_live_events_require_login(client):
    client.cookies.clear()
    resp = client.get("/api/events/live")
    assert resp.status_code == 401


# --------------------------------------------------------------------------- #
# discovery bounds
# --------------------------------------------------------------------------- #

def test_discovery_rejects_oversized_ranges():
    from openlms.services.discovery import parse_ip_range

    assert parse_ip_range("10.0.0.5") == ["10.0.0.5"]
    assert len(parse_ip_range("10.0.0.0/30")) == 2
    with pytest.raises(ValueError):
        parse_ip_range("10.0.0.0/8")
    with pytest.raises(ValueError):
        parse_ip_range("0.0.0.0-255.255.255.255")
    with pytest.raises(ValueError):
        parse_ip_range("not-an-ip")
    with pytest.raises(ValueError):
        parse_ip_range("10.0.0.1,not-an-ip")


def test_range_discovery_endpoint_is_bounded(client):
    resp = client.post("/api/discovery/range", json={"ip_range": "10.0.0.0/8"})
    assert resp.status_code == 400
    assert "limit" in resp.json()["detail"].lower()


# --------------------------------------------------------------------------- #
# protocol selection
# --------------------------------------------------------------------------- #

def test_ssh_driver_honors_protocol_choice():
    from openlms.drivers.base import DeviceAccess
    from openlms.drivers.ssh_driver import SSHDriver

    access = DeviceAccess(mgmt_ip="192.0.2.10", username="u", password="p",
                          platform="ios")
    assert SSHDriver(access, use_telnet=False)._device_type() == "cisco_ios"
    assert SSHDriver(access, use_telnet=True)._device_type() == "cisco_ios_telnet"
