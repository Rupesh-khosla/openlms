"""Reverse-DNS enrichment tests: cache, TTL, toggle, seeder, integration."""
from __future__ import annotations

from datetime import timedelta

import pytest

from openlms.db import DnsCache, SessionLocal, utcnow
from openlms.services import dns, ipam, tracking
from openlms.services.seeder import seed_dns_cache


@pytest.fixture(autouse=True)
def clean_dns_state(database):
    """Reset the dns_enabled setting and cache after each test."""
    yield
    dns.set_setting(dns.DNS_ENABLED_KEY, "0")
    with SessionLocal() as session:
        session.query(DnsCache).delete()
        session.commit()


def _put(ip: str, hostname: str, age_minutes: int = 0) -> None:
    with SessionLocal() as session:
        row = session.get(DnsCache, ip)
        if row is None:
            row = DnsCache(ip=ip)
            session.add(row)
        row.hostname = hostname
        row.resolved_at = utcnow() - timedelta(minutes=age_minutes)
        session.commit()


# --------------------------------------------------------------------------- #
# service: cache + TTL + toggle
# --------------------------------------------------------------------------- #

def test_cache_hit_returns_hostname(database):
    _put("10.1.2.3", "host-a.lab.local")
    result = dns.resolve_ips(["10.1.2.3"], populate_missing=False)
    assert result == {"10.1.2.3": "host-a.lab.local"}


def test_fresh_negative_cache_is_not_re_resolved(database, monkeypatch):
    _put("10.1.2.4", "", age_minutes=0)
    monkeypatch.setattr(dns, "_resolve", lambda ip: "should-not-run")
    result = dns.resolve_ips(["10.1.2.4"])
    assert result == {"10.1.2.4": None}


def test_stale_positive_row_is_re_resolved(database, monkeypatch):
    _put("10.1.2.5", "old.lab.local", age_minutes=dns.DEFAULT_TTL_MINUTES + 10)
    calls = []
    monkeypatch.setattr(dns, "_resolve", lambda ip: calls.append(ip) or "new.lab.local")
    result = dns.resolve_ips(["10.1.2.5"], populate_missing=True)
    assert calls == ["10.1.2.5"]
    assert result["10.1.2.5"] == "new.lab.local"
    # cache was refreshed
    with SessionLocal() as session:
        assert session.get(DnsCache, "10.1.2.5").hostname == "new.lab.local"


def test_toggle_off_blocks_lookups(database, monkeypatch):
    # Ensure clean starting state
    dns.set_setting(dns.DNS_ENABLED_KEY, "0")
    with SessionLocal() as s:
        s.query(DnsCache).delete()
        s.commit()
    monkeypatch.setattr(dns, "_resolve", lambda ip: "leak.lab.local")
    assert not dns.dns_enabled()  # default off
    result = dns.resolve_ips(["10.1.2.6"])
    assert result == {"10.1.2.6": None}  # no lookup happened


def test_toggle_on_allows_lookups(database, monkeypatch):
    dns.set_setting(dns.DNS_ENABLED_KEY, "1")
    monkeypatch.setattr(dns, "_resolve", lambda ip: "leak.lab.local")
    result = dns.resolve_ips(["10.1.2.7"])
    assert result == {"10.1.2.7": "leak.lab.local"}
    with SessionLocal() as session:
        assert session.get(DnsCache, "10.1.2.7").hostname == "leak.lab.local"


def test_resolve_failure_negative_caches(database, monkeypatch):
    dns.set_setting(dns.DNS_ENABLED_KEY, "1")
    monkeypatch.setattr(dns, "_resolve", lambda ip: "")
    result = dns.resolve_ips(["10.1.2.8"])
    assert result == {"10.1.2.8": None}
    with SessionLocal() as session:
        row = session.get(DnsCache, "10.1.2.8")
        assert row is not None and row.hostname == ""


def test_enrich_rows_attaches_hostnames(database):
    _put("10.1.2.9", "svc-09.lab.local")
    rows = [{"ip": "10.1.2.9", "mac": "aa"}, {"ip": "10.1.2.99", "mac": "bb"},
            {"mac": "cc"}]
    out = dns.enrich_rows(rows)
    assert out[0]["hostname"] == "svc-09.lab.local"
    assert out[1]["hostname"] is None
    assert out[2]["hostname"] is None


def test_cache_stats_and_clear(database):
    # Ensure clean starting state
    with SessionLocal() as s:
        s.query(DnsCache).delete()
        s.commit()
    _put("10.1.2.10", "a.lab.local")
    _put("10.1.2.11", "")
    assert dns.cache_stats() == {"entries": 2, "resolved": 1, "negative": 1}
    assert dns.clear_cache() == 2
    assert dns.cache_stats()["entries"] == 0


# --------------------------------------------------------------------------- #
# seeder
# --------------------------------------------------------------------------- #

def test_seed_dns_cache_populates_and_enables(database):
    # Ensure clean starting state so seed_dns_cache sees empty table
    dns.set_setting(dns.DNS_ENABLED_KEY, "0")
    with SessionLocal() as s:
        s.query(DnsCache).delete()
        s.commit()
    assert seed_dns_cache() == 12
    assert dns.dns_enabled()
    with SessionLocal() as session:
        row = session.get(DnsCache, "10.10.0.102")
        assert row is not None and row.hostname == "pc-01.lab.local"
    # idempotent: a second seed writes nothing
    assert seed_dns_cache() == 0


def test_seed_demo_includes_dns(seeded):
    assert seeded["dns_seeded"] == 12


# --------------------------------------------------------------------------- #
# integration: tracking + IPAM show hostnames
# --------------------------------------------------------------------------- #

def test_tracking_search_by_hostname(seeded, client):
    tracking.collect_all()
    result = client.get("/api/tracking/search?q=pc-01").json()
    assert result["entries"]
    row = result["entries"][0]
    assert row["mac"] == "0050.56aa.0102"  # pc-01
    assert row["hostname"] == "pc-01.lab.local"
    assert row["port"] == "Fa0/1"


def test_tracking_endpoints_carry_hostname(seeded, client):
    tracking.collect_all()
    rows = client.get("/api/tracking/endpoints").json()
    pc01 = next(r for r in rows if r["mac"] == "0050.56aa.0102")
    assert pc01["hostname"] == "pc-01.lab.local"


def test_tracking_port_view_carries_hostname(seeded, client):
    tracking.collect_all()
    view = client.get("/api/tracking/port/acc-sw-01/Fa0/1").json()
    assert view["endpoints"][0]["hostname"] == "pc-01.lab.local"


def test_ipam_search_carries_hostname(seeded, client):
    tracking.collect_all()
    rows = client.get("/api/ipam/search?q=10.10.0.101").json()
    assert rows
    assert rows[0]["hostname"] == "server-01.lab.local"


def test_ipam_subnet_detail_carries_hostname(seeded, client):
    tracking.collect_all()
    detail = client.get("/api/ipam/subnet/10.10.0.0%2F24").json()
    assert detail["entries"]
    assert any(e["ip"] == "10.10.0.101" and e["hostname"] == "server-01.lab.local"
               for e in detail["entries"])


# --------------------------------------------------------------------------- #
# admin toggle UI
# --------------------------------------------------------------------------- #

def test_admin_toggle_off_hides_new_lookups_but_keeps_cache(seeded, client,
                                                           monkeypatch):
    # start enabled (seeded), then disable via the Admin form
    r = client.post("/admin/settings/dns", data={"enabled": ""}, follow_redirects=False)
    assert r.status_code == 303
    assert not dns.dns_enabled()
    # cached hostnames still display
    tracking.collect_all()
    rows = client.get("/api/tracking/endpoints").json()
    pc01 = next(r for r in rows if r["mac"] == "0050.56aa.0102")
    assert pc01["hostname"] == "pc-01.lab.local"


def test_admin_page_shows_dns_panel(seeded, client):
    r = client.get("/admin")
    assert r.status_code == 200
    assert b"Reverse-DNS" in r.content
    assert b"/admin/settings/dns" in r.content


def test_clear_cache_route(seeded, client):
    r = client.post("/admin/settings/dns/cache/clear", follow_redirects=False)
    assert r.status_code == 303
    assert dns.cache_stats()["entries"] == 0