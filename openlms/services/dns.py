"""Reverse-DNS enrichment service with a persistent cache.

Resolves PTR records for IPs seen in User Tracking / IPAM, caches results in
the database (including negative results), honours a per-lookup timeout, and
is gated by the `dns_enabled` Admin setting (default: off, so offline labs
never stall on resolver timeouts).
"""
from __future__ import annotations

import logging
import socket
from datetime import timedelta
from typing import Iterable

from ..db import DnsCache, SessionLocal, utcnow, commit_with_retry
from .. import config
from .settings import get_setting, set_setting

log = logging.getLogger("openlms.dns")

DNS_ENABLED_KEY = "dns.enabled"
DEFAULT_TTL_MINUTES = int(config.DNS_CACHE_TTL_MINUTES)
NEGATIVE_TTL_MINUTES = max(1, DEFAULT_TTL_MINUTES // 4)
RESOLVE_TIMEOUT = float(config.DNS_TIMEOUT_SECONDS)
MAX_LOOKUPS_PER_CALL = 50  # bound work per request/job pass


def dns_enabled() -> bool:
    return get_setting(DNS_ENABLED_KEY, "0") == "1"


def set_dns_enabled(enabled: bool) -> None:
    """Convenience: enable or disable DNS enrichment."""
    set_setting(DNS_ENABLED_KEY, "1" if enabled else "0")


# --------------------------------------------------------------------------- #
# resolution + cache
# --------------------------------------------------------------------------- #

def _resolve(ip: str) -> str:
    """Blocking PTR lookup with a hard timeout. Returns hostname or \"\"."""
    try:
        hostname, _aliases, _addrs = socket.gethostbyaddr(ip)
        return hostname.rstrip(".").lower()
    except (socket.herror, socket.gaierror, OSError):
        return ""
    except Exception:  # never let enrichment break a page render
        return ""


def resolve_ips(ips: Iterable[str], populate_missing: bool | None = None) -> dict[str, str | None]:
    """Return {ip: hostname-or-None} from cache, resolving cache misses.

    populate_missing: override the dns_enabled gate for lookups of IPs not in
    cache (None = follow the setting).  Cached rows are always returned.
    """
    wanted = list(dict.fromkeys(ip for ip in ips if ip))
    if not wanted:
        return {}

    now = utcnow()
    results: dict[str, str | None] = {}
    missing: list[str] = []

    with SessionLocal() as session:
        rows = {r.ip: r for r in session.query(DnsCache).filter(DnsCache.ip.in_(wanted)).all()}
        for ip in wanted:
            row = rows.get(ip)
            if row is None:
                missing.append(ip)
                continue
            ttl = NEGATIVE_TTL_MINUTES if not row.hostname else DEFAULT_TTL_MINUTES
            if row.resolved_at and now - row.resolved_at < timedelta(minutes=ttl):
                results[ip] = row.hostname or None
            else:
                missing.append(ip)

        if missing and (dns_enabled() if populate_missing is None else populate_missing):
            for ip in missing[:MAX_LOOKUPS_PER_CALL]:
                hostname = _resolve(ip)
                row = session.get(DnsCache, ip)
                if row is None:
                    row = DnsCache(ip=ip)
                    session.add(row)
                row.hostname = hostname
                row.resolved_at = now
                results[ip] = hostname or None
            commit_with_retry(session)

    for ip in missing:
        results.setdefault(ip, None)
    return results


def enrich_rows(rows: list[dict], ip_key: str = "ip",
                hostname_key: str = "hostname") -> list[dict]:
    """Add hostname to each row dict using the cache (respecting the toggle)."""
    ips = [r.get(ip_key) for r in rows if r.get(ip_key)]
    if not ips:
        return rows
    resolved = resolve_ips(ips)
    for r in rows:
        ip = r.get(ip_key)
        r[hostname_key] = resolved.get(ip) if ip else None
    return rows


def cache_stats() -> dict:
    with SessionLocal() as session:
        total = session.query(DnsCache).count()
        positive = session.query(DnsCache).filter(DnsCache.hostname != "").count()
    return {"entries": total, "resolved": positive, "negative": total - positive}


def clear_cache() -> int:
    with SessionLocal() as session:
        n = session.query(DnsCache).count()
        session.query(DnsCache).delete()
        commit_with_retry(session)
    return n
