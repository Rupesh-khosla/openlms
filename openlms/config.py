"""Central configuration for OpenLMS.

All values can be overridden with environment variables (OPENLMS_ prefix).
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("OPENLMS_DATA_DIR", BASE_DIR / "data"))
CONFIG_ARCHIVE_DIR = DATA_DIR / "configs"
BACKUP_DIR = DATA_DIR / "backups"
LOG_DIR = DATA_DIR / "logs"
SYSLOG_ARCHIVE_DIR = Path(
    os.getenv("OPENLMS_SYSLOG_ARCHIVE_DIR", DATA_DIR / "syslog")
)

# --- Web server ---
HOST = os.getenv("OPENLMS_HOST", "0.0.0.0")
PORT = int(os.getenv("OPENLMS_PORT", "8000"))

# --- Security ---
SECRET_KEY = os.getenv("OPENLMS_SECRET_KEY", "")  # set in app startup if empty
SESSION_COOKIE = "openlms_session"
# How long a session may sit idle before it expires. Active use pushes the
# deadline out (see SESSION_REFRESH_SECONDS), so this is effectively a
# "signed out after N days of inactivity" window rather than a hard cap from
# the moment of login. Default: 7 days.
SESSION_TTL_SECONDS = int(os.getenv("OPENLMS_SESSION_TTL", str(7 * 24 * 3600)))
# While a session is in active use, renew its deadline at most this often.
# Set to 0 to enforce a strict fixed lifetime from login instead.
SESSION_REFRESH_SECONDS = int(os.getenv("OPENLMS_SESSION_REFRESH", str(3600)))
# Session cookies are HTTP-only by default. Enable OPENLMS_COOKIE_SECURE=1 when
# the app is served over HTTPS (it must be set behind a TLS terminator too).
COOKIE_SECURE = os.getenv("OPENLMS_COOKIE_SECURE", "0").lower() in ("1", "true", "yes", "on")
# Fernet key used to encrypt device credentials at rest.  If unset a key is
# generated on first start and persisted to the data directory.
CREDENTIAL_KEY_FILE = DATA_DIR / ".credential_key"
# Written only when the server has to bootstrap an admin account without
# OPENLMS_ADMIN_PASSWORD. Read it once, log in, then change the password.
INITIAL_ADMIN_PASSWORD_FILE = DATA_DIR / "initial_admin_password.txt"

# --- Safety limits ---
# Hard cap on a single range-discovery request. /24 = 254 hosts, a /20 = 4094.
MAX_DISCOVERY_HOSTS = int(os.getenv("OPENLMS_MAX_DISCOVERY_HOSTS", "4096"))
# Concurrent SSE streams allowed per process before new connections get 503.
SSE_MAX_CONNECTIONS = int(os.getenv("OPENLMS_SSE_MAX_CONNECTIONS", "100"))

# --- Database ---
DATABASE_URL = os.getenv("OPENLMS_DATABASE_URL", f"sqlite:///{DATA_DIR / 'openlms.db'}")

# Database connection pooling (for PostgreSQL)
DB_POOL_SIZE = int(os.getenv("OPENLMS_DB_POOL_SIZE", "5"))
DB_MAX_OVERFLOW = int(os.getenv("OPENLMS_DB_MAX_OVERFLOW", "10"))
DB_POOL_TIMEOUT = int(os.getenv("OPENLMS_DB_POOL_TIMEOUT", "30"))
DB_POOL_RECYCLE = int(os.getenv("OPENLMS_DB_POOL_RECYCLE", "1800"))

# --- Networking ---
SYSLOG_PORT = int(os.getenv("OPENLMS_SYSLOG_PORT", "5140"))  # 514 needs root; use high port by default
SYSLOG_BIND = os.getenv("OPENLMS_SYSLOG_BIND", "0.0.0.0")
POLL_INTERVAL = int(os.getenv("OPENLMS_POLL_INTERVAL", "60"))  # seconds
STP_POLL_INTERVAL = int(os.getenv("OPENLMS_STP_POLL_INTERVAL", "120"))
TRACKING_INTERVAL = int(os.getenv("OPENLMS_TRACKING_INTERVAL", "300"))  # MAC/ARP collection
ROUTE_INTERVAL = int(os.getenv("OPENLMS_ROUTE_INTERVAL", "600"))  # routing table collection
DNS_CACHE_TTL_MINUTES = int(os.getenv("OPENLMS_DNS_TTL_MIN", "60"))  # PTR cache lifetime
DNS_TIMEOUT_SECONDS = float(os.getenv("OPENLMS_DNS_TIMEOUT", "1.5"))  # per-lookup timeout
DISCOVERY_DEPTH = int(os.getenv("OPENLMS_DISCOVERY_DEPTH", "3"))

# --- Notifications ---
SMTP_HOST = os.getenv("OPENLMS_SMTP_HOST", "")
SMTP_PORT = int(os.getenv("OPENLMS_SMTP_PORT", "25"))
SMTP_FROM = os.getenv("OPENLMS_SMTP_FROM", "openlms@localhost")
SMTP_USER = os.getenv("OPENLMS_SMTP_USER", "")
SMTP_PASSWORD = os.getenv("OPENLMS_SMTP_PASSWORD", "")
WEBHOOK_URL = os.getenv("OPENLMS_WEBHOOK_URL", "")

# --- Misc ---
# Fail closed: never ship a known default credential. When this is empty on a
# fresh database the server generates a random one-time password and writes it
# to INITIAL_ADMIN_PASSWORD_FILE.
DEFAULT_ADMIN_PASSWORD = os.getenv("OPENLMS_ADMIN_PASSWORD", "")
REPORTS = {"format": ["json", "csv"]}

# Device drivers — SSH is the default, Telnet is opt-in per device.
NETMIKO_SSH_DEVICE_TYPES = {
    "ios": "cisco_ios",
    "ios-xe": "cisco_ios",
    "ios-xr": "cisco_xr",
    "nx-os": "cisco_nxos",
    "asa": "cisco_asa",
}
NETMIKO_TELNET_DEVICE_TYPES = {
    "ios": "cisco_ios_telnet",
    "ios-xe": "cisco_ios_telnet",
    "ios-xr": "cisco_xr_telnet",
    "nx-os": "cisco_nxos_telnet",
    "asa": "cisco_asa_telnet",
}

for _d in (DATA_DIR, CONFIG_ARCHIVE_DIR, BACKUP_DIR, LOG_DIR, SYSLOG_ARCHIVE_DIR):
    _d.mkdir(parents=True, exist_ok=True)

if not SECRET_KEY:
    _sk_file = DATA_DIR / ".secret_key"
    if _sk_file.exists():
        SECRET_KEY = _sk_file.read_text().strip()
    else:
        SECRET_KEY = secrets.token_hex(32)
        _sk_file.write_text(SECRET_KEY)
        try:
            _sk_file.chmod(0o600)
        except OSError:  # pragma: no cover - Windows ACLs, best effort
            pass
