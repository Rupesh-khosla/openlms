"""Run the OpenLMS web server.

Usage:
    python -m openlms.run            # start with demo data (first run seeds it)
    python -m openlms.run --no-demo  # start without seeding demo data
    python -m openlms.run --seed-only # seed data and exit (no server)
"""
from __future__ import annotations

import argparse
import signal
import socket
import sys

import uvicorn

from . import config
from .app_startup import bootstrap


def _check_port(host: str, port: int) -> None:
    """Raise if the port is already in use."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError as exc:
            pid = _find_pid_on_port(port)
            hint = f" (PID {pid})" if pid else ""
            print(
                f"\n  ERROR: Port {port} is already in use{hint}.\n"
                f"  Kill the existing process or use --port <other>.\n",
                file=sys.stderr,
            )
            sys.exit(1)


def _find_pid_on_port(port: int) -> int | None:
    """Return the PID listening on *port*, or None."""
    import subprocess
    try:
        out = subprocess.check_output(
            ["netstat", "-ano"], text=True, stderr=subprocess.DEVNULL
        )
        for line in out.splitlines():
            if f":{port}" in line and "LISTENING" in line:
                return int(line.split()[-1])
    except Exception:
        pass
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="OpenLMS server")
    parser.add_argument("--no-demo", action="store_true", help="skip demo data seeding")
    parser.add_argument("--seed-only", action="store_true", help="seed data and exit")
    parser.add_argument("--host", default=config.HOST)
    parser.add_argument("--port", type=int, default=config.PORT)
    args = parser.parse_args()

    bootstrap(with_demo=not args.no_demo)
    if args.seed_only:
        print("Data seeded. Starting server anyway is omitted (--seed-only exits).")
        return

    _check_port(args.host, args.port)

    # Install signal handlers for clean shutdown
    def _handle_sigint(sig, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _handle_sigint)

    print(f"\n  OpenLMS running on http://{args.host}:{args.port}")
    if config.DEFAULT_ADMIN_PASSWORD:
        print("  Login:    admin (password from OPENLMS_ADMIN_PASSWORD)")
    elif config.INITIAL_ADMIN_PASSWORD_FILE.exists():
        print(f"  Login:    admin / see {config.INITIAL_ADMIN_PASSWORD_FILE}")
    else:
        print("  Login:    admin (set OPENLMS_ADMIN_PASSWORD or change the password in the UI)")
    print(f"  Syslog:   UDP port {config.SYSLOG_PORT}")
    print(f"\n  Press Ctrl+C to stop the server.\n")
    print("=" * 48)

    try:
        uvicorn.run(
            "openlms.webapp.app:create_app",
            factory=True,
            host=args.host,
            port=args.port,
            log_level="info",
        )
    except KeyboardInterrupt:
        print("\n\n  Server stopped.")
    except SystemExit:
        raise
    except Exception as exc:
        print(f"\n  FATAL: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
