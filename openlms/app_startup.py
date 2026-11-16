"""Startup bootstrap shared by CLI entry points."""
from __future__ import annotations

import logging

from .db import init_db
from .services.jobs import reconcile_stuck_jobs, seed_default_jobs
from .services.seeder import seed_demo

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")


def bootstrap(with_demo: bool = True) -> None:
    init_db()
    reconcile_stuck_jobs()
    seed_default_jobs()
    if with_demo:
        from .db import Device, SessionLocal
        with SessionLocal() as session:
            has_devices = session.query(Device).count() > 0
        if not has_devices:
            seed_demo()
            with SessionLocal() as session:
                seeded_devices = session.query(Device).count()
            logging.getLogger("openlms").info(
                "demo data seeded: %d devices", seeded_devices
            )
    # Tier classification (NULL roles only; manual overrides untouched).
    try:
        from .services.classify import classify_all
        classify_all()
    except Exception as exc:  # pragma: no cover - never block startup
        logging.getLogger("openlms").warning("device tier classification failed: %s", exc)
