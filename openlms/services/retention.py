"""Data retention: bounded growth for history/metric tables.

The app writes STP snapshots, metrics, syslog, topology events and job runs
continuously. Without pruning those tables grow without bound (the live
database reached >1.3 GB). This module deletes old rows in small committed
batches so the scheduler never holds a long write lock.

Run manually::

    python -m openlms.services.retention
"""
from __future__ import annotations

import gzip
import logging
import os
import re
import shutil
import time
from contextlib import suppress
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import and_, func

from .. import config
from ..db import (
    Alert, ConfigVersion, InterfaceCounter, JobRun, Metric, SessionLocal,
    StpHistory, SyslogMessage, TopologyEvent, commit_with_retry, utcnow,
)
from .settings import get_setting_bool, get_setting_int

log = logging.getLogger("openlms.retention")

_BATCH_SIZE = 5000
_MAX_BATCHES = 40        # per table per run; keeps a single prune bounded
_BATCH_DEADLINE = 20.0   # seconds of wall clock per table per run
_BATCH_SLEEP = 0.05      # yield the SQLite writer between batches


def _delete_batches(session, model, condition, batch_size: int = _BATCH_SIZE,
                    max_batches: int = _MAX_BATCHES, order_by=None,
                    deadline_seconds: float = _BATCH_DEADLINE) -> int:
    """Delete rows matching *condition* in small committed batches.

    Orders by the indexed timestamp column rather than the primary key so
    SQLite can seek straight to the cutoff instead of scanning the whole
    table, and stops after a bounded wall-clock budget so one prune cannot
    monopolise the single SQLite writer.
    """
    deleted = 0
    started = time.monotonic()
    order = order_by if order_by is not None else model.id
    for _ in range(max_batches):
        if time.monotonic() - started >= deadline_seconds:
            log.info("retention: batch budget reached after %d rows", deleted)
            break
        ids = [
            row[0]
            for row in session.query(model.id).filter(condition)
            .order_by(order).limit(batch_size).all()
        ]
        if not ids:
            break
        deleted += session.query(model).filter(model.id.in_(ids)).delete(
            synchronize_session=False)
        if not commit_with_retry(session):
            log.warning("retention: commit failed (database busy); stopping batch")
            session.rollback()
            break
        time.sleep(_BATCH_SLEEP)
    return deleted


def _prune_old(session, model, column, days: int, label: str,
               extra_conditions=()) -> int:
    if days <= 0:
        return 0
    cutoff = utcnow() - timedelta(days=days)
    conditions = [column.isnot(None), column < cutoff, *extra_conditions]
    n = _delete_batches(session, model, and_(*conditions), order_by=column)
    if n:
        log.info("retention: pruned %d %s rows older than %d days", n, label, days)
    return n


def prune_config_versions(session, keep: int) -> int:
    """Keep at most *keep* configuration versions per device."""
    if keep <= 0:
        return 0
    deleted = 0
    device_ids = [row[0] for row in session.query(ConfigVersion.device_id).distinct()]
    for device_id in device_ids:
        keep_ids = [
            row[0]
            for row in session.query(ConfigVersion.id)
            .filter(ConfigVersion.device_id == device_id)
            .order_by(ConfigVersion.version.desc())
            .limit(keep)
            .all()
        ]
        if not keep_ids:
            continue
        n = session.query(ConfigVersion).filter(
            ConfigVersion.device_id == device_id,
            ~ConfigVersion.id.in_(keep_ids),
        ).delete(synchronize_session=False)
        if n:
            deleted += n
            # Commit per device: one big cross-device delete would hold the
            # SQLite write lock while the whole fleet is processed.
            if not commit_with_retry(session):
                log.warning("retention: config-version commit failed (database busy)")
                session.rollback()
                break
    if deleted:
        log.info("retention: pruned %d old config versions (keep=%d/device)",
                 deleted, keep)
    return deleted


def prune_config_archives(keep: int) -> int:
    """Delete archived ``vN.cfg`` files beyond the newest *keep* per device.

    The database keeps the newest config versions, but the files on disk were
    never pruned, so a long-running install accumulates gigabytes under
    ``data/configs``. Returns the number of files removed.
    """
    if keep <= 0:
        return 0
    root = config.CONFIG_ARCHIVE_DIR
    if not root.exists():
        return 0
    removed = 0
    for device_dir in root.iterdir():
        if not device_dir.is_dir():
            continue
        versions: list[tuple[int, Any]] = []
        for path in device_dir.glob("v*.cfg"):
            match = re.fullmatch(r"v(\d+)\.cfg", path.name)
            if match:
                versions.append((int(match.group(1)), path))
        versions.sort(key=lambda item: item[0], reverse=True)
        for _, path in versions[keep:]:
            try:
                path.unlink()
                removed += 1
            except OSError:
                log.warning("retention: could not remove config archive %s", path)
        try:
            if not any(device_dir.iterdir()):
                device_dir.rmdir()
        except OSError:
            pass
    if removed:
        log.info("retention: pruned %d config archive files (keep=%d/device)",
                 removed, keep)
    return removed


def prune_syslog_archives(archive_days: int, compress_after_days: int,
                          today: date | None = None) -> dict[str, int]:
    """Compress and delete daily syslog archive files.

    ``data/syslog/<device>/YYYY-MM-DD.log`` files older than
    *compress_after_days* become ``.log.gz``; files older than
    *archive_days* are deleted. Empty device folders are removed. Open
    archive handles are closed first so Windows can rename/delete them.
    """
    result = {"compressed": 0, "removed": 0}
    if archive_days <= 0:
        return result

    from . import syslog_archive

    root = syslog_archive.archive_root()
    if not root.exists():
        return result

    if today is None:
        today = datetime.now(syslog_archive.configured_timezone()).date()

    # Close handles before touching files. The listener only writes today's
    # file, which retention never compresses or deletes, so pruning old files
    # cannot race with a new write and does not hold the ingest lock.
    syslog_archive.close_all()

    for path in sorted(root.rglob("*.log*")):
        if not path.is_file():
            continue
        match = _ARCHIVE_NAME.match(path.name)
        if not match:
            continue
        try:
            file_day = date(int(match.group(1)), int(match.group(2)),
                            int(match.group(3)))
        except ValueError:
            log.warning("retention: ignoring malformed syslog archive %s", path)
            continue
        age_days = (today - file_day).days

        if age_days >= archive_days:
            try:
                path.unlink()
                result["removed"] += 1
            except OSError:
                log.warning("retention: could not remove syslog archive %s", path)
            continue

        if (compress_after_days > 0 and age_days >= compress_after_days
                and not path.name.endswith(".gz")
                and _gzip_archive(path)):
            result["compressed"] += 1

    _remove_empty_dirs(root)

    if result["removed"] or result["compressed"]:
        log.info("retention: syslog archive compressed=%d removed=%d",
                 result["compressed"], result["removed"])
    return result


_ARCHIVE_NAME = re.compile(r"^(\d{4})-(\d{2})-(\d{2})\.log(?:\.gz)?$")


def _gzip_archive(path) -> bool:
    """Compress *path* to ``<name>.gz`` and remove the original on success."""
    dest = path.with_suffix(path.suffix + ".gz")
    if dest.exists():
        log.warning("retention: gzip target already exists, leaving %s", path)
        return False
    tmp = dest.with_name(dest.name + ".tmp")
    try:
        with path.open("rb") as src, gzip.open(tmp, "wb", compresslevel=6) as dst:
            shutil.copyfileobj(src, dst)
        os.replace(tmp, dest)
        path.unlink()
        return True
    except OSError:
        log.warning("retention: could not compress syslog archive %s", path)
        with suppress(OSError):
            tmp.unlink()
        return False


def _remove_empty_dirs(root) -> None:
    directories = [p for p in root.rglob("*") if p.is_dir()]
    for directory in sorted(directories, key=lambda p: len(p.parts), reverse=True):
        try:
            if not any(directory.iterdir()):
                directory.rmdir()
        except OSError:
            pass


def prune(retention_days: dict[str, int] | None = None) -> dict[str, Any]:
    """Prune all history tables according to the current settings.

    Returns a dict of table -> deleted rows so the scheduler run result and
    tests can assert what happened.
    """
    if not get_setting_bool("retention.enabled", True):
        return {"status": "disabled"}

    days = retention_days or {}
    alerts_days = days.get("alerts", get_setting_int("retention.alerts_days", 30))
    stp_days = days.get("stp_history", get_setting_int("retention.stp_history_days", 30))
    metrics_days = days.get("metrics", get_setting_int("retention.metrics_days", 30))
    syslog_days = days.get("syslog", get_setting_int("retention.syslog_days", 30))
    topo_days = days.get("topology_events",
                         get_setting_int("retention.topology_events_days", 30))
    job_days = days.get("job_runs", get_setting_int("retention.job_runs_days", 30))
    counters_days = days.get("interface_counters",
                             get_setting_int("counters.retention_days", 7))
    keep_versions = get_setting_int("retention.config_versions_per_device", 20)

    removed: dict[str, int] = {}
    with SessionLocal() as session:
        # Only cleared alerts are pruned; active/acknowledged rows are state.
        removed["alerts"] = _prune_old(
            session, Alert, Alert.cleared_at, alerts_days, "cleared alerts",
            extra_conditions=(Alert.status == "cleared",),
        )
        removed["stp_history"] = _prune_old(
            session, StpHistory, StpHistory.recorded_at, stp_days, "stp_history")
        removed["metrics"] = _prune_old(
            session, Metric, Metric.recorded_at, metrics_days, "metrics")
        removed["syslog_messages"] = _prune_old(
            session, SyslogMessage, SyslogMessage.received_at, syslog_days,
            "syslog_messages")
        removed["topology_events"] = _prune_old(
            session, TopologyEvent, TopologyEvent.occurred_at, topo_days,
            "topology_events")
        removed["job_runs"] = _prune_old(
            session, JobRun, JobRun.started_at, job_days, "job_runs",
            extra_conditions=(JobRun.status != "running",),
        )
        removed["interface_counters"] = _prune_old(
            session, InterfaceCounter, InterfaceCounter.recorded_at,
            counters_days, "interface_counters")
        removed["config_versions"] = prune_config_versions(session, keep_versions)

    # Files are pruned outside the database session so a slow disk never holds
    # the SQLite writer.
    removed["config_archives"] = prune_config_archives(keep_versions)
    archive = prune_syslog_archives(
        get_setting_int("retention.syslog_archive_days", 120),
        get_setting_int("retention.syslog_compress_after_days", 7),
    )
    removed["syslog_archive_files"] = archive["removed"]
    removed["syslog_archives_compressed"] = archive["compressed"]

    total = sum(removed.values())
    log.info("retention: %d items pruned (%s)", total,
             ", ".join(f"{k}={v}" for k, v in removed.items() if v))
    return {"status": "ok", "deleted": removed, "total": total}


def table_counts() -> dict[str, int]:
    """Row counts for the tracked tables (used by the UI / diagnostics)."""
    with SessionLocal() as session:
        return {
            "alerts": session.query(func.count(Alert.id)).scalar() or 0,
            "stp_history": session.query(func.count(StpHistory.id)).scalar() or 0,
            "metrics": session.query(func.count(Metric.id)).scalar() or 0,
            "syslog_messages": session.query(func.count(SyslogMessage.id)).scalar() or 0,
            "topology_events": session.query(func.count(TopologyEvent.id)).scalar() or 0,
            "job_runs": session.query(func.count(JobRun.id)).scalar() or 0,
            "config_versions": session.query(func.count(ConfigVersion.id)).scalar() or 0,
        }


if __name__ == "__main__":  # pragma: no cover - manual maintenance entry point
    logging.basicConfig(level=logging.INFO)
    print(prune())
