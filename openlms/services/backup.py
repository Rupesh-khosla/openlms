"""Configuration backup & deploy service (RME-style archive)."""
from __future__ import annotations

import difflib
import json
import logging
from pathlib import Path

from ..db import ConfigVersion, Device, SessionLocal, utcnow, commit_with_retry
from .. import config
from ..drivers import DeviceAccess, get_driver
from . import alerts as alertsvc
from .poller import _access_for, should_skip, record_failure, record_success

log = logging.getLogger("openlms.backup")


def _archive_path(device_id: int, version: int) -> Path:
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if device and device.mgmt_ip:
            return config.CONFIG_ARCHIVE_DIR / device.mgmt_ip / f"v{version}.cfg"
    return config.CONFIG_ARCHIVE_DIR / f"device_{device_id}" / f"v{version}.cfg"


def backup_device(device_id: int, source: str = "scheduled") -> dict:
    """Collect running+startup config for a device, store a new version if changed."""
    out: dict = {"device_id": device_id}
    with SessionLocal() as session:
        device = session.get(Device, device_id)
        if not device or device.state != "managed":
            out["status"] = "skipped"
            return out
        if should_skip(device):
            out["status"] = "backoff"
            return out
        try:
            driver = get_driver(_access_for(device), prefer=device.driver or "auto")
            running = driver.get_running_config()
            startup = driver.get_startup_config()
        except KeyError:
            out["status"] = "skipped"
            return out
        except Exception as exc:
            record_failure(device)
            commit_with_retry(session)
            out["status"] = "error"
            out["error"] = str(exc)
            return out

        if not running or not running.strip():
            out["status"] = "error"
            out["error"] = "empty config"
            return out

        latest = (
            session.query(ConfigVersion)
            .filter_by(device_id=device.id)
            .order_by(ConfigVersion.version.desc())
            .first()
        )
        if latest and latest.running_text == running:
            # no change; just touch timestamps
            device.last_backup = utcnow()
            commit_with_retry(session)
            out.update(status="unchanged", version=latest.version)
            return out

        version = (latest.version if latest else 0) + 1
        changed_lines = 0
        if latest:
            diff = list(difflib.unified_diff(
                latest.running_text.splitlines(), running.splitlines(), lineterm="",
            ))
            changed_lines = sum(1 for line in diff if line.startswith(("+", "-"))
                                and not line.startswith(("+++", "---")))
        cv = ConfigVersion(
            device_id=device.id, version=version,
            running_text=running, startup_text=startup,
            size=len(running), source=source,
            changed_lines=changed_lines, recorded_at=utcnow(),
        )
        session.add(cv)
        device.last_backup = utcnow()
        session.flush()

        # persist to disk
        path = _archive_path(device.id, version)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(running)

        if latest and changed_lines > 0:
            alertsvc.raise_alert(
                session, device.id, "config_change", "info",
                f"{device.name}: config changed (+/-{changed_lines} lines)",
                detail=f"version {latest.version} -> {version}",
                fingerprint=f"cfgv:{device.id}", notify=False,
            )
        commit_with_retry(session)
        record_success(device)
        out.update(status="ok", version=version, changed_lines=changed_lines)
    return out


def backup_all(source: str = "scheduled") -> dict:
    with SessionLocal() as session:
        ids = [r[0] for r in session.query(Device.id).filter(Device.state == "managed").all()]
    results = {}
    for device_id in ids:
        try:
            results[device_id] = backup_device(device_id, source=source)
        except Exception as exc:  # pragma: no cover
            log.exception("backup failed for device %s", device_id)
            results[device_id] = {"status": "error", "error": str(exc)}
    return results


def diff_versions(session, version_a_id: int, version_b_id: int) -> str:
    """Unified diff between two stored config versions."""
    a = session.get(ConfigVersion, version_a_id)
    b = session.get(ConfigVersion, version_b_id)
    if not a or not b:
        return ""
    return "\n".join(difflib.unified_diff(
        a.running_text.splitlines(), b.running_text.splitlines(),
        fromfile=f"v{a.version}", tofile=f"v{b.version}", lineterm="",
    ))


def deploy_commands(device_ids: list[int], commands: list[str],
                    source: str = "manual") -> dict:
    """Push the same command list to multiple devices (NetConfig-style).

    Commands are sent over SSH/Telnet. Always review before deploy.
    """
    results: dict[int, dict] = {}
    with SessionLocal() as session:
        for device_id in device_ids:
            device = session.get(Device, device_id)
            if not device:
                results[device_id] = {"status": "error", "error": "no such device"}
                continue
            try:
                driver = get_driver(_access_for(device), prefer=device.driver or "auto")
            except KeyError:
                results[device_id] = {"status": "skipped"}
                continue
            try:
                conn = driver._connect()  # noqa: SLF001 - deliberate bulk path
                out_lines = conn.send_config_set(commands)
                ok = True
                applied = out_lines.splitlines()
            except Exception as exc:
                results[device_id] = {"status": "error", "error": str(exc)}
                continue
            results[device_id] = {"status": "ok" if ok else "error", "output": applied[-20:]}
            # capture the change immediately
            backup_device(device_id, source=source)
    return results
