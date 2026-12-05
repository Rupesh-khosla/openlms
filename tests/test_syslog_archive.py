"""Physical syslog archive tests: per-device files, raw lines, retention."""
from __future__ import annotations

import gzip
from datetime import date, timedelta

import pytest


@pytest.fixture()
def archive_dir(tmp_path, monkeypatch):
    """Point the archive at a per-test directory and close handles after."""
    from openlms import config
    from openlms.services import syslog_archive

    path = tmp_path / "syslog"
    monkeypatch.setattr(config, "SYSLOG_ARCHIVE_DIR", path)
    syslog_archive.close_all()
    yield path
    syslog_archive.close_all()


def _only_log(root):
    files = list(root.rglob("*.log"))
    assert len(files) == 1, files
    return files[0]


def test_ingest_writes_device_daily_file(seeded, archive_dir):
    from openlms.db import Device, SessionLocal
    from openlms.services.syslog import ingest_line

    raw = ("seq: 42: *Mar 1 10:20:30.456: %LINK-3-UPDOWN: "
           "Interface Gi1/0/7, changed state to down")
    msg = ingest_line(raw, source_ip="10.10.0.2")
    assert msg is not None

    with SessionLocal() as session:
        device = session.query(Device).filter_by(mgmt_ip="10.10.0.2").first()
        assert device is not None
        assert device.name == "core-sw-01"

    path = _only_log(archive_dir)
    assert path.parent.name == "10.10.0.2"
    assert path.name.endswith(".log")
    line = path.read_text(encoding="utf-8").rstrip("\n")
    fields = line.split("\t")
    assert len(fields) == 7
    assert fields[1] == "core-sw-01"
    assert fields[2] == "10.10.0.2"
    assert fields[3] == "3"
    assert fields[5] == "UPDOWN"
    assert raw in fields[6]


def test_explicit_device_uses_management_ip(seeded, archive_dir):
    from openlms.db import Device, SessionLocal
    from openlms.services.syslog import ingest_line

    with SessionLocal() as session:
        device = session.query(Device).filter_by(name="acc-sw-01").first()
        device_id = device.id
        mgmt_ip = device.mgmt_ip

    ingest_line("%SYS-5-CONFIG_I: configured from console", device_id=device_id,
                source_ip="192.0.2.50")
    path = _only_log(archive_dir)
    assert path.parent.name == mgmt_ip


def test_unmatched_source_goes_to_bucket(seeded, archive_dir):
    from openlms.services.syslog import ingest_line

    ingest_line("%LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
                source_ip="198.51.100.77")
    path = _only_log(archive_dir)
    assert path.parent == archive_dir / "_unmatched" / "198.51.100.77"


def test_embedded_newlines_stay_one_physical_line(seeded, archive_dir):
    from openlms.services.syslog import ingest_line

    raw = "first line\nsecond line\r\nthird"
    ingest_line(raw, source_ip="10.10.0.2")
    path = _only_log(archive_dir)
    text = path.read_text(encoding="utf-8")
    assert text.count("\n") == 1
    assert "first line\\nsecond line\\nthird" in text


def test_archive_failure_does_not_break_ingestion(seeded, archive_dir):
    from openlms.db import SessionLocal, SyslogMessage
    from openlms.services.syslog import ingest_line

    # A file where the archive root should be makes every write fail.
    archive_dir.parent.mkdir(parents=True, exist_ok=True)
    archive_dir.write_text("not a directory", encoding="utf-8")

    msg = ingest_line("%LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
                      source_ip="10.10.0.2")
    assert msg is not None
    with SessionLocal() as session:
        assert session.query(SyslogMessage).filter_by(id=msg.id).first() is not None


def test_prune_compresses_and_deletes(archive_dir):
    from openlms.services import retention

    today = date(2026, 12, 5)
    device = archive_dir / "10.0.0.1"
    device.mkdir(parents=True)
    kept = device / f"{today - timedelta(days=10):%Y-%m-%d}.log"
    expired = device / f"{today - timedelta(days=130):%Y-%m-%d}.log"
    fresh = device / f"{today - timedelta(days=2):%Y-%m-%d}.log"
    kept.write_text("compress me", encoding="utf-8")
    expired.write_text("delete me", encoding="utf-8")
    fresh.write_text("keep me", encoding="utf-8")
    empty = archive_dir / "10.0.0.2"
    empty.mkdir()

    result = retention.prune_syslog_archives(120, 7, today=today)

    assert result == {"compressed": 1, "removed": 1}
    gz = kept.with_suffix(kept.suffix + ".gz")
    assert gz.exists() and not kept.exists()
    with gzip.open(gz, "rt", encoding="utf-8") as handle:
        assert handle.read() == "compress me"
    assert not expired.exists()
    assert fresh.exists()
    assert not empty.exists()


def test_prune_closes_open_handles(seeded, archive_dir):
    from openlms.services import retention, syslog_archive
    from openlms.services.syslog import ingest_line

    ingest_line("%LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
                source_ip="10.10.0.2")
    path = _only_log(archive_dir)
    file_day = date.fromisoformat(path.stem)

    result = retention.prune_syslog_archives(
        1, 0, today=file_day + timedelta(days=2))

    assert result["removed"] == 1
    assert not path.exists()
    # No cached handle points at the deleted file.
    assert not syslog_archive._HANDLES
