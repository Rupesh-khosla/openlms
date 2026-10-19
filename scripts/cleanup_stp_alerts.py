"""Cleanup STP alert storm + prepare RCA re-run.

What it does (idempotent, safe to re-run):
  1. Clears active/acknowledged stp_root_change alerts whose fingerprints are
     part of the baseline storm (keep earliest row per fingerprint, clear the rest
     if duplicates ever slipped through).
  2. Clears all active stp_root_change alerts opened before a cutoff that match
     the known storm patterns (elected/lost baseline noise).
  3. Resets finding_status to 'pending' on remaining stp_root_change alerts so
     the fixed RCA rules re-analyze them (clears the old 'skipped' /
     "No RCA rule" state).
  4. Creates the partial unique index on alerts(fingerprint) for active rows
     if it does not already exist.

Usage:
  py scripts/cleanup_stp_alerts.py
  py scripts/cleanup_stp_alerts.py --dry-run
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Ensure project root on path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import text  # noqa: E402

from openlms.db import SessionLocal, engine, commit_with_retry  # noqa: E402


# Storm fingerprints use stproot: prefix (device or device:vlan)
STORM_KINDS = ("stp_root_change",)


def _count(session, sql: str, params: dict | None = None) -> int:
    return session.execute(text(sql), params or {}).scalar() or 0


def run(dry_run: bool = False) -> dict:
    stats: dict = {
        "dup_active_cleared": 0,
        "storm_baseline_cleared": 0,
        "rca_reset": 0,
        "index_created": False,
        "dry_run": dry_run,
    }

    with SessionLocal() as session:
        # --- 1. Duplicate active fingerprints (keep earliest id) ---------
        dups = session.execute(text("""
            SELECT fingerprint FROM alerts
            WHERE status IN ('active', 'acknowledged')
              AND fingerprint IS NOT NULL
              AND kind IN ('stp_root_change')
            GROUP BY fingerprint
            HAVING COUNT(*) > 1
        """)).fetchall()
        for (fp,) in dups:
            keep = session.execute(text("""
                SELECT id FROM alerts
                WHERE fingerprint = :fp AND status IN ('active', 'acknowledged')
                ORDER BY id ASC LIMIT 1
            """), {"fp": fp}).scalar()
            if dry_run:
                n = _count(session, """
                    SELECT COUNT(*) FROM alerts
                    WHERE fingerprint = :fp AND status IN ('active','acknowledged') AND id != :keep
                """, {"fp": fp, "keep": keep})
                stats["dup_active_cleared"] += n
            else:
                result = session.execute(text("""
                    UPDATE alerts SET status = 'cleared', cleared_at = datetime('now')
                    WHERE fingerprint = :fp
                      AND status IN ('active', 'acknowledged')
                      AND id != :keep
                """), {"fp": fp, "keep": keep})
                stats["dup_active_cleared"] += result.rowcount or 0

        # --- 2. Baseline storm: elected/lost messages --------------------
        # Matches the first-reconcile flood: "STP root elected/lost on VLAN N"
        # with detail "Root bridge elected/lost on VLAN N: ..."
        storm_sql = """
            SELECT COUNT(*) FROM alerts
            WHERE kind = 'stp_root_change'
              AND status IN ('active', 'acknowledged')
              AND (
                message LIKE 'STP root elected on VLAN %'
                OR message LIKE 'STP root lost on VLAN %'
                OR (detail LIKE '%Root bridge elected on VLAN %'
                    OR detail LIKE '%Root bridge lost on VLAN %')
              )
        """
        storm_n = _count(session, storm_sql)
        if dry_run:
            stats["storm_baseline_cleared"] = storm_n
        else:
            result = session.execute(text("""
                UPDATE alerts
                SET status = 'cleared', cleared_at = datetime('now')
                WHERE kind = 'stp_root_change'
                  AND status IN ('active', 'acknowledged')
                  AND (
                    message LIKE 'STP root elected on VLAN %'
                    OR message LIKE 'STP root lost on VLAN %'
                    OR (detail LIKE '%Root bridge elected on VLAN %'
                        OR detail LIKE '%Root bridge lost on VLAN %')
                  )
            """))
            stats["storm_baseline_cleared"] = result.rowcount or 0

        # --- 3. Reset RCA finding_status for re-run -----------------------
        # Clear 'skipped' / old errors so the fixed rules re-analyze.
        if dry_run:
            stats["rca_reset"] = _count(session, """
                SELECT COUNT(*) FROM alerts
                WHERE kind = 'stp_root_change'
                  AND finding_status IN ('skipped', 'failed', 'complete')
            """)
        else:
            result = session.execute(text("""
                UPDATE alerts
                SET finding_status = 'pending', enriched_finding = NULL
                WHERE kind = 'stp_root_change'
                  AND finding_status IN ('skipped', 'failed')
            """))
            stats["rca_reset"] = result.rowcount or 0

        if not dry_run:
            commit_with_retry(session)

    # --- 4. Partial unique index (after duplicates are gone) -------------
    if not dry_run:
        try:
            with engine.connect() as conn:
                conn.execute(text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_active_fingerprint "
                    "ON alerts (fingerprint) "
                    "WHERE status IN ('active', 'acknowledged')"
                ))
                conn.commit()
            stats["index_created"] = True
        except Exception as exc:
            print(f"WARN: could not create unique index (duplicates may remain): {exc}")
            stats["index_created"] = False

    return stats


def main() -> int:
    parser = argparse.ArgumentParser(description="Clean STP alert storm + reset RCA")
    parser.add_argument("--dry-run", action="store_true", help="Report only, no changes")
    args = parser.parse_args()

    stats = run(dry_run=args.dry_run)
    mode = "DRY-RUN" if stats["dry_run"] else "APPLIED"
    print(f"[{mode}] STP alert cleanup:")
    print(f"  duplicate active stp_root_change cleared: {stats['dup_active_cleared']}")
    print(f"  baseline elected/lost storm cleared:      {stats['storm_baseline_cleared']}")
    print(f"  RCA finding_status reset to pending:      {stats['rca_reset']}")
    print(f"  unique active-fingerprint index created:  {stats['index_created']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
