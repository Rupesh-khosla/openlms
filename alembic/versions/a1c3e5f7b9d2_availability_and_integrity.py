"""availability and data-integrity schema fixes

Adds the columns and indexes introduced with the availability/correctness
work: device ping recovery hysteresis, bounded alert/job queries and one
configuration version number per device.

Every step is guarded so the revision can be applied to databases that were
historically created by ``Base.metadata.create_all`` (which already contains
some of these objects) as well as to fresh databases.

Revision ID: a1c3e5f7b9d2
Revises: 82bf884ad776
Create Date: 2026-10-28 10:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "a1c3e5f7b9d2"
down_revision: Union[str, Sequence[str], None] = "82bf884ad776"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _columns(table: str) -> set[str] | None:
    """Return column names for *table*, or None when the table is absent."""
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(table):
        return None
    return {column["name"] for column in inspector.get_columns(table)}


def _execute(ddl: str, label: str) -> None:
    """Run one idempotent DDL statement, skipping it on legacy data errors."""
    bind = op.get_bind()
    try:
        with bind.begin_nested():
            bind.execute(sa.text(ddl))
    except Exception as exc:  # pragma: no cover - depends on legacy data
        # Index creation is defense-in-depth; a legacy database with
        # duplicate active alerts/versions must not block the upgrade.
        print(f"alembic: skipped {label}: {exc}")


def upgrade() -> None:
    """Upgrade schema."""
    device_columns = _columns("devices")
    if device_columns is not None:
        if "role_source" not in device_columns:
            op.add_column(
                "devices",
                sa.Column("role_source", sa.String(length=8), nullable=True),
            )
        if "consecutive_successes" not in device_columns:
            op.add_column(
                "devices",
                sa.Column(
                    "consecutive_successes",
                    sa.Integer(),
                    nullable=True,
                    server_default="0",
                ),
            )

    _execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_active_fingerprint "
        "ON alerts (fingerprint) WHERE status IN ('active', 'acknowledged')",
        "uq_alerts_active_fingerprint",
    )
    _execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_config_versions_device_version "
        "ON config_versions (device_id, version)",
        "uq_config_versions_device_version",
    )
    _execute(
        "CREATE INDEX IF NOT EXISTS ix_alerts_status_opened "
        "ON alerts (status, opened_at)",
        "ix_alerts_status_opened",
    )
    _execute(
        "CREATE INDEX IF NOT EXISTS ix_alerts_status_severity "
        "ON alerts (status, severity)",
        "ix_alerts_status_severity",
    )
    _execute(
        "CREATE INDEX IF NOT EXISTS ix_job_runs_job_status_started "
        "ON job_runs (job_id, status, started_at)",
        "ix_job_runs_job_status_started",
    )


def downgrade() -> None:
    """Downgrade schema (best effort; role_source predates this revision)."""
    for name in (
        "ix_job_runs_job_status_started",
        "ix_alerts_status_severity",
        "ix_alerts_status_opened",
        "uq_config_versions_device_version",
        "uq_alerts_active_fingerprint",
    ):
        _execute(f"DROP INDEX IF EXISTS {name}", name)

    device_columns = _columns("devices")
    if device_columns and "consecutive_successes" in device_columns:
        with op.batch_alter_table("devices") as batch:
            batch.drop_column("consecutive_successes")
