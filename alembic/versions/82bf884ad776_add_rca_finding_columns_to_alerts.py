"""add rca finding columns to alerts

Revision ID: 82bf884ad776
Revises: ef416a48c82e
Create Date: 2026-09-10 14:04:24.318736

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '82bf884ad776'
down_revision: Union[str, Sequence[str], None] = 'ef416a48c82e'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _alert_columns() -> set[str]:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("alerts"):
        return set()
    return {column["name"] for column in inspector.get_columns("alerts")}


def upgrade() -> None:
    """Upgrade schema (idempotent for databases created by create_all)."""
    columns = _alert_columns()
    if "enriched_finding" not in columns:
        op.add_column('alerts', sa.Column('enriched_finding', sa.JSON(), nullable=True))
    if "finding_status" not in columns:
        op.add_column('alerts', sa.Column('finding_status', sa.String(length=16), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    columns = _alert_columns()
    if "finding_status" in columns:
        op.drop_column('alerts', 'finding_status')
    if "enriched_finding" in columns:
        op.drop_column('alerts', 'enriched_finding')
