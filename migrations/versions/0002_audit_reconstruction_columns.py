"""audit reconstruction columns

Adds the fields a screening decision needs to be reconstructable without
re-running the engine:

  raw_score        the pre-cap total, so a capped verdict is visible as such
  metadata_source  'catalogue' or 'submitted' — an unverified, caller-supplied
                   screening must not be indistinguishable from a real one
  request_id       joins the audit row to the server logs for that request

All three are NOT NULL with server defaults, so existing rows backfill to the
only honest values available for them: raw_score = score (no cap information
was recorded), metadata_source = 'catalogue' (submitted screening did not exist
when they were written), request_id = '-' (unknown).

Revision ID: 0002
Revises: 0001
"""
from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = '0002'
down_revision: str | None = '0001'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Batch mode so SQLite — which cannot ALTER a column in place — rebuilds the
    # table instead of failing. A no-op on Postgres.
    with op.batch_alter_table("screening_log", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("raw_score", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column(
                "metadata_source",
                sa.String(length=20),
                nullable=False,
                server_default="catalogue",
            )
        )
        batch_op.add_column(
            sa.Column(
                "request_id", sa.String(length=64), nullable=False, server_default="-"
            )
        )

    # Existing rows predate the cap distinction; the pre-cap total is unknown,
    # and the recorded score is the only defensible stand-in.
    op.execute("UPDATE screening_log SET raw_score = score WHERE raw_score = 0")

    op.create_index(
        op.f("ix_screening_log_request_id"), "screening_log", ["request_id"]
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_screening_log_request_id"), table_name="screening_log")
    with op.batch_alter_table("screening_log", schema=None) as batch_op:
        batch_op.drop_column("request_id")
        batch_op.drop_column("metadata_source")
        batch_op.drop_column("raw_score")
