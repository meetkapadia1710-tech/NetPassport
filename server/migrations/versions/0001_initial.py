"""Create the scan, report, and aggregate tables."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "networks",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("network_key", sa.String(64), unique=True, nullable=False),
        sa.Column("label", sa.String(80)),
        sa.Column("asn", sa.BigInteger()),
    )
    op.create_table(
        "scans",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "network_id", sa.Uuid(), sa.ForeignKey("networks.id"), nullable=False
        ),
        sa.Column("slug", sa.String(32), unique=True, nullable=False),
        sa.Column("payload", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("queued_at", sa.DateTime(timezone=True)),
        sa.Column("processed_at", sa.DateTime(timezone=True)),
        sa.Column("failed_at", sa.DateTime(timezone=True)),
        sa.Column("score", sa.Integer()),
        sa.CheckConstraint("score BETWEEN 0 AND 100", name="ck_scan_score"),
    )
    op.create_index("ix_scans_network_id", "scans", ["network_id"])
    op.create_index(
        "ix_scans_outbox",
        "scans",
        ["received_at"],
        postgresql_where=sa.text("queued_at IS NULL"),
    )
    op.create_table(
        "checks",
        sa.Column(
            "scan_id",
            sa.Uuid(),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("name", sa.String(40), primary_key=True),
        sa.Column("module", sa.String(2), nullable=False),
        sa.Column("status", sa.String(4), nullable=False),
        sa.Column("value", JSONB, nullable=False),
    )
    op.create_table(
        "verdicts",
        sa.Column(
            "scan_id",
            sa.Uuid(),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("app", sa.String(20), primary_key=True),
        sa.Column("label", sa.String(80), nullable=False),
        sa.Column("status", sa.String(7), nullable=False),
        sa.Column("reason", sa.String(200), nullable=False),
    )
    op.create_table(
        "network_stats",
        sa.Column(
            "network_id",
            sa.Uuid(),
            sa.ForeignKey("networks.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("app", sa.String(20), primary_key=True),
        sa.Column("ok_count", sa.Integer(), nullable=False),
        sa.Column("risky_count", sa.Integer(), nullable=False),
        sa.Column("blocked_count", sa.Integer(), nullable=False),
    )
    op.create_index("ix_network_stats_app", "network_stats", ["app"])


def downgrade() -> None:
    for table in ("network_stats", "verdicts", "checks", "scans", "networks"):
        op.drop_table(table)
