"""maintenance_windows: メンテナンス時間帯（計画作業中の通知の抑止）

既存の環境は何もしなくてよい（空のテーブルが増えるだけ。時間帯を登録するまで、通知はこれまでどおり）。

Revision ID: 0043_maintenance_windows
Revises: 0042_user_last_login
"""
import sqlalchemy as sa
from alembic import op

revision = "0043_maintenance_windows"
down_revision = "0042_user_last_login"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "maintenance_windows",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("note", sa.String(500), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("group_ids_json", sa.Text(), nullable=True),
        sa.Column("device_ids_json", sa.Text(), nullable=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("starts_at", sa.DateTime(), nullable=True),
        sa.Column("ends_at", sa.DateTime(), nullable=True),
        sa.Column("weekdays_json", sa.Text(), nullable=True),
        sa.Column("start_time", sa.String(5), nullable=True),
        sa.Column("duration_min", sa.Integer(), nullable=True),
        sa.Column("until_date", sa.Date(), nullable=True),
        sa.Column("created_by", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime()),
        sa.Column("updated_by", sa.String(64), nullable=True),
        sa.Column("updated_at", sa.DateTime()),
    )


def downgrade() -> None:
    op.drop_table("maintenance_windows")
