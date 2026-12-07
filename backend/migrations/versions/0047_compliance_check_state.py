"""compliance_rules.check_*（コンプライアンスの再検査の予約と進み具合）

- ルールの保存・例外の登録と削除・「全機器を再検査」の照合を、API の応答のあとに回すための列（app/services/compliance_jobs.py）
- 既存のルールはすべて idle（予約なし）。更新の直後に検査し直すことはしない（結果は以前のまま残る）

Revision ID: 0047_compliance_check_state
Revises: 0046_mail_verify
"""
import sqlalchemy as sa
from alembic import op

revision = "0047_compliance_check_state"
down_revision = "0046_mail_verify"
branch_labels = None
depends_on = None

COLUMNS = (
    ("check_state", lambda: sa.Column("check_state", sa.String(16), nullable=False, server_default="idle")),
    ("check_token", lambda: sa.Column("check_token", sa.String(36), nullable=True)),
    ("check_device_ids", lambda: sa.Column("check_device_ids", sa.Text(), nullable=True)),
    ("check_actor", lambda: sa.Column("check_actor", sa.String(64), nullable=True)),
    ("check_requested_at", lambda: sa.Column("check_requested_at", sa.DateTime(), nullable=True)),
    ("check_started_at", lambda: sa.Column("check_started_at", sa.DateTime(), nullable=True)),
    ("check_heartbeat_at", lambda: sa.Column("check_heartbeat_at", sa.DateTime(), nullable=True)),
    ("check_finished_at", lambda: sa.Column("check_finished_at", sa.DateTime(), nullable=True)),
    ("check_done", lambda: sa.Column("check_done", sa.Integer(), nullable=False, server_default="0")),
    ("check_total", lambda: sa.Column("check_total", sa.Integer(), nullable=False, server_default="0")),
    ("check_error", lambda: sa.Column("check_error", sa.String(255), nullable=True)),
)


def upgrade() -> None:
    with op.batch_alter_table("compliance_rules") as batch:
        for _, col in COLUMNS:
            batch.add_column(col())


def downgrade() -> None:
    with op.batch_alter_table("compliance_rules") as batch:
        for name, _ in reversed(COLUMNS):
            batch.drop_column(name)
