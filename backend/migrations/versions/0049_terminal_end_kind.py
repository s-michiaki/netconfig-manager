"""terminal_sessions.end_kind（ターミナルの終了の理由の種類）

- 終わった理由を決まった種類のコードで持ち、監査ログの画面の「ターミナルの記録」で種類ごとに絞り込めるようにする
  （種類の一覧は app/services/terminal_end.py。人が読む説明は今までどおり end_reason）
- 既存の行は NULL（「不明（この版より前の記録）」として表示する）。end_reason の文から推測して埋めることはしない

Revision ID: 0049_terminal_end_kind
Revises: 0048_setting_tags
"""
import sqlalchemy as sa
from alembic import op

revision = "0049_terminal_end_kind"
down_revision = "0048_setting_tags"
branch_labels = None
depends_on = None

INDEX = "ix_terminal_sessions_end_kind"


def upgrade() -> None:
    with op.batch_alter_table("terminal_sessions") as batch:
        batch.add_column(sa.Column("end_kind", sa.String(32), nullable=True))
    op.create_index(INDEX, "terminal_sessions", ["end_kind"])


def downgrade() -> None:
    op.drop_index(INDEX, table_name="terminal_sessions")
    with op.batch_alter_table("terminal_sessions") as batch:
        batch.drop_column("end_kind")
