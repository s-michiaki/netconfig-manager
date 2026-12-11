"""メンテナンス時間帯に「毎月」の繰り返しを足す（month_rule_json）

- maintenance_windows に month_rule_json（NULL 可の Text）を足す。kind = 'monthly' の行だけが使う
  （毎月 N 日・月末・第 N 何曜日。JSON）。既存の行（once・weekly）は NULL のまま＝意味は変わらない
- downgrade は列を外す。kind = 'monthly' の行は消さない（古い版は once 以外を毎週として読むが、monthly の行は
  weekdays_json が空なので、毎週として読まれても何も止めない。一覧には曜日の無い「毎週」として見える）。
  **古い版へ戻すと毎月の時間帯は働かなくなり、上げ直しても規則（列）は戻らない**ので、登録し直す

Revision ID: 0051_monthly_maintenance
Revises: 0050_audit_chain
"""
import sqlalchemy as sa
from alembic import op

revision = "0051_monthly_maintenance"
down_revision = "0050_audit_chain"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("maintenance_windows") as batch:
        batch.add_column(sa.Column("month_rule_json", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("maintenance_windows") as batch:
        batch.drop_column("month_rule_json")
