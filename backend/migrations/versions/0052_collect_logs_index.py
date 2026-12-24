"""収集ログ（collect_logs）に (device_id, started_at) の索引を足す

- 機器ごとの最新の 1 件を引く問い合わせ（デバイス管理の画面が数秒おきに読む）が、毎回全行を読んでいたため
- PostgreSQL では CREATE INDEX CONCURRENTLY（作っている間も収集の書き込みを止めない）。トランザクションの外でしか実行できない
  ので、autocommit_block で囲む（ここまでに適用したマイグレーションは、その前に確定する）。途中で失敗すると使えない索引
  （INVALID）が残るため、作る前に同じ名前のものを消す（もう一度起動すれば、作り直して続きから進む）
- SQLite（テスト用）は普通の CREATE INDEX

Revision ID: 0052_collect_logs_index
Revises: 0051_monthly_maintenance
"""
from alembic import op

revision = "0052_collect_logs_index"
down_revision = "0051_monthly_maintenance"
branch_labels = None
depends_on = None

NAME = "ix_collect_logs_device_id_started_at"


def _is_postgresql() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def upgrade() -> None:
    if not _is_postgresql():
        op.create_index(NAME, "collect_logs", ["device_id", "started_at"])
        return
    with op.get_context().autocommit_block():
        op.drop_index(NAME, table_name="collect_logs", postgresql_concurrently=True, if_exists=True)
        op.create_index(NAME, "collect_logs", ["device_id", "started_at"], postgresql_concurrently=True)


def downgrade() -> None:
    if not _is_postgresql():
        op.drop_index(NAME, table_name="collect_logs")
        return
    with op.get_context().autocommit_block():
        op.drop_index(NAME, table_name="collect_logs", postgresql_concurrently=True, if_exists=True)
