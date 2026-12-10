"""監査ログのハッシュの連鎖（改ざん検知）と syslog への転送の状態

- audit_logs に chain_seq（連鎖の順番）・chain_hash（SHA-256）を足す。既存の行は chain_seq = 0・chain_hash = NULL
  （この版より前の記録＝連鎖の対象外）。新しい行は NULL のまま書かれ、worker があとから順番とハッシュを埋める
  （services/audit_chain.py）
- audit_chain_state（1 行だけ）: 連鎖の末尾・アンカー（保持期間の削除で消えた先頭の直前）・syslog へ送った位置・
  定期的な検証の結果。legacy_until には、対象外にした既存の行の最も新しい時刻を入れる（あとから 0 にされた行を見分ける）
- 既定は無効（.env の AUDIT_HASH_CHAIN・AUDIT_SYSLOG_HOST）。無効のあいだは列が NULL のまま増えるだけで、動きは変わらない

既存の行を 0 にするのは、列の既定（server_default = 0）で行う（PostgreSQL 11 以降は定義だけの変更で、表を書き直さない。
数百万行でも UPDATE で表を膨らませ、ロックを長く持つことがない）。そのあと既定を外す（新しい行は NULL）

Revision ID: 0050_audit_chain
Revises: 0049_terminal_end_kind
"""
import sqlalchemy as sa
from alembic import op

revision = "0050_audit_chain"
down_revision = "0049_terminal_end_kind"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("audit_logs") as batch:
        # 既存の行は既定の 0 になる（PostgreSQL は表を書き直さない。SQLite の ADD COLUMN も同じ結果）
        batch.add_column(sa.Column("chain_seq", sa.BigInteger(), nullable=True, server_default=sa.text("0")))
        batch.add_column(sa.Column("chain_hash", sa.String(64), nullable=True))
    with op.batch_alter_table("audit_logs") as batch:
        # 既定を外す（これから書く行は NULL＝まだ連鎖に入っていない）。既存の行の 0 はそのまま
        batch.alter_column("chain_seq", existing_type=sa.BigInteger(), existing_nullable=True, server_default=None)
    op.create_index("ix_audit_logs_chain_seq", "audit_logs", ["chain_seq"])
    state = op.create_table(
        "audit_chain_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("chained_seq", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("chained_hash", sa.String(64), nullable=True),
        sa.Column("chained_at", sa.DateTime(), nullable=True),
        sa.Column("anchor_seq", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("anchor_hash", sa.String(64), nullable=True),
        sa.Column("accepted_seq", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("legacy_until", sa.DateTime(), nullable=True),
        sa.Column("sent_seq", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("sent_at", sa.DateTime(), nullable=True),
        sa.Column("send_error", sa.String(500), nullable=True),
        sa.Column("send_error_at", sa.DateTime(), nullable=True),
        sa.Column("dropped_unsent", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("verify_at", sa.DateTime(), nullable=True),
        sa.Column("verify_ok", sa.Boolean(), nullable=True),
        sa.Column("verify_result", sa.Text(), nullable=True),
    )
    legacy_until = op.get_bind().execute(sa.text("SELECT MAX(at) FROM audit_logs")).scalar()
    if isinstance(legacy_until, str):  # SQLite は文字列で返す
        from datetime import datetime
        legacy_until = datetime.fromisoformat(legacy_until)
    op.bulk_insert(state, [{"id": 1, "chained_seq": 0, "anchor_seq": 0, "accepted_seq": 0, "sent_seq": 0, "dropped_unsent": 0,
                            "legacy_until": legacy_until}])


def downgrade() -> None:
    op.drop_table("audit_chain_state")
    op.drop_index("ix_audit_logs_chain_seq", table_name="audit_logs")
    with op.batch_alter_table("audit_logs") as batch:
        batch.drop_column("chain_hash")
        batch.drop_column("chain_seq")
