"""users.last_login_at・last_login_ip（最後にログインした日時と接続元。使われていないアカウントの棚卸し用）

- 初期値: 監査ログ（audit_logs）に残っている、ログインの完了の記録（action = 'auth.login'・成功）から、利用者ごとの
  最新の日時と接続元を入れる（更新の直後に「未使用」の印がまとめて付かないように）。auth.login は、パスワードだけで入れる
  人はパスワードの確認のとき、2 段階認証がある人はコードまで通ったときにだけ書かれる（パスワードだけの段階の記録は
  auth.login ではない）ので、完了の記録だけを拾える。監査ログが保持期間で消えている人は NULL のまま
- ログインが完了したときだけ書く（app/services/user_activity.py）

Revision ID: 0042_user_last_login
Revises: 0041_startup_diff_encrypted
"""
import sqlalchemy as sa
from alembic import op

revision = "0042_user_last_login"
down_revision = "0041_startup_diff_encrypted"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("last_login_at", sa.DateTime(), nullable=True))
        batch.add_column(sa.Column("last_login_ip", sa.String(64), nullable=True))
    _backfill()


def _backfill() -> None:
    audit = sa.table("audit_logs", sa.column("user_id", sa.String), sa.column("action", sa.String),
                     sa.column("success", sa.Boolean), sa.column("at", sa.DateTime), sa.column("ip", sa.String))
    users = sa.table("users", sa.column("id", sa.String), sa.column("last_login_at", sa.DateTime),
                     sa.column("last_login_ip", sa.String))
    bind = op.get_bind()
    cond = sa.and_(audit.c.action == "auth.login", audit.c.success == sa.true(), audit.c.user_id.is_not(None))
    # 利用者ごとの最新の日時だけを SQL で取る（行を全部メモリに読み込まない。結果は利用者の数だけ）
    newest = (sa.select(audit.c.user_id.label("uid"), sa.func.max(audit.c.at).label("at"))
              .where(cond).group_by(audit.c.user_id).subquery())
    # その日時の行から接続元を取る。同じ日時の行が複数あっても 1 つに決まるよう max(ip)（NULL は無視される）
    rows = bind.execute(
        sa.select(newest.c.uid, newest.c.at, sa.func.max(audit.c.ip))
        .select_from(newest.join(audit, sa.and_(audit.c.user_id == newest.c.uid, audit.c.at == newest.c.at)))
        .where(cond)
        .group_by(newest.c.uid, newest.c.at)
    ).all()
    latest = {uid: (at, ip) for uid, at, ip in rows}
    for uid, (at, ip) in latest.items():
        bind.execute(users.update().where(users.c.id == uid).values(last_login_at=at, last_login_ip=(ip or None)))


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_column("last_login_ip")
        batch.drop_column("last_login_at")
