"""users.must_change_password（次のログインでパスワードの変更を求める印）

- 既存の利用者はすべて false（更新で誰も締め出さない）。true にするのは、起動時に作る初期管理者（app/api/auth.py）と、管理者がパスワードをリセットした利用者（app/api/users.py）
- true の間は、パスワードの変更・ログアウト・本人の情報（/api/auth/me）など最小限の API だけが使える（app/api/deps.py）

Revision ID: 0044_user_must_change_password
Revises: 0043_maintenance_windows
"""
import sqlalchemy as sa
from alembic import op

revision = "0044_user_must_change_password"
down_revision = "0043_maintenance_windows"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_column("must_change_password")
