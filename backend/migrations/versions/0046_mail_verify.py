"""通知のメールの宛先の確認（#30）: mail_address_verifications・mail_verify_sends

- mail_address_verifications: 利用者とアドレスの組ごとの確認の状態（確認待ち・確認済み）。トークンはハッシュだけ
- mail_verify_sends: 確認のメールを送った記録（回数・間隔の制限）

更新した環境で通知が止まらないよう、いま利用者の通知設定に登録されている宛先は、すべて「確認済み」（verified_via =
migration）で入れる。グループの通知設定の宛先は管理者だけが変えられるので、確認の対象にしない（行を作らない）。
downgrade は 2 つの表を消すだけ（通知設定の宛先はそのまま）。

Revision ID: 0046_mail_verify
Revises: 0045_device_attributes
"""
import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0046_mail_verify"
down_revision = "0045_device_attributes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mail_address_verifications",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36),
                  sa.ForeignKey("users.id", name="fk_mail_verify_user_id", ondelete="CASCADE"), nullable=False),
        sa.Column("address", sa.String(254), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("verified_via", sa.String(16), nullable=True),
        sa.Column("token_hash", sa.String(64), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("send_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_sent_at", sa.DateTime(), nullable=True),
        sa.Column("failed_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("verified_at", sa.DateTime(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("user_id", "address", name="uq_mail_verify_user_address"),
    )
    op.create_index("ix_mail_address_verifications_address", "mail_address_verifications", ["address"])
    op.create_table(
        "mail_verify_sends",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), nullable=False),
        sa.Column("address", sa.String(254), nullable=False),
        sa.Column("sent_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_mail_verify_sends_user_id", "mail_verify_sends", ["user_id"])
    op.create_index("ix_mail_verify_sends_address", "mail_verify_sends", ["address"])
    op.create_index("ix_mail_verify_sends_sent_at", "mail_verify_sends", ["sent_at"])

    # 既存の宛先（利用者の通知設定）を確認済みで入れる。区切りはアプリの保存の形（カンマ）。小文字にそろえ、重複は 1 行
    conn = op.get_bind()
    users = {r[0] for r in conn.execute(sa.text("SELECT id FROM users"))}
    rows = conn.execute(sa.text(
        "SELECT owner_id, email_to FROM notification_settings WHERE owner_type = 'user' AND email_to IS NOT NULL"))
    now = datetime.now(UTC).replace(tzinfo=None)
    seen: set[tuple[str, str]] = set()
    items = []
    for owner_id, email_to in rows:
        if owner_id not in users:
            continue
        for a in (email_to or "").split(","):
            addr = a.strip().lower()
            if not addr or len(addr) > 254 or (owner_id, addr) in seen:
                continue
            seen.add((owner_id, addr))
            items.append({"id": str(uuid.uuid4()), "user_id": owner_id, "address": addr, "status": "verified",
                          "verified_via": "migration", "send_count": 0, "failed_attempts": 0,
                          "verified_at": now, "created_at": now})
    if items:
        t = sa.table("mail_address_verifications", *(sa.column(k) for k in items[0]))
        op.bulk_insert(t, items)


def downgrade() -> None:
    op.drop_index("ix_mail_verify_sends_sent_at", table_name="mail_verify_sends")
    op.drop_index("ix_mail_verify_sends_address", table_name="mail_verify_sends")
    op.drop_index("ix_mail_verify_sends_user_id", table_name="mail_verify_sends")
    op.drop_table("mail_verify_sends")
    op.drop_index("ix_mail_address_verifications_address", table_name="mail_address_verifications")
    op.drop_table("mail_address_verifications")
