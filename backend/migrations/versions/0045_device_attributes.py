"""機器の属性: devices.location・owner（設置場所・担当）と、タグ（tags・device_tags）

既存の環境は何もしなくてよい（既存の機器は設置場所・担当が NULL、タグなしになる）。

- tags: タグの名前。大文字小文字を区別しない一意は name_key（casefold）で持つ
- device_tags: 機器とタグの中間の表。機器・タグを消すとこの行も消える（ON DELETE CASCADE）

Revision ID: 0045_device_attributes
Revises: 0044_user_must_change_password
"""
import sqlalchemy as sa
from alembic import op

revision = "0045_device_attributes"
down_revision = "0044_user_must_change_password"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("devices") as batch:
        batch.add_column(sa.Column("location", sa.String(200), nullable=True))
        batch.add_column(sa.Column("owner", sa.String(100), nullable=True))
    op.create_table(
        "tags",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(30), nullable=False),
        sa.Column("name_key", sa.String(100), nullable=False),
        sa.UniqueConstraint("name_key", name="uq_tags_name_key"),
    )
    op.create_table(
        "device_tags",
        sa.Column("device_id", sa.String(36),
                  sa.ForeignKey("devices.id", name="fk_device_tags_device_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("tag_id", sa.String(36),
                  sa.ForeignKey("tags.id", name="fk_device_tags_tag_id", ondelete="CASCADE"), primary_key=True),
    )
    op.create_index("ix_device_tags_tag_id", "device_tags", ["tag_id"])


def downgrade() -> None:
    op.drop_index("ix_device_tags_tag_id", table_name="device_tags")
    op.drop_table("device_tags")
    op.drop_table("tags")
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("owner")
        batch.drop_column("location")
