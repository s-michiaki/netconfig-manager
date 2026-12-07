"""設定の対象のタグ: maintenance_window_tags・schedule_tags・notification_setting_tags

メンテナンス時間帯・スケジュール・通知設定の対象に、タグ（tags の表への参照）を持てるようにする中間の表。
既存の環境は何もしなくてよい（空の表が増えるだけ。既存の設定の対象・意味は変わらない）。

- 設定の側（時間帯・スケジュール・通知設定）を消すと、この行も消える（ON DELETE CASCADE。SQLite ではアプリが明示して消す）
- タグの側は ON DELETE の指定なし（NO ACTION）。参照されているタグは、どの機器にも付いていなくなっても消さない
  （services/device_tags.py の prune_unused）。統合では参照を付け替えてから消す。黙って「対象なし」にならないように

Revision ID: 0048_setting_tags
Revises: 0047_compliance_check_state
"""
import sqlalchemy as sa
from alembic import op

revision = "0048_setting_tags"
down_revision = "0047_compliance_check_state"
branch_labels = None
depends_on = None

# (表, 設定の側の列, 設定の表, 外部キーの名前の頭)
TABLES = (
    ("maintenance_window_tags", "window_id", "maintenance_windows", "fk_mw_tags"),
    ("schedule_tags", "schedule_id", "schedules", "fk_schedule_tags"),
    ("notification_setting_tags", "setting_id", "notification_settings", "fk_ns_tags"),
)


def upgrade() -> None:
    for table, owner_col, owner_table, fk in TABLES:
        op.create_table(
            table,
            sa.Column(owner_col, sa.String(36),
                      sa.ForeignKey(f"{owner_table}.id", name=f"{fk}_{owner_col}", ondelete="CASCADE"), primary_key=True),
            sa.Column("tag_id", sa.String(36), sa.ForeignKey("tags.id", name=f"{fk}_tag_id"), primary_key=True),
        )
        op.create_index(f"ix_{table}_tag_id", table, ["tag_id"])


def downgrade() -> None:
    for table, *_ in reversed(TABLES):
        op.drop_index(f"ix_{table}_tag_id", table_name=table)
        op.drop_table(table)
