"""メンテナンス時間帯（計画作業中の通知の抑止）

時間帯の中にある機器に関する通知（コンフィグの変更・収集の失敗・違反・機器情報の変化・基準からのずれ・保存し忘れ・
Ping監視）を止める。判定は services/maintenance.py。記録（収集・変更・違反・アクティビティ・Ping の結果）は止めない。

- 対象（scope）: all（すべての機器）/ groups（機器グループ。group_ids）/ devices（機器。device_ids）
  ID は JSON の配列で持つ（機器・グループが消えても、判定では存在するものだけを見る＝対象から外れる）
- 期間（kind）:
  once   = 1 回だけ。starts_at〜ends_at（UTC。naive。ほかの日時の列と同じ持ち方）
  weekly = 毎週の繰り返し。weekdays（0=月曜〜6=日曜）の start_time（"HH:MM"）から duration_min 分。
           時刻は settings.TIMEZONE の壁時計（夏時間のある地域でも、毎週同じ時刻に始まる）。until_date はこの日（含む）まで
"""
import json
import uuid
from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, Integer, String, Text
from sqlalchemy import true as sa_true
from sqlalchemy.orm import Mapped, mapped_column

from app.core.timeutil import utcnow
from app.models.base import Base


def _ids(raw: str | None) -> list:
    try:
        v = json.loads(raw or "[]")
    except ValueError:
        return []
    return v if isinstance(v, list) else []


class MaintenanceWindow(Base):
    __tablename__ = "maintenance_windows"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=sa_true())
    scope: Mapped[str] = mapped_column(String(16), nullable=False)  # all / groups / devices
    group_ids_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON の配列
    device_ids_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON の配列
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # once / weekly
    starts_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # once のとき（UTC）
    ends_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # once のとき（UTC）
    weekdays_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # weekly のとき。0=月曜〜6=日曜の JSON の配列
    start_time: Mapped[str | None] = mapped_column(String(5), nullable=True)  # weekly のとき "HH:MM"（TIMEZONE の壁時計）
    duration_min: Mapped[int | None] = mapped_column(Integer, nullable=True)  # weekly のとき
    until_date: Mapped[date | None] = mapped_column(Date, nullable=True)  # weekly の繰り返しの有効期限（この日を含む）
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    @property
    def group_ids(self) -> list[str]:
        return [x for x in _ids(self.group_ids_json) if isinstance(x, str)]

    @property
    def device_ids(self) -> list[str]:
        return [x for x in _ids(self.device_ids_json) if isinstance(x, str)]

    @property
    def weekdays(self) -> list[int]:
        return sorted({x for x in _ids(self.weekdays_json) if isinstance(x, int) and 0 <= x <= 6})
