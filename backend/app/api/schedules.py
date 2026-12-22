"""スケジュール（定期的なコンフィグ収集・コンプライアンスチェック）の API

対象（target）: all（全機器）/ group:<グループID> / 機器 ID / tags（タグ。tag_ids。実行のときに、そのタグがどれか
1 つでも付いている有効な機器＝OR。あとで付けた機器も入り、外した機器は外れる）
"""
import logging
import uuid
from datetime import datetime
from typing import Annotated, Literal
from zoneinfo import ZoneInfo

from croniter import croniter
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require
from app.core.config import settings
from app.core.database import get_db
from app.core.permissions import Perm
from app.models.device import Device, DeviceGroup, Schedule, ScheduleTag
from app.services import device_tags, login_limit
from app.services.audit import Audit, get_audit
from app.worker import SCHEDULE_CHECKED_KEY

logger = logging.getLogger(__name__)
router = APIRouter()


MAX_CRON_LENGTH = Schedule.__table__.c.cron_expression.type.length  # 列の長さ


async def _forget_checked(schedule_id: str) -> None:
    """「最後に判定した時刻」の記録を消す（無効だった間・作る前の予定を、さかのぼって実行しない）

    commit の前に呼ぶ（有効にしたあとに消すと、その間に判定が動いたとき古い時刻が使われる）。
    Redis に届かなくても操作は続ける
    """
    try:
        await login_limit.client().hdel(SCHEDULE_CHECKED_KEY, schedule_id)
    except (RedisError, OSError) as e:
        logger.warning("スケジュールの判定の記録を消せませんでした schedule=%s: %s", schedule_id, type(e).__name__)


def validate_cron(expr: str) -> str:
    expr = " ".join(expr.split())
    if len(expr.split(" ")) != 5 or not croniter.is_valid(expr):
        raise ValueError("Cron式が不正です（5フィールド形式: 分 時 日 月 曜日）")
    if len(expr) > MAX_CRON_LENGTH:
        raise ValueError(f"Cron式は {MAX_CRON_LENGTH} 文字以内にしてください（長い列挙は、範囲や */n で短くするか、"
                         "スケジュールを分けてください）")
    return expr


class ScheduleCreate(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
    cron_expression: str
    target: str = "all"
    kind: Literal["collect", "compliance"] = "collect"  # コンフィグ収集 / コンプライアンスチェック
    is_active: bool = True
    # target が "tags" のときの対象のタグ（どれか 1 つでも付いている機器＝OR）。ほかの target では使わない
    tag_ids: list[Annotated[str, StringConstraints(max_length=36)]] = Field(
        default_factory=list, max_length=device_tags.MAX_TAGS_PER_SETTING)

    @field_validator("cron_expression")
    @classmethod
    def _check_cron(cls, v: str) -> str:
        return validate_cron(v)

    @model_validator(mode="after")
    def _tags(self):
        self.tag_ids = list(dict.fromkeys(self.tag_ids)) if self.target == "tags" else []
        if self.target == "tags" and not self.tag_ids:
            raise ValueError("対象のタグを選んでください")
        return self


class ScheduleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    cron_expression: str
    target: str
    kind: str
    is_active: bool
    next_run: str | None = None
    tag_ids: list[str] = []  # target が tags のときの対象のタグ（名前の順）
    tag_names: list[str] = []


async def _check_target(db: AsyncSession, target: str, tag_ids: list[str]) -> None:
    """対象: all（全機器）/ group:<グループID>（グループの機器）/ 機器 ID / tags（tag_ids のタグ）"""
    if target == "all":
        return
    if target == "tags":
        await device_tags.lock_tag_writes(db)  # 確かめてから書くまでに、付いていないタグを消す処理と行き違わないように
        try:
            await device_tags.check_tag_ids(db, tag_ids)
        except device_tags.SettingTagNotFound as e:
            raise HTTPException(status_code=422, detail=str(e)) from e
        return
    if target.startswith("group:"):
        if not await db.get(DeviceGroup, target.split(":", 1)[1]):
            raise HTTPException(status_code=422, detail="指定されたグループが存在しません")
        return
    if not await db.get(Device, target):
        raise HTTPException(status_code=422, detail="対象には all・group:<グループID>・登録済みデバイスのIDを指定してください")


def _to_response(s: Schedule, tags: list[tuple[str, str]] | None = None) -> ScheduleResponse:
    resp = ScheduleResponse.model_validate(s)
    resp.tag_ids = [i for i, _ in tags or []]
    resp.tag_names = [n for _, n in tags or []]
    if s.is_active:
        try:
            now = datetime.now(ZoneInfo(settings.TIMEZONE))
            resp.next_run = croniter(s.cron_expression, now).get_next(datetime).isoformat()
        except (ValueError, KeyError):
            resp.next_run = None
    return resp


@router.get("/", response_model=list[ScheduleResponse], dependencies=[Depends(require(Perm.SCHEDULE_READ))])
async def list_schedules(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Schedule).order_by(Schedule.name))
    tags = await device_tags.setting_tags(db, ScheduleTag, "schedule_id")
    return [_to_response(s, tags.get(s.id)) for s in result.scalars().all()]


@router.post(
    "/",
    response_model=ScheduleResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require(Perm.SCHEDULE_WRITE))],
)
async def create_schedule(
    payload: ScheduleCreate, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)
):
    await _check_target(db, payload.target, payload.tag_ids)
    schedule = Schedule(id=str(uuid.uuid4()), **payload.model_dump(exclude={"tag_ids"}))
    db.add(schedule)
    tags: list[tuple[str, str]] = []
    if payload.target == "tags":
        await device_tags.set_setting_tags(db, ScheduleTag, "schedule_id", schedule.id, payload.tag_ids)
        tags = (await device_tags.setting_tags(db, ScheduleTag, "schedule_id", [schedule.id])).get(schedule.id, [])
    detail = {"cron": schedule.cron_expression, "target": schedule.target, "kind": schedule.kind}
    if tags:
        detail["tags"] = [n for _, n in tags]
    audit("schedule.create", target_type="schedule", target_id=schedule.id, target_name=schedule.name, detail=detail)
    await _forget_checked(schedule.id)
    await db.commit()
    await db.refresh(schedule)
    return _to_response(schedule, tags)


@router.delete(
    "/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require(Perm.SCHEDULE_WRITE))]
)
async def delete_schedule(schedule_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    schedule = await db.get(Schedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    if schedule.target == "tags":
        await device_tags.lock_tag_writes(db)
        await device_tags.delete_setting_tags(db, ScheduleTag, "schedule_id", [schedule.id])
    await db.delete(schedule)
    audit("schedule.delete", target_type="schedule", target_id=schedule.id, target_name=schedule.name)
    await db.commit()


@router.patch(
    "/{schedule_id}/toggle", response_model=ScheduleResponse, dependencies=[Depends(require(Perm.SCHEDULE_WRITE))]
)
async def toggle_schedule(schedule_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    schedule = await db.get(Schedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    schedule.is_active = not schedule.is_active
    await _forget_checked(schedule.id)
    audit("schedule.update", target_type="schedule", target_id=schedule.id, target_name=schedule.name,
          detail={"is_active": schedule.is_active})
    await db.commit()
    await db.refresh(schedule)
    tags = await device_tags.setting_tags(db, ScheduleTag, "schedule_id", [schedule.id])
    return _to_response(schedule, tags.get(schedule.id))
