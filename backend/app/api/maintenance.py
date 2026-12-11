"""メンテナンス時間帯の API（計画作業中の通知の抑止。仕組みは services/maintenance.py）

一覧は閲覧者以上、登録・変更・削除（有効／無効を含む）はオペレーター以上。
日時は settings.TIMEZONE の壁時計（"2026-12-01T22:00" のような時刻だけの文字列）で受け渡す。DB には UTC で持つ。
機器・グループが削除されたら対象から外れる（対象が空になった時間帯は何も止めない。一覧の target_empty）。
対象のタグ（scope=tags。tag_ids）は、判定のときにそのタグがどれか 1 つでも付いている機器（OR）。参照しているタグは、
どの機器にも付いていなくなっても消えない（services/device_tags.py）。
"""
import json
import re
import uuid
from datetime import date, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, StringConstraints, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require
from app.core.config import settings
from app.core.database import get_db
from app.core.permissions import Perm
from app.core.timeutil import utcnow
from app.models.device import Device, DeviceGroup
from app.models.maintenance import MaintenanceWindow, MaintenanceWindowTag
from app.models.user import User
from app.services import device_tags
from app.services import maintenance as svc
from app.services.audit import Audit, get_audit

router = APIRouter()

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]
Id = Annotated[str, StringConstraints(max_length=36)]
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_LOCAL_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$")


MIN_YEAR, MAX_YEAR = 2000, 2100


def _parse_local(v: str) -> datetime:
    if not _LOCAL_RE.match(v):
        raise ValueError("日時は 2026-12-01T22:00 の形式で指定してください")
    try:
        dt = datetime.fromisoformat(v).replace(second=0, microsecond=0)
    except ValueError as e:
        raise ValueError("日時を読み取れません") from e
    if not MIN_YEAR <= dt.year <= MAX_YEAR:
        raise ValueError(f"日時の年は {MIN_YEAR}〜{MAX_YEAR} で指定してください")
    # 夏時間のある TIMEZONE: 存在しない時刻は受け付けない。2 回ある時刻は 1 回目（夏時間の側）として扱う
    try:
        exists = svc.to_local(svc.from_local(dt)) == dt
    except (OverflowError, ValueError) as e:
        raise ValueError("日時を変換できません") from e
    if not exists:
        raise ValueError("その時刻は、夏時間の切り替えのため存在しません")
    return dt


class WindowIn(BaseModel):
    name: Name
    note: Note | None = None
    enabled: bool = True
    scope: Literal["all", "groups", "devices", "tags"]
    group_ids: list[Id] = []
    device_ids: list[Id] = []
    tag_ids: list[Id] = []  # scope=tags のとき。どれか 1 つでも付いている機器（OR）
    kind: Literal["once", "weekly", "monthly"]
    # 1 回だけ（TIMEZONE の壁時計）
    starts_at: str | None = None
    ends_at: str | None = None
    # 毎週
    weekdays: list[int] = []
    start_time: str | None = None
    duration_min: int | None = None
    until_date: date | None = None
    # 毎月（start_time・duration_min・until_date は毎週と共通）
    month_mode: Literal["day", "last_day", "nth_weekday"] | None = None
    # strict: true / "15" を整数として通さない
    month_day: Annotated[int, Field(strict=True)] | None = None  # day のとき 1〜31（その月に無い日は、その月は実施しない）
    month_nth: Annotated[int, Field(strict=True)] | None = None  # nth_weekday のとき 1〜4 または -1（最終）
    month_weekday: Annotated[int, Field(strict=True)] | None = None  # nth_weekday のとき 0（月曜）〜 6（日曜）

    @field_validator("until_date")
    @classmethod
    def _until(cls, v: date | None) -> date | None:
        if v is not None and not MIN_YEAR <= v.year <= MAX_YEAR:
            raise ValueError(f"期限の年は {MIN_YEAR}〜{MAX_YEAR} で指定してください")
        return v

    @field_validator("weekdays")
    @classmethod
    def _weekdays(cls, v: list[int]) -> list[int]:
        if any(not isinstance(x, int) or x < 0 or x > 6 for x in v):
            raise ValueError("曜日は 0（月曜）〜 6（日曜）で指定してください")
        return sorted(set(v))

    @model_validator(mode="after")
    def _valid(self):
        self.group_ids = list(dict.fromkeys(self.group_ids))
        self.device_ids = list(dict.fromkeys(self.device_ids))
        self.tag_ids = list(dict.fromkeys(self.tag_ids))
        if self.scope == "all":
            self.group_ids, self.device_ids, self.tag_ids = [], [], []
        elif self.scope == "groups":
            self.device_ids, self.tag_ids = [], []
            if not self.group_ids:
                raise ValueError("対象の機器グループを選んでください")
        elif self.scope == "tags":
            self.group_ids, self.device_ids = [], []
            if not self.tag_ids:
                raise ValueError("対象のタグを選んでください")
        else:
            self.group_ids, self.tag_ids = [], []
            if not self.device_ids:
                raise ValueError("対象の機器を選んでください")
        if len(self.group_ids) > svc.MAX_TARGETS or len(self.device_ids) > svc.MAX_TARGETS:
            raise ValueError(f"対象は {svc.MAX_TARGETS} 件までです")
        if len(self.tag_ids) > device_tags.MAX_TAGS_PER_SETTING:
            raise ValueError(f"対象のタグは {device_tags.MAX_TAGS_PER_SETTING} 個までです")
        if self.kind == "once":
            if not self.starts_at or not self.ends_at:
                raise ValueError("開始日時と終了日時を指定してください")
            s, e = _parse_local(self.starts_at), _parse_local(self.ends_at)
            if e <= s:
                raise ValueError("終了日時は開始日時より後にしてください")
            if svc.from_local(e) - svc.from_local(s) > timedelta(minutes=svc.MAX_ONCE_MIN):
                raise ValueError(f"1 回だけの時間帯は {svc.MAX_ONCE_MIN // 1440} 日までです。長い作業は分けて登録してください")
            self.starts_at, self.ends_at = s.isoformat(timespec="minutes"), e.isoformat(timespec="minutes")
            self.weekdays, self.start_time, self.duration_min, self.until_date = [], None, None, None
            self.month_mode = self.month_day = self.month_nth = self.month_weekday = None
        else:
            if self.kind == "weekly":
                if not self.weekdays:
                    raise ValueError("曜日を 1 つ以上選んでください")
                self.month_mode = self.month_day = self.month_nth = self.month_weekday = None
            else:
                if self.weekdays:
                    raise ValueError("毎月では weekdays は使えません。第 N 何曜日は month_weekday で指定してください")
                if self.month_mode is None:
                    raise ValueError("毎月の指定の仕方（日付・月末・第 N 何曜日）を選んでください")
                if self.month_mode == "day":
                    if self.month_day is None or not 1 <= self.month_day <= 31:
                        raise ValueError("毎月の日付は 1〜31 で指定してください")
                    self.month_nth = self.month_weekday = None
                elif self.month_mode == "last_day":
                    self.month_day = self.month_nth = self.month_weekday = None
                else:
                    if self.month_nth is None or self.month_nth not in (1, 2, 3, 4, -1):
                        raise ValueError("第 N は 1〜4 または -1（最終）で指定してください")
                    if self.month_weekday is None or not 0 <= self.month_weekday <= 6:
                        raise ValueError("曜日は 0（月曜）〜 6（日曜）で指定してください")
                    self.month_day = None
            if not self.start_time or not _TIME_RE.match(self.start_time):
                raise ValueError("開始時刻は 22:00 の形式で指定してください")
            if self.duration_min is None or not 1 <= self.duration_min <= svc.MAX_WEEKLY_MIN:
                raise ValueError(f"長さは 1〜{svc.MAX_WEEKLY_MIN} 分（24 時間）で指定してください")
            self.starts_at = self.ends_at = None
        return self


class WindowOut(BaseModel):
    id: str
    name: str
    note: str | None
    enabled: bool
    scope: str
    group_ids: list[str]
    group_names: list[str]
    device_ids: list[str]
    device_names: list[str]
    tag_ids: list[str] = []  # scope=tags のときの対象のタグ（名前の順）
    tag_names: list[str] = []
    kind: str
    starts_at: str | None
    ends_at: str | None
    weekdays: list[int]
    start_time: str | None
    duration_min: int | None
    until_date: str | None
    month_mode: str | None = None  # monthly のとき: day / last_day / nth_weekday
    month_day: int | None = None
    month_nth: int | None = None
    month_weekday: int | None = None
    status: str  # active（実施中）/ scheduled（予定）/ ended（終了）/ disabled（無効）
    next_start: str | None  # 次に始まる日時（TIMEZONE の壁時計）
    current_end: str | None  # 実施中のときの終了日時（同上）
    target_count: int  # 対象の機器の数（いま存在する機器）
    target_empty: bool  # 対象が空（機器・グループが削除された）。何も止めない
    timezone: str
    created_by: str | None
    updated_by: str | None
    updated_at: str | None


def _local_str(dt_utc: datetime | None) -> str | None:
    return svc.to_local(dt_utc).isoformat(timespec="minutes") if dt_utc else None


async def _out(db: AsyncSession, w: MaintenanceWindow, now: datetime) -> WindowOut:
    t = await svc.resolve_targets(db, w)
    if t.all:
        count = (await db.execute(select(func.count()).select_from(Device))).scalar_one()
    else:
        cond = [Device.id.in_(t.device_ids)] if t.device_ids else []
        if t.group_ids:
            cond.append(Device.group_id.in_(t.group_ids))
        count = (await db.execute(select(func.count()).select_from(Device).where(*cond))).scalar_one() if cond else 0
    gnames = dict((await db.execute(select(DeviceGroup.id, DeviceGroup.name).where(DeviceGroup.id.in_(w.group_ids)))).all()) \
        if w.group_ids else {}
    dnames = dict((await db.execute(select(Device.id, Device.name).where(Device.id.in_(w.device_ids)))).all()) \
        if w.device_ids else {}
    span = svc.current_span(w, now)
    # タグは、いま付いている機器が 0 台でも「対象なし」ではない（あとで付けた機器が入る）。参照が無いときだけ空
    empty = not (t.all or t.group_ids or t.device_ids or t.tag_ids)
    tags = (await device_tags.setting_tags(db, MaintenanceWindowTag, "window_id", [w.id])).get(w.id, []) \
        if w.scope == "tags" else []
    rule = svc.clean_month_rule(w.month_rule) or {}  # 型の合わない・壊れた規則は None に落とす（一覧を 500 にしない）
    return WindowOut(
        id=w.id, name=w.name, note=w.note, enabled=w.is_enabled, scope=w.scope,
        group_ids=[g for g in w.group_ids if g in gnames], group_names=[gnames[g] for g in w.group_ids if g in gnames],
        device_ids=[d for d in w.device_ids if d in dnames], device_names=[dnames[d] for d in w.device_ids if d in dnames],
        tag_ids=[i for i, _ in tags], tag_names=[n for _, n in tags],
        kind=w.kind, starts_at=_local_str(w.starts_at), ends_at=_local_str(w.ends_at), weekdays=w.weekdays,
        start_time=w.start_time, duration_min=w.duration_min, until_date=w.until_date.isoformat() if w.until_date else None,
        month_mode=rule.get("mode"), month_day=rule.get("day"), month_nth=rule.get("nth"), month_weekday=rule.get("weekday"),
        status=svc.window_status(w, now), next_start=_local_str(svc.next_start(w, now)),
        current_end=_local_str(span[1]) if span else None, target_count=count, target_empty=empty,
        timezone=settings.TIMEZONE, created_by=w.created_by, updated_by=w.updated_by,
        updated_at=w.updated_at.isoformat() + "Z" if w.updated_at else None,
    )


async def _check_targets(db: AsyncSession, body: WindowIn) -> None:
    if body.tag_ids:
        await device_tags.lock_tag_writes(db)  # 確かめてから書くまでに、付いていないタグを消す処理と行き違わないように
        try:
            await device_tags.check_tag_ids(db, body.tag_ids)
        except device_tags.SettingTagNotFound as e:
            raise HTTPException(status_code=422, detail=str(e)) from e
    if body.group_ids:
        found = set((await db.execute(select(DeviceGroup.id).where(DeviceGroup.id.in_(body.group_ids)))).scalars())
        if found != set(body.group_ids):
            raise HTTPException(status_code=422, detail="選んだ機器グループが見つかりません（削除されたかもしれません）")
    if body.device_ids:
        found = set((await db.execute(select(Device.id).where(Device.id.in_(body.device_ids)))).scalars())
        if found != set(body.device_ids):
            raise HTTPException(status_code=422, detail="選んだ機器が見つかりません（削除されたかもしれません）")


def _fill(w: MaintenanceWindow, body: WindowIn) -> None:
    w.name, w.note, w.is_enabled, w.scope = body.name, body.note or None, body.enabled, body.scope
    w.group_ids_json = json.dumps(body.group_ids) if body.group_ids else None
    w.device_ids_json = json.dumps(body.device_ids) if body.device_ids else None
    w.kind = body.kind
    w.starts_at = svc.from_local(_parse_local(body.starts_at)) if body.starts_at else None
    w.ends_at = svc.from_local(_parse_local(body.ends_at)) if body.ends_at else None
    w.weekdays_json = json.dumps(body.weekdays) if body.weekdays else None
    w.start_time, w.duration_min, w.until_date = body.start_time, body.duration_min, body.until_date
    rule = None
    if body.kind == "monthly":
        rule = {"mode": body.month_mode}
        if body.month_mode == "day":
            rule["day"] = body.month_day
        elif body.month_mode == "nth_weekday":
            rule.update(nth=body.month_nth, weekday=body.month_weekday)
    w.month_rule_json = json.dumps(rule) if rule else None


def _detail(w: MaintenanceWindow, names: WindowOut) -> dict:
    # 名前・対象・期間だけ（機器の中身は含まれない）
    return {"enabled": w.is_enabled, "scope": w.scope, "groups": names.group_names, "devices": names.device_names[:20],
            "tags": names.tag_names,
            "kind": w.kind, "starts_at": names.starts_at, "ends_at": names.ends_at, "weekdays": w.weekdays,
            "start_time": w.start_time, "duration_min": w.duration_min,
            "until_date": names.until_date, "timezone": settings.TIMEZONE,
            **({"month_rule": w.month_rule} if w.kind == "monthly" else {})}


async def _get(db: AsyncSession, window_id: str) -> MaintenanceWindow:
    w = await db.get(MaintenanceWindow, window_id)
    if w is None:
        raise HTTPException(status_code=404, detail="メンテナンス時間帯が見つかりません")
    return w


@router.get("/", response_model=list[WindowOut], dependencies=[Depends(require(Perm.MAINTENANCE_READ))])
async def list_windows(db: AsyncSession = Depends(get_db)):
    now = utcnow()
    rows = (await db.execute(select(MaintenanceWindow).order_by(MaintenanceWindow.name, MaintenanceWindow.id))).scalars().all()
    return [await _out(db, w, now) for w in rows]


@router.get("/active", dependencies=[Depends(require(Perm.MAINTENANCE_READ))])
async def active(db: AsyncSession = Depends(get_db)):
    """いま実施中の時間帯と、通知が止まっている機器（ダッシュボード・デバイス管理の「メンテナンス中」の印用）"""
    now = utcnow()
    out = []
    actives = await svc.active_windows(db, now)
    # 機器の一覧は、実施中の時間帯があって「すべての機器」でないものがあるときだけ読む
    devices = (await db.execute(select(Device.id, Device.group_id))).all() if any(not t.all for _, t in actives) else []
    for w, t in actives:
        span = svc.current_span(w, now)
        out.append({"id": w.id, "name": w.name, "ends_at": _local_str(span[1]) if span else None, "all_devices": t.all,
                    "device_ids": [] if t.all else [i for i, g in devices if t.matches(i, g)],
                    "timezone": settings.TIMEZONE})
    return {"windows": out, "timezone": settings.TIMEZONE}


@router.post("/", response_model=WindowOut, status_code=status.HTTP_201_CREATED)
async def create_window(body: WindowIn, db: AsyncSession = Depends(get_db),
                        user: User = Depends(require(Perm.MAINTENANCE_WRITE)), audit: Audit = Depends(get_audit)):
    if (await db.execute(select(func.count()).select_from(MaintenanceWindow))).scalar_one() >= svc.MAX_WINDOWS:
        raise HTTPException(status_code=409,
                            detail=f"登録できるのは {svc.MAX_WINDOWS} 件までです。終わった時間帯を削除してください")
    await _check_targets(db, body)
    w = MaintenanceWindow(id=str(uuid.uuid4()), created_by=user.username, updated_by=user.username)
    _fill(w, body)
    db.add(w)
    if body.tag_ids:
        await device_tags.set_setting_tags(db, MaintenanceWindowTag, "window_id", w.id, body.tag_ids)
    out = await _out(db, w, utcnow())
    audit("maintenance.create", target_type="maintenance_window", target_id=w.id, target_name=w.name, detail=_detail(w, out))
    await db.commit()
    return out


@router.put("/{window_id}", response_model=WindowOut)
async def update_window(window_id: str, body: WindowIn, db: AsyncSession = Depends(get_db),
                        user: User = Depends(require(Perm.MAINTENANCE_WRITE)), audit: Audit = Depends(get_audit)):
    w = await _get(db, window_id)
    await _check_targets(db, body)
    before_out = await _out(db, w, utcnow())
    before = _detail(w, before_out)
    if before_out.tag_ids:  # 外したタグを消すことがある（書く前にロックを取る）
        await device_tags.lock_tag_writes(db)
    _fill(w, body)
    w.updated_by = user.username
    if body.tag_ids or before_out.tag_ids:
        await device_tags.set_setting_tags(db, MaintenanceWindowTag, "window_id", w.id, body.tag_ids)
    out = await _out(db, w, utcnow())
    audit("maintenance.update", target_type="maintenance_window", target_id=w.id, target_name=w.name,
          detail={**_detail(w, out), "before": before})
    await db.commit()
    await db.refresh(w)
    return await _out(db, w, utcnow())


class EnabledIn(BaseModel):
    enabled: bool


@router.patch("/{window_id}", response_model=WindowOut)
async def set_enabled(window_id: str, body: EnabledIn, db: AsyncSession = Depends(get_db),
                      user: User = Depends(require(Perm.MAINTENANCE_WRITE)), audit: Audit = Depends(get_audit)):
    """有効／無効だけを変える（対象の機器・グループがすべて削除された時間帯でも切り替えられる）"""
    w = await _get(db, window_id)
    before = w.is_enabled
    w.is_enabled = body.enabled
    w.updated_by = user.username
    out = await _out(db, w, utcnow())
    audit("maintenance.update", target_type="maintenance_window", target_id=w.id, target_name=w.name,
          detail={**_detail(w, out), "before": {"enabled": before}})
    await db.commit()
    await db.refresh(w)
    return await _out(db, w, utcnow())


@router.delete("/{window_id}", status_code=status.HTTP_204_NO_CONTENT,
               dependencies=[Depends(require(Perm.MAINTENANCE_WRITE))])
async def delete_window(window_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    w = await _get(db, window_id)
    out = await _out(db, w, utcnow())
    audit("maintenance.delete", target_type="maintenance_window", target_id=w.id, target_name=w.name, detail=_detail(w, out))
    if out.tag_ids:
        await device_tags.lock_tag_writes(db)
        await device_tags.delete_setting_tags(db, MaintenanceWindowTag, "window_id", [w.id])
    await db.delete(w)
    await db.commit()
