"""メンテナンス時間帯（計画作業中の通知の抑止）の判定

- 期間の判定は純粋な関数（now を引数に取る。テストは時刻を渡して進める）
  - 1 回だけ: starts_at <= now < ends_at（開始の瞬間は中、終了の瞬間は外）
  - 毎週: settings.TIMEZONE の壁時計で「曜日 + 開始時刻」から duration_min 分（経過時間）。日をまたいでよい。
    夏時間のある地域でも、毎週同じ壁時計の時刻に始まる（存在しない時刻は夏時間の切り替えの直後にずれる）
- 対象の判定は機器ごと（機器の所属グループは、そのときの値を見る。機器・グループが消えたら対象から外れる）。
  タグ（scope=tags）は、判定のときにそのタグがどれか 1 つでも付いている機器（OR）。あとで付けた機器も入り、外した機器は外れる
- 通知を止める所は services/notify.py の mute_filter（機器に関する通知）と services/ping_monitor.py
  （Ping 監視。「通知済み」の印を時間帯の中では付けない）
"""
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.timeutil import utcnow
from app.models.device import Device, DeviceGroup
from app.models.maintenance import MaintenanceWindow, MaintenanceWindowTag
from app.services import device_tags

MAX_WINDOWS = 200  # 登録できる件数
MAX_ONCE_MIN = 7 * 24 * 60  # 1 回だけの時間帯の長さの上限（7 日）
MAX_WEEKLY_MIN = 24 * 60  # 毎週の繰り返しの 1 回の長さの上限（24 時間）
MAX_TARGETS = 1000  # 機器・グループの選択数の上限
SCOPES = ("all", "groups", "devices", "tags")
KINDS = ("once", "weekly")
WEEKDAY_LABELS = "月火水木金土日"


def _tz() -> ZoneInfo:
    return ZoneInfo(settings.TIMEZONE)


def to_local(dt_utc: datetime) -> datetime:
    """UTC（naive）→ TIMEZONE の壁時計（naive）"""
    return dt_utc.replace(tzinfo=UTC).astimezone(_tz()).replace(tzinfo=None)


def from_local(dt_local: datetime) -> datetime:
    """TIMEZONE の壁時計（naive）→ UTC（naive）"""
    return dt_local.replace(tzinfo=_tz()).astimezone(UTC).replace(tzinfo=None)


def _start_utc(d: date, hhmm: str) -> datetime:
    h, m = hhmm.split(":")
    return from_local(datetime(d.year, d.month, d.day, int(h), int(m)))


def _weekly_spans(w: MaintenanceWindow, now: datetime, back: int = 2, ahead: int = 9) -> list[tuple[datetime, datetime]]:
    """今日を中心に、前 back 日〜先 ahead 日に始まる毎週の時間帯（UTC の開始・終了）"""
    if not w.start_time or not w.duration_min or not w.weekdays:
        return []
    today = to_local(now).date()
    days = set(w.weekdays)
    out = []
    for i in range(-back, ahead + 1):
        d = today + timedelta(days=i)
        if d.weekday() not in days or (w.until_date is not None and d > w.until_date):
            continue
        s = _start_utc(d, w.start_time)
        out.append((s, s + timedelta(minutes=w.duration_min)))
    return out


def current_span(w: MaintenanceWindow, now: datetime) -> tuple[datetime, datetime] | None:
    """いま中なら、その時間帯の (開始, 終了)（UTC。naive）。無効・外なら None"""
    if not w.is_enabled:
        return None
    if w.kind == "once":
        if w.starts_at and w.ends_at and w.starts_at <= now < w.ends_at:
            return w.starts_at, w.ends_at
        return None
    for s, e in _weekly_spans(w, now):
        if s <= now < e:
            return s, e
    return None


def next_start(w: MaintenanceWindow, now: datetime) -> datetime | None:
    """次に始まる日時（UTC。naive）。無効・もう始まらないなら None"""
    if not w.is_enabled:
        return None
    if w.kind == "once":
        return w.starts_at if w.starts_at and w.starts_at > now else None
    starts = [s for s, _ in _weekly_spans(w, now) if s > now]
    return min(starts) if starts else None


def is_active(w: MaintenanceWindow, now: datetime) -> bool:
    return current_span(w, now) is not None


def window_status(w: MaintenanceWindow, now: datetime) -> str:
    """active（実施中）/ scheduled（予定）/ ended（終了）/ disabled（無効）"""
    if not w.is_enabled:
        return "disabled"
    if current_span(w, now):
        return "active"
    return "scheduled" if next_start(w, now) else "ended"


@dataclass
class Targets:
    """時間帯の対象（存在する機器・グループだけ。タグは、解決した時点でそのタグが付いている機器を device_ids に入れる）"""
    all: bool
    group_ids: set[str]
    device_ids: set[str]
    tag_ids: set[str] = field(default_factory=set)  # scope=tags のときの対象のタグ（存在するもの）

    def matches(self, device_id: str, group_id: str | None) -> bool:
        if self.all:
            return True
        return device_id in self.device_ids or (group_id is not None and group_id in self.group_ids)


async def resolve_targets(db: AsyncSession, w: MaintenanceWindow) -> Targets:
    """消えた機器・グループを除いた対象"""
    if w.scope == "all":
        return Targets(True, set(), set())
    if w.scope == "tags":
        tids = set((await db.execute(select(MaintenanceWindowTag.tag_id)
                                     .where(MaintenanceWindowTag.window_id == w.id))).scalars())
        return Targets(False, set(), set(await device_tags.device_ids_with_tags(db, tids)), tids)
    if w.scope == "groups":
        ids = set((await db.execute(select(DeviceGroup.id).where(DeviceGroup.id.in_(w.group_ids)))).scalars()) \
            if w.group_ids else set()
        return Targets(False, ids, set())
    ids = set((await db.execute(select(Device.id).where(Device.id.in_(w.device_ids)))).scalars()) \
        if w.device_ids else set()
    return Targets(False, set(), ids)


async def active_windows(db: AsyncSession, now: datetime | None = None) -> list[tuple[MaintenanceWindow, Targets]]:
    """いま中の時間帯と、その対象（対象が空のものは含めない）"""
    now = now or utcnow()
    rows = (await db.execute(select(MaintenanceWindow).where(MaintenanceWindow.is_enabled.is_(True))
                             .order_by(MaintenanceWindow.name, MaintenanceWindow.id))).scalars().all()
    out = []
    for w in rows:
        if not is_active(w, now):
            continue
        t = await resolve_targets(db, w)
        if t.all or t.group_ids or t.device_ids:
            out.append((w, t))
    return out


async def muted_map(db: AsyncSession, devices: Iterable[tuple[str, str | None]],
                    when: datetime | dict[str, datetime] | None = None) -> dict[str, MaintenanceWindow]:
    """通知を止める機器 → その時間帯。devices は (機器 ID, 所属グループ ID)。

    when: 判定する時刻（UTC。naive）。機器ごとの辞書も可（収集の失敗の「失敗した時刻」で判定するとき）。省略はいま
    """
    pairs = list(devices)
    if not pairs:
        return {}
    rows = (await db.execute(select(MaintenanceWindow).where(MaintenanceWindow.is_enabled.is_(True))
                             .order_by(MaintenanceWindow.name, MaintenanceWindow.id))).scalars().all()
    if not rows:
        return {}
    default = utcnow()
    # 時間帯の判定（期間の計算）は、判定する時刻ごとに 1 回だけ。時間帯は分単位なので、時刻は分に丸めてキーにする
    # （まとめ通知は機器ごとに時刻が違う）。対象の解決も時間帯ごとに 1 回だけ
    active_at: dict[datetime, list[MaintenanceWindow]] = {}
    targets: dict[str, Targets] = {}
    out: dict[str, MaintenanceWindow] = {}
    for dev_id, group_id in pairs:
        at = ((when.get(dev_id, default) if isinstance(when, dict) else when) or default).replace(second=0, microsecond=0)
        if at not in active_at:
            active_at[at] = [w for w in rows if is_active(w, at)]
        for w in active_at[at]:
            if w.id not in targets:
                targets[w.id] = await resolve_targets(db, w)
            if targets[w.id].matches(dev_id, group_id):
                out[dev_id] = w
                break
    return out
