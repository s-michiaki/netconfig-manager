"""メンテナンス時間帯（計画作業中の通知の抑止）の判定

- 期間の判定は純粋な関数（now を引数に取る。テストは時刻を渡して進める）
  - 1 回だけ: starts_at <= now < ends_at（開始の瞬間は中、終了の瞬間は外）
  - 毎週: settings.TIMEZONE の壁時計で「曜日 + 開始時刻」から duration_min 分（経過時間）。日をまたいでよい。
    夏時間のある地域でも、毎週同じ壁時計の時刻に始まる（存在しない時刻は夏時間の切り替えの直後にずれる）
  - 毎月: 毎週と同じ持ち方（開始時刻 + duration_min 分の経過時間。日・月をまたいでよい。夏時間の扱いも同じ）。
    始まる日は month_rule で決める: 毎月 N 日（その月に無い日は、その月は実施しない＝月末に寄せない）/ 月末（最終日）/
    第 N（1〜4・最終）何曜日。始まる日の判定は壁時計の日付（month_rule_matches。純粋な関数）
- 対象の判定は機器ごと（機器の所属グループは、そのときの値を見る。機器・グループが消えたら対象から外れる）。
  タグ（scope=tags）は、判定のときにそのタグがどれか 1 つでも付いている機器（OR）。あとで付けた機器も入り、外した機器は外れる
- 通知を止める所は services/notify.py の mute_filter（機器に関する通知）と services/ping_monitor.py
  （Ping 監視。「通知済み」の印を時間帯の中では付けない）
"""
import calendar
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
KINDS = ("once", "weekly", "monthly")
MONTH_MODES = ("day", "last_day", "nth_weekday")
MONTHLY_AHEAD_DAYS = 62  # 「次に始まる日時」を探す日数（31 日は、無い月を飛ばして最大 61 日あく（8/31 → 10/31 など））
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


def _int(v) -> int | None:
    """整数だけ（bool は整数として扱わない。JSON の true が 1 日になるのを防ぐ）"""
    return v if type(v) is int else None


def clean_month_rule(rule) -> dict | None:
    """毎月の規則を、型の合うものだけにした dict に直す。規則として働かない（NULL・壊れている）ときは None"""
    if not isinstance(rule, dict):
        return None
    mode = rule.get("mode")
    if mode == "last_day":
        return {"mode": mode}
    if mode == "day":
        day = _int(rule.get("day"))
        return {"mode": mode, "day": day} if day is not None and 1 <= day <= 31 else None
    if mode == "nth_weekday":
        n, wd = _int(rule.get("nth")), _int(rule.get("weekday"))
        if n in (1, 2, 3, 4, -1) and wd is not None and 0 <= wd <= 6:
            return {"mode": mode, "nth": n, "weekday": wd}
    return None


def month_rule_matches(rule: dict | None, d: date) -> bool:
    """毎月の規則で、その日（壁時計の日付）に時間帯が始まるか。規則が壊れているときは False（何も止めない）。

    day: 毎月 N 日（その月に無い日は False＝その月は実施しない）/ last_day: その月の最終日 /
    nth_weekday: 第 nth（1〜4。-1 = 最終）の weekday（0=月曜〜6=日曜）。第 5 は扱わない（無い月があるため）
    """
    rule = clean_month_rule(rule)
    if rule is None:
        return False
    if rule["mode"] == "day":
        return d.day == rule["day"]  # 無い日は d.day が一致せず、その月は実施しない
    last = calendar.monthrange(d.year, d.month)[1]
    if rule["mode"] == "last_day":
        return d.day == last
    if d.weekday() != rule["weekday"]:
        return False
    if rule["nth"] == -1:
        return d.day + 7 > last
    return (d.day - 1) // 7 + 1 == rule["nth"]


def _monthly_spans(w: MaintenanceWindow, now: datetime, back: int = 2, ahead: int = 0) -> list[tuple[datetime, datetime]]:
    """今日を中心に、前 back 日〜先 ahead 日に始まる毎月の時間帯（UTC の開始・終了）"""
    rule = w.month_rule
    if not w.start_time or not w.duration_min or not rule:
        return []
    today = to_local(now).date()
    out = []
    for i in range(-back, ahead + 1):
        d = today + timedelta(days=i)
        if not month_rule_matches(rule, d) or (w.until_date is not None and d > w.until_date):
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
    spans = _monthly_spans(w, now) if w.kind == "monthly" else _weekly_spans(w, now)
    for s, e in spans:
        if s <= now < e:
            return s, e
    return None


def next_start(w: MaintenanceWindow, now: datetime) -> datetime | None:
    """次に始まる日時（UTC。naive）。無効・もう始まらないなら None"""
    if not w.is_enabled:
        return None
    if w.kind == "once":
        return w.starts_at if w.starts_at and w.starts_at > now else None
    spans = _monthly_spans(w, now, ahead=MONTHLY_AHEAD_DAYS) if w.kind == "monthly" else _weekly_spans(w, now)
    starts = [s for s, _ in spans if s > now]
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
