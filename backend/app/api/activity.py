"""アクティビティログの閲覧 API（閲覧者以上）

コンプライアンス違反の記録（detail の matches）には「行番号: 行の内容」が入り、例外の期限切れの記録
（detail の ignore_pattern）には違反箇所から作った正規表現（行の内容）が入る。閲覧者に返すときは（一覧・CSV とも）、
保存してある記録は変えずに、パスワードを伏せて返す（services/config_redact.py）
"""
import json
from datetime import datetime

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.audit import MAX_OFFSET, naive_utc
from app.api.deps import can_read_secrets, get_current_user, redact_or_fail, require
from app.core.config import settings
from app.core.csv_export import MAX_EXPORT_ROWS, csv_response, export_name
from app.core.database import get_db
from app.core.permissions import Perm
from app.models.activity import ActivityLog
from app.models.device import Device
from app.models.user import User
from app.services.activity import CATEGORIES, EVENTS, LEVELS
from app.services.audit import Audit, get_audit
from app.services.config_redact import REDACTED, REDACTED_HEADER, redact_detail, redact_pattern

router = APIRouter()


class ActivityItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    at: datetime
    category: str
    event: str
    level: str
    device_id: str | None
    device_name: str | None
    message: str
    detail: str | None
    actor: str | None
    ref: str | None


class ActivityPage(BaseModel):
    items: list[ActivityItem]
    total: int


# detail を読めない（長さの上限で途中で切れた JSON など）のに、行の内容が入っていそうなときに置き換える文字列
UNREADABLE_DETAIL = f"{REDACTED}（行の内容を含むため、伏せて表示しています）"


def _redact_detail_json(detail: str | None, platform: str | None) -> str | None:
    """detail（JSON の文字列）の matches（違反箇所の行）・ignore_pattern（例外のパターン）・pattern（無視する行の
    パターン）を伏せる。
    読めなければ、行が入っていそうなら全体を置き換える"""
    if not detail:
        return detail
    try:
        data = json.loads(detail)
    except ValueError:
        return (UNREADABLE_DETAIL if "行目: " in detail or '"ignore_pattern"' in detail or '"pattern"' in detail
                else detail)
    if not isinstance(data, dict):
        return detail
    changed = False
    if isinstance(data.get("matches"), list):
        data["matches"] = [redact_detail(x, platform) if isinstance(x, str) else x for x in data["matches"]]
        changed = True
    if isinstance(data.get("ignore_pattern"), str):
        data["ignore_pattern"] = redact_pattern(data["ignore_pattern"], platform)
        changed = True
    # 「無視する行」の正規表現を使えなかった記録（ignore.skipped など。worker が pattern に先頭 500 文字を入れる）。
    # 管理者が書いたパターンに値が入りうるので、例外のパターンと同じく伏せる（保存してある記録は変えない）
    if isinstance(data.get("pattern"), str):
        data["pattern"] = redact_pattern(data["pattern"], platform)
        changed = True
    return json.dumps(data, ensure_ascii=False) if changed else detail


async def _redact_rows(db: AsyncSession, rows: list) -> list[tuple]:
    """閲覧者に返す (行, 伏せた detail) の一覧。機器の機種で規則を選ぶ（削除済みの機器は機種が分からないので共通の規則）"""
    # 機器の数だけの小さな表なので全部読む（行が多いときに IN の上限に当たらないように）
    platforms = dict((await db.execute(select(Device.id, Device.platform))).all()) if rows else {}

    def run() -> list[str | None]:
        return [_redact_detail_json(r.detail, platforms.get(r.device_id)) for r in rows]

    details = await redact_or_fail(run)
    return list(zip(rows, details, strict=True))


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@router.get("/events", dependencies=[Depends(require(Perm.ACTIVITY_READ))])
async def list_events() -> dict:
    """種類・イベントの表示名"""
    return {"categories": CATEGORIES, "events": {k: v[0] for k, v in EVENTS.items()}, "levels": list(LEVELS)}


@router.get("/logs", response_model=ActivityPage, dependencies=[Depends(require(Perm.ACTIVITY_READ))])
async def list_logs(
    response: Response,
    category: str | None = Query(None, max_length=32),
    event: str | None = Query(None, max_length=64),
    level: str | None = Query(None, max_length=16, description="info / warning / error。「warning+」で警告以上"),
    device_id: str | None = Query(None, max_length=36),
    ref: str | None = Query(None, max_length=64, description="同じ実行（収集のタスク ID など）の記録"),
    q: str | None = Query(None, max_length=200, description="機器名・内容・きっかけの部分一致"),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=MAX_OFFSET),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    cond = _conditions(category, event, level, device_id, ref, q, since, until)
    total = (await db.execute(select(func.count()).select_from(ActivityLog).where(*cond))).scalar_one()
    rows = (await db.execute(
        select(ActivityLog).where(*cond).order_by(ActivityLog.at.desc(), ActivityLog.id).limit(limit).offset(offset)
    )).scalars().all()
    items = [ActivityItem.model_validate(r) for r in rows]
    response.headers["Cache-Control"] = "no-store"  # 違反の記録に行の内容が入る（configs の応答とそろえる）
    if not can_read_secrets(user):  # 閲覧者には違反箇所の行のパスワードを伏せる
        for item, (_, detail) in zip(items, await _redact_rows(db, rows), strict=True):
            item.detail = detail
        response.headers[REDACTED_HEADER] = "true"
    return ActivityPage(items=items, total=total)


LEVEL_LABELS = {"info": "情報", "warning": "警告", "error": "エラー"}


@router.get("/logs/export", dependencies=[Depends(require(Perm.ACTIVITY_READ))])
async def export_logs(
    category: str | None = Query(None, max_length=32),
    event: str | None = Query(None, max_length=64),
    level: str | None = Query(None, max_length=16),
    device_id: str | None = Query(None, max_length=36),
    ref: str | None = Query(None, max_length=64),
    q: str | None = Query(None, max_length=200),
    since: datetime | None = None,
    until: datetime | None = None,
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
    user: User = Depends(get_current_user),
):
    """アクティビティログを CSV で出力する（絞り込みは一覧と同じ。新しい順に最大 MAX_EXPORT_ROWS 件）

    閲覧者には違反箇所の行のパスワードを伏せる（ヘッダー X-Config-Redacted: true）
    """
    cond = _conditions(category, event, level, device_id, ref, q, since, until)
    rows = (await db.execute(
        select(ActivityLog).where(*cond).order_by(ActivityLog.at.desc(), ActivityLog.id).limit(MAX_EXPORT_ROWS)
    )).scalars().all()
    redact = not can_read_secrets(user)
    pairs = await _redact_rows(db, rows) if redact else [(r, r.detail) for r in rows]
    audit("activity.export", detail={"rows": len(rows), "category": category, "level": level, "device_id": device_id,
                                     "ref": ref, "q": q, "since": since.isoformat() if since else None,
                                     "until": until.isoformat() if until else None})
    await db.commit()
    header = [f"日時（{settings.TIMEZONE}）", "重要度", "種類", "イベント", "イベントコード", "機器", "内容", "詳細",
              "きっかけ", "実行ID"]
    data = [[r.at, LEVEL_LABELS.get(r.level, r.level), CATEGORIES.get(r.category, r.category),
             EVENTS.get(r.event, (r.event,))[0], r.event, r.device_name, r.message, detail, r.actor, r.ref]
            for r, detail in pairs]
    resp = csv_response(header, data, export_name("activity_logs"))
    resp.headers["Cache-Control"] = "no-store"
    if redact:
        resp.headers[REDACTED_HEADER] = "true"
    return resp


def _conditions(category, event, level, device_id, ref, q, since, until) -> list:
    cond = []
    if category:
        cond.append(ActivityLog.category == category)
    if event:
        cond.append(ActivityLog.event == event)
    if level == "warning+":
        cond.append(ActivityLog.level.in_(["warning", "error"]))
    elif level:
        cond.append(ActivityLog.level == level)
    if device_id:
        cond.append(ActivityLog.device_id == device_id)
    if ref:
        cond.append(ActivityLog.ref == ref)
    if q:
        pat = _like(q)
        cond.append(or_(ActivityLog.device_name.like(pat, escape="\\"), ActivityLog.message.like(pat, escape="\\"),
                        ActivityLog.actor.like(pat, escape="\\")))
    if since:
        cond.append(ActivityLog.at >= naive_utc(since))
    if until:
        cond.append(ActivityLog.at < naive_utc(until))
    return cond
