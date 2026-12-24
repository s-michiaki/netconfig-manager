"""監査ログの閲覧 API（管理者のみ）"""
import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated
from zoneinfo import ZoneInfo

from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require
from app.core.config import settings
from app.core.csv_export import MAX_EXPORT_ROWS, content_disposition, csv_response, export_name, safe_filename
from app.core.database import get_db
from app.core.permissions import Perm
from app.core.safe_regex import PatternUnavailable
from app.models.audit import AuditLog, TerminalSession
from app.services import config_search, terminal_end
from app.services.audit import ACTIONS, Audit, get_audit, read_recording, read_text_log, recording_path, text_path

router = APIRouter()


class AuditLogItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    at: datetime
    username: str | None
    action: str
    target_type: str | None
    target_id: str | None
    target_name: str | None
    detail: str | None
    ip: str | None
    success: bool
    detail_truncated: bool = False  # detail を一覧用に切ったとき true（全文は GET /logs/{log_id}）


LIST_DETAIL_MAX = 4000  # 一覧で返す detail の文字数（config.export などの長い記録で応答が膨らまないように）
CSV_CELL_MAX = 16_000  # CSV の 1 セルの文字数（Excel の上限 32,767 は UTF-16 の単位。2 単位の文字が続いても収まる余裕）
CSV_CUT_MARK = "…（以下省略。全文は画面で確認）"


def _list_item(r: AuditLog) -> AuditLogItem:
    item = AuditLogItem.model_validate(r)
    if item.detail and len(item.detail) > LIST_DETAIL_MAX:
        item.detail = item.detail[:LIST_DETAIL_MAX]
        item.detail_truncated = True
    return item


class AuditLogPage(BaseModel):
    items: list[AuditLogItem]
    total: int


class TerminalSessionItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str | None
    device_id: str | None
    device_name: str | None
    device_host: str | None
    via: str | None
    ip: str | None
    started_at: datetime
    ended_at: datetime | None
    end_reason: str | None
    # 終了の理由の種類（services/terminal_end.py）。NULL はこの版より前の記録・終了を記録できなかったもの
    end_kind: str | None = None
    bytes_out: int
    truncated: bool
    # 途中までの記録（truncated）の、止まった理由（limit / write_failed）。分からないとき（以前の記録など）は None
    recording_stopped: str | None = None
    has_recording: bool = False
    has_text: bool = False  # 読める形のテキスト（色や制御文字を除いたもの）があるか


class TerminalSessionPage(BaseModel):
    items: list[TerminalSessionItem]
    total: int


def naive_utc(dt: datetime) -> datetime:
    """絞り込みの日時を、DB の DateTime（UTC の naive）と比べる形にする。
    タイムゾーン付き（+09:00 など）は UTC に直してから外す。タイムゾーンなしは今までどおり UTC とみなす。
    時差を引くと表せる範囲（1〜9999 年）の外になる日時は 422"""
    if dt.tzinfo is None:
        return dt
    try:
        return dt.astimezone(UTC).replace(tzinfo=None)
    except OverflowError as e:
        raise HTTPException(status_code=422, detail="日時が扱える範囲の外です") from e


MAX_OFFSET = 100_000  # 一覧の offset の上限（プロファイルの機器一覧などと同じ）
# 記録の本文・テキスト・CSV の応答をキャッシュさせない（configs.NO_STORE と同じ）
NO_STORE = {"Cache-Control": "no-store"}


def _no_nul(v: str) -> str:
    if "\x00" in v:
        raise ValueError("使えない文字（NUL）が含まれています")
    return v


# 検索の文字の入力。NUL は PostgreSQL の文字列に入れられず、DB のエラー（500）になるので入口で断る
SearchText = Annotated[str, AfterValidator(_no_nul)]


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@router.get("/actions", dependencies=[Depends(require(Perm.AUDIT_READ))])
async def list_actions() -> dict[str, str]:
    """操作の種類と表示名"""
    return ACTIONS


@router.get("/terminal-end-kinds", dependencies=[Depends(require(Perm.AUDIT_READ))])
async def list_terminal_end_kinds() -> dict[str, str]:
    """ターミナルの終了の理由の種類と表示名（絞り込みの end_kind に使う。"none" は種類の記録が無いもの）"""
    return terminal_end.LABELS


def _log_conditions(username, action, q, failed_only, since, until) -> list:
    cond = []
    if username:
        cond.append(AuditLog.username == username)
    if action:
        cond.append(AuditLog.action.startswith(action) if action.endswith(".") else AuditLog.action == action)
    if q:
        pat = _like(q)
        cond.append(or_(AuditLog.target_name.like(pat, escape="\\"), AuditLog.detail.like(pat, escape="\\"),
                        AuditLog.ip.like(pat, escape="\\")))
    if failed_only:
        cond.append(AuditLog.success.is_(False))
    if since:
        cond.append(AuditLog.at >= naive_utc(since))
    if until:
        cond.append(AuditLog.at < naive_utc(until))
    return cond


@router.get("/logs", response_model=AuditLogPage, dependencies=[Depends(require(Perm.AUDIT_READ))])
async def list_logs(
    username: SearchText | None = Query(None, max_length=64),
    action: SearchText | None = Query(None, max_length=64, description="完全一致、または「device.」のような前方一致"),
    q: SearchText | None = Query(None, max_length=200, description="対象名・詳細・IP の部分一致"),
    failed_only: bool = False,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=MAX_OFFSET),
    db: AsyncSession = Depends(get_db),
):
    cond = _log_conditions(username, action, q, failed_only, since, until)
    total = (await db.execute(select(func.count()).select_from(AuditLog).where(*cond))).scalar_one()
    rows = (
        await db.execute(select(AuditLog).where(*cond).order_by(AuditLog.at.desc()).limit(limit).offset(offset))
    ).scalars().all()
    return AuditLogPage(items=[_list_item(r) for r in rows], total=total)


def _cut_cell(text: str | None) -> str | None:
    if text and len(text) > CSV_CELL_MAX:
        return text[:CSV_CELL_MAX - len(CSV_CUT_MARK)] + CSV_CUT_MARK
    return text


@router.get("/logs/export", dependencies=[Depends(require(Perm.AUDIT_READ))])
async def export_logs(
    username: SearchText | None = Query(None, max_length=64),
    action: SearchText | None = Query(None, max_length=64),
    q: SearchText | None = Query(None, max_length=200),
    failed_only: bool = False,
    since: datetime | None = None,
    until: datetime | None = None,
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
):
    """操作履歴を CSV で出力する（絞り込みは一覧と同じ。新しい順に最大 MAX_EXPORT_ROWS 件）"""
    cond = _log_conditions(username, action, q, failed_only, since, until)
    rows = (
        await db.execute(select(AuditLog).where(*cond).order_by(AuditLog.at.desc()).limit(MAX_EXPORT_ROWS))
    ).scalars().all()
    # 出力したこと自体も残す（記録が持ち出されたことを追えるように）
    audit("audit.export", detail={"kind": "操作履歴", "rows": len(rows), "username": username, "action": action,
                                  "q": q, "failed_only": failed_only or None,
                                  "since": since.isoformat() if since else None,
                                  "until": until.isoformat() if until else None})
    await db.commit()
    header = [f"日時（{settings.TIMEZONE}）", "ユーザー", "操作", "操作コード", "対象の種類", "対象", "対象ID", "詳細",
              "接続元IP", "結果"]
    data = [[r.at, r.username, ACTIONS.get(r.action, r.action), r.action, r.target_type, r.target_name, r.target_id,
             _cut_cell(r.detail), r.ip, "成功" if r.success else "失敗"] for r in rows]
    resp = csv_response(header, data, export_name("audit_logs"))
    resp.headers.update(NO_STORE)  # 記録の詳細に操作の内容が入る
    return resp


@router.get("/logs/{log_id}", response_model=AuditLogItem, dependencies=[Depends(require(Perm.AUDIT_READ))])
async def get_log(log_id: str, db: AsyncSession = Depends(get_db)):
    """1 件の全文（一覧で detail が切られた行の詳細を開いたとき用）"""
    row = await db.get(AuditLog, log_id)
    if row is None:
        raise HTTPException(status_code=404, detail="記録が見つかりません")
    return AuditLogItem.model_validate(row)


END_KIND_DESC = "終了の理由の種類（GET /terminal-end-kinds）。none は種類の記録が無いもの（この版より前の記録など）"


STOP_REASON_MARGIN = timedelta(minutes=5)  # terminal.close は、終了時刻のすぐあとに記録される
STOP_REASON_BATCH = 50  # 1 回の問い合わせに並べる日時の範囲の数（一覧の 1 ページは最大 500 行なので、最大 10 回）


def _close_ranges(ends: list[datetime]) -> list[tuple[datetime, datetime]]:
    """終了時刻ごとの前後の短い範囲。重なるものは 1 つにまとめる"""
    out: list[tuple[datetime, datetime]] = []
    for end in sorted(ends):
        first, last = end - STOP_REASON_MARGIN, end + STOP_REASON_MARGIN
        if out and first <= out[-1][1]:
            out[-1] = (out[-1][0], last)
        else:
            out.append((first, last))
    return out


async def _stop_reasons(db: AsyncSession, rows: list[TerminalSession]) -> dict[str, str]:
    """途中までの記録が止まった理由（セッション ID → limit / write_failed）。操作履歴の terminal.close から読む

    読むのは、途中までの行ごとの終了時刻の前後だけ（ページの最初から最後までの範囲だと、絞り込みによっては何か月分も読む）
    """
    cut = {r.id: r for r in rows if r.truncated and r.ended_at}
    if not cut:
        return {}
    ranges = _close_ranges([r.ended_at for r in cut.values()])
    details: list[str] = []
    for i in range(0, len(ranges), STOP_REASON_BATCH):
        details += (await db.execute(select(AuditLog.detail).where(
            AuditLog.action == "terminal.close",
            or_(*[AuditLog.at.between(a, b) for a, b in ranges[i:i + STOP_REASON_BATCH]]),
            AuditLog.target_id.in_({r.device_id for r in cut.values()}), AuditLog.detail.like('%"recording"%'),
        ))).scalars()
    out = {}
    for text in details:
        try:
            d = json.loads(text)
        except ValueError:
            continue
        if d.get("session_id") in cut and d.get("recording") in ("limit", "write_failed"):
            out[d["session_id"]] = d["recording"]
    return out


def _check_end_kind(end_kind: str | None) -> None:
    if end_kind and end_kind != terminal_end.NONE_FILTER and end_kind not in terminal_end.LABELS:
        raise HTTPException(status_code=422, detail="終了の理由の種類が正しくありません")


def _session_conditions(username, device, since, until, end_kind=None) -> list:
    cond = []
    if end_kind == terminal_end.NONE_FILTER:
        cond.append(TerminalSession.end_kind.is_(None))
    elif end_kind:
        cond.append(TerminalSession.end_kind == end_kind)
    if username:
        cond.append(TerminalSession.username == username)
    if device:
        pat = _like(device)
        cond.append(or_(TerminalSession.device_name.like(pat, escape="\\"),
                        TerminalSession.device_host.like(pat, escape="\\")))
    if since:
        cond.append(TerminalSession.started_at >= naive_utc(since))
    if until:
        cond.append(TerminalSession.started_at < naive_utc(until))
    return cond


@router.get(
    "/terminal-sessions", response_model=TerminalSessionPage, dependencies=[Depends(require(Perm.AUDIT_READ))]
)
async def list_terminal_sessions(
    username: SearchText | None = Query(None, max_length=64),
    device: SearchText | None = Query(None, max_length=128, description="機器名・ホストの部分一致"),
    end_kind: str | None = Query(None, max_length=32, description=END_KIND_DESC),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=MAX_OFFSET),
    db: AsyncSession = Depends(get_db),
):
    _check_end_kind(end_kind)
    cond = _session_conditions(username, device, since, until, end_kind)
    total = (await db.execute(select(func.count()).select_from(TerminalSession).where(*cond))).scalar_one()
    rows = (
        await db.execute(
            select(TerminalSession).where(*cond).order_by(TerminalSession.started_at.desc()).limit(limit).offset(offset)
        )
    ).scalars().all()
    reasons = await _stop_reasons(db, rows)
    items = []
    for r in rows:
        item = TerminalSessionItem.model_validate(r)
        item.recording_stopped = reasons.get(r.id)
        p = recording_path(r)
        item.has_recording = bool(p and p.is_file())
        t = text_path(r)
        item.has_text = bool(t and t.is_file())
        items.append(item)
    return TerminalSessionPage(items=items, total=total)


@router.get("/terminal-sessions/export", dependencies=[Depends(require(Perm.AUDIT_READ))])
async def export_terminal_sessions(
    username: SearchText | None = Query(None, max_length=64),
    device: SearchText | None = Query(None, max_length=128),
    end_kind: str | None = Query(None, max_length=32, description=END_KIND_DESC),
    since: datetime | None = None,
    until: datetime | None = None,
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
):
    """ターミナルの接続記録（一覧）を CSV で出力する。画面の記録そのものは含めない"""
    _check_end_kind(end_kind)
    cond = _session_conditions(username, device, since, until, end_kind)
    rows = (
        await db.execute(select(TerminalSession).where(*cond).order_by(TerminalSession.started_at.desc())
                         .limit(MAX_EXPORT_ROWS))
    ).scalars().all()
    audit("audit.export", detail={"kind": "ターミナルの記録", "rows": len(rows), "username": username,
                                  "device": device, "end_kind": end_kind})
    await db.commit()
    header = [f"開始（{settings.TIMEZONE}）", f"終了（{settings.TIMEZONE}）", "接続秒数", "ユーザー", "機器", "ホスト",
              "経由", "接続元IP", "終了理由", "終了理由の種類", "出力バイト数", "記録の打ち切り"]
    data = [[r.started_at, r.ended_at,
             int((r.ended_at - r.started_at).total_seconds()) if r.ended_at else None,
             r.username, r.device_name, r.device_host, r.via, r.ip, r.end_reason, r.end_kind, r.bytes_out, r.truncated]
            for r in rows]
    resp = csv_response(header, data, export_name("terminal_sessions"))
    resp.headers.update(NO_STORE)
    return resp


@router.get(
    "/terminal-sessions/{session_id}/recording",
    response_class=PlainTextResponse,
    dependencies=[Depends(require(Perm.AUDIT_READ))],
)
async def get_recording(session_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    """画面出力の記録（asciicast v2 形式。asciinema でも再生できる）"""
    s = await db.get(TerminalSession, session_id)
    p = recording_path(s) if s else None
    if s is None or p is None or not p.is_file():
        raise HTTPException(status_code=404, detail="記録が見つかりません")
    try:
        text = await run_in_threadpool(read_recording, p)
    except InvalidToken as e:
        raise HTTPException(
            status_code=500, detail="記録を復号できません（DEVICE_ENCRYPTION_KEY が記録時と違う可能性があります）"
        ) from e
    # 記録を見たこと自体も残す（機器の画面には機密情報が含まれ得るため）
    audit("audit.view_recording", target_type="terminal_session", target_id=s.id,
          target_name=f"{s.username}@{s.device_name}")
    await db.commit()
    # 機器の画面の記録（パスワード・設定の中身を含みうる）。ブラウザ・途中の中継にキャッシュさせない
    return PlainTextResponse(text, media_type="application/x-asciicast", headers=NO_STORE)


@router.get(
    "/terminal-sessions/{session_id}/text",
    response_class=PlainTextResponse,
    dependencies=[Depends(require(Perm.AUDIT_READ))],
)
async def get_text(session_id: str, download: bool = False, db: AsyncSession = Depends(get_db),
                   audit: Audit = Depends(get_audit)):
    """画面に最終的に出た文字のテキスト（色や制御文字、打ち直しの跡を除いたもの）。download=true でファイルとして返す"""
    s = await db.get(TerminalSession, session_id)
    p = text_path(s) if s else None
    if s is None or p is None or not p.is_file():
        raise HTTPException(status_code=404, detail="テキストの記録が見つかりません（この機能を入れる前の記録にはありません）")
    try:
        text = await run_in_threadpool(read_text_log, p)
    except InvalidToken as e:
        raise HTTPException(
            status_code=500, detail="記録を復号できません（DEVICE_ENCRYPTION_KEY が記録時と違う可能性があります）"
        ) from e
    # 見たこと・持ち出したことを残す（機器の画面には機密情報が含まれ得るため）
    audit("audit.view_recording", target_type="terminal_session", target_id=s.id,
          target_name=f"{s.username}@{s.device_name}", detail={"format": "テキスト", "download": download})
    await db.commit()
    headers = dict(NO_STORE)  # 機器の画面の記録（記録の本文と同じ）
    if download:
        # DB の日時は UTC（タイムゾーンなし）。ファイル名はサーバーのタイムゾーンの時刻にする
        stamp = s.started_at.replace(tzinfo=UTC).astimezone(ZoneInfo(settings.TIMEZONE)).strftime("%Y%m%d-%H%M%S")
        name = safe_filename(f"terminal_{s.username or 'user'}_{s.device_name or 'device'}_{stamp}") + ".txt"
        headers["Content-Disposition"] = content_disposition(name)
    return PlainTextResponse(text, media_type="text/plain; charset=utf-8", headers=headers)


class TextSearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=200)
    mode: str = Field("contains", pattern="^(contains|regex)$")
    case_sensitive: bool = False
    username: str | None = Field(default=None, max_length=64)
    device: str | None = Field(default=None, max_length=128)  # 機器名・ホストの部分一致
    end_kind: str | None = Field(default=None, max_length=32)  # 終了の理由の種類（none は種類の記録が無いもの）
    since: datetime | None = None
    until: datetime | None = None


SEARCH_MAX_SESSIONS = 300  # 新しい順に調べるセッションの上限
SEARCH_MAX_LINES = 20  # 1 セッションで返す一致行の上限（件数は全部数える）
SEARCH_TIMEOUT_SEC = 15.0


def _search_texts(targets: list[tuple[str, str]], body: TextSearchRequest) -> tuple[dict[str, dict], list[str], bool]:
    """テキストの記録を 1 つずつ復号して調べる。戻り値: (一致したセッション, 読めなかったセッション, 時間切れか)"""
    rx = config_search.build_pattern(body.query, body.mode, body.case_sensitive)
    end = time.monotonic() + SEARCH_TIMEOUT_SEC
    hits: dict[str, dict] = {}
    unreadable: list[str] = []
    for session_id, path in targets:
        if time.monotonic() >= end:
            return hits, unreadable, True
        try:
            text = read_text_log(Path(path))
            limit = min(end, time.monotonic() + settings.COMPLIANCE_REGEX_TIMEOUT)
            count, lines = config_search.search_device(rx, text, 0, limit)
        except TimeoutError:
            return hits, unreadable, True
        except (OSError, InvalidToken):
            unreadable.append(session_id)
            continue
        if count:
            hits[session_id] = {"count": count, "lines": [{"line": x["line"], "text": x["text"], "ranges": x["ranges"]}
                                                          for x in lines[:SEARCH_MAX_LINES]]}
    return hits, unreadable, False


# 検索語を URL（アクセスログ）に残さないよう POST にしている
@router.post("/terminal-sessions/search", dependencies=[Depends(require(Perm.AUDIT_READ))])
async def search_texts(body: TextSearchRequest, response: Response, db: AsyncSession = Depends(get_db),
                       audit: Audit = Depends(get_audit)):
    """ターミナルの記録（テキスト）の中を検索する。「このコマンドを打ったセッション」を探すため"""
    if not body.query.strip():
        raise HTTPException(status_code=422, detail="検索する文字列を入力してください")
    try:
        # compile は重くなり得るので、イベントループを止めないようスレッドで行う
        await run_in_threadpool(config_search.build_pattern, body.query, body.mode, body.case_sensitive)
    except config_search.SearchPatternError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    except PatternUnavailable as e:
        raise HTTPException(status_code=503, detail=str(e)) from e
    _check_end_kind(body.end_kind)
    cond = _session_conditions(body.username, body.device, body.since, body.until, body.end_kind)
    rows = (await db.execute(select(TerminalSession).where(*cond).order_by(TerminalSession.started_at.desc())
                             .limit(SEARCH_MAX_SESSIONS + 1))).scalars().all()
    more = len(rows) > SEARCH_MAX_SESSIONS
    rows = rows[:SEARCH_MAX_SESSIONS]
    targets = []
    for r in rows:
        t = text_path(r)
        if t and t.is_file():
            targets.append((r.id, str(t)))
    try:
        hits, unreadable, timed_out = await run_in_threadpool(_search_texts, targets, body)
    except PatternUnavailable as e:  # 検証のあとに確かめ直すことになり、それが一時的に失敗した
        raise HTTPException(status_code=503, detail=str(e)) from e
    # 記録の中身を調べたことを残す。検索語そのものは残さない（探している内容が機密のことがあるため）
    audit("audit.search_recording", detail={"sessions": len(targets), "matched": len(hits),
                                           "username": body.username, "device": body.device})
    await db.commit()
    reasons = await _stop_reasons(db, [r for r in rows if r.id in hits])
    items = []
    for r in rows:
        if r.id in hits:
            item = TerminalSessionItem.model_validate(r)
            item.recording_stopped = reasons.get(r.id)
            item.has_recording = bool((p := recording_path(r)) and p.is_file())
            item.has_text = True
            items.append({**item.model_dump(), **hits[r.id]})
    response.headers.update(NO_STORE)  # 一致した行（記録の本文）を返す
    return {
        "items": items,
        "searched": len(targets),  # テキストがあって調べたセッションの数
        "without_text": len(rows) - len(targets),  # テキストが無い（この機能を入れる前などの）セッション
        "unreadable": len(unreadable),
        "timed_out": timed_out,
        "more": more,  # 上限より古いセッションは調べていない
        "max_lines": SEARCH_MAX_LINES,
    }
