import asyncio
import threading
import weakref
from collections import Counter
from contextlib import contextmanager
from datetime import date, datetime, time, timedelta
from typing import Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.background import BackgroundTask

from app.api.config_comments import comment_dict, comments_for
from app.api.config_reviews import review_dict, reviews_for
from app.api.deps import REDACTION_FAILED, can_read_secrets, get_current_user, redact_or_fail, require
from app.core.config import settings
from app.core.csv_export import MAX_EXPORT_ROWS, content_disposition, csv_response, export_name
from app.core.database import get_db
from app.core.permissions import Perm
from app.core.safe_regex import PatternUnavailable
from app.models.device import ConfigBaseline, Device, DeviceGroup
from app.models.user import User
from app.services import config_export, config_search
from app.services.audit import Audit, get_audit
from app.services.config_redact import REDACTED_HEADER, RedactionError, redact_diff_texts, redact_text
from app.services.config_service import (
    MAX_COMPARE_LINES,
    PLATFORMS,
    compare_texts,
    get_config_content,
    get_config_diff,
    get_config_history,
    get_config_version,
    has_config,
)

router = APIRouter()

HASH_PATTERN = r"^[0-9a-fA-F]{7,40}$"

# コンフィグの本文・差分を返す応答はブラウザ・途中の経路に残さない（伏せた版と伏せていない版が混ざらないように）
NO_STORE = {"Cache-Control": "no-store"}


def _mark(response: Response, redacted: bool) -> None:
    """応答のヘッダー（キャッシュしない・伏せたかの目印）"""
    response.headers.update(NO_STORE)
    if redacted:
        response.headers[REDACTED_HEADER] = "true"


TRUNCATED_DIFF_NOTE = "\\ （差分が長いため、ここで打ち切りました）"  # unified の差分では「\」で始まる行は注記として読まれる


def _diff_file(text: str, filename: str, redact: bool) -> Response:
    """差分を .diff ファイルの応答にする（ファイル名は日本語の機器名もそのまま。ヘッダー・キャッシュは本文の表示と同じ）"""
    body = text if text.endswith("\n") or not text else text + "\n"
    resp = Response(content=body.encode("utf-8"), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": content_disposition(filename)})
    _mark(resp, redact)
    return resp


async def _ensure_device(db: AsyncSession, device_id: str) -> Device:
    device = await db.get(Device, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


async def _load_version(db: AsyncSession, device_id: str, commit_hash: str | None, side: str) -> tuple[Device, dict]:
    """比較する片側（機器と世代）を読み込む。見つからない理由をメッセージで分ける"""
    device = await db.get(Device, device_id)
    if not device:
        raise HTTPException(status_code=404, detail=f"比較{side}の機器が見つかりません")
    version = await run_in_threadpool(get_config_version, device_id, commit_hash)
    if version is None:
        if not await run_in_threadpool(has_config, device_id):
            raise HTTPException(status_code=404, detail=f"比較{side}の機器（{device.name}）はまだコンフィグを収集していません")
        raise HTTPException(status_code=404, detail=f"比較{side}の機器（{device.name}）に指定した世代が見つかりません")
    if version["content"].count("\n") > MAX_COMPARE_LINES:
        raise HTTPException(
            status_code=422, detail=f"比較{side}のコンフィグが大きすぎるため比較できません（{MAX_COMPARE_LINES} 行まで）"
        )
    return device, version


def _side(device: Device, version: dict) -> dict:
    return {"device_id": device.id, "name": device.name, "hash": version["hash"], "full_hash": version["full_hash"],
            "date": version["date"]}


# /{device_id}/... より前に定義する（パスの形は違うが、読み違えを避けるため）
@router.get("/compare", dependencies=[Depends(require(Perm.CONFIG_READ))])
async def compare_configs(
    response: Response,
    device_a: str = Query(..., max_length=36),
    device_b: str = Query(..., max_length=36),
    hash_a: str | None = Query(None, pattern=HASH_PATTERN),
    hash_b: str | None = Query(None, pattern=HASH_PATTERN),
    download: bool = Query(False),
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
    user: User = Depends(get_current_user),
):
    """2 台の機器（または同じ機器）の世代どうしの差分を返す。世代を省略すると最新を使う

    閲覧者には、本物の本文で作った差分の行を、それぞれの本文を（機器の機種の規則で）伏せた行に差し替えて返す
    （本文の表示と同じ伏せ方。redacted: true）

    download=true なら、同じ差分を .diff ファイルとして返す（監査ログ config.download に残す。権限・伏せ字・上限は同じ）
    """
    dev_a, ver_a = await _load_version(db, device_a, hash_a, "元")
    dev_b, ver_b = await _load_version(db, device_b, hash_b, "先")
    diff, truncated = await run_in_threadpool(
        compare_texts, ver_a["content"], ver_b["content"],
        f"{dev_a.name} ({ver_a['hash']})", f"{dev_b.name} ({ver_b['hash']})",
    )
    redact = not can_read_secrets(user)
    if redact:
        diff = await redact_or_fail(redact_diff_texts, diff, ver_a["content"], ver_b["content"],
                                    dev_a.platform, dev_b.platform)
    if download:
        out = diff + ("\n" + TRUNCATED_DIFF_NOTE if truncated and diff else "")
        name = f"{dev_a.name}_{ver_a['hash']}_{dev_b.name}_{ver_b['hash']}{'_truncated' if truncated else ''}.diff"
        audit("config.download", target_type="device", target_id=dev_a.id, target_name=dev_a.name,
              detail={"kind": "diff", "from": ver_a["full_hash"], "to": ver_b["full_hash"], "device_b": dev_b.name,
                      "device_b_id": dev_b.id, "bytes": len(out.encode("utf-8")), "truncated": truncated, "redacted": redact})
        await db.commit()
        return _diff_file(out, name, redact)
    _mark(response, redact)
    res = {"diff": diff, "a": _side(dev_a, ver_a), "b": _side(dev_b, ver_b), "truncated": truncated}
    if not diff:
        res["message"] = "変更なし"
    if redact:
        res["redacted"] = True
    return res


@router.get("/{device_id}/history", dependencies=[Depends(require(Perm.CONFIG_READ))])
async def list_history(
    device_id: str,
    limit: int = Query(50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    """デバイスのコンフィグ収集履歴（Gitコミット一覧）を返す。世代へのコメント・確認の状態も含める"""
    await _ensure_device(db, device_id)
    history = await run_in_threadpool(get_config_history, device_id, limit)
    hashes = [c["full_hash"] for c in history]
    comments = await comments_for(db, device_id, hashes)
    reviews = await reviews_for(db, device_id, hashes)
    baseline = await db.get(ConfigBaseline, device_id)
    for c in history:
        c["baseline_hash"] = baseline.commit_hash if baseline else None  # 全行に同じ値（画面が「基準」のバッジを付ける）
        found = comments.get(c["full_hash"])
        c["comment"] = comment_dict(found) if found else None
        c["review"] = review_dict(reviews.get(c["full_hash"]))  # 最初の世代（is_first）は確認の対象外
    return history


@router.get("/{device_id}/diff", dependencies=[Depends(require(Perm.CONFIG_READ))])
async def get_diff(
    response: Response,
    device_id: str,
    from_hash: str = Query(..., pattern=HASH_PATTERN),
    to_hash: str = Query(..., pattern=HASH_PATTERN),
    download: bool = Query(False),
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
    user: User = Depends(get_current_user),
):
    """2つのコミット間の差分をUnified Diff形式で返す

    閲覧者には、本物の差分の行を、2 つの世代の本文を伏せた行に差し替えて返す（本文の表示と同じ伏せ方。redacted: true）

    download=true なら、同じ差分を .diff ファイルとして返す（持ち出すので監査ログ config.download に残す。権限・伏せ字は同じ）
    """
    device = await _ensure_device(db, device_id)
    diff = await run_in_threadpool(get_config_diff, device_id, from_hash, to_hash)
    if diff is None:
        raise HTTPException(status_code=404, detail="Commit not found")
    redact = not can_read_secrets(user)
    extra = {"redacted": True} if redact else {}
    if diff and redact:
        old, new = await run_in_threadpool(
            lambda: (get_config_content(device_id, from_hash), get_config_content(device_id, to_hash)))
        diff = await redact_or_fail(redact_diff_texts, diff, old, new, device.platform)
    if download:
        audit("config.download", target_type="device", target_id=device.id, target_name=device.name,
              detail={"kind": "diff", "from": from_hash, "to": to_hash, "bytes": len(diff.encode("utf-8")), "redacted": redact})
        await db.commit()
        return _diff_file(diff, f"{device.name}_{from_hash[:8]}_{to_hash[:8]}.diff", redact)
    _mark(response, redact)
    if not diff:
        return {"diff": "", "message": "変更なし", **extra}
    return {"diff": diff, **extra}


@router.get(
    "/{device_id}/content/{commit_hash}",
    response_class=PlainTextResponse,
    dependencies=[Depends(require(Perm.CONFIG_READ))],
)
async def get_content(
    device_id: str,
    commit_hash: str = Path(..., pattern=HASH_PATTERN),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """指定コミット時点のコンフィグ内容を返す（閲覧者にはパスワードを伏せて返す。ヘッダー X-Config-Redacted: true）"""
    device = await _ensure_device(db, device_id)
    content = await run_in_threadpool(get_config_content, device_id, commit_hash)
    if content is None:
        raise HTTPException(status_code=404, detail="Config not found")
    redact = not can_read_secrets(user)
    if redact:
        content = await redact_or_fail(redact_text, content, device.platform)
    resp = PlainTextResponse(content)
    _mark(resp, redact)
    return resp


@router.get("/{device_id}/download/{commit_hash}", dependencies=[Depends(require(Perm.CONFIG_READ))])
async def download_config(
    device_id: str,
    commit_hash: str = Path(..., pattern=HASH_PATTERN),
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
    user: User = Depends(get_current_user),
):
    """指定した世代のコンフィグをテキストファイルとしてダウンロードする（ファイルとして持ち出すので監査ログに残す）

    閲覧者にはパスワードを伏せた内容を返す（ファイル名は同じ。ヘッダー X-Config-Redacted: true、監査ログの redacted）
    """
    device = await _ensure_device(db, device_id)
    version = await run_in_threadpool(get_config_version, device_id, commit_hash)
    if version is None:
        raise HTTPException(status_code=404, detail="Config not found")
    redact = not can_read_secrets(user)
    text = await redact_or_fail(redact_text, version["content"], device.platform) if redact else version["content"]
    body = text.encode("utf-8")
    # ファイル名は 機器名_世代の日時_ハッシュ8桁.txt（同じ世代なら何度保存しても同じ名前）
    at = datetime.fromisoformat(version["date"]).astimezone(ZoneInfo(settings.TIMEZONE)).strftime("%Y%m%d-%H%M%S")
    filename = f"{device.name}_{at}_{version['hash']}.txt"
    audit("config.download", target_type="device", target_id=device.id, target_name=device.name,
          detail={"commit": version["full_hash"], "bytes": len(body), "redacted": redact})
    await db.commit()
    resp = Response(content=body, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": content_disposition(filename)})
    _mark(resp, redact)
    return resp


class ExportRequest(BaseModel):
    scope: Literal["all", "groups", "devices"]
    group_ids: list[str] = Field(default_factory=list, max_length=500)  # scope=groups。"none" は未分類
    device_ids: list[str] = Field(default_factory=list, max_length=5000)  # scope=devices


async def _export_targets(db: AsyncSession, body: ExportRequest) -> list[config_export.Target]:
    """まとめて保存する機器（無効な機器も含む）。指定が空・存在しない ID があれば 422"""
    groups = {g.id: g.name for g in (await db.execute(select(DeviceGroup))).scalars().all()}
    q = select(Device)
    if body.scope == "groups":
        ids = set(body.group_ids)
        if not ids:
            raise HTTPException(status_code=422, detail="機器グループを選んでください")
        if ids - set(groups) - {"none"}:
            raise HTTPException(status_code=422, detail="存在しない機器グループが含まれています")
        cond = Device.group_id.in_(ids - {"none"})
        q = q.where(cond | Device.group_id.is_(None) if "none" in ids else cond)
    elif body.scope == "devices":
        ids = set(body.device_ids)
        if not ids:
            raise HTTPException(status_code=422, detail="機器を選んでください")
        q = q.where(Device.id.in_(ids))
    devices = (await db.execute(q)).scalars().all()
    if body.scope == "devices" and len(devices) != len(ids):
        raise HTTPException(status_code=422, detail="存在しない機器が含まれています")
    if not devices:
        raise HTTPException(status_code=422, detail="対象の機器がありません")
    return [config_export.Target(d.id, d.name, d.hostname, d.platform, groups.get(d.group_id)) for d in devices]


def _discard_export(fut: asyncio.Future) -> None:
    """スレッドが終わったあと、出来た ZIP の一時ファイルを閉じる（エラーも読んでおく）"""
    if not fut.cancelled() and fut.exception() is None:
        fut.result().file.close()


EXPORT_AUDIT_MAX_ITEMS = 1000  # 監査ログに残す機器・指定の件数（超えた分は件数と打ち切りの印）
EXPORT_AUDIT_MAX_LENGTH = 400_000  # その detail の文字数の上限（既定の 4000 では JSON が途中で切れる）
DISCONNECT_CHECK_SEC = 1.0  # 接続が切れていないかを確かめる間隔


def _export_audit_detail(body: ExportRequest, targets: list, result: config_export.ExportResult) -> dict:
    cap = EXPORT_AUDIT_MAX_ITEMS
    detail: dict = {
        "scope": body.scope, "group_ids": body.group_ids[:cap], "device_ids": body.device_ids[:cap],
        "devices": len(targets), "files": result.files, "no_config": result.missing,
        "bytes": result.size, "raw_bytes": result.raw_bytes,
        "exported": result.exported[:cap],  # 実際に ZIP に入れた機器（id・名前・世代）
        "redacted": result.redacted,  # 閲覧者が保存したので、パスワードを伏せた
    }
    if len(result.exported) > cap or len(body.group_ids) > cap or len(body.device_ids) > cap:
        detail["truncated"] = True
        detail["exported_total"] = len(result.exported)
    return detail


@router.post("/export", dependencies=[Depends(require(Perm.CONFIG_READ))])
async def export_configs(body: ExportRequest, request: Request, db: AsyncSession = Depends(get_db),
                         audit: Audit = Depends(get_audit), user: User = Depends(get_current_user)):
    """最新のコンフィグ（機器ごとに 1 ファイル）を ZIP にまとめて返す

    - 対象はすべての機器・機器グループ（複数）・機器（複数）。ZIP は `<グループ名>/<機器名>.cfg` と、先頭の `_一覧.csv`
    - コンフィグは 1 台分のダウンロードと同じ内容（秘密の情報を含み得る）。同じ権限（コンフィグの閲覧）で、監査ログに残す
    - 同時実行は 1 人 1 件・全体 CONFIG_EXPORT_MAX_CONCURRENT 件。枠は、応答を送り終えた（または途中で切れた）ときに返す。
      展開後の合計が CONFIG_EXPORT_MAX_MB を超えたら 413
    - 作っている間は 1 秒ごとに接続が切れていないか確かめ、切れたらスレッドを止めて一時ファイルを閉じる
    - 閲覧者にはパスワードを伏せた内容を入れる（_注意.txt に書き、ヘッダー X-Config-Redacted: true・監査ログの redacted）。
      伏せる処理に失敗したら 500（伏せていない ZIP は返さない）
    """
    try:
        config_export.acquire_slot(user.id)
    except config_export.SlotBusy as e:
        raise HTTPException(status_code=429, detail=e.message) from e
    released = False

    def release() -> None:  # 何度呼んでも 1 回だけ返す
        nonlocal released
        if not released:
            released = True
            config_export.release_slot(user.id)

    cancel = threading.Event()
    try:
        targets = await _export_targets(db, body)
        redact = not can_read_secrets(user)
        fut = asyncio.ensure_future(run_in_threadpool(config_export.build_zip, targets, cancel, redact))
    except BaseException:
        release()
        raise

    def abandon(_f=None) -> None:  # 待つのをやめたあと、スレッドが終わったときに後始末する
        _discard_export(fut)
        release()

    try:
        while True:
            done, _ = await asyncio.wait({fut}, timeout=DISCONNECT_CHECK_SEC)
            if done:
                break
            if await request.is_disconnected():  # FastAPI は切断しても処理を取り消さないので、自分で確かめる
                cancel.set()
                fut.add_done_callback(abandon)
                return Response(status_code=499)
        result = fut.result()
    except asyncio.CancelledError:
        cancel.set()
        fut.add_done_callback(abandon)
        raise
    except config_export.ExportTooLarge as e:
        release()
        raise HTTPException(
            status_code=413,
            detail=f"コンフィグの合計が大きすぎます（展開後 {settings.CONFIG_EXPORT_MAX_MB} MB まで）。"
                   "グループや機器を絞ってください",
        ) from e
    except RedactionError as e:
        release()
        raise HTTPException(status_code=500, detail=REDACTION_FAILED) from e
    except LookupError as e:
        release()
        raise HTTPException(
            status_code=409, detail="保存の途中で機器のコンフィグが見つからなくなりました。もう一度お試しください"
        ) from e
    except BaseException:
        release()
        raise
    f = result.file

    def finish() -> None:
        f.close()
        release()

    try:
        audit("config.export", detail=_export_audit_detail(body, targets, result),
              max_detail_length=EXPORT_AUDIT_MAX_LENGTH)
        await db.commit()
    except BaseException:
        finish()
        raise

    async def stream():
        try:
            while chunk := await run_in_threadpool(f.read, 1024 * 1024):
                yield chunk
        finally:
            finish()  # 送り終えたとき・途中で切れたとき

    stamp = datetime.now(ZoneInfo(settings.TIMEZONE)).strftime("%Y%m%d-%H%M")
    resp = StreamingResponse(
        stream(), media_type="application/zip", background=BackgroundTask(finish),
        headers={"Content-Disposition": content_disposition(f"netconfig-configs-{stamp}.zip"),
                 "Content-Length": str(result.size), "Cache-Control": "no-store",
                 **({REDACTED_HEADER: "true"} if result.redacted else {})},
    )
    weakref.finalize(resp, finish)  # 一度も読まれずに捨てられたとき
    return resp


class SearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=200)
    mode: str = Field("contains", pattern="^(contains|regex)$")
    case_sensitive: bool = False
    context: int = Field(0, ge=0, le=3)  # 一致した行の前後に付ける行数
    group_id: str | None = None  # 機器グループで絞る（"none" はグループなし）
    platform: str | None = None
    # latest: 最後に収集したコンフィグだけ。history: 過去の世代も含める（since / until で期間を絞れる。日付はサーバーの TIMEZONE）
    scope: str = Field("latest", pattern="^(latest|history)$")
    since: date | None = None
    until: date | None = None


def _period(body: SearchRequest) -> tuple[datetime | None, datetime | None]:
    tz = ZoneInfo(settings.TIMEZONE)
    since = datetime.combine(body.since, time.min, tzinfo=tz) if body.since else None
    until = datetime.combine(body.until + timedelta(days=1), time.min, tzinfo=tz) if body.until else None  # その日の終わりまで
    if since and until and since >= until:
        raise HTTPException(status_code=422, detail="期間の開始日が終了日より後になっています")
    return since, until


# 検索の同時実行数（#16）。検索はスレッドプール（ログインの bcrypt などと共有。既定 40 本）で動き、
# 過去の世代を含めると 1 回で最大 HISTORY_TIMEOUT_SEC 秒かかる。連打や複数のタブでスレッドが埋まらないよう、
# ユーザーごとと全体で上限を設け、超えたら待たせずに 429 を返す。API は 1 プロセスなのでプロセス内で数える
_running: Counter[str] = Counter()


@contextmanager
def _search_slot(user: User):
    total = sum(_running.values())
    if _running[user.id] >= settings.SEARCH_MAX_PER_USER:
        raise HTTPException(status_code=429, detail="前の検索が終わるまでお待ちください")
    if total >= settings.SEARCH_MAX_CONCURRENT:
        raise HTTPException(status_code=429, detail="ほかの検索を実行中です。しばらくしてからもう一度お試しください")
    _running[user.id] += 1  # 確認から加算まで await を挟まないので、同時のリクエストでも数え漏れない
    try:
        yield
    finally:
        _running[user.id] -= 1
        if _running[user.id] <= 0:
            del _running[user.id]


def _run_search(body: SearchRequest, targets: list, context: int, max_lines: int, max_total: int | None,
                redact: bool = False):
    """redact: 閲覧者の検索。伏せたあとの本文を検索する（伏せた値そのものを検索語にしても一致しない）"""
    if body.scope == "history":
        since, until = _period(body)
        return config_search.search_history(targets, body.query, body.mode, body.case_sensitive, since, until,
                                            max_lines, max_total, redact=redact)
    return config_search.search(targets, body.query, body.mode, body.case_sensitive, context, max_lines, max_total,
                                redact=redact)


async def _threadpool_search(body: SearchRequest, targets: list, context: int, max_lines: int, max_total: int | None,
                             redact: bool = False):
    try:
        return await run_in_threadpool(_run_search, body, targets, context, max_lines, max_total, redact)
    except PatternUnavailable as e:  # 検証のあとに確かめ直すことになり、それが一時的に失敗した
        raise HTTPException(status_code=503, detail=str(e)) from e
    except RedactionError as e:  # 伏せる処理に失敗した（伏せていない行は返さない）
        raise HTTPException(status_code=500, detail=REDACTION_FAILED) from e


def _local_str(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone(ZoneInfo(settings.TIMEZONE)).strftime("%Y/%m/%d %H:%M")


def platform_label(platform: str) -> str:
    spec = PLATFORMS.get(platform)
    return spec.label if spec else platform


def _target_dict(t: config_search.Target) -> dict:
    return {"id": t.id, "name": t.name, "hostname": t.hostname, "platform": t.platform, "group": t.group}


async def _search_targets(db: AsyncSession, body: SearchRequest) -> list[config_search.Target]:
    """検索条件の確認と、対象の機器（機器グループ・機種で絞る。名前順）"""
    if not body.query.strip():
        raise HTTPException(status_code=422, detail="検索する文字列を入力してください")
    try:
        # compile は重くなり得るので、イベントループを止めないようスレッドで行う
        await run_in_threadpool(config_search.build_pattern, body.query, body.mode, body.case_sensitive)
    except config_search.SearchPatternError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    except PatternUnavailable as e:
        raise HTTPException(status_code=503, detail=str(e)) from e
    q = select(Device).order_by(Device.name)
    if body.group_id == "none":
        q = q.where(Device.group_id.is_(None))
    elif body.group_id:
        q = q.where(Device.group_id == body.group_id)
    if body.platform:
        q = q.where(Device.platform == body.platform)
    devices = (await db.execute(q)).scalars().all()
    groups = {g.id: g.name for g in (await db.execute(select(DeviceGroup))).scalars().all()}
    return [config_search.Target(d.id, d.name, d.hostname, d.platform, groups.get(d.group_id)) for d in devices]


# 検索語を URL（アクセスログ）に残さないよう POST にしている
@router.post("/search", dependencies=[Depends(require(Perm.CONFIG_READ))])
async def search_configs(body: SearchRequest, response: Response, db: AsyncSession = Depends(get_db),
                         user: User = Depends(get_current_user)):
    """全機器（または絞り込んだ機器）の最新コンフィグ（scope=history なら過去の世代も）を横断検索する

    閲覧者は、パスワードを伏せたあとの本文を検索する（結果の行も伏せた形。redacted: true）
    """
    redact = not can_read_secrets(user)
    # 検索語の検証（正規表現の読み込みの重さを子プロセスで測ることがある）も、同時に実行できる数の内側で行う
    with _search_slot(user):
        targets = await _search_targets(db, body)
        if body.scope == "history":
            _period(body)  # 期間の確認（スレッドへ渡す前にエラーを返す）
        res = await _threadpool_search(body, targets, body.context, config_search.MAX_LINES_PER_DEVICE, None, redact)
    _mark(response, redact)
    return {
        **({"redacted": True} if redact else {}),
        "scope": body.scope,
        "commits_searched": res.commits_searched,
        "partial": [_target_dict(t) for t in res.partial],
        "searched": len(targets) - len(res.not_collected) - len(res.timed_out),
        "matched": len(res.hits),
        "total_lines": res.total_lines,
        "max_lines_per_device": config_search.MAX_LINES_PER_DEVICE,
        "devices": [{**_target_dict(h.target), "count": h.count, "commit": h.commit, "lines": h.lines} for h in res.hits],
        "unmatched": [_target_dict(t) for t in res.unmatched],
        "not_collected": [_target_dict(t) for t in res.not_collected],
        "timed_out": [_target_dict(t) for t in res.timed_out],
    }


@router.post("/search/export", dependencies=[Depends(require(Perm.CONFIG_READ))])
async def export_search(body: SearchRequest, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit),
                        user: User = Depends(get_current_user)):
    """検索結果の CSV（機器・行番号・一致した行）。画面の表示（機器ごとに 50 行）とは別に、一致した行をすべて出す

    - 合計の上限は MAX_EXPORT_ROWS 行、時間の制限は検索と同じ。前後の行は含めない。1 行は検索と同じ長さで切る
    - 調べきれなかった機器の数・上限で打ち切ったかは応答ヘッダーで返す（画面で知らせる）
    - 検索語は URL にも監査ログにも残さない（出力した件数と絞り込み条件だけを残す）
    - 閲覧者は、パスワードを伏せたあとの本文を検索する（ヘッダー X-Config-Redacted: true、監査ログの redacted）
    """
    redact = not can_read_secrets(user)
    with _search_slot(user):  # 検索語の検証も同時に実行できる数の内側で行う
        targets = await _search_targets(db, body)
        if body.scope == "history":
            _period(body)
        res = await _threadpool_search(body, targets, 0, MAX_EXPORT_ROWS, MAX_EXPORT_ROWS, redact)
    if body.scope == "history":
        header = ["機器名", "ホスト / IP", "機種", "グループ", "いまもある", "最初に見つかった世代", "その日時",
                  "最後に見つかった世代", "その日時", "一致した行"]
        rows = [
            [h.target.name, h.target.hostname, platform_label(h.target.platform), h.target.group or "",
             "はい" if ln["current"] else "いいえ", ln["first_seen"]["hash"][:7], _local_str(ln["first_seen"]["date"]),
             ln["last_seen"]["hash"][:7], _local_str(ln["last_seen"]["date"]), ln["text"]]
            for h in res.hits for ln in h.lines
        ]
    else:
        header = ["機器名", "ホスト / IP", "機種", "グループ", "世代", "行番号", "一致した行"]
        rows = [
            [h.target.name, h.target.hostname, platform_label(h.target.platform), h.target.group or "",
             (h.commit or "")[:7], ln["line"], ln["text"]]
            for h in res.hits for ln in h.lines
        ]
    truncated = res.total_lines > len(rows)
    audit("config.search_export", detail={
        "rows": len(rows), "devices": len(res.hits), "truncated": truncated, "timed_out": len(res.timed_out),
        "mode": body.mode, "group_id": body.group_id, "platform": body.platform, "scope": body.scope,
        "since": body.since.isoformat() if body.since else None, "until": body.until.isoformat() if body.until else None,
        "redacted": redact,
    })
    await db.commit()
    resp = csv_response(header, rows, export_name("config_search"))
    resp.headers["X-Search-Rows"] = str(len(rows))
    resp.headers["X-Search-Total-Lines"] = str(res.total_lines)
    resp.headers["X-Search-Timed-Out"] = str(len(res.timed_out))
    _mark(resp, redact)
    return resp
