"""コンプライアンスの再検査の予約と実行（API の応答を、全機器の照合の完了まで待たせない）

ルールの作成・変更、例外の登録・削除、「全機器を再検査」は、以前は API のリクエストの中で全機器を照合していたため、
機器が多いと保存の応答が機器の台数に比例して遅れた（1 台あたり Git の読み込み 5ms 前後 + 照合）。
いまは次のように分ける。

1. API: ルールの行に「予約」（check_state=pending と予約の印 check_token）を書き、保存と同じ commit で確定してから
   応答する。応答のあとに kick() で、API のプロセスの中の実行役（asyncio のタスク 1 本）を起こす
2. 実行役: 予約を取り（pending → running。比較してから書き換えるので、ほかのプロセスと取り合っても 1 つだけが取る）、
   run_checks で照合して結果を書き、予約が変わっていなければ idle に戻す
   - 照合は従来どおり専用のスレッド（COMPLIANCE_CHECK_CONCURRENCY）。重い正規表現の歯止め・時間切れもそのまま
   - 同じ予約の印のルール（「全機器を再検査」で予約した全ルール）は 1 回の run_checks でまとめて検査する。
     コンフィグの読み込みが 1 台 1 回で済み、違反の通知・アクティビティの記録も以前と同じ 1 回分になる
     （限界: 止まった予約を API と worker が同時に拾い直して分け合うと、通知が何回かに分かれることがある）
   - 機器を 1 台照合するごとに進み具合（check_done / check_total）と生存の印（check_heartbeat_at）を書く
     （最短 HEARTBEAT_EVERY 秒おき。結果の書き込みとは別の短いトランザクション）
3. 止まった予約の拾い直し:
   - API の停止時（lifespan の終わり。shutdown()）は、実行役を止め、取っていた予約を pending に戻して生存の印を
     古くする。API の起動時（lifespan の始め）に kick() して、残っている pending を検査する
   - 落ちた（停止の処理が走らなかった）場合は running / pending のまま残る。生存の印が STALE_AFTER より古いものは、
     worker の定期処理（resume_compliance_checks、1 分ごと）と、次に起こされた API の実行役が取り直して検査し直す
   - 生存の印は、機器ごとの進み具合（HEARTBEAT_EVERY 秒おき）に加えて、照合の途中でも BEAT_EVERY 秒ごとに書く
     （1 台の照合が長くても、動いている検査を止まったとみなさない）

競合の扱い
- 予約の印は予約のたびに変わる。検査の途中で同じルールに新しい予約（続けて保存・保存の直後の再検査）が入ると、
  終わったときに印が違うので idle に戻さず、実行役が続けて新しい予約を検査する
- ルールの内容が途中で変わった場合、古い内容での照合の結果は run_checks が捨てる（updated_at の比較。従来どおり）。
  そのため、予約・進み具合の書き込みでは updated_at を変えない（_KEEP_VERSION）
- 途中でルール・機器が削除された場合も run_checks が書かない。無効にしたルールの結果は、保存と同時に API が消す
- 同じ（機器, ルール）に、後から始めた検査の結果があれば、run_checks が上書きしない（結果の時刻＝検査を始めた時刻。
  先に始めた検査は、古いコンフィグ・古い例外を見ているかもしれないため。理由は run_checks の説明）
- 違反の通知は run_checks が積み、commit が成功したあとにだけ投入される（従来どおり）。検査の commit に失敗したら、
  結果も通知も残らず、check_error に理由を残して idle に戻す（次の再検査で改めて検査・通知する）

実行役を Celery のタスクではなく API のプロセスに置く理由
- 照合はもともと API のプロセスの専用のスレッドで行っていて（イベントループは止めない）、仕組みをそのまま使える
- worker が止まっていても検査が進む（worker の枠を収集・Ping 監視などと取り合わない）
- 進み具合は DB に書くので、プロセスをまたいでも画面に出せる。再起動で失われた予約は上の 3 で拾い直す
"""
import asyncio
import json
import logging
import time
import uuid
from collections.abc import Callable, Iterable
from datetime import timedelta

from sqlalchemy import and_, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.timeutil import utcnow
from app.models.compliance import ComplianceRule

logger = logging.getLogger(__name__)

IDLE, PENDING, RUNNING = "idle", "pending", "running"
STALE_AFTER = timedelta(minutes=5)  # 生存の印がこれより古い予約・実行中は、止まったものとして取り直す
HEARTBEAT_EVERY = 2.0  # 進み具合を書く最短の間隔（秒）
BEAT_EVERY = 30.0  # 照合の途中でも生存の印を書く間隔（秒。1 台の照合が長くても STALE_AFTER を超えないように）
WAIT_LIMIT = 50.0  # wait=true の API が検査を待つ上限（秒。nginx の proxy_read_timeout 60 秒より短く）

# 予約・進み具合の書き込みでルールの版（updated_at）を変えない（変えると、実行中の検査の結果が「変更された」として捨てられる）
_KEEP_VERSION = {"updated_at": ComplianceRule.updated_at}

SessionFactory = Callable[[], AsyncSession]


def _dump_ids(ids: Iterable[str] | None) -> str | None:
    return None if ids is None else json.dumps(sorted(set(ids)))


def _load_ids(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    try:
        v = json.loads(raw)
    except ValueError:
        return None  # 読めなければ全機器（多く検査する側に倒す）
    return [str(x) for x in v] if isinstance(v, list) else None


async def request_checks(db: AsyncSession, rule_ids: Iterable[str], device_ids: Iterable[str] | None = None,
                         actor: str | None = None) -> str:
    """ルールの再検査を予約する（device_ids が None なら全機器）。commit は呼び出し側で行い、そのあと kick() を呼ぶ

    予約済み・実行中のルールに重ねて予約したときは、対象の機器を合わせる（全機器が混ざれば全機器）。
    予約の印（戻り値）は予約のたびに新しくなる。同じ呼び出しで予約したルールは、まとめて 1 回で検査される
    """
    token, now = str(uuid.uuid4()), utcnow()
    values = dict(check_state=PENDING, check_token=token, check_actor=actor, check_requested_at=now,
                  check_heartbeat_at=now, check_done=0, check_total=0, check_error=None, **_KEEP_VERSION)
    rule_ids = list(rule_ids)
    if device_ids is None:
        await db.execute(update(ComplianceRule).where(ComplianceRule.id.in_(rule_ids))
                         .values(check_device_ids=None, **values).execution_options(synchronize_session=False))
        return token
    wanted = set(device_ids)
    for rid in rule_ids:
        # 予約の印を比べてから書き換える（同時に別の予約が入ったら読み直す。対象の機器を取りこぼさないため）
        for _ in range(20):
            row = (await db.execute(select(ComplianceRule.check_state, ComplianceRule.check_token,
                                           ComplianceRule.check_device_ids).where(ComplianceRule.id == rid))).first()
            if row is None:
                break
            state, old_token, raw = row
            scope: set[str] | None = set(wanted)
            if state in (PENDING, RUNNING):
                merged = _load_ids(raw)
                scope = None if merged is None else scope | set(merged)
            res = await db.execute(
                update(ComplianceRule)
                .where(ComplianceRule.id == rid, ComplianceRule.check_state == state,
                       ComplianceRule.check_token.is_not_distinct_from(old_token))
                .values(check_device_ids=_dump_ids(scope), **values)
                .execution_options(synchronize_session=False))
            if res.rowcount:
                break
        else:
            logger.warning("再検査の予約が混み合っていて書けませんでした rule=%s（全機器で予約します）", rid)
            await db.execute(update(ComplianceRule).where(ComplianceRule.id == rid)
                             .values(check_device_ids=None, **values).execution_options(synchronize_session=False))
    return token


# ---------------------------------------------------------------- 実行


def _claimable(now, stale_only: bool):
    stale = now - STALE_AFTER
    running_stale = and_(ComplianceRule.check_state == RUNNING, ComplianceRule.check_heartbeat_at < stale)
    pending = ComplianceRule.check_state == PENDING
    if stale_only:  # worker の拾い直し: 起こされずに残った予約だけ（API の実行役が動いていれば、先にそちらが取る）
        pending = and_(pending, ComplianceRule.check_heartbeat_at < stale)
    return or_(pending, running_stale)


async def _claim(factory: SessionFactory, stale_only: bool):
    """いちばん古い予約を、同じ印のルールごと取る。(印, 取った時刻, [(ルール, 対象の機器の JSON, 予約した利用者)])。
    無ければ None

    「取った時刻」（check_started_at）は取るたびに変わる。このあとの書き込み（_touch・_release・完了）は、行の
    check_started_at が自分の取った時刻と同じときだけ行う（生存の印が古くなってほかの実行役に取り直されたら、
    元の実行役は状態を書き換えない）

    取り合いに負けて 1 件も取れなかったときは空のリストを返す（呼び出し側は次の予約を探す）
    """
    async with factory() as db:
        now = utcnow()
        first = (await db.execute(select(ComplianceRule.check_token).where(_claimable(now, stale_only))
                                  .order_by(ComplianceRule.check_requested_at).limit(1))).first()
        if first is None:
            return None
        token = first[0]
        rows = (await db.execute(
            select(ComplianceRule.id, ComplianceRule.check_state, ComplianceRule.check_heartbeat_at,
                   ComplianceRule.check_device_ids, ComplianceRule.check_actor)
            .where(ComplianceRule.check_token.is_not_distinct_from(token), _claimable(now, stale_only)))).all()
        claimed = []
        for rid, state, beat, raw, actor in rows:
            # 印・状態・生存の印が読んだときのままなら取る（同時に取りに来たほかの実行役とは、どちらか 1 つだけが取れる）
            res = await db.execute(
                update(ComplianceRule)
                .where(ComplianceRule.id == rid, ComplianceRule.check_state == state,
                       ComplianceRule.check_token.is_not_distinct_from(token),
                       ComplianceRule.check_heartbeat_at.is_not_distinct_from(beat))
                .values(check_state=RUNNING, check_started_at=now, check_heartbeat_at=now, check_done=0,
                        check_total=0, **_KEEP_VERSION)
                .execution_options(synchronize_session=False))
            if res.rowcount:
                if state == RUNNING:
                    logger.warning("止まっていたコンプライアンスの再検査を拾い直します rule=%s", rid)
                claimed.append((rid, raw, actor))
        await db.commit()
        return token, now, claimed


class _Lost(Exception):
    """取っていた予約が、もう自分のものではない（ほかの実行役が取り直した・新しい予約が入った・ルールが消えた）"""


def _mine(token: str, stamp, rule_ids: list[str]):
    """自分が取った予約の行（印・取った時刻が同じで running のもの）"""
    return (ComplianceRule.id.in_(rule_ids), ComplianceRule.check_token == token,
            ComplianceRule.check_started_at == stamp, ComplianceRule.check_state == RUNNING)


async def _touch(factory: SessionFactory, token: str, stamp, rule_ids: list[str], **values) -> int:
    """取っている予約の生存の印と、渡した値を書く。書けた行の数を返す（0 なら、もう自分の予約ではない）"""
    async with factory() as s:
        res = await s.execute(update(ComplianceRule)
                              .where(*_mine(token, stamp, rule_ids))
                              .values(check_heartbeat_at=utcnow(), **values, **_KEEP_VERSION)
                              .execution_options(synchronize_session=False))
        await s.commit()
        return res.rowcount


async def _beat(factory: SessionFactory, token: str, stamp, rule_ids: list[str], job: dict) -> None:
    """照合の途中でも、BEAT_EVERY 秒ごとに生存の印を書く（1 台の照合が長くても、止まったとみなされないように）"""
    while True:
        await asyncio.sleep(BEAT_EVERY)
        try:
            if not await _touch(factory, token, stamp, rule_ids):
                job["lost"] = True  # 次の進み具合の報告で検査をやめる
                return
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - 書けなくても検査は続ける
            logger.exception("再検査の生存の印を書けませんでした")


async def _release(factory: SessionFactory, token: str, stamp, rule_ids: list[str]) -> None:
    """停止するときに、取っていた予約を pending に戻し、生存の印を古くする（次の起動・ほかの実行役がすぐ取れるように）"""
    if not rule_ids:
        return
    old = utcnow() - STALE_AFTER - timedelta(seconds=1)
    try:
        async with factory() as s:
            await s.execute(update(ComplianceRule)
                            .where(*_mine(token, stamp, rule_ids))
                            .values(check_state=PENDING, check_heartbeat_at=old, check_done=0, check_total=0,
                                    **_KEEP_VERSION)
                            .execution_options(synchronize_session=False))
            await s.commit()
    except Exception:  # noqa: BLE001 - 書き戻せなくても、生存の印が古くなれば拾い直される
        logger.exception("停止のときに、再検査の予約を戻せませんでした rules=%s", rule_ids)


async def _execute(factory: SessionFactory, token: str, stamp,
                   claimed: list[tuple[str, str | None, str | None]]) -> None:
    """取った予約を検査する。対象の機器・予約した利用者が同じものを 1 回の run_checks にまとめる

    停止（cancel）されたら、まだ終わっていない予約を pending に戻してから止まる。
    予約がもう自分のものでなくなったら（_Lost）、そのまとまりの検査をやめ、状態は書き換えない。
    wait=true の API が待っていれば（_waiters）、結果の件数を渡す。ただし、まとまりの 1 つでも予約を見失った（_Lost）ときは
    件数が一部だけになるので、件数を渡さず None を渡す（wait=true の応答は finished=false・件数 null になり、
    続きはルールの check の状態で分かる。件数だけを見るスクリプトが、一部の件数を全体の結果と誤解しないように）
    """
    from app.services.compliance import run_checks  # 循環 import を避ける

    groups: dict[tuple[str | None, str | None], list[str]] = {}
    for rid, raw, actor in claimed:
        groups.setdefault((raw, actor), []).append(rid)
    remaining = [rid for rid, _, _ in claimed]
    total = {"devices": 0, "rules": 0, "checked": 0, "new_violations": 0, "resolved": 0, "error": None}
    lost_any = False  # 予約を見失ったまとまりがある（件数が一部だけ）
    try:
        for (raw, actor), rule_ids in groups.items():
            last = 0.0
            job = {"lost": False}

            async def progress(done: int, n: int, rule_ids=rule_ids, job=job) -> None:
                nonlocal last
                if job["lost"]:
                    raise _Lost
                if done < n and time.monotonic() - last < HEARTBEAT_EVERY:
                    return
                last = time.monotonic()
                try:
                    wrote = await _touch(factory, token, stamp, rule_ids, check_done=done, check_total=n)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001 - 進み具合を書けなくても検査は続ける
                    logger.exception("再検査の進み具合を書けませんでした")
                    return
                if not wrote:
                    raise _Lost

            error = None
            beat = asyncio.create_task(_beat(factory, token, stamp, rule_ids, job))
            try:
                async with factory() as db:
                    r = await run_checks(db, device_ids=_load_ids(raw), rule_ids=rule_ids, actor=actor,
                                         progress=progress)
                    await db.commit()
                total["devices"] = max(total["devices"], r.get("devices", 0))
                for k in ("rules", "checked", "new_violations", "resolved"):
                    total[k] += r.get(k, 0)
            except asyncio.CancelledError:
                raise
            except _Lost:
                logger.info("再検査の予約がほかへ移ったので、この検査をやめます rules=%s", rule_ids)
                lost_any = True
                remaining = [x for x in remaining if x not in rule_ids]
                continue
            except Exception as e:  # noqa: BLE001 - 失敗は理由を残して idle に戻す（結果・通知は保存されていない）
                logger.exception("コンプライアンスの再検査に失敗しました rules=%s", rule_ids)
                error = f"検査に失敗しました（{type(e).__name__}）。もう一度保存するか、「全機器を再検査」を押してください"
                total["error"] = error
            finally:
                beat.cancel()
                await asyncio.gather(beat, return_exceptions=True)
            async with factory() as db:
                # 予約の印が変わっていたら（途中で新しい予約が入った）・ほかの実行役が取り直していたら、idle に戻さない
                await db.execute(update(ComplianceRule)
                                 .where(*_mine(token, stamp, rule_ids))
                                 .values(check_state=IDLE, check_finished_at=utcnow(), check_heartbeat_at=utcnow(),
                                         check_error=error, **_KEEP_VERSION)
                                 .execution_options(synchronize_session=False))
                await db.commit()
            remaining = [x for x in remaining if x not in rule_ids]
    except asyncio.CancelledError:
        # 停止。cancel が重なっても書き戻しは最後まで行う
        await asyncio.shield(_release(factory, token, stamp, remaining))
        raise
    fut = _waiters.get(token)
    if fut is not None and not fut.done():
        fut.set_result(None if lost_any else total)


async def process(factory: SessionFactory, stale_only: bool = False) -> int:
    """予約が無くなるまで検査する。検査した予約の数を返す（stale_only: 止まったものだけ拾う。worker の定期処理用）"""
    n, misses = 0, 0
    while True:
        got = await _claim(factory, stale_only)
        if got is None:
            return n
        token, stamp, claimed = got
        if not claimed:  # ほかの実行役が先に取った。続けて取り合いに負けるなら、そちらに任せて終わる
            misses += 1
            if misses >= 3:
                return n
            continue
        misses = 0
        await _execute(factory, token, stamp, claimed)
        n += 1


# ---------------------------------------------------------------- API のプロセスの実行役

# 実行役はイベントループごとに 1 本（本番は uvicorn のループ 1 つ。テストは TestClient ごとにループが変わる）
_runners: dict[asyncio.AbstractEventLoop, asyncio.Task] = {}
_again = False  # 実行役が動いている間に予約が入った（終わる前にもう一度探す）
_waiters: dict[str, asyncio.Future] = {}  # 予約の印 → wait=true の API が待つ結果
_stopping: set[asyncio.AbstractEventLoop] = set()  # 停止が始まったループ（wait=true の待ちを切り上げる）
SHUTDOWN_WAIT = 4.0  # 停止時に実行役の後片付けを待つ上限（秒。uvicorn の待ち 3 秒と合わせて、podman の 10 秒に収める）


def _default_factory() -> AsyncSession:
    from app.core.database import AsyncSessionLocal
    return AsyncSessionLocal()


async def _run(factory: SessionFactory) -> None:
    global _again
    while True:
        _again = False
        try:
            await process(factory)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - 予約の読み書きに失敗しても、実行役は止めずに次の kick を待つ
            logger.exception("コンプライアンスの再検査の実行役でエラーになりました")
        if not _again:  # ここから終わるまで await が無いので、kick() と入れ違いにならない
            return


def kick(factory: SessionFactory | None = None) -> None:
    """予約を commit したあと（と、API の起動時）に呼ぶ。このループで実行役が動いていなければ起こす（応答は待たせない）

    起動時は、前のプロセスが残した pending（停止のときに戻したものを含む）と、生存の印が古い running を拾う
    """
    global _again
    loop = asyncio.get_running_loop()
    _stopping.discard(loop)
    _again = True
    for lp in [lp for lp, t in _runners.items() if t.done()]:
        _runners.pop(lp, None)
    if loop not in _runners:
        _runners[loop] = loop.create_task(_run(factory or _default_factory), name="compliance-recheck")


async def shutdown(timeout: float | None = None) -> None:
    """API の停止時に呼ぶ。実行役を止め、取っていた予約を pending に戻す

    生存の印を古くするので、次の起動・worker の拾い直しがすぐ取れる
    """
    loop = asyncio.get_running_loop()
    _stopping.add(loop)  # wait=true の待ちを切り上げる（「検査は続いています」で応答する）
    task = _runners.pop(loop, None)
    if task is None or task.done():
        return
    task.cancel()
    await asyncio.wait({task}, timeout=SHUTDOWN_WAIT if timeout is None else timeout)


async def drain(timeout: float = 60.0) -> None:
    """このループの実行役が、予約を探し終えて止まるまで待つ（テスト用。止めはしない）"""
    task = _runners.get(asyncio.get_running_loop())
    if task is not None and not task.done():
        await asyncio.wait({task}, timeout=timeout)
    for lp in [lp for lp, t in _runners.items() if t.done()]:  # 終わった実行役（閉じたテストのループの分も）を消す
        _runners.pop(lp, None)


async def wait_for(token: str, rule_ids: list[str], timeout: float) -> dict | None:
    """wait=true の API 用: 予約（token）の検査が終わるのを timeout 秒まで待ち、結果の件数を返す

    件数が分からないまま終わった（別の予約に合わさった・別のプロセスが検査した・途中で予約を見失って件数が一部だけ）
    ときと、時間切れ・API の停止が始まったときは None（どちらかはルールの check.state で分かる）。待つのをやめても検査は続く
    """
    loop = asyncio.get_running_loop()
    fut = _waiters.setdefault(token, loop.create_future())
    end = time.monotonic() + timeout
    try:
        while time.monotonic() < end and loop not in _stopping:
            done, _ = await asyncio.wait({fut}, timeout=min(0.25, max(end - time.monotonic(), 0)))
            if done:
                return fut.result()
            async with _default_factory() as db:
                busy = (await db.execute(select(ComplianceRule.id).where(
                    ComplianceRule.id.in_(rule_ids), ComplianceRule.check_state != IDLE).limit(1))).first()
            if busy is None:
                # 実行役は idle を commit してから結果を知らせるので、少しだけ知らせを待つ
                await asyncio.wait({fut}, timeout=0.5)
                return fut.result() if fut.done() else None
        return None
    finally:
        _waiters.pop(token, None)


def is_active(rule: ComplianceRule) -> bool:
    return rule.check_state in (PENDING, RUNNING)
