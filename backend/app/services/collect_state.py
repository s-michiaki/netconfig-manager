"""収集の進み具合（待ち・収集中・再試行待ち）

収集の結果（成功・失敗）は collect_logs に残るが、「いま動いているか」はどこにも残っていなかった。
機器ごとの状態を Redis に短い期限つきで置き、デバイス管理の画面が読めるようにする。

- queued  : 収集を依頼した（worker が取りかかるのを待っている）
- running : worker が収集している（ほかの SSH 処理の終わりを待つ間は、worker を占有せず queued に戻す）
- retry   : 一時的な失敗で、少し待ってからやり直す
終わったら消す。worker が途中で落ちても残り続けないよう、どの状態にも期限を付ける。

値には、書いた依頼の印（owner。依頼ごとの使い捨ての文字列）を入れる。収集がスキップされたときは、
自分の依頼が付けた印だけを消し（clear_if_owner）、ほかの依頼・実行中の収集の印は残す。
owner の無い値（更新前に書かれたもの）も読める。その値は owner で消さず、期限で消える。

最後の収集の結果（collect_logs の機器ごとの最新の行）の読み取りと、古い収集ログの削除もここに置く。
"""
import json
import logging
import time
import uuid
from datetime import datetime, timedelta

import redis
from sqlalchemy import Select, delete, select, union
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.core.config import settings
from app.core.timeutil import utcnow
from app.models.device import CollectLog, Device

logger = logging.getLogger(__name__)

PREFIX = "netconfig:collect:state:"
# 期限（秒）。queued: worker が止まっているときに「待ち」のまま残り続けないための上限
# running: 収集の間は RunningMark が延ばし続けるので短くてよい（worker が強制終了されたときに「収集中」が長く残らない
#          ように）。延ばす間隔（device_lock.EXTEND_INTERVAL）より十分長くする（テストで確かめる）
# retry: やり直しまでの待ち時間（60 秒）に余裕を足したもの
TTL = {"queued": 1800, "running": 600, "retry": 300}


def key(device_id: str) -> str:
    return PREFIX + device_id


def new_owner() -> str:
    """依頼ごとの印（収集のタスクへ渡し、スキップしたときに自分の印だけを消すのに使う）"""
    return uuid.uuid4().hex


def _value(state: str, triggered_by: str | None, owner: str | None = None) -> str:
    v = {"state": state, "since": time.time(), "triggered_by": triggered_by}
    if owner:
        v["owner"] = owner
    return json.dumps(v)


def mark(r: redis.Redis, device_id: str, state: str, triggered_by: str | None = None, only_if_idle: bool = False,
         owner: str | None = None) -> bool:
    """状態を書く。only_if_idle: すでに状態がある（収集中など）ときは上書きしない。書けたら True"""
    try:
        return bool(r.set(key(device_id), _value(state, triggered_by, owner), ex=TTL[state], nx=only_if_idle))
    except redis.RedisError:  # 表示用の情報なので、書けなくても収集は続ける
        logger.warning("収集の状態を記録できませんでした device=%s state=%s", device_id, state)
        return False


class RunningMark:
    """「収集中」の印を書き、収集が続いている間は期限を延ばす。

    device_lock.LockKeeper にロックと同じように渡すと、SSH のロックと同じ間隔で延びる（reacquire・release を持つ）。
    収集の終わりには、次の状態を書く・消す前に keeper.release で外す（消したあとに書き直さないように）
    """

    def __init__(self, r: redis.Redis, device_id: str, triggered_by: str | None, owner: str):
        self.name = key(device_id)
        self._r = r
        self._owner = owner
        self._raw = _value("running", triggered_by, owner)  # 書き直すときも、始めた時刻は変えない
        try:
            r.set(self.name, self._raw, ex=TTL["running"])
        except redis.RedisError:  # 表示用の情報なので、書けなくても収集は続ける（次の延長で書く）
            logger.warning("収集の状態を記録できませんでした device=%s state=running", device_id)

    def reacquire(self) -> None:
        v = parse(self._r.get(self.name))
        if v is None:  # 消えていた（Redis の再起動など）
            self._r.set(self.name, self._raw, ex=TTL["running"], nx=True)
        elif v.get("owner") == self._owner:
            self._r.expire(self.name, TTL["running"])

    def release(self) -> None:
        """延長をやめるだけ（印は、呼び出し側が次の状態に書き換えるか消す）"""


def clear_if_owner(r: redis.Redis, device_id: str, owner: str | None) -> bool:
    """owner の依頼が付けた印のときだけ消す（ほかの依頼・実行中の収集の印は残す）。消したら True

    読んでから消すまでの間に、ほかの収集が印を書き換えたときは消さない（WATCH で確かめる）
    """
    if not owner:
        return False
    k = key(device_id)
    try:
        with r.pipeline() as p:
            p.watch(k)
            v = parse(p.get(k))
            if not v or v.get("owner") != owner:
                p.unwatch()
                return False
            p.multi()
            p.delete(k)
            p.execute()
            return True
    except redis.WatchError:  # 間に書き換えられた＝ほかの収集の印。残す
        return False
    except redis.RedisError:
        logger.warning("収集の状態を消せませんでした device=%s", device_id)
        return False


def clear(r: redis.Redis, device_id: str) -> None:
    try:
        r.delete(key(device_id))
    except redis.RedisError:
        logger.warning("収集の状態を消せませんでした device=%s", device_id)


def parse(raw: bytes | str | None) -> dict | None:
    if not raw:
        return None
    try:
        v = json.loads(raw)
        return v if v.get("state") in TTL else None
    except (ValueError, AttributeError):
        return None


# ---------------------------------------------------------------- 最後の収集の結果・古い収集ログの削除


def _latest_id(*where):
    """機器（外側の Device）の最新の収集ログの id。索引（device_id, started_at）で末尾の行だけを読む。

    開始が同じ時刻の行は、終了の新しいほう（終了が NULL の行は後回し。DB によって NULL の並びが違うので明示する）
    """
    log = aliased(CollectLog)
    return (select(log.id).where(log.device_id == Device.id, *(w(log) for w in where))
            .order_by(log.started_at.desc(), log.finished_at.desc().nulls_last(), log.id.desc())
            .limit(1).correlate(Device).scalar_subquery())


def latest_logs_query() -> Select:
    """機器ごとの最新の収集ログ（一度も収集していない機器は含まない）。全行の集計はしない"""
    return select(CollectLog).join(Device, CollectLog.id == _latest_id())


async def purge_logs(db: AsyncSession, now: datetime | None = None) -> int:
    """保持期間（COLLECT_LOG_RETENTION_DAYS。0 なら消さない）を過ぎた収集ログを消し、件数を返す（commit は呼び出し側）。

    機器ごとの最後の成功・最後の失敗の行は、期間を過ぎても残す（画面の最後の結果・長く収集できていない機器の判定に使う）
    """
    if not settings.COLLECT_LOG_RETENTION_DAYS:
        return 0
    cutoff = (now or utcnow()) - timedelta(days=settings.COLLECT_LOG_RETENTION_DAYS)
    last = union(*(select(_latest_id(lambda log, s=s: log.status == s).label("id")).select_from(Device)
                   for s in ("success", "failed"))).subquery()
    res = await db.execute(
        delete(CollectLog)
        .where(CollectLog.started_at < cutoff, CollectLog.id.not_in(select(last.c.id).where(last.c.id.is_not(None))))
        .execution_options(synchronize_session=False))
    return res.rowcount or 0
