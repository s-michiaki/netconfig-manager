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
"""
import json
import logging
import time
import uuid

import redis

logger = logging.getLogger(__name__)

PREFIX = "netconfig:collect:state:"
# 期限（秒）。queued: worker が止まっているときに「待ち」のまま残り続けないための上限
# running: worker の収集のタスクの時間の上限（worker.COLLECT_TIME_LIMITS の hard。約 8400 秒）より長く
#          （長い収集の途中で「収集中」の表示が消えないように。テストで確かめる）
# retry: やり直しまでの待ち時間（60 秒）に余裕を足したもの
TTL = {"queued": 1800, "running": 9000, "retry": 300}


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
