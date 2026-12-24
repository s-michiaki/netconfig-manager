"""ログインの試行回数の制限（総当たり・リスト型攻撃の対策）

- 試行を Redis で数える。数える単位は2つ
    「ユーザー名 × 接続元 IP」: LOGIN_MAX_FAILURES 回（既定 5 回）
    「接続元 IP」           : LOGIN_MAX_FAILURES_PER_IP 回（既定 20 回。ユーザー名を変えながらの試行を止める）
  いずれも LOGIN_FAILURE_WINDOW_MIN 分（既定 10 分）の間の回数
- パスワードを照合する**前に**数える（begin_attempt）。上限を超えた試行は照合せずに止め、
  LOGIN_LOCK_MIN 分（既定 15 分）その単位でのログインを止める（正しいパスワードでも 429）
  照合の後に数えると、同時に大量に送られたリクエストがすべて照合まで進んでしまうため。
  失敗を数える期間の残りのほうが長ければ、期間が終わるまで止める（LOGIN_LOCK_MIN を短くしても、試せる回数を増やさない）。
  停止が明けたら 0 から数え直す
- 成功したら、その試行は数えない（「ユーザー名 × 接続元」の回数は消し、「接続元」は成功した分だけ戻す）。
  同じ接続元（NAT の内側など）から普通にログインする人が多くても止まらないように。
  2 段階認証のログインは、パスワード（/token）と確認コード（/mfa/verify）で 2 回数えるので、成功したら 2 回分戻す
  （間違えたコードの分は戻さない）
- ログイン済みの本人の確認（パスワード変更・2 段階認証・API トークンの発行・管理者の確認。app/api/auth.py の
  begin_step_up）は、「ユーザー名 × 接続元」の単位だけで数え・止める（per_ip=False）。接続元全体のカウンタには数えない
  （XSS などで本人のブラウザから誤りを繰り返されても、同じ NAT の内側のほかの人のログインを止めないように）。
  「ユーザー名 × 接続元」はログインと共有するので、ログインと本人確認で試せる回数の合計に上限がかかる。
  本人確認に成功しても、それまでの誤りの回数は消さない（成功の 1 回分だけ戻す。step_up_success）
- ユーザー名だけでは止めない（他人が管理者を締め出せてしまうため）。接続元 IP は nginx が付ける値を使う
- 存在しないユーザー名でも同じように数え・止めるので、応答からユーザーの有無は分からない
- Redis に接続できないときは制限せずにログインを通す（警告をログに出す）。Redis が止まっても管理者が入れるように
- API トークン（app/api/deps.py）: 照合に失敗したトークン（形式の誤り・存在しない値。掃除で消えたものを含む）は、
  ログインとは別のカウンタ（token:ip:<接続元>）で数える（token_failure）。LOGIN_MAX_FAILURES_PER_IP 回を超えた接続元は、
  LOGIN_LOCK_MIN 分、照合に失敗したトークンに 429 を返す。ログインのロックとは互いに影響させない
  （壊れたスクリプトが同じ接続元の人のログインを止めないように）。正しいトークンは、ロック中でも通す。
  トークンは照合が軽い（SHA-256）ので、パスワードと違い照合の後に数える
"""
import hashlib
import logging

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from app.core.config import settings

logger = logging.getLogger(__name__)

PREFIX = "netconfig:login"
_client: aioredis.Redis | None = None


def client() -> aioredis.Redis:
    global _client
    if _client is None:
        _client = aioredis.from_url(settings.redis_url, socket_timeout=2, socket_connect_timeout=2)
    return _client


async def close_client() -> None:
    """使った Redis の接続を閉じる（コマンドライン用の道具が、終わる前に呼ぶ）。

    閉じないまま asyncio.run() が終わると、あとで接続が片付けられるときにイベントループが無く、
    「Exception ignored … RuntimeError: Event loop is closed」が表示される。作っていなければ何もしない。
    閉じたあとでも、使えばまた接続できる（クライアントの入れ物は残す）
    """
    if _client is not None:
        await _client.aclose()


def _keys(username: str, ip: str | None) -> list[tuple[str, int]]:
    """（キーの名前, 上限回数）。ユーザー名は長さ・文字種を問わず扱えるようハッシュにする"""
    ip = ip or "unknown"
    user = hashlib.sha256(username.strip().lower().encode()).hexdigest()[:32]
    return [(f"user:{user}:{ip}", settings.LOGIN_MAX_FAILURES), (f"ip:{ip}", settings.LOGIN_MAX_FAILURES_PER_IP)]


# 試行を数え、上限を超えたら止める。KEYS: 単位ごとのロックのキー、続けて回数のキー。
# ARGV: 数える期間（秒）・止める時間（秒）・単位ごとの上限（0 以下は制限なし）
# 戻り値: 1 つ目は止める残り秒数（通すなら 0）、2 つ目からは今回止め始めた単位の番号
# どれかの単位が停止中なら数えない。止め始めるときは、その単位の回数を消し、停止の時間を「止める時間」と「数える期間の残り」の
# 長い方にする。回数を残すと、停止の時間が数える期間より短い設定で、停止が明けた次の 1 回目がまた上限を超えて、正しい
# パスワードでも止まる。消すだけだと、停止が明けるたびに上限まで試せて、総当たりの試行が増える（「上限 - 1」に戻す形でも、
# 停止のたびに 1 回ずつ増える）。期間の終わりまで止めれば、どちらも起きない（既定の 15 分 / 10 分では、止める時間のまま）。
# 停止中かの確認・加算・停止の開始・回数の消去は、1 本のスクリプトで不可分に行う（分けると、停止の前に「停止中ではない」と
# 読んだ試行が、回数を消したあとに数えて、上限を超えて照合まで進める）
_COUNT_SCRIPT = """
local n = #KEYS / 2
local wait = 0
for i = 1, n do
  wait = math.max(wait, math.ceil(redis.call('PTTL', KEYS[i]) / 1000))
end
if wait > 0 then return {wait} end
local out = {0}
for i = 1, n do
  local fail = KEYS[n + i]
  local count = redis.call('INCR', fail)
  if redis.call('TTL', fail) < 0 then redis.call('EXPIRE', fail, ARGV[1]) end
  local limit = tonumber(ARGV[2 + i])
  if limit > 0 and count > limit then
    local lock = tonumber(ARGV[2])
    if lock > 0 then lock = math.max(lock, math.ceil(redis.call('PTTL', fail) / 1000)) end
    redis.call('SET', KEYS[i], '1', 'EX', lock)
    redis.call('DEL', fail)
    out[1] = math.max(out[1], lock)
    out[#out + 1] = i
  end
end
return out
"""


async def _count(units: list[tuple[str, int]]) -> tuple[int, list[str]]:
    """試行を 1 回数える。units は（キーの名前, 上限回数）。（止める残り秒数（通すなら 0）, 今回止め始めた単位のキーの名前）"""
    names = [k for k, _ in units]
    wait, *newly = await client().eval(
        _COUNT_SCRIPT, len(names) * 2, *[f"{PREFIX}:lock:{k}" for k in names], *[f"{PREFIX}:fail:{k}" for k in names],
        settings.LOGIN_FAILURE_WINDOW_MIN * 60, settings.LOGIN_LOCK_MIN * 60, *[limit for _, limit in units])
    return int(wait), [names[int(i) - 1] for i in newly]


async def begin_attempt(username: str, ip: str | None, per_ip: bool = True) -> tuple[int, list[str]]:
    """照合の前に試行を数える。（止める場合の残り秒数（通すなら 0）, 今回ロックした単位 "user" / "ip"）

    per_ip=False: 「ユーザー名 × 接続元」だけで数え・止める（ログイン済みの本人の確認）
    """
    keys = _keys(username, ip)
    if not per_ip:
        keys = keys[:1]
    try:
        wait, newly = await _count(keys)
        return wait, [k.split(":", 1)[0] for k in newly]
    except RedisError as e:
        logger.warning("ログインの試行回数の確認に失敗しました（制限せずに続行）: %s", e)
        return 0, []


async def record_success(username: str, ip: str | None, attempts: int = 1) -> None:
    """ログインの完了（パスワードと、2 段階認証があるならそのコードまで通ったとき）。その利用者×接続元の回数を消す。

    attempts: 成功までに数えた試行のうち、成功の分（2 段階認証は 2）。接続元の回数はその分だけ戻す
    """
    (user_key, _), (ip_key, _) = _keys(username, ip)
    try:
        r = client()
        await r.delete(f"{PREFIX}:fail:{user_key}")
        if await r.decrby(f"{PREFIX}:fail:{ip_key}", attempts) <= 0:
            await r.delete(f"{PREFIX}:fail:{ip_key}")
    except RedisError as e:
        logger.warning("ログインの試行回数の消去に失敗しました: %s", e)


async def step_up_success(username: str, ip: str | None) -> None:
    """本人の確認（begin_attempt(per_ip=False)）に成功した。**成功したその 1 回分だけ**を戻し、それまでの誤りは残す。

    消してしまうと、確認コードの誤りと、知っているパスワードでの本人確認の成功を交互に送って、回数の上限を
    すり抜けられる（総当たりを続けられる）。誤りの回数が消えるのは、ログインの完了（record_success）と時間の経過だけ。
    成功の分を戻すのは、正しい操作を続けるだけの人が止まらないようにするため
    """
    key = f"{PREFIX}:fail:{_keys(username, ip)[0][0]}"
    try:
        r = client()
        # DECR だけにする（DELETE はしない）。消すと、同時に数えたほかの誤り（DECR と DELETE の間の INCR）まで消える。
        # 0 のキーは期限（begin_attempt が付けた）で消える
        n = await r.decr(key)
        if n < 0:
            # 期限でキーが消えたあとに減らした（期限なしの -1 ができた）。1 足して戻し、期限を付ける（同時の INCR は残る）
            pipe = r.pipeline(transaction=True)
            pipe.incr(key)
            pipe.expire(key, settings.LOGIN_FAILURE_WINDOW_MIN * 60, nx=True)
            await pipe.execute()
    except RedisError as e:
        logger.warning("本人の確認の試行回数の更新に失敗しました: %s", e)


async def token_failure(ip: str | None) -> tuple[int, bool]:
    """照合に失敗した API トークンを数える。（止める場合の残り秒数（止めないなら 0）, 今回の失敗でロックしたか）

    ログインの回数・ロックとは別のキー。すでにロック中なら数えずに残り秒数を返す
    """
    key = f"token:ip:{ip or 'unknown'}"
    try:
        wait, newly = await _count([(key, settings.LOGIN_MAX_FAILURES_PER_IP)])
        return wait, bool(newly)
    except RedisError as e:
        logger.warning("API トークンの失敗の記録に失敗しました（制限せずに続行）: %s", e)
        return 0, False
