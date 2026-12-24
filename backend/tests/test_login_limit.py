"""ログインの失敗回数の制限"""
import json

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError
from test_tools_clean_exit import REDIS, real_redis  # noqa: F401 - real_redis は fixture

from app.core.config import settings
from app.main import app
from app.services import login_limit


def _login(c, user, pw, ip="10.0.0.1"):
    # 接続元 IP は TestClient では変えられないため、client_ip を差し替えて試す
    return c.post("/api/auth/token", data={"username": user, "password": pw}, headers={"x-test-ip": ip})


@pytest.fixture
def c(monkeypatch):
    from app.api import auth
    monkeypatch.setattr(auth, "client_ip", lambda req: req.headers.get("x-test-ip", "testclient"))
    monkeypatch.setattr(settings, "LOGIN_MAX_FAILURES", 3)
    monkeypatch.setattr(settings, "LOGIN_MAX_FAILURES_PER_IP", 6)
    with TestClient(app) as client:
        yield client


def _audit(c, action):
    tok = _login(c, "admin", "initial-pass-123", ip="10.9.9.9").json()["access_token"]
    logs = c.get("/api/audit/logs", params={"action": action, "limit": 50}, headers={"Authorization": f"Bearer {tok}"}).json()
    return logs["items"] if isinstance(logs, dict) else logs


def test_lock_after_repeated_failures(c):
    for _ in range(3):
        assert _login(c, "admin", "wrong-pass").status_code == 401
    # 上限に達したら、正しいパスワードでも止める
    r = _login(c, "admin", "initial-pass-123")
    assert r.status_code == 429 and 0 < int(r.headers["Retry-After"]) <= settings.LOGIN_LOCK_MIN * 60
    assert "一時的にログインできません" in r.json()["detail"]
    # ほかの接続元からは管理者がログインできる（他人に締め出されない）
    assert _login(c, "admin", "initial-pass-123", ip="10.0.0.2").status_code == 200
    locks = _audit(c, "auth.login_locked")
    assert any(x["username"] == "admin" and x["ip"] == "10.0.0.1" for x in locks)


def test_unknown_user_is_locked_the_same_way(c):
    """存在しないユーザー名でも同じように止まる（応答からユーザーの有無が分からない）"""
    for _ in range(3):
        assert _login(c, "no-such-user", "x").status_code == 401
    assert _login(c, "no-such-user", "x").status_code == 429


def test_success_resets_and_ip_limit(c):
    for _ in range(2):
        _login(c, "admin", "wrong-pass", ip="10.0.0.3")
    assert _login(c, "admin", "initial-pass-123", ip="10.0.0.3").status_code == 200
    for _ in range(2):  # 成功で回数が消えているので、ここではまだ止まらない
        _login(c, "admin", "wrong-pass", ip="10.0.0.3")
    assert _login(c, "admin", "initial-pass-123", ip="10.0.0.3").status_code == 200
    # ユーザー名を変えながらの試行は、接続元 IP の上限で止まる
    for i in range(6):
        assert _login(c, f"user{i}", "x", ip="10.0.0.4").status_code == 401
    assert _login(c, "admin", "initial-pass-123", ip="10.0.0.4").status_code == 429


def test_redis_down_does_not_block_login(c, monkeypatch):
    class Down:
        async def ttl(self, *a):
            raise RedisConnectionError("down")
        set = delete = decr = get = eval = ttl  # get・eval: 無操作の確認（services/idle.py）

        def pipeline(self, **kw):
            raise RedisConnectionError("down")

    monkeypatch.setattr(login_limit, "_client", Down())
    for _ in range(5):
        assert _login(c, "admin", "wrong-pass").status_code == 401
    assert _login(c, "admin", "initial-pass-123").status_code == 200


def test_concurrent_attempts_are_limited(monkeypatch):
    """同時に送ったログインも、照合（bcrypt）まで進むのは上限の回数だけ（#11）"""
    import asyncio

    import httpx

    from app.api import auth
    monkeypatch.setattr(settings, "LOGIN_MAX_FAILURES", 3)
    monkeypatch.setattr(settings, "LOGIN_MAX_FAILURES_PER_IP", 6)
    monkeypatch.setattr(auth, "client_ip", lambda req: "10.0.1.1")
    calls = []
    real = auth.verify_password

    def counting(pw, hashed):
        calls.append(1)
        return real(pw, hashed)

    monkeypatch.setattr(auth, "verify_password", counting)

    async def run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as ac:
            rs = await asyncio.gather(*[
                ac.post("/api/auth/token", data={"username": "admin", "password": f"wrong-{i}"}) for i in range(30)])
            first_calls = len(calls)
            # ユーザー名を変えながら同時に送っても、接続元の上限で止まる
            rs2 = await asyncio.gather(*[
                ac.post("/api/auth/token", data={"username": f"u{i}", "password": "x"}) for i in range(30)])
        return rs, rs2, first_calls

    with TestClient(app):  # 起動処理（初期ユーザーの作成など）を済ませる
        rs, rs2, first_calls = asyncio.run(run())
    codes = sorted(r.status_code for r in rs)
    # 30件同時でも、照合まで進むのは「ユーザー名 × 接続元」の上限の 3 回だけ（以前は 30 回とも照合された）
    assert first_calls == 3 and codes.count(401) == 3 and codes.count(429) == 27
    # ユーザー名を変えても、照合の合計は「接続元」の上限（6 回）を超えない
    assert [r.status_code for r in rs2].count(429) >= 27
    assert len(calls) <= 6


async def _forward(ms):
    """時間を進めたことにする（すべてのキーの残り時間を減らし、過ぎたものは消す）"""
    r = login_limit.client()
    for k in [k async for k in r.scan_iter("*")]:
        left = await r.pttl(k) - ms
        await (r.pexpire(k, left) if left > 0 else r.delete(k))


def test_停止が明けたら_正しいパスワードで入れる(c, monkeypatch):
    """停止の時間が数える期間より短い設定では、期間の終わりまで止める。明けた次の 1 回目で再び止まらない"""
    import asyncio
    monkeypatch.setattr(settings, "LOGIN_LOCK_MIN", 1)
    monkeypatch.setattr(settings, "LOGIN_FAILURE_WINDOW_MIN", 60)
    for _ in range(3):
        assert _login(c, "admin", "wrong-pass").status_code == 401
    asyncio.run(_forward(20 * 60_000))
    r = _login(c, "admin", "initial-pass-123")
    assert r.status_code == 429 and 39 * 60 < int(r.headers["Retry-After"]) <= 40 * 60
    detail = json.loads(next(x for x in _audit(c, "auth.login_locked") if x["ip"] == "10.0.0.1")["detail"])
    assert detail["minutes"] == 40  # 実際に止める時間
    asyncio.run(_forward(39 * 60_000))
    assert _login(c, "admin", "initial-pass-123").status_code == 429
    asyncio.run(_forward(60_000))
    assert _login(c, "admin", "initial-pass-123").status_code == 200


# 右の数は、停止のときに回数を消していなかった v1.84.0 で、同じ模擬をしたときの回数
@pytest.mark.parametrize(("lock", "window", "before"), [(1, 10, 30), (5, 10, 30), (10, 60, 5), (15, 10, 20)])
def test_停止の時間を短くしても_1_時間に照合まで進める回数は増えない(monkeypatch, lock, window, before):
    import asyncio
    monkeypatch.setattr(settings, "LOGIN_LOCK_MIN", lock)
    monkeypatch.setattr(settings, "LOGIN_FAILURE_WINDOW_MIN", window)

    async def run():
        passed = 0
        for _ in range(360):  # 10 秒ごとに、止まるまで試す
            while (await login_limit.begin_attempt("u", "192.0.2.1"))[0] == 0:
                passed += 1
            await _forward(10_000)
        return passed
    assert 0 < asyncio.run(run()) <= before


def test_API_トークンの失敗も_数える期間の終わりまで止める(monkeypatch):
    import asyncio
    monkeypatch.setattr(settings, "LOGIN_MAX_FAILURES_PER_IP", 2)
    monkeypatch.setattr(settings, "LOGIN_LOCK_MIN", 1)

    async def run():
        fails = [await login_limit.token_failure("192.0.2.9") for _ in range(4)]
        await _forward(10 * 60_000)
        return fails, await login_limit.token_failure("192.0.2.9")
    assert asyncio.run(run()) == ([(0, False), (0, False), (600, True), (600, False)], (0, False))


@pytest.mark.skipif(REDIS is None, reason="redis-server が必要")
def test_停止の開始と同時の試行でも_上限を超えて通らない(real_redis, monkeypatch):  # noqa: F811
    """停止中かの確認・加算・停止の開始・回数の消去は不可分（本物の Redis に、別々の接続から同時に送る）

    偽の Redis では試行が順に進み、確認と加算の間に、ほかの試行の停止の開始が入り込まないので確かめられない
    """
    import asyncio

    import redis.asyncio as aioredis

    async def run():
        r = aioredis.from_url(f"redis://127.0.0.1:{real_redis}/0")
        monkeypatch.setattr(login_limit, "_client", r)
        try:
            out = []
            for i in range(20):
                res = await asyncio.gather(*[login_limit.begin_attempt(f"u{i}", f"192.0.2.{i}") for _ in range(100)])
                out.append((sum(wait == 0 for wait, _ in res), [n for _, n in res if n]))
            return out
        finally:
            await r.aclose()
    assert asyncio.run(run()) == [(settings.LOGIN_MAX_FAILURES, [["user"]])] * 20


def test_counters_have_expiry():
    """試行のカウンタには必ず期限が付く（期限の無いカウンタが残らない）"""
    import asyncio

    async def run():
        await login_limit.begin_attempt("someone", "10.0.2.2")
        r = login_limit.client()
        return [await r.ttl(k) for k in await r.keys("netconfig:login:fail:*")]

    ttls = asyncio.run(run())
    assert len(ttls) == 2 and all(0 < t <= settings.LOGIN_FAILURE_WINDOW_MIN * 60 for t in ttls)


def test_step_up_success_is_safe_with_concurrent_failures():
    """本人の確認の成功（step_up_success）は DECR だけで、DELETE しない。
    並行の流れ「成功の INCR → 成功の DECR → 別の誤りの INCR →（以前の作りの DELETE）」で、誤りの 1 回が消えない"""
    import asyncio

    async def run():
        r = login_limit.client()
        key = f"{login_limit.PREFIX}:fail:{login_limit._keys('su-race', '192.0.2.7')[0][0]}"
        await login_limit.begin_attempt("su-race", "192.0.2.7", per_ip=False)  # 成功する確認の INCR → 1

        class Interleaved:
            """成功の DECR の直後に、別の要求の誤りの INCR が割り込む（並行の流れを順に再現する）"""

            def __getattr__(self, name):
                return getattr(r, name)

            async def decr(self, k):
                n = await r.decr(k)  # 成功の DECR → 0
                await login_limit.begin_attempt("su-race", "192.0.2.7", per_ip=False)  # 別の誤りの INCR → 1
                return n

            async def decrby(self, k, amount):
                n = await r.decrby(k, amount)
                await login_limit.begin_attempt("su-race", "192.0.2.7", per_ip=False)
                return n

        login_limit._client, real = Interleaved(), r
        try:
            await login_limit.step_up_success("su-race", "192.0.2.7")
        finally:
            login_limit._client = real
        assert int(await r.get(key)) == 1 and await r.ttl(key) > 0  # 割り込んだ誤りは消えない（DELETE しない）
        # 期限でキーが消えたあとに成功を数えても、負の値・期限なしのキーを残さない
        await r.delete(key)
        await login_limit.step_up_success("su-race", "192.0.2.7")
        assert int(await r.get(key) or 0) == 0 and await r.ttl(key) > 0
        await r.delete(key)
    asyncio.run(run())
