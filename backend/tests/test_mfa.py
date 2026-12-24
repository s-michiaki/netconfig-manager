"""2 段階認証（ワンタイムパスワード）"""
import json
import uuid

from fastapi.testclient import TestClient

from app.core import totp
from app.main import app


def test_totp_rfc6238_vector():
    # RFC 6238 の SHA-1 のテストベクター（秘密鍵 "12345678901234567890"、8 桁の下 6 桁）
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(secret, 59 // 30) == "287082"
    assert totp.code_at(secret, 1111111109 // 30) == "081804"
    step = totp.verify(secret, "287082", now=59)
    assert step == 1 and totp.verify(secret, "287082", last_step=step, now=59) is None  # 同じコードは 2 度使えない
    assert totp.verify(secret, "287 082", now=59 + 30) == 1  # 30 秒のずれまでは受け付ける
    assert totp.verify(secret, "287082", now=59 + 90) is None
    assert totp.verify(secret, "12345", now=59) is None
    codes = totp.new_recovery_codes()
    assert len(set(codes)) == 10 and all(totp.looks_like_recovery(c) for c in codes)
    assert totp.hash_recovery(codes[0].upper()) == totp.hash_recovery(codes[0].replace("-", ""))
    assert "otpauth://totp/NetConfig%20Manager%3Aalice?secret=" in totp.provisioning_uri("ABC", "alice", "NetConfig Manager")
    assert totp.qr_svg("otpauth://totp/x?secret=ABC").startswith("<svg")


def _token(c, u, p):
    return c.post("/api/auth/token", data={"username": u, "password": p})


def _now_code(secret: str, offset: int = 0) -> str:
    return totp.code_at(secret, totp.current_step() + offset)


def test_mfa_flow():
    with TestClient(app) as c:
        admin = {"Authorization": "Bearer " + _token(c, "admin", "initial-pass-123").json()["access_token"]}
        name = f"mfa-{uuid.uuid4().hex[:6]}"
        uid = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "operator"},
                     headers=admin).json()["id"]
        r = _token(c, name, "password-1234")
        h = {"Authorization": "Bearer " + r.json()["access_token"]}
        assert r.json()["mfa_required"] is False and c.get("/api/auth/me", headers=h).json()["mfa_enabled"] is False

        # 設定: パスワードを入れ直して QR コードを出し、認証アプリのコードで確認する
        assert c.post("/api/auth/mfa/setup", headers=h).status_code == 422  # パスワードが無い
        assert c.post("/api/auth/mfa/setup", json={"password": "wrong-pass-xx"}, headers=h).status_code == 422
        s = c.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h).json()
        assert s["qr_svg"].startswith("<svg") and s["secret"] in s["uri"]
        assert c.post("/api/auth/mfa/enable", json={"code": "000000"}, headers=h).status_code == 422
        r = c.post("/api/auth/mfa/enable", json={"code": _now_code(s["secret"])}, headers=h)
        assert r.status_code == 200
        recovery = r.json()["recovery_codes"]
        assert len(recovery) == 10
        # 設定する前のトークンは使えなくなり、新しいトークンが返る（#29）
        assert c.get("/api/auth/me", headers=h).status_code == 401
        h = {"Authorization": "Bearer " + r.json()["access_token"]}
        assert c.get("/api/auth/me", headers=h).json()["mfa_enabled"] is True
        assert c.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h).status_code == 409
        users = {u["id"]: u for u in c.get("/api/users/", headers=admin).json()}
        assert users[uid]["mfa_enabled"] is True

        # ログイン: パスワードだけではトークンが出ない。途中の印は API に使えない
        r = _token(c, name, "password-1234").json()
        assert r["mfa_required"] and r["access_token"] is None and r["mfa_token"]
        assert c.get("/api/devices/", headers={"Authorization": f"Bearer {r['mfa_token']}"}).status_code == 401
        bad = c.post("/api/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": "000000"})
        assert bad.status_code == 401
        # 有効にしたときのコードは再利用できない（同じ時間枠）→ 次の時間枠のコードで入る
        ok = c.post("/api/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": _now_code(s["secret"], 1)})
        assert ok.status_code == 200 and ok.json()["access_token"]
        h = {"Authorization": "Bearer " + ok.json()["access_token"]}
        assert c.get("/api/devices/", headers=h).status_code == 200
        # 予備コードでも入れる（1 回だけ）
        r = _token(c, name, "password-1234").json()
        assert c.post("/api/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": recovery[0]}).status_code == 200
        r = _token(c, name, "password-1234").json()
        assert c.post("/api/auth/mfa/verify", json={"mfa_token": r["mfa_token"], "code": recovery[0]}).status_code == 401
        logs = c.get("/api/audit/logs", params={"action": "auth.login", "username": name}, headers=admin).json()["items"]
        assert any("予備コード" in str(x["detail"]) for x in logs)
        # 偽の印・パスワード変更後の印は使えない
        assert c.post("/api/auth/mfa/verify", json={"mfa_token": "x.y.z", "code": "123456"}).status_code == 401

        # 解除（本人）: パスワードとコードで確認
        assert c.post("/api/auth/mfa/disable", json={"password": "wrong-pass-xx", "code": recovery[1]},
                      headers=h).status_code == 422
        r = c.post("/api/auth/mfa/disable", json={"password": "password-1234", "code": recovery[1]}, headers=h)
        assert r.status_code == 200
        # 解除する前のトークンは使えなくなり、新しいトークンが返る（#29）
        assert c.get("/api/auth/me", headers=h).status_code == 401
        h = {"Authorization": "Bearer " + r.json()["access_token"]}
        assert c.get("/api/auth/me", headers=h).json()["mfa_enabled"] is False
        assert _token(c, name, "password-1234").json()["access_token"]

        # 管理者による解除（管理者のパスワードの入れ直しが必要）
        s = c.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h).json()
        h = {"Authorization": "Bearer " + c.post("/api/auth/mfa/enable", json={"code": _now_code(s["secret"])},
                                                 headers=h).json()["access_token"]}
        assert _token(c, name, "password-1234").json()["mfa_required"]
        assert c.post(f"/api/users/{uid}/mfa-reset", json={}, headers=admin).status_code == 422
        assert c.post(f"/api/users/{uid}/mfa-reset", json={"confirm_password": ""}, headers=admin).status_code == 422
        assert c.post(f"/api/users/{uid}/mfa-reset", json={"confirm_password": "wrong-pass-xx"},
                      headers=admin).status_code == 422
        assert c.get("/api/auth/me", headers=h).json()["mfa_enabled"] is True  # 誤りでは解除されない
        r = c.post(f"/api/users/{uid}/mfa-reset", json={"confirm_password": "initial-pass-123"}, headers=admin)
        assert r.status_code == 200 and r.json()["mfa_enabled"] is False
        assert c.get("/api/auth/me", headers=h).status_code == 401  # 解除された人のトークンも使えなくなる
        assert c.post(f"/api/users/{uid}/mfa-reset", json={"confirm_password": "initial-pass-123"},
                      headers=admin).status_code == 409
        h = {"Authorization": "Bearer " + _token(c, name, "password-1234").json()["access_token"]}
        assert c.post(f"/api/users/{uid}/mfa-reset", json={"confirm_password": "password-1234"},
                      headers=h).status_code == 403
        assert _token(c, name, "password-1234").json()["access_token"]
        acts = c.get("/api/audit/logs", params={"action": "user.mfa_reset"}, headers=admin).json()["items"]
        assert acts and acts[0]["target_name"] == name
        assert c.delete(f"/api/users/{uid}", headers=admin).status_code == 204


def test_mfa_code_failures_are_limited():
    """パスワードが漏れていても、確認コードを総当たりさせない（ログインの失敗として数える）"""
    with TestClient(app) as c:
        admin = {"Authorization": "Bearer " + _token(c, "admin", "initial-pass-123").json()["access_token"]}
        name = f"mfab-{uuid.uuid4().hex[:6]}"
        uid = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "viewer"},
                     headers=admin).json()["id"]
        h = {"Authorization": "Bearer " + _token(c, name, "password-1234").json()["access_token"]}
        s = c.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h).json()
        c.post("/api/auth/mfa/enable", json={"code": _now_code(s["secret"])}, headers=h)
        mfa_token = _token(c, name, "password-1234").json()["mfa_token"]
        codes = [c.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": f"{i:06d}"}).status_code
                 for i in range(1, 9)]
        assert 429 in codes
        # 止まっている間は正しいコードでも入れない
        assert c.post("/api/auth/mfa/verify",
                      json={"mfa_token": mfa_token, "code": _now_code(s["secret"], 1)}).status_code == 429
        assert c.delete(f"/api/users/{uid}", headers=admin).status_code == 204



def test_mfa_logins_do_not_fill_the_ip_counter(monkeypatch):
    """#13: 2 段階認証のログインに成功しても、接続元の回数が増えて残らない（NAT の内側の全員が止まらない）"""
    import asyncio

    from app.core.config import settings
    from app.core.database import AsyncSessionLocal
    from app.models.user import User
    from app.services import login_limit

    monkeypatch.setattr(settings, "LOGIN_MAX_FAILURES_PER_IP", 4)

    async def forget_last_step(uid):  # 同じ時間枠のコードは 2 度使えないため、試験では最後の時間枠を消す
        async with AsyncSessionLocal() as db:
            u = await db.get(User, uid)
            u.mfa_last_step = None
            await db.commit()

    with TestClient(app) as c:
        admin = {"Authorization": "Bearer " + _token(c, "admin", "initial-pass-123").json()["access_token"]}
        name = f"mfac-{uuid.uuid4().hex[:6]}"
        uid = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "viewer"},
                     headers=admin).json()["id"]
        h = {"Authorization": "Bearer " + _token(c, name, "password-1234").json()["access_token"]}
        s = c.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h).json()
        c.post("/api/auth/mfa/enable", json={"code": _now_code(s["secret"])}, headers=h)
        # 接続元の上限（4 回）を超える 6 回、続けてログインに成功しても止まらない
        for i in range(6):
            asyncio.run(forget_last_step(uid))
            t = _token(c, name, "password-1234")
            assert t.status_code == 200, (i, t.text)
            r = c.post("/api/auth/mfa/verify", json={"mfa_token": t.json()["mfa_token"], "code": _now_code(s["secret"])})
            assert r.status_code == 200, (i, r.text)
        n = asyncio.run(login_limit.client().get(f"{login_limit.PREFIX}:fail:ip:testclient"))
        assert n is None, n  # 成功だけなら回数は残らない
        # 確認コードを間違えた分は数える
        asyncio.run(forget_last_step(uid))
        t = _token(c, name, "password-1234").json()
        assert c.post("/api/auth/mfa/verify", json={"mfa_token": t["mfa_token"], "code": "000000"}).status_code == 401
        assert int(asyncio.run(login_limit.client().get(f"{login_limit.PREFIX}:fail:ip:testclient"))) == 2
        assert c.delete(f"/api/users/{uid}", headers=admin).status_code == 204


def test_same_code_sent_twice_at_once_passes_once(monkeypatch):
    """同じ確認コード（ワンタイムパスワード・予備コード）を同時に 2 回送っても、通るのは 1 回だけ。
    有効化・予備コードの作り直しも、同じコードで同時に 2 回送ると 1 回だけ通る"""
    import asyncio

    import httpx

    from app.core.config import settings
    from app.core.database import AsyncSessionLocal
    from app.models.user import User
    from app.services import login_limit

    monkeypatch.setattr(settings, "LOGIN_MAX_FAILURES", 100)
    monkeypatch.setattr(settings, "LOGIN_MAX_FAILURES_PER_IP", 100)
    real_success, real_step_up = login_limit.record_success, login_limit.step_up_success

    # コードを確かめたあと、commit の前で少し待つ（2 つの要求が確実に重なるように。直す前はここで両方が通っていた）
    async def slow_success(*a, **k):
        await asyncio.sleep(0.3)
        return await real_success(*a, **k)

    async def slow_step_up(*a, **k):
        await asyncio.sleep(0.3)
        return await real_step_up(*a, **k)

    monkeypatch.setattr(login_limit, "record_success", slow_success)
    monkeypatch.setattr(login_limit, "step_up_success", slow_step_up)

    async def forget_last_step(uid):  # 同じ時間枠のコードは 2 度使えないため、試験では最後の時間枠を消す
        async with AsyncSessionLocal() as db:
            u = await db.get(User, uid)
            u.mfa_last_step = None
            await db.commit()

    async def twice(method_url, bodies, headers=None):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as ac:
            rs = await asyncio.gather(*(ac.post(method_url, json=b, headers=headers) for b in bodies))
        return sorted(r.status_code for r in rs), rs

    with TestClient(app) as c:
        admin = {"Authorization": "Bearer " + _token(c, "admin", "initial-pass-123").json()["access_token"]}
        name = f"mfad-{uuid.uuid4().hex[:6]}"
        uid = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "viewer"},
                     headers=admin).json()["id"]
        h = {"Authorization": "Bearer " + _token(c, name, "password-1234").json()["access_token"]}
        s = c.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h).json()

        # 有効化: 同じコードで同時に 2 回 → 1 回だけ有効にし（予備コードは 1 組だけ）、もう 1 回は 409
        code = {"code": _now_code(s["secret"])}
        codes, rs = asyncio.run(twice("/api/auth/mfa/enable", [code, code], h))
        assert codes == [200, 409], [r.text for r in rs]
        # 断った側も、失敗として 1 件残る
        rows = c.get("/api/audit/logs", params={"action": "auth.mfa_enable", "username": name}, headers=admin).json()["items"]
        assert sorted(x["success"] for x in rows) == [False, True]
        assert "ほかの操作で有効になった" in next(x["detail"] for x in rows if not x["success"])
        enabled = next(r for r in rs if r.status_code == 200).json()
        recovery = enabled["recovery_codes"]
        h = {"Authorization": "Bearer " + enabled["access_token"]}

        # ログインの 2 段目: 同じワンタイムパスワードを同時に 2 回 → 1 回だけ
        asyncio.run(forget_last_step(uid))
        mfa_token = _token(c, name, "password-1234").json()["mfa_token"]
        body = {"mfa_token": mfa_token, "code": _now_code(s["secret"])}
        codes, rs = asyncio.run(twice("/api/auth/mfa/verify", [body, body]))
        assert codes == [200, 401], [r.text for r in rs]

        # 同じ予備コードを同時に 2 回 → 1 回だけ。残りは 9 個
        mfa_token = _token(c, name, "password-1234").json()["mfa_token"]
        body = {"mfa_token": mfa_token, "code": recovery[0]}
        codes, rs = asyncio.run(twice("/api/auth/mfa/verify", [body, body]))
        assert codes == [200, 401], [r.text for r in rs]
        # 別々の予備コードを同時に使えば、どちらも通る（一覧の書き換えがぶつかっても、読み直してやり直す）
        codes, rs = asyncio.run(twice("/api/auth/mfa/verify", [{"mfa_token": mfa_token, "code": recovery[1]},
                                                                {"mfa_token": mfa_token, "code": recovery[2]}]))
        assert codes == [200, 200], [r.text for r in rs]
        logs = c.get("/api/audit/logs", params={"action": "auth.login", "username": name}, headers=admin).json()["items"]
        details = [x["detail"] if not isinstance(x["detail"], str) else json.loads(x["detail"]) for x in logs]
        assert sorted(d.get("recovery_left") for d in details if d and d.get("mfa") == "予備コード") == [7, 8, 9]

        # 予備コードの作り直し: 同じワンタイムパスワードで同時に 2 回 → 1 回だけ
        asyncio.run(forget_last_step(uid))
        code = {"code": _now_code(s["secret"])}
        codes, rs = asyncio.run(twice("/api/auth/mfa/recovery-codes", [code, code], h))
        assert codes == [200, 422], [r.text for r in rs]
        new_codes = next(r for r in rs if r.status_code == 200).json()["recovery_codes"]
        # 返した予備コードが使える（もう一方が上書きしていない）
        mfa_token = _token(c, name, "password-1234").json()["mfa_token"]
        assert c.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": new_codes[0]}).status_code == 200
        assert c.delete(f"/api/users/{uid}", headers=admin).status_code == 204


def test_consume_code_on_postgresql():
    """PostgreSQL で、同じコードを同時に使用済みにしても通るのは 1 回だけ（後の側は行ロックを待ち、評価し直して 0 件）。
    別々の予備コードを同時に使えば、読み直してやり直すので、どちらも通る"""
    import asyncio

    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from test_metrics import _pg_server

    from app.api.auth import consume_code
    from app.models.base import Base
    from app.models.user import User

    secret = totp.new_secret()
    recovery = totp.new_recovery_codes()
    port, stop = _pg_server()
    try:
        async def go():
            engine = create_async_engine(f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres")
            try:
                async with engine.begin() as conn:
                    await conn.run_sync(Base.metadata.create_all)
                Session = async_sessionmaker(engine, expire_on_commit=False)
                async with Session() as db:
                    db.add(User(id="u1", username="pg-user", hashed_password="x", mfa_enabled=True, mfa_secret=secret,
                                mfa_recovery=json.dumps([totp.hash_recovery(x) for x in recovery])))
                    await db.commit()

                async def use(code):
                    async with Session() as s:
                        user = await s.get(User, "u1")
                        await asyncio.sleep(0.05)  # 両方が読み終えてから使用済みにする
                        kind = await consume_code(s, user, code)
                        await asyncio.sleep(0.3)  # 行ロックを持ったまま、もう一方を待たせる
                        await s.commit()
                        return kind

                code = _now_code(secret)
                same_totp = await asyncio.gather(use(code), use(code))
                same_recovery = await asyncio.gather(use(recovery[0]), use(recovery[0]))
                different = await asyncio.gather(use(recovery[1]), use(recovery[2]))
                async with Session() as s:
                    left = len(json.loads((await s.get(User, "u1")).mfa_recovery))
                return same_totp, same_recovery, different, left
            finally:
                await engine.dispose()
        same_totp, same_recovery, different, left = asyncio.run(go())
    finally:
        stop()
    assert sorted(same_totp, key=str) == [None, "totp"]
    assert sorted(same_recovery, key=str) == [None, "recovery"]
    assert different == ["recovery", "recovery"] and left == 7


def test_setup_during_enable_does_not_leave_pending(monkeypatch):
    """設定の開始（/mfa/setup）が、確かめている間に有効化が済んでいたら 409 にし、設定中の秘密鍵（mfa_pending）を残さない"""
    import asyncio

    import httpx

    from app.core.database import AsyncSessionLocal
    from app.models.user import User
    from app.services import login_limit

    real_step_up = login_limit.step_up_success
    state: dict = {}

    async def slow_first(*a, **k):
        # 最初の呼び出し（競り合う側の設定の開始。パスワードを確かめたあと、書く前）だけ、有効化の応答が返る
        # （commit まで済む）まで待たせる。時間ではなく Event で待つので、遅い環境でも順番が変わらない
        if "waiting" not in state:
            state["waiting"] = True
            state["entered"].set()
            await asyncio.wait_for(state["enabled"].wait(), 10)
        return await real_step_up(*a, **k)

    with TestClient(app) as c:
        admin = {"Authorization": "Bearer " + _token(c, "admin", "initial-pass-123").json()["access_token"]}
        name = f"mfae-{uuid.uuid4().hex[:6]}"
        uid = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "viewer"},
                     headers=admin).json()["id"]
        h = {"Authorization": "Bearer " + _token(c, name, "password-1234").json()["access_token"]}
        s = c.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h).json()
        monkeypatch.setattr(login_limit, "step_up_success", slow_first)

        async def run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as ac:
                state["entered"], state["enabled"] = asyncio.Event(), asyncio.Event()

                async def enable():
                    await state["entered"].wait()  # 設定の開始が待ちに入ってから
                    try:
                        return await ac.post("/api/auth/mfa/enable", json={"code": _now_code(s["secret"])}, headers=h)
                    finally:
                        state["enabled"].set()  # 応答が返った（有効化の commit が済んだ）ので、設定の開始を進める
                return await asyncio.gather(
                    ac.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h), enable())

        setup, enable = asyncio.run(run())
        assert enable.status_code == 200, enable.text
        assert setup.status_code == 409, setup.text
        rows = c.get("/api/audit/logs", params={"action": "auth.mfa_enable", "username": name}, headers=admin).json()["items"]
        assert sorted(x["success"] for x in rows) == [False, True]  # 断ったことは、失敗として 1 件残る
        failed = next(x for x in rows if not x["success"])
        assert failed["target_id"] == uid and "ほかの操作で有効になった" in failed["detail"] and s["secret"] not in failed["detail"]

        async def pending():
            async with AsyncSessionLocal() as db:
                u = await db.get(User, uid)
                return u.mfa_enabled, u.mfa_pending
        assert asyncio.run(pending()) == (True, None)
        assert c.delete(f"/api/users/{uid}", headers=admin).status_code == 204


def _wide(s: str) -> str:
    """半角の英数字・記号を全角にする（日本語入力のまま打った形）"""
    return "".join(chr(ord(ch) + 0xFEE0) for ch in s)


def test_verify_accepts_fullwidth_digits_and_never_raises():
    """全角の数字は半角に直して照合する。ほかの文字の数字は、例外ではなく不一致"""
    secret = totp.new_secret()
    code = totp.code_at(secret, 100)
    now = 100 * totp.PERIOD
    assert totp.verify(secret, _wide(code), now=now) == 100
    assert totp.verify(secret, _wide(code[:3]) + "\u3000" + code[3:], now=now) == 100
    assert totp.verify(secret, _wide(code), last_step=100, now=now) is None  # 全角でも 2 度は使えない
    arabic = "".join(chr(0x0660 + int(d)) for d in code)
    for bad in (arabic, "一二三四五六", "\ud800", code + "1", code[:5]):
        assert totp.verify(secret, bad, now=now) is None, ascii(bad)
    # 貼り付けに混ざる見えない文字・似たハイフンは無視する（ゼロ幅の空白・右から左の印・BOM・U+2011）
    assert totp.verify(secret, f"\u200f{code[:3]}\u200b\u2011{code[3:]}\ufeff", now=now) == 100
    # 予備コードのハッシュは、保存済みのもの（英小文字と数字だけの SHA-256）から変わらない
    import hashlib
    for v in ("abcd-2345", "ABCD2345", "ab\u200bcd\u20112345", "\u200eabcd\u20132345", _wide("abcd-2345")):
        assert totp.looks_like_recovery(v)
        assert totp.hash_recovery(v) == hashlib.sha256(b"abcd2345").hexdigest()
    rec = totp.new_recovery_codes()[0]
    assert totp.looks_like_recovery(_wide(rec)) and totp.hash_recovery(_wide(rec)) == totp.hash_recovery(rec)


def test_fullwidth_codes_through_api():
    with TestClient(app, raise_server_exceptions=False) as c:
        admin = {"Authorization": "Bearer " + _token(c, "admin", "initial-pass-123").json()["access_token"]}
        name = f"mfaw-{uuid.uuid4().hex[:6]}"
        uid = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "operator"},
                     headers=admin).json()["id"]
        h = {"Authorization": "Bearer " + _token(c, name, "password-1234").json()["access_token"]}
        s = c.post("/api/auth/mfa/setup", json={"password": "password-1234"}, headers=h).json()
        r = c.post("/api/auth/mfa/enable", json={"code": _wide(_now_code(s["secret"]))}, headers=h)
        assert r.status_code == 200, r.text
        rec = r.json()["recovery_codes"][0]

        def verify(code):
            mfa_token = _token(c, name, "password-1234").json()["mfa_token"]
            return c.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": code}).status_code
        code = _now_code(s["secret"], 1)
        assert verify("٠" * 6) == 401  # 半角に直らない数字は「コードの誤り」（監査ログにも残る）
        assert verify(_wide(code)) == 200
        assert verify(code) == 401  # 全角で使ったコードを、半角でもう一度使うことはできない
        assert verify(_wide(rec)) == 200
        assert verify(rec) == verify(_wide(rec)) == 401  # 予備コードも 1 回だけ
        fails = c.get("/api/audit/logs", params={"action": "auth.login_failed", "username": name}, headers=admin).json()
        assert fails["total"] == 4
        c.delete(f"/api/users/{uid}", headers=admin)
