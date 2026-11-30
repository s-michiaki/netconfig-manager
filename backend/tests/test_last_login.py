"""最終ログイン（users.last_login_at・last_login_ip）と、長く使われていないアカウントの印・システム状態の項目

テスト用の DB はファイルのあいだで共有なので、ほかのテストが作った利用者の数には頼らない
（自分が作った利用者が含まれるかどうかで確かめる）
"""
import asyncio
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from app.core import totp
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.main import app
from app.models.user import User
from app.services import system, user_activity

ADMIN_PW = "initial-pass-123"
PW = "password-1234"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(c, username, password=PW) -> dict:
    r = c.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def admin(client):
    return login(client, "admin", ADMIN_PW)


@pytest.fixture
def make_user(client, admin):
    """使い捨ての利用者を作る（作ったものはテストの終わりに消す）"""
    ids = []

    def make(role="operator", active=True) -> dict:
        name = f"ll-{uuid.uuid4().hex[:6]}"
        r = client.post("/api/users/", json={"username": name, "password": PW, "role": role, "is_active": active}, headers=admin)
        assert r.status_code == 201, r.text
        ids.append(r.json()["id"])
        return {"id": r.json()["id"], "name": name}

    yield make
    for i in ids:
        client.delete(f"/api/users/{i}", headers=admin)


def row(client, admin, uid) -> dict:
    """ユーザー管理の一覧の、その利用者の行"""
    r = client.get("/api/users/", headers=admin)
    assert r.status_code == 200
    return next(u for u in r.json() if u["id"] == uid)


def set_user(uid, **values):
    async def run():
        async with AsyncSessionLocal() as db:
            await db.execute(update(User).where(User.id == uid).values(**values))
            await db.commit()
    asyncio.run(run())


# ---------------------------------------------------------------- 記録


def test_login_records_time_and_ip(client, admin, make_user):
    u = make_user()
    r0 = row(client, admin, u["id"])
    assert r0["last_login_at"] is None and r0["last_login_ip"] is None  # 作っただけでは記録されない
    before = utcnow() - timedelta(seconds=2)
    login(client, u["name"])
    r1 = row(client, admin, u["id"])
    assert r1["last_login_at"] is not None and r1["last_login_ip"]
    at = datetime.fromisoformat(r1["last_login_at"])
    assert before <= at <= utcnow() + timedelta(seconds=2)
    # 2 回目のログインで進む
    set_user(u["id"], last_login_at=utcnow() - timedelta(days=3))
    login(client, u["name"])
    assert datetime.fromisoformat(row(client, admin, u["id"])["last_login_at"]) >= before


def test_failed_login_does_not_record(client, admin, make_user):
    u = make_user()
    ok = client.post("/api/auth/token", data={"username": u["name"], "password": "wrong-pass-123"})
    assert ok.status_code == 401
    assert row(client, admin, u["id"])["last_login_at"] is None
    # 無効なアカウントは、パスワードが合っていても入れず、記録もされない
    off = make_user(active=False)
    assert client.post("/api/auth/token", data={"username": off["name"], "password": PW}).status_code == 401
    assert row(client, admin, off["id"])["last_login_at"] is None


def test_mfa_records_only_after_the_code(client, admin, make_user):
    u = make_user()
    h = login(client, u["name"])
    s = client.post("/api/auth/mfa/setup", json={"password": PW}, headers=h).json()
    r = client.post("/api/auth/mfa/enable", json={"code": totp.code_at(s["secret"], totp.current_step())}, headers=h)
    assert r.status_code == 200
    set_user(u["id"], last_login_at=None, last_login_ip=None)  # ここから先のログインだけを見る
    # パスワードだけでは記録されない
    r = client.post("/api/auth/token", data={"username": u["name"], "password": PW})
    assert r.json()["mfa_required"] is True
    mfa_token = r.json()["mfa_token"]
    assert row(client, admin, u["id"])["last_login_at"] is None
    # 誤ったコードでも記録されない
    bad = client.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": "000000"})
    assert bad.status_code == 401
    assert row(client, admin, u["id"])["last_login_at"] is None
    # コードが通ったときに記録される
    good = client.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": totp.code_at(s["secret"], totp.current_step() + 1)})
    assert good.status_code == 200, good.text
    assert row(client, admin, u["id"])["last_login_at"] is not None


def test_other_token_issuing_paths_do_not_record(client, admin, make_user):
    u = make_user()
    h = login(client, u["name"])
    stamp = utcnow() - timedelta(days=10)
    set_user(u["id"], last_login_at=stamp, last_login_ip="192.0.2.1")

    def unchanged():
        r = row(client, admin, u["id"])
        assert r["last_login_ip"] == "192.0.2.1" and r["last_login_at"].startswith(stamp.isoformat()[:19])

    assert client.post("/api/auth/activity", headers=h).status_code == 200
    unchanged()
    # パスワードの変更は新しいトークンを返すが、ログインではない
    r = client.post("/api/auth/change-password", json={"current_password": PW, "new_password": "password-5678"}, headers=h)
    assert r.status_code == 200, r.text
    unchanged()
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    # API トークンでの利用（API トークンには、トークン自身の最終利用の記録がある）
    r = client.post("/api/auth/tokens", json={"name": "t", "scope": "read", "days": 1, "password": "password-5678"}, headers=h)
    assert r.status_code == 201, r.text
    t = r.json()["token"]
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {t}"}).status_code == 200
    unchanged()
    # 2 段階認証の設定（新しいトークンを返す）
    s = client.post("/api/auth/mfa/setup", json={"password": "password-5678"}, headers=h).json()
    r = client.post("/api/auth/mfa/enable", json={"code": totp.code_at(s["secret"], totp.current_step())}, headers=h)
    assert r.status_code == 200
    unchanged()


def test_record_failure_does_not_fail_login(client, admin, make_user, monkeypatch):
    """記録が DB で本当に失敗しても（存在しないテーブルへの UPDATE）、ログインは 200 で、トークンが使える。
    失敗の rollback で、ログインの処理のオブジェクトが期限切れになって 500 になることはない"""
    from sqlalchemy import text

    u = make_user()
    monkeypatch.setattr(user_activity, "_login_stmt", lambda uid, ip: text("UPDATE no_such_table SET x = 1"))
    r = client.post("/api/auth/token", data={"username": u["name"], "password": PW})
    assert r.status_code == 200, r.text
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/api/auth/me", headers=h).status_code == 200  # トークンが使える
    # 2 段階認証のコードまで通ったときも同じ
    s = client.post("/api/auth/mfa/setup", json={"password": PW}, headers=h).json()
    assert client.post("/api/auth/mfa/enable", json={"code": totp.code_at(s["secret"], totp.current_step())},
                       headers=h).status_code == 200
    r = client.post("/api/auth/token", data={"username": u["name"], "password": PW})
    assert r.status_code == 200 and r.json()["mfa_required"] is True
    r = client.post("/api/auth/mfa/verify", json={"mfa_token": r.json()["mfa_token"],
                                                   "code": totp.code_at(s["secret"], totp.current_step() + 1)})
    assert r.status_code == 200, r.text
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/api/auth/me", headers=h).status_code == 200
    assert row(client, admin, u["id"])["last_login_at"] is None  # 書けなかった
    monkeypatch.undo()
    login_after = client.post("/api/auth/token", data={"username": u["name"], "password": PW})
    assert login_after.status_code == 200  # 元に戻れば（2 段階認証の段階まで）また動く


def test_recovery_code_login_records(client, admin, make_user):
    u = make_user()
    h = login(client, u["name"])
    s = client.post("/api/auth/mfa/setup", json={"password": PW}, headers=h).json()
    r = client.post("/api/auth/mfa/enable", json={"code": totp.code_at(s["secret"], totp.current_step())}, headers=h)
    recovery = r.json()["recovery_codes"]
    set_user(u["id"], last_login_at=None, last_login_ip=None)
    mfa_token = client.post("/api/auth/token", data={"username": u["name"], "password": PW}).json()["mfa_token"]
    ok = client.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": recovery[0]})
    assert ok.status_code == 200, ok.text
    assert row(client, admin, u["id"])["last_login_at"] is not None


# ---------------------------------------------------------------- 未使用の判定（時刻は差し替えで進める）


def test_inactive_flag_boundaries(client, admin, make_user, monkeypatch):
    monkeypatch.setattr(settings, "USER_INACTIVE_DAYS", 90)
    now = utcnow()
    u = make_user()
    uid = u["id"]
    # 一度もログインしていない: 作成日時から数える
    set_user(uid, created_at=now - timedelta(days=89), last_login_at=None)
    assert row(client, admin, uid)["inactive"] is False
    set_user(uid, created_at=now - timedelta(days=91))
    assert row(client, admin, uid)["inactive"] is True
    # ログインがあれば、そちらから数える（作成日時が古くても、最近ログインしていれば対象外）
    set_user(uid, last_login_at=now - timedelta(days=10))
    assert row(client, admin, uid)["inactive"] is False
    set_user(uid, last_login_at=now - timedelta(days=95))
    assert row(client, admin, uid)["inactive"] is True
    # 無効なアカウントは対象外
    set_user(uid, is_active=False)
    assert row(client, admin, uid)["inactive"] is False
    set_user(uid, is_active=True)
    # 設定 0 は印を出さない
    monkeypatch.setattr(settings, "USER_INACTIVE_DAYS", 0)
    assert row(client, admin, uid)["inactive"] is False


def test_inactive_days_exact_day(monkeypatch):
    monkeypatch.setattr(settings, "USER_INACTIVE_DAYS", 90)
    now = utcnow()
    mk = lambda days, **kw: User(username="x", hashed_password="x", created_at=now - timedelta(days=days), **kw)  # noqa: E731
    assert user_activity.inactive_days(mk(90, is_active=True), now) is None  # ちょうど 90 日は対象外（過ぎたら対象）
    over = User(username="x", hashed_password="x", is_active=True, created_at=now - timedelta(days=90, seconds=1))
    assert user_activity.inactive_days(over, now) == 90
    assert user_activity.inactive_days(mk(89, is_active=True), now) is None
    assert user_activity.inactive_days(mk(200, is_active=False), now) is None


# ---------------------------------------------------------------- システム状態


def test_system_status_item(client, admin, make_user, monkeypatch):
    monkeypatch.setattr(settings, "USER_INACTIVE_DAYS", 90)
    u = make_user()
    set_user(u["id"], created_at=utcnow() - timedelta(days=200), last_login_at=None)

    def comp():
        r = client.get("/api/system/status", headers=admin)
        assert r.status_code == 200
        return {x["key"]: x for x in r.json()["components"]}["accounts"]

    c = comp()
    assert c["status"] == "warn" and "長く使われていないアカウントが" in c["summary"] and c["detail"]["count"] >= 1
    # 一覧の最後に足してある（既存の項目の並びは変えない）
    keys = [x["key"] for x in client.get("/api/system/status", headers=admin).json()["components"]]
    assert keys[-1] == "accounts"
    assert "accounts" not in system.ALERT_KEYS  # 画面に出すだけ（通知はしない）
    # 最近ログインすれば、その人は数えない（件数が 1 減る）
    n = c["detail"]["count"]
    set_user(u["id"], last_login_at=utcnow())
    assert comp()["detail"]["count"] == n - 1
    # 設定 0 は確認しない
    monkeypatch.setattr(settings, "USER_INACTIVE_DAYS", 0)
    c = comp()
    assert c["status"] == "unknown" and "USER_INACTIVE_DAYS=0" in c["summary"]


def test_count_inactive_counts_only_active_accounts(client, admin, make_user, monkeypatch):
    monkeypatch.setattr(settings, "USER_INACTIVE_DAYS", 90)
    u = make_user()
    set_user(u["id"], created_at=utcnow() - timedelta(days=200), last_login_at=None)

    def count() -> int:
        async def run():
            async with AsyncSessionLocal() as db:
                return await user_activity.count_inactive(db)
        return asyncio.run(run())

    n = count()
    assert n >= 1
    set_user(u["id"], is_active=False)  # 無効にすると数えない（件数が 1 減る）
    assert count() == n - 1
    set_user(u["id"], is_active=True)
    # ちょうど 90 日は数えず、過ぎたら数える（API の inactive・システム状態の件数・画面の日数と同じ境目）
    now = utcnow()
    set_user(u["id"], created_at=now - timedelta(days=90))
    async def at(t):
        async with AsyncSessionLocal() as db:
            return await user_activity.count_inactive(db, t)
    before = asyncio.run(at(now))
    after = asyncio.run(at(now + timedelta(seconds=1)))
    assert after == before + 1


def test_system_status_ok_when_none(monkeypatch):
    monkeypatch.setattr(settings, "USER_INACTIVE_DAYS", 90)

    async def run():
        async with AsyncSessionLocal() as db:
            return await system.check_accounts(db, utcnow() - timedelta(days=3650))  # 過去の時刻から見れば、誰も対象にならない

    c = asyncio.run(run())
    assert c.status == "ok" and c.detail["count"] == 0


# ---------------------------------------------------------------- 権限


def test_only_admin_sees_the_list(client, admin, make_user):
    op, viewer = make_user("operator"), make_user("viewer")
    assert client.get("/api/users/", headers=login(client, op["name"])).status_code == 403
    assert client.get("/api/users/", headers=login(client, viewer["name"])).status_code == 403
    assert client.get("/api/system/status", headers=login(client, op["name"])).status_code == 403
    assert client.get("/api/users/", headers=admin).status_code == 200
