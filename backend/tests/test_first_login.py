"""最初のログインでのパスワードの変更の強制（users.must_change_password。#39 の 7）

- 起動時に作る初期管理者だけ true（ensure_initial_admin）。既存の利用者・管理者が作る利用者は false
- true の間は、パスワード変更・ログアウト・/api/auth/me・/api/auth/activity だけが使える（ほかは 403 と決まった理由）
- API トークンは、その利用者が変更を終えるまで発行も利用もできない。WebSocket（ターミナル・Ping 監視）も使えない
- 変更が済んだら false に戻り、すべての API が使える

共有の初期管理者（admin）は conftest.py で ADMIN_MUST_CHANGE_PASSWORD=false にしてあるので、ここでは専用の利用者の印を
DB で立てて確かめる（ほかのテストの利用者には触れない）
"""
import asyncio
import json
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.api import auth as auth_api
from app.api.deps import PASSWORD_CHANGE_ALLOWED
from app.core import totp
from app.core.config import Settings, settings
from app.core.database import AsyncSessionLocal
from app.main import app
from app.models.base import Base
from app.models.user import User
from app.services import idle

ADMIN_PW = "initial-pass-123"
PW = "password-1234"
NEW_PW = "changed-pass-5678"
HEADER = "x-password-change"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(c, username, password=PW) -> dict:
    r = c.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def set_flag(username: str, value: bool) -> None:
    async def run():
        async with AsyncSessionLocal() as db:
            await db.execute(update(User).where(User.username == username).values(must_change_password=value))
            await db.commit()
    asyncio.run(run())


def get_flag(username: str) -> bool:
    async def run():
        async with AsyncSessionLocal() as db:
            return (await db.execute(select(User.must_change_password).where(User.username == username))).scalar_one()
    return asyncio.run(run())


@pytest.fixture
def first_user(client):
    """変更を求められている利用者（管理者が作り、DB で印を立てる）。テストの終わりに消す"""
    admin = login(client, "admin", ADMIN_PW)
    name = f"first-{uuid.uuid4().hex[:6]}"
    r = client.post("/api/users/", json={"username": name, "password": PW, "role": "admin",
                                              "confirm_password": ADMIN_PW}, headers=admin)
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    assert get_flag(name) is False  # 管理者が作る利用者は求めない
    set_flag(name, True)
    yield name
    client.delete(f"/api/users/{uid}", headers=admin)


def is_required(r) -> bool:
    return r.status_code == 403 and r.headers.get(HEADER) == "required" and "パスワードを変更" in r.json()["detail"]


def test_only_minimal_api_until_changed(client, first_user):
    h = login(client, first_user)
    me = client.get("/api/auth/me", headers=h)
    assert me.status_code == 200 and me.json()["must_change_password"] is True
    # ほかの API は 403 と決まった理由（画面はヘッダーを見て変更の画面を出す）。管理者の権限があっても同じ
    for method, path in [("GET", "/api/devices/"), ("GET", "/api/users/"), ("GET", "/api/system/status"),
                         ("GET", "/api/auth/tokens"), ("POST", "/api/auth/mfa/setup"), ("GET", "/api/dashboard")]:
        r = client.request(method, path, headers=h, json={"password": PW} if method == "POST" else None)
        assert is_required(r), (method, path, r.status_code)
    # 無操作の数え直しは使える（変更の画面を開いたまま切れないように）
    assert client.post("/api/auth/activity", headers=h).status_code == 200
    # 同じパスワードのままでは済ませられない
    r = client.post("/api/auth/change-password", json={"current_password": PW, "new_password": PW}, headers=h)
    assert r.status_code == 400 and get_flag(first_user) is True
    # 現在のパスワードの誤り
    r = client.post("/api/auth/change-password", json={"current_password": "wrong-pass-00", "new_password": NEW_PW},
                    headers=h)
    assert r.status_code == 400 and get_flag(first_user) is True
    # 変更すると印が消え、新しいトークンですべて使える
    r = client.post("/api/auth/change-password", json={"current_password": PW, "new_password": NEW_PW}, headers=h)
    assert r.status_code == 200, r.text
    h2 = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert get_flag(first_user) is False
    assert client.get("/api/auth/me", headers=h2).json()["must_change_password"] is False
    assert client.get("/api/devices/", headers=h2).status_code == 200
    assert client.get("/api/users/", headers=h2).status_code == 200
    # 変更前のトークンは使えない（今までどおり）
    assert client.get("/api/auth/me", headers=h).status_code == 401
    # 監査ログに「最初の変更」として残る
    admin = login(client, "admin", ADMIN_PW)
    logs = client.get("/api/audit/logs", params={"action": "auth.password_change"}, headers=admin).json()
    assert any(i["username"] == first_user and json.loads(i["detail"] or "{}").get("required_change") for i in logs["items"])


def test_logout_is_allowed(client, first_user):
    h = login(client, first_user)
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/auth/me", headers=h).status_code == 401
    h = login(client, first_user)
    assert client.post("/api/auth/logout-all", json={}, headers=h).status_code == 200


def test_allowed_list_is_minimal():
    """許す API を増やすときは、ここも見直す（変更の前にできることを広げない）"""
    assert {
        ("GET", "/api/auth/me"), ("POST", "/api/auth/change-password"), ("POST", "/api/auth/logout"),
        ("POST", "/api/auth/logout-all"), ("POST", "/api/auth/activity"),
    } == PASSWORD_CHANGE_ALLOWED


def test_api_token_cannot_be_issued_or_used(client, first_user):
    # 変更の前に発行されたトークン（印を後から立てた場合）も使えない
    set_flag(first_user, False)
    h = login(client, first_user)
    r = client.post("/api/auth/tokens", json={"name": "t", "scope": "read", "days": 7, "password": PW}, headers=h)
    assert r.status_code == 201, r.text
    tok = {"Authorization": f"Bearer {r.json()['token']}"}
    assert client.get("/api/auth/me", headers=tok).status_code == 200
    set_flag(first_user, True)
    h = login(client, first_user)
    for path in ("/api/auth/me", "/api/devices/"):
        r = client.get(path, headers=tok)
        assert r.status_code == 403 and r.headers.get(HEADER) == "required" and "API トークン" in r.json()["detail"]
    # 発行もできない
    r = client.post("/api/auth/tokens", json={"name": "t2", "scope": "read", "days": 7, "password": PW}, headers=h)
    assert is_required(r)
    # 変更すれば、発行済みのトークンはまた使える（失効させるかは本人が選ぶ）
    r = client.post("/api/auth/change-password", json={"current_password": PW, "new_password": NEW_PW}, headers=h)
    assert r.status_code == 200
    assert client.get("/api/devices/", headers=tok).status_code == 200


def test_mfa_user_must_change_after_code(client, first_user):
    """2 段階認証を設定している人も、コードまで通ったあとに変更を求められる"""
    set_flag(first_user, False)
    h = login(client, first_user)
    s = client.post("/api/auth/mfa/setup", json={"password": PW}, headers=h).json()
    r = client.post("/api/auth/mfa/enable", json={"code": totp.code_at(s["secret"], totp.current_step())}, headers=h)
    assert r.status_code == 200
    set_flag(first_user, True)
    r = client.post("/api/auth/token", data={"username": first_user, "password": PW})
    assert r.json()["mfa_required"] is True and r.json()["access_token"] is None
    r = client.post("/api/auth/mfa/verify",
                    json={"mfa_token": r.json()["mfa_token"], "code": totp.code_at(s["secret"], totp.current_step() + 1)})
    assert r.status_code == 200, r.text
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/api/auth/me", headers=h).json()["must_change_password"] is True
    assert is_required(client.get("/api/devices/", headers=h))
    r = client.post("/api/auth/change-password", json={"current_password": PW, "new_password": NEW_PW}, headers=h)
    assert r.status_code == 200
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/api/devices/", headers=h).status_code == 200


def test_websocket_is_refused(client, first_user):
    from starlette.websockets import WebSocketDisconnect

    h = login(client, first_user)
    token = h["Authorization"].split()[1]
    with client.websocket_connect("/api/ping/ws") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token}))
        with pytest.raises(WebSocketDisconnect) as e:
            ws.receive_text()
    assert e.value.code == 4401 and e.value.reason == "password_change_required"


def test_idle_timeout_still_applies(client, first_user, monkeypatch):
    """無操作のタイムアウトは、変更の画面でも今までどおり効く"""
    now = [time.time()]
    monkeypatch.setattr(idle, "_now", lambda: now[0])
    monkeypatch.setattr(settings, "IDLE_TIMEOUT_MIN", 30)
    h = login(client, first_user)
    assert client.post("/api/auth/activity", headers=h).status_code == 200
    now[0] += 31 * 60
    r = client.get("/api/auth/me", headers=h)
    assert r.status_code == 401 and r.headers.get("x-logout-reason") == idle.REASON_CODE


def test_existing_users_are_not_affected(client):
    """共有の初期管理者（既存の利用者の代わり）は求められない"""
    admin = login(client, "admin", ADMIN_PW)
    assert client.get("/api/auth/me", headers=admin).json()["must_change_password"] is False
    assert client.get("/api/devices/", headers=admin).status_code == 200


@pytest.mark.parametrize("flag", [True, False])
def test_initial_admin_gets_the_flag(tmp_path, monkeypatch, flag):
    """起動時に作る初期管理者だけ true（ADMIN_MUST_CHANGE_PASSWORD は本番の compose では渡さないので、既定の true）"""
    monkeypatch.setattr(settings, "ADMIN_MUST_CHANGE_PASSWORD", flag)
    monkeypatch.setattr(settings, "ADMIN_USERNAME", "admin")
    monkeypatch.setattr(settings, "ADMIN_PASSWORD", "initial-pass-999")

    async def run():
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/first.db", poolclass=NullPool)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, expire_on_commit=False)
        async with maker() as db:
            await auth_api.ensure_initial_admin(db)
            await auth_api.ensure_initial_admin(db)  # 2 回目は何もしない（利用者がいる）
            rows = (await db.execute(select(User.username, User.must_change_password))).all()
        await engine.dispose()
        return rows

    assert asyncio.run(run()) == [("admin", flag)]
    assert Settings.model_fields["ADMIN_MUST_CHANGE_PASSWORD"].default is True


# ------------------------------------------------------------------ 管理者のリセットのあと（利用者の方針で追加）
def reset(client, admin, uid, password="reset-pass-0000"):
    r = client.patch(f"/api/users/{uid}", json={"password": password, "confirm_password": ADMIN_PW}, headers=admin)
    assert r.status_code == 200, r.text
    return r.json()


def finish_required_change(client, username, password, new=NEW_PW) -> dict:
    """求められたパスワードの変更を済ませて、新しいトークンのヘッダーを返す（リセットされた利用者で操作するテストの補助）"""
    h = login(client, username, password)
    r = client.post("/api/auth/change-password", json={"current_password": password, "new_password": new}, headers=h)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def plain_user(client):
    admin = login(client, "admin", ADMIN_PW)
    name = f"reset-{uuid.uuid4().hex[:6]}"
    r = client.post("/api/users/", json={"username": name, "password": PW, "role": "operator"}, headers=admin)
    assert r.status_code == 201
    yield name, r.json()["id"], admin
    client.delete(f"/api/users/{r.json()['id']}", headers=admin)


def test_admin_reset_requires_change_at_next_login(client, plain_user):
    name, uid, admin = plain_user
    # 作成では立てない。一覧の応答に印がある（管理者だけが見る API）
    row = next(u for u in client.get("/api/users/", headers=admin).json() if u["id"] == uid)
    assert row["must_change_password"] is False and get_flag(name) is False
    body = reset(client, admin, uid)
    assert body["must_change_password"] is True and get_flag(name) is True
    row = next(u for u in client.get("/api/users/", headers=admin).json() if u["id"] == uid)
    assert row["must_change_password"] is True
    # 監査: リセットの記録に、変更を求めたことが残る（パスワードの値は残さない）
    logs = client.get("/api/audit/logs", params={"action": "user.update"}, headers=admin).json()["items"]
    rec = next(i for i in logs if i["target_id"] == uid)
    assert json.loads(rec["detail"])["must_change_password"] is True and "reset-pass-0000" not in rec["detail"]
    # 次のログイン: 変更の画面だけ
    h = login(client, name, "reset-pass-0000")
    assert client.get("/api/auth/me", headers=h).json()["must_change_password"] is True
    assert is_required(client.get("/api/devices/", headers=h))
    h2 = finish_required_change(client, name, "reset-pass-0000")
    assert get_flag(name) is False and client.get("/api/devices/", headers=h2).status_code == 200
    logs = client.get("/api/audit/logs", params={"action": "auth.password_change"}, headers=admin).json()["items"]
    assert any(i["username"] == name and json.loads(i["detail"] or "{}").get("required_change") for i in logs)
    # 本人のふつうの変更では立てない
    r = client.post("/api/auth/change-password", json={"current_password": NEW_PW, "new_password": "third-pass-0000"},
                    headers=h2)
    assert r.status_code == 200 and get_flag(name) is False
    # 管理者は自分自身をユーザー管理からリセットできない（今までどおり。印も立たない）
    me = client.get("/api/auth/me", headers=admin).json()
    r = client.patch(f"/api/users/{me['id']}", json={"password": "reset-pass-0000", "confirm_password": ADMIN_PW},
                     headers=admin)
    assert r.status_code == 400 and get_flag("admin") is False
    # リセット以外の更新（ロールなど）では立てない
    client.patch(f"/api/users/{uid}", json={"role": "viewer"}, headers=admin)
    assert get_flag(name) is False


def test_admin_reset_with_mfa_user(client, plain_user):
    """2 段階認証を持つ人も、コードのあとに変更を求める（締め出さない）"""
    name, uid, admin = plain_user
    h = login(client, name)
    s = client.post("/api/auth/mfa/setup", json={"password": PW}, headers=h).json()
    assert client.post("/api/auth/mfa/enable", json={"code": totp.code_at(s["secret"], totp.current_step())},
                       headers=h).status_code == 200
    reset(client, admin, uid)
    r = client.post("/api/auth/token", data={"username": name, "password": "reset-pass-0000"})
    assert r.json()["mfa_required"] is True
    r = client.post("/api/auth/mfa/verify",
                    json={"mfa_token": r.json()["mfa_token"], "code": totp.code_at(s["secret"], totp.current_step() + 1)})
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/api/auth/me", headers=h).json()["must_change_password"] is True
    r = client.post("/api/auth/change-password", json={"current_password": "reset-pass-0000", "new_password": NEW_PW},
                    headers=h)
    assert r.status_code == 200
    assert client.get("/api/devices/", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).status_code == 200
