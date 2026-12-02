"""Redis の認証（REDIS_PASSWORD。#39 の 10）と、システム状態の「通信の設定の注意」・証明書の項目（#39 の 6・7）

- REDIS_PASSWORD が空なら、今までどおり認証なし（REDIS_URL のまま）
- 設定すれば、アプリ（API・worker・beat・Celery の broker / backend）が使う URL に認証情報を入れる
- URL に使えない文字は起動時のエラー（値はエラーに出さない）
"""
import asyncio

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core import security
from app.core.config import Settings, redis_url_with_password, settings
from app.main import app
from app.services import system

SECRET = "RedisPw0123456789abcdefXYZ"


def test_url_unchanged_without_password():
    assert redis_url_with_password("redis://redis:6379/0", "") == "redis://redis:6379/0"


@pytest.mark.parametrize("url, expect", [
    ("redis://redis:6379/0", f"redis://:{SECRET}@redis:6379/0"),
    ("rediss://cache.example.test:6380/1", f"rediss://:{SECRET}@cache.example.test:6380/1"),
    # 既に URL に認証情報がある・redis でない URL はそのまま
    ("redis://:other@redis:6379/0", "redis://:other@redis:6379/0"),
    ("unix:///run/redis.sock", "unix:///run/redis.sock"),
])
def test_url_gets_password(url, expect):
    assert redis_url_with_password(url, SECRET) == expect


def _settings(**kw) -> Settings:
    base = {"SECRET_KEY": settings.SECRET_KEY, "DEVICE_ENCRYPTION_KEY": settings.DEVICE_ENCRYPTION_KEY,
            "REDIS_URL": "redis://redis:6379/0"}
    return Settings(**{**base, **kw})


def test_settings_build_url_and_reject_bad_chars():
    assert _settings().redis_url == "redis://redis:6379/0"
    assert _settings(REDIS_PASSWORD=SECRET).redis_url == f"redis://:{SECRET}@redis:6379/0"
    assert _settings(REDIS_PASSWORD="a-b.c_d~e").redis_url == "redis://:a-b.c_d~e@redis:6379/0"
    for bad in ("p@ss", "pa:ss", "pa/ss", "pa ss", "pa%ss", "pa#ss"):
        with pytest.raises(ValidationError) as e:
            _settings(REDIS_PASSWORD=bad)
        assert "REDIS_PASSWORD" in str(e.value) and bad not in str(e.value)


def test_celery_and_clients_use_redis_url(monkeypatch):
    """Celery の broker / backend・同期のクライアントが redis_url（認証つき）を使う"""
    from app import worker
    assert worker.celery_app.conf.broker_url == settings.redis_url
    # 表示用の URL（Celery の起動の表示・接続の失敗のログ）にはパスワードを出さない（Celery が伏せる）
    from kombu.utils.url import maybe_sanitize_url
    assert SECRET not in maybe_sanitize_url(f"redis://:{SECRET}@redis:6379/0")


def _status(c, admin) -> dict:
    return {x["key"]: x for x in c.get("/api/system/status", headers=admin).json()["components"]}


@pytest.fixture(scope="module")
def api():
    with TestClient(app) as c:
        r = c.post("/api/auth/token", data={"username": "admin", "password": "initial-pass-123"})
        yield c, {"Authorization": f"Bearer {r.json()['access_token']}"}


REAL_ADMIN_PASSWORD_STATE = system.admin_password_state
PW = "password-1234"
NEW_PW = "changed-pass-5678"


@pytest.fixture
def note_user(api, monkeypatch):
    """ADMIN_USERNAME・ADMIN_PASSWORD を、このテストだけの利用者に向ける（共有の admin のパスワードは変えない）"""
    import uuid
    c, admin = api
    name = f"pwnote-{uuid.uuid4().hex[:6]}"
    r = c.post("/api/users/", json={"username": name, "password": PW, "role": "viewer"}, headers=admin)
    assert r.status_code == 201, r.text
    monkeypatch.setattr(system, "admin_password_state", REAL_ADMIN_PASSWORD_STATE)  # conftest.py の差し替えを戻す
    monkeypatch.setattr(settings, "ADMIN_USERNAME", name)
    monkeypatch.setattr(settings, "ADMIN_PASSWORD", PW)
    system._admin_pw_cache.clear()
    calls = []
    real_verify = security.verify_password

    def counting(password, hashed):
        calls.append(1)
        return real_verify(password, hashed)
    monkeypatch.setattr(security, "verify_password", counting)
    yield name, r.json()["id"], calls
    system._admin_pw_cache.clear()
    c.delete(f"/api/users/{r.json()['id']}", headers=admin)


def test_admin_password_note_warns_only_while_unchanged(api, note_user, monkeypatch):
    c, admin = api
    name, _uid, calls = note_user
    monkeypatch.setattr(settings, "REDIS_PASSWORD", "")
    # まだ .env のパスワードのまま → 注意（warn）。値は応答に出さない
    body = c.get("/api/system/status", headers=admin)
    notes = {x["key"]: x for x in body.json()["components"]}["notes"]
    assert notes["status"] == "warn" and "まだ .env の ADMIN_PASSWORD のまま" in notes["summary"] and name in notes["summary"]
    assert PW not in body.text
    assert "Redis に認証を設定していません" in notes["summary"]  # Redis の認証なしは文だけ（ほかの注意と並ぶ）
    # 照合の結果は覚える（読み込みのたびに照合しない）
    c.get("/api/system/status", headers=admin)
    assert len(calls) == 1
    # 本人がパスワードを変える → 指紋が変わるので照合し直し、正常のまま文だけ
    h = {"Authorization": "Bearer " + c.post("/api/auth/token", data={"username": name, "password": PW}).json()["access_token"]}
    assert c.post("/api/auth/change-password", json={"current_password": PW, "new_password": NEW_PW}, headers=h).status_code == 200
    notes = {x["key"]: x for x in c.get("/api/system/status", headers=admin).json()["components"]}["notes"]
    assert notes["status"] == "ok" and "ADMIN_PASSWORD が残っています。使われていないので、消してかまいません" in notes["summary"]
    assert len(calls) == 2
    c.get("/api/system/status", headers=admin)
    assert len(calls) == 2
    # 覚える時間（10 分）を過ぎたら照合し直す
    system._admin_pw_cache["at"] -= system.ADMIN_PW_CACHE_SEC + 1
    c.get("/api/system/status", headers=admin)
    assert len(calls) == 3


def test_admin_password_note_without_that_user(api, note_user, monkeypatch):
    c, admin = api
    name, uid, calls = note_user
    # ADMIN_USERNAME の利用者がいない（ほかの利用者はいる）→ 正常のまま文だけ。照合しない
    monkeypatch.setattr(settings, "ADMIN_USERNAME", "no-such-admin")
    assert asyncio.run(_state()) == system.ADMIN_PW_LEFT and calls == []
    # 無効の利用者も同じ
    monkeypatch.setattr(settings, "ADMIN_USERNAME", name)
    assert c.patch(f"/api/users/{uid}", json={"is_active": False}, headers=admin).status_code == 200
    assert asyncio.run(_state()) == system.ADMIN_PW_LEFT and calls == []
    # ADMIN_PASSWORD が空なら何も出さない
    monkeypatch.setattr(settings, "ADMIN_PASSWORD", None)
    assert asyncio.run(_state()) is None


async def _state():
    from app.core.database import AsyncSessionLocal
    async with AsyncSessionLocal() as db:
        return await system.admin_password_state(db)


def test_redis_note_disappears_with_password(api, monkeypatch):
    c, admin = api
    monkeypatch.setattr(settings, "REDIS_PASSWORD", SECRET)
    body = c.get("/api/system/status", headers=admin).text
    assert "Redis に認証" not in body and SECRET not in body


def test_cert_warns_when_public_url_is_https_but_no_tls(monkeypatch):
    def unreachable(host, port):
        raise OSError("connection refused")
    monkeypatch.setattr(system, "fetch_cert_expiry", unreachable)
    monkeypatch.setattr(settings, "SYSTEM_CERT_ENDPOINT", "frontend:443")
    now = system.utcnow()
    monkeypatch.setattr(settings, "PUBLIC_URL", "")
    assert asyncio.run(system.check_cert(now)).status == "unknown"  # HTTPS を使っていない環境（今までどおり）
    monkeypatch.setattr(settings, "PUBLIC_URL", "http://192.0.2.10")
    assert asyncio.run(system.check_cert(now)).status == "unknown"
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://netconfig.example.test")
    c = asyncio.run(system.check_cert(now))
    assert c.status == "warn" and "HTTP だけで" in c.summary and c.items == ["https_down"]
