"""PostgreSQL で DB のエラー（500）になる入力を、入口で断ること

SQLite は列の長さも NUL も気にしないので、ここでは入口の検証だけを確かめる
- NUL を含むユーザー名・検索語
- 暗号化後に列へ収まらない長さのパスワード類（文字数ではなく UTF-8 のバイト数）
"""
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from app.api.credential_profiles import max_encrypted_bytes
from app.core.crypto import encrypt
from app.main import app
from app.models.device import CredentialProfile, Device, JumpHost
from app.models.mail import MailServer

J42, J43 = "あ" * 42, "あ" * 43  # 126 バイト（収まる）/ 129 バイト（VARCHAR(256) に収まらない）


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        r = c.post("/api/auth/token", data={"username": "admin", "password": "initial-pass-123"})
        yield c, {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.mark.parametrize("column", [
    CredentialProfile.__table__.c.password, CredentialProfile.__table__.c.key_passphrase,
    CredentialProfile.__table__.c.enable_secret, JumpHost.__table__.c.password, JumpHost.__table__.c.key_passphrase,
    Device.__table__.c.password, Device.__table__.c.key_passphrase, Device.__table__.c.enable_secret,
    MailServer.__table__.c.password, MailServer.__table__.c.ms_client_secret, MailServer.__table__.c.google_client_secret,
], ids=str)
def test_上限は_暗号化後に列へちょうど収まる長さ(column):
    """上限までは必ず収まり、1 バイトでも超えると収まらない（＝保存できていた値を断ることが無い）"""
    n, size = max_encrypted_bytes(column), column.type.impl.length
    assert len(encrypt("x" * n)) <= size < len(encrypt("x" * (n + 1)))


def _post(ctx, path, body):
    c, h = ctx
    return c.post(path, json={"name": f"lim-{uuid.uuid4().hex[:6]}", "username": "u", **body}, headers=h)


@pytest.mark.parametrize(("path", "base", "fields"), [
    ("/api/credential-profiles/", {}, ("password", "key_passphrase", "enable_secret")),
    ("/api/jump-hosts/", {"hostname": "192.0.2.1"}, ("password", "key_passphrase")),
    ("/api/devices/", {"hostname": "192.0.2.1", "platform": "cisco_ios"}, ("password", "key_passphrase", "enable_secret")),
])
def test_機器などのパスワードは_バイト数で断る(ctx, path, base, fields):
    c, h = ctx
    for f in fields:
        assert _post(ctx, path, {"password": "pw", **base, f: J43}).status_code == 422, f
        r = _post(ctx, path, {"password": "pw", **base, f: J42})
        assert r.status_code == 201, (f, r.text)
        url = f"{path}{r.json()['id']}"
        assert c.put(url, json={f: J43}, headers=h).status_code == 422  # 更新でも同じ
        assert c.put(url, json={f: "x" * 100}, headers=h).status_code == 200  # 今までの上限（100 文字）は変わらない


def test_メールの秘密の値は_バイト数で断る(ctx):
    c, h = ctx
    for f in ("password", "ms_client_secret", "google_client_secret"):
        assert c.put("/api/mail/server", json={f: "x" * 704}, headers=h).status_code == 422, f
        assert c.put("/api/mail/server", json={f: "x" * 703}, headers=h).status_code == 200, f
        assert c.put("/api/mail/server", json={f: ""}, headers=h).status_code == 200


@pytest.mark.parametrize(("path", "keys"), [
    ("/api/audit/logs", ("username", "action", "q")),
    ("/api/audit/logs/export", ("username", "action", "q")),
    ("/api/audit/terminal-sessions", ("username", "device")),
    ("/api/audit/terminal-sessions/export", ("username", "device")),
])
def test_監査ログの検索語の_NUL_は_422(ctx, path, keys):
    c, h = ctx
    for k in keys:
        assert c.get(path, params={k: "a\x00b"}, headers=h).status_code == 422, k
        assert c.get(path, params={k: "ab"}, headers=h).status_code == 200


def test_ログインのユーザー名の_NUL_は_資格情報の誤りと同じ扱い(ctx):
    c, h = ctx
    name = f"nul-{uuid.uuid4().hex[:6]}"
    rs = [c.post("/api/auth/token", data={"username": f"{name}\x00x", "password": "wrong-pass-0"}) for _ in range(6)]
    # 失敗の回数も今までどおり数える（既定では 5 回で一時停止）
    assert [r.status_code for r in rs] == [401] * 5 + [429]
    assert rs[0].json() == c.post("/api/auth/token", data={"username": f"{name}-y", "password": "wrong-pass-0"}).json()
    items = c.get("/api/audit/logs", params={"username": f"{name}\ufffdx"}, headers=h).json()["items"]
    assert sorted(x["action"] for x in items) == ["auth.login_failed"] * 5 + ["auth.login_locked"]
    assert json.loads(next(x for x in items if x["action"] == "auth.login_failed")["detail"])["reason"] == "ユーザーが存在しない"
