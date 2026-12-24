"""PostgreSQL で DB のエラー（500）になる入力を、入口で断ること

SQLite は列の長さも NUL も気にしないので、ここでは入口の検証だけを確かめる
- NUL を含むユーザー名・検索語
- どの API でも、URL のパス・クエリ・本文の NUL（api/deps.py の reject_nul）
- 暗号化後に列へ収まらない長さのパスワード類（文字数ではなく UTF-8 のバイト数）
- 時差を引くと表せる範囲の外になる日時
"""
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.api.credential_profiles import max_encrypted_bytes
from app.core.crypto import encrypt
from app.main import app
from app.models.device import CredentialProfile, Device, JumpHost
from app.models.mail import MailServer
from app.models.monitoring import SnmpSetting
from app.models.notification import NotificationSetting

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
    SnmpSetting.__table__.c.community, SnmpSetting.__table__.c.v3_auth_key, SnmpSetting.__table__.c.v3_priv_key,
    NotificationSetting.__table__.c.discord_webhook, NotificationSetting.__table__.c.slack_webhook,
    NotificationSetting.__table__.c.teams_webhook,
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


NUL_DETAIL = "使えない文字（NUL）が含まれています"


@pytest.mark.parametrize("path", ["/api/audit/logs/a%00b", "/api/devices/a%00b", "/api/devices/?group_id=a%00b",
                                  "/api/activity/logs?a%00b=1", "/api/health?x=%00"])
def test_URL_の_NUL_は_422(ctx, path):
    c, h = ctx
    r = c.get(path, headers=h)
    assert (r.status_code, r.json()["detail"]) == (422, NUL_DETAIL)


def test_URL_の_NUL_の_WebSocket_は_つながずに断る(ctx):
    c, _ = ctx
    with pytest.raises(WebSocketDisconnect) as e, c.websocket_connect("/api/terminal/ws/a%00b"):
        pass
    assert e.value.code == 1008


def test_本文の_NUL_は_どの欄でも_422(ctx):
    c, h = ctx
    base = {"name": f"nul-{uuid.uuid4().hex[:6]}", "hostname": "192.0.2.1", "platform": "cisco_ios", "username": "u",
            "password": "pw"}
    for extra in ({"name": "a\x00b"}, {"description": "\x00"}, {"tags": ["a\x00"]}, {"password": "p\\\x00w"}, {"知らない欄\x00": 1}):
        r = c.post("/api/devices/", json={**base, **extra}, headers=h)
        assert (r.status_code, r.json()["detail"]) == (422, NUL_DETAIL), extra
    # UTF-16 の JSON（印の文字が 1 バイトおきに並び、\\u0000 の並びでは見つからない）
    raw = json.dumps({**base, "name": "a\x00b"}).encode("utf-16")
    r = c.post("/api/devices/", content=raw, headers={**h, "Content-Type": "application/json"})
    assert r.status_code == 422
    # 「\\u0000」という 6 文字は NUL ではない（正規表現の説明など）
    r = c.post("/api/devices/", json={**base, "description": r"\u0000 と \\u0000"}, headers=h)
    assert r.status_code == 201, r.text
    assert c.get(f"/api/devices/{r.json()['id']}", headers=h).json()["description"] == r"\u0000 と \\u0000"


def test_フォームの_NUL_は_422_で_ファイルの中身は取り込みの検査にまかせる(ctx):
    c, h = ctx
    ok = {"file": ("devices.csv", b"name\n", "text/csv")}
    r = c.post("/api/devices/import", files=ok, data={"expected_plan": "a\x00"}, headers=h)
    assert (r.status_code, r.json()["detail"]) == (422, NUL_DETAIL)
    r = c.post("/api/devices/import", files={"file": ("devices.csv", "name".encode("utf-16"), "text/csv")}, headers=h)
    assert r.status_code == 422 and "文字コードを判別できません" in r.json()["detail"]


@pytest.mark.parametrize("path", ["/api/audit/logs", "/api/audit/logs/export", "/api/audit/terminal-sessions",
                                  "/api/audit/terminal-sessions/export", "/api/activity/logs", "/api/activity/logs/export"])
def test_時差を引くと範囲の外になる日時は_422(ctx, path):
    c, h = ctx
    for params in ({"since": "0001-01-01T00:00:00+09:00"}, {"until": "9999-12-31T23:59:59-09:00"}):
        r = c.get(path, params=params, headers=h)
        assert (r.status_code, r.json()["detail"]) == (422, "日時が扱える範囲の外です"), params
    assert c.get(path, params={"since": "0001-01-01T00:00:00", "until": "9999-12-31T23:59:59"}, headers=h).status_code == 200


def test_SNMP_の秘密の値は_バイト数で断る(ctx, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "MONITORING_ENABLED", True)
    c, h = ctx
    dev_id = _post(ctx, '/api/devices/', {'hostname': '192.0.2.1', 'platform': 'cisco_ios', 'password': 'p'}).json()['id']
    url = f"/api/monitoring/snmp/{dev_id}"
    v3 = {"version": "3", "v3_user": "u", "v3_auth_proto": "SHA", "v3_auth_key": "x" * 8, "v3_priv_proto": "AES", "v3_priv_key": "x" * 8}
    for base, f in (({}, "community"), (v3, "v3_auth_key"), (v3, "v3_priv_key")):
        assert c.put(url, json={**base, f: "あ" * 107}, headers=h).status_code == 422, f  # 321 バイト
        for v in ("あ" * 106, "x" * 256):  # 318 バイト・今までの上限（256 文字）
            assert c.put(url, json={**base, f: v}, headers=h).status_code == 200, f
    # 後片付け: SNMP の設定を持つ機器を残すと、ほかのテスト（定期取得の台数を数えるもの）に影響する
    assert c.delete(f"/api/devices/{dev_id}", headers=h).status_code in (200, 204)


def test_Webhook_の_URL_は_バイト数で断る(ctx):
    """数字の部分は全角の数字も通る（1 文字 3 バイト）ので、文字数の上限の中でも列に収まらないことがある"""
    c, h = ctx
    head, tail = "https://discord.com/api/webhooks/", "/tok"
    slack = "https://hooks.slack.com/services/"
    for f, url in (("discord_webhook", head + "１" * 300 + tail), ("discord_webhook", head + "1" * 600 + tail),
                   ("slack_webhook", slack + "s" * 600)):
        r = c.put("/api/notifications/me", json={"mode": "custom", f: url}, headers=h)
        # 応答は固定の文だけ（入力した URL は秘密の値なので含めない）
        kind = "Discord" if f == "discord_webhook" else "Slack"
        assert (r.status_code, r.json()) == (422, {"detail": f"{kind} の Webhook URL が長すぎます（600 文字まで）"})
    full = head + "1" * (600 - len(head + tail)) + tail  # 今までの上限（600 文字）は変わらない
    assert c.put("/api/notifications/me", json={"mode": "custom", "discord_webhook": full}, headers=h).status_code == 200
    assert c.put("/api/notifications/me", json={"mode": "inherit", "discord_webhook": ""}, headers=h).status_code == 200
