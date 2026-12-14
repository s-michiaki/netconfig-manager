"""通知のメールの宛先の確認（#30。services/mail_verify.py）

- 閲覧者・オペレーターが登録したアドレスは確認待ち。確認のメール以外（通知・テスト送信・定期レポート・いま送る）は送らない
- 確認のメールは 1 通。本文にコード（トークン）があり、DB にはハッシュだけ
- 正しいコードで確認済みになり、以後は送られる。別の利用者のコード・期限切れ・使用済み・誤りの回数
- 確認のメールの回数・間隔の制限。管理者が登録したものは確認済み。アドレスを変えると確認待ちに戻る
- MAIL_VERIFY_RECIPIENTS=false で以前どおり。利用者名に改行・URL があっても本文・ヘッダーが壊れない
- メールの送信に失敗しても、通知先の登録は成功する
外へは実際に通信しない（SMTP は差し替える）。メールサーバーの設定はテストの終わりに無効へ戻す
"""
import asyncio
import hashlib
import json
import re
import sqlite3
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest
from conftest import TMP, confirm_mail
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_mail import FakeSMTP, FakeSMTPSSL

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.main import app
from app.models.mail import MailAddressVerification
from app.services import mail, mail_verify, notify, report

ADMIN_PW = "initial-pass-123"
PW = "password-1234"
SERVER = {"enabled": True, "auth": "password", "host": "smtp.example.test", "port": 587, "security": "starttls",
          "username": "notify@example.test", "password": "smtp-secret-pw", "from_address": "notify@example.test",
          "from_name": "NetConfig", "subject_prefix": "[NCM]", "allowed_domains": "example.test"}


def login(c, u, p=PW):
    return {"Authorization": f"Bearer {c.post('/api/auth/token', data={'username': u, 'password': p}).json()['access_token']}"}


@pytest.fixture
def smtp(monkeypatch):
    import smtplib
    FakeSMTP.log, FakeSMTP.sent, FakeSMTP.auth_fail = [], [], None
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTPSSL)
    mail.clear_token_cache()
    yield FakeSMTP
    mail.clear_token_cache()


@pytest.fixture(scope="module")
def api():
    with TestClient(app) as c:
        admin = login(c, "admin", ADMIN_PW)
        users = {}
        for role in ("viewer", "operator", "viewer2"):
            name = f"mv-{role}-{uuid.uuid4().hex[:6]}"
            uid = c.post("/api/users/", json={"username": name, "password": PW, "role": role.rstrip("2")},
                         headers=admin).json()["id"]
            users[role] = {"id": uid, "name": name, "h": login(c, name)}
        assert c.put("/api/mail/server", json=SERVER, headers=admin).status_code == 200
        yield {"c": c, "admin": admin, **users}
        for u in users.values():
            c.put("/api/notifications/me", json={"mode": "inherit", "email_to": ""}, headers=u["h"])
            c.delete(f"/api/users/{u['id']}", headers=admin)
        c.put("/api/notifications/me", json={"mode": "inherit", "email_to": ""}, headers=admin)
        c.put("/api/mail/server", json={**SERVER, "enabled": False}, headers=admin)


def _put(c, h, emails, **kw):
    return c.put("/api/notifications/me", json={"mode": "custom", "email_to": emails, "on_system": True, **kw}, headers=h)


def _verify_mails(smtp, addr):
    return [m for _, m in smtp.sent if m["To"].lower() == addr and "メールアドレスの確認" in m["Subject"]]


def _code(msg):
    return re.search(r"確認コード: ([A-Z2-7-]+)", msg.get_body(("plain",)).get_content()).group(1)


def _rows(user_id):
    async def run():
        async with AsyncSessionLocal() as db:
            return {r.address: r for r in (await db.execute(select(MailAddressVerification).where(
                MailAddressVerification.user_id == user_id))).scalars()}
    return asyncio.run(run())


def _system():
    async def run():
        async with AsyncSessionLocal() as db:
            return await notify.notify_system(db, "テストの異常", "本文")
    return asyncio.run(run())


def _clear_sends():
    con = sqlite3.connect(f"{TMP}/t.db")
    con.execute("DELETE FROM mail_verify_sends")
    con.commit()
    con.close()


# ---------------------------------------------------------------- 確認待ちには送らない・確認すると送る


def test_pending_address_gets_only_the_verification_mail(api, smtp, monkeypatch):
    c, v = api["c"], api["viewer"]
    addr = f"pend-{uuid.uuid4().hex[:6]}@example.test"
    r = _put(c, v["h"], addr, report="weekly")
    assert r.status_code == 200, r.text
    body = r.json()
    # 確認のメールは応答のあとに送る（応答の時点では「送ります」。結果は読み直すと分かる）
    assert body["verify_mail"] == {addr: "sending"}
    assert body["email_verify"] == [{"address": addr, "verified": False, "last_sent_at": None, "expires_at": None,
                                     "last_error": None}]
    st = c.get("/api/notifications/me", headers=v["h"]).json()["email_verify"][0]
    assert st["last_sent_at"] and st["expires_at"] and st["last_error"] is None
    mails = _verify_mails(smtp, addr)
    assert len(mails) == 1 and len(smtp.sent) == 1  # 確認のメールだけ
    code = _code(mails[0])
    token = code.replace("-", "")
    assert len(token) == 32
    # DB にはハッシュだけ（生の値は残さない）
    row = _rows(v["id"])[addr]
    assert row.status == "pending" and row.token_hash == hashlib.sha256(token.encode()).hexdigest()
    con = sqlite3.connect(f"{TMP}/t.db")
    dump = "\n".join(con.iterdump())
    con.close()
    assert token not in dump and code not in dump

    smtp.sent.clear()
    # システムの通知・テスト送信・いま送る・定期レポートの対象・所有者への連絡: どれも送らない
    _system()
    assert smtp.sent == []
    r = c.post("/api/notifications/me/test", headers=v["h"])
    assert r.status_code == 200 and r.json()["results"] == {f"email:{addr}": mail_verify.BLOCKED_MESSAGE}
    r = c.post("/api/notifications/me/report", headers=v["h"])
    assert r.status_code == 200 and r.json()["results"] == {f"email:{addr}": mail_verify.BLOCKED_MESSAGE}
    assert smtp.sent == []

    async def eligible_and_owner():
        async with AsyncSessionLocal() as db:
            els = await report.eligible_settings(db)
            owner = await notify.resolve_user_destinations(db, v["id"])
            dests = await notify.resolve_destinations(db, None, "system", any_group=True)
            return [e.setting.owner_id for e in els], owner, [d.url for d in dests]
    els, owner, dests = asyncio.run(eligible_and_owner())
    assert v["id"] not in els and owner == [] and addr not in dests

    # 正しいコードで確認すると、以後は送られる（テスト送信は間隔の枠を使っていないので、すぐ送れる）
    r = c.post("/api/notifications/verify-mail", json={"token": code.lower()}, headers=v["h"])
    assert r.status_code == 200 and r.json() == {"ok": True, "address": addr}
    row = _rows(v["id"])[addr]
    assert row.status == "verified" and row.verified_via == "mail" and row.token_hash is None
    assert c.get("/api/notifications/me", headers=v["h"]).json()["email_verify"][0]["verified"] is True
    assert c.post("/api/notifications/me/test", headers=v["h"]).json()["results"] == {f"email:{addr}": "ok"}
    _system()
    assert addr in [m["To"] for _, m in smtp.sent]
    els, owner, _ = asyncio.run(eligible_and_owner())
    assert v["id"] in els and [d.url for d in owner] == [addr]
    # 使用済みのコードはもう使えない
    r = c.post("/api/notifications/verify-mail", json={"token": code}, headers=v["h"])
    assert r.status_code == 400
    # 監査ログ: 宛先そのものは残さない
    logs = c.get("/api/audit/logs", params={"action": "notify.verify"}, headers=api["admin"]).json()["items"]
    assert any(x["target_id"] == v["id"] and x["success"] for x in logs) and addr not in str(logs)
    _put(c, v["h"], "", mode="inherit")


def test_other_users_token_cannot_verify(api, smtp):
    c, v, v2 = api["c"], api["viewer"], api["viewer2"]
    addr = f"other-{uuid.uuid4().hex[:6]}@example.test"
    assert _put(c, v["h"], addr).status_code == 200
    code = _code(_verify_mails(smtp, addr)[0])
    # 別の利用者が同じアドレスを登録していても、v のコードでは v2 の宛先は確認できない
    _clear_sends()
    assert _put(c, v2["h"], addr).status_code == 200
    r = c.post("/api/notifications/verify-mail", json={"token": code}, headers=v2["h"])
    assert r.status_code == 400 and "確認できません" in r.json()["detail"]
    assert _rows(v2["id"])[addr].status == "pending" and _rows(v["id"])[addr].status == "pending"
    # v が確認しても、v2 の宛先は確認待ちのまま（確認は利用者とアドレスの組ごと）
    assert c.post("/api/notifications/verify-mail", json={"token": code}, headers=v["h"]).status_code == 200
    assert _rows(v2["id"])[addr].status == "pending"

    async def dests():
        async with AsyncSessionLocal() as db:
            return [(d.url, sorted(d.via)) for d in await notify.resolve_destinations(db, None, "system", any_group=True)
                    if d.url == addr]
    assert asyncio.run(dests()) == [(addr, [f"ユーザー: {v['name']}"])]
    # 確認の API は 1 人 10 分に ATTEMPT_MAX 回まで（監査ログを大量に増やさせない）
    for _ in range(mail_verify.ATTEMPT_MAX - 1):  # 上で 1 回使っている
        c.post("/api/notifications/verify-mail", json={"token": "x"}, headers=v2["h"])
    r = c.post("/api/notifications/verify-mail", json={"token": "x"}, headers=v2["h"])
    assert r.status_code == 429 and "Retry-After" in r.headers
    # ログインしていなければ使えない
    assert c.post("/api/notifications/verify-mail", json={"token": code}).status_code == 401
    # リンクの先読み（GET）では確認されない（API は POST だけ）
    assert c.get("/api/notifications/verify-mail", params={"token": code}, headers=v2["h"]).status_code == 405
    for u in (v, v2):
        _put(c, u["h"], "", mode="inherit")


def test_expired_and_wrong_attempts(api, smtp, monkeypatch):
    c, v = api["c"], api["viewer"]
    addr = f"exp-{uuid.uuid4().hex[:6]}@example.test"
    assert _put(c, v["h"], addr).status_code == 200
    code = _code(_verify_mails(smtp, addr)[0])
    # 期限切れ（24 時間後）
    later = utcnow() + timedelta(hours=24, seconds=1)
    monkeypatch.setattr(mail_verify, "utcnow", lambda: later)
    r = c.post("/api/notifications/verify-mail", json={"token": code}, headers=v["h"])
    assert r.status_code == 400 and "期限が切れています" in r.json()["detail"]
    assert _rows(v["id"])[addr].token_hash is None  # 期限切れのトークンは消す
    monkeypatch.setattr(mail_verify, "utcnow", utcnow)

    # 送り直して、誤りを 5 回 → 正しいコードも使えなくなる
    _clear_sends()
    smtp.sent.clear()
    assert c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=v["h"]).status_code == 200
    code = _code(_verify_mails(smtp, addr)[0])
    for _ in range(mail_verify.MAX_FAILED):
        assert c.post("/api/notifications/verify-mail", json={"token": "AAAA-BBBB"}, headers=v["h"]).status_code == 400
    assert c.post("/api/notifications/verify-mail", json={"token": code}, headers=v["h"]).status_code == 400
    assert _rows(v["id"])[addr].status == "pending"
    # 再送すれば確かめられる
    _clear_sends()
    smtp.sent.clear()
    assert c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=v["h"]).status_code == 200
    confirm_mail(c, v["h"], smtp.sent, addr)
    assert _rows(v["id"])[addr].failed_attempts == 0
    # 確認済み・登録していないアドレスは再送できない
    assert c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=v["h"]).status_code == 400
    r = c.post("/api/notifications/me/verify-mail/resend", json={"address": "nobody@example.test"}, headers=v["h"])
    assert r.status_code == 404
    _put(c, v["h"], "", mode="inherit")


def _state(c, h, addr):
    return next(x for x in c.get("/api/notifications/me", headers=h).json()["email_verify"] if x["address"] == addr)


def test_resend_limits(api, smtp, monkeypatch, caplog):
    c, v, op = api["c"], api["viewer"], api["operator"]
    addr = f"lim-{uuid.uuid4().hex[:6]}@example.test"
    assert _put(c, v["h"], addr).status_code == 200
    assert len(_verify_mails(smtp, addr)) == 1
    resend = lambda h=v["h"]: c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=h)  # noqa: E731
    # 同じアドレスへは 10 分に 1 回
    r = resend()
    assert r.status_code == 429 and "続けて送れません" in r.json()["detail"] and int(r.headers["Retry-After"]) > 500
    now = utcnow()
    for minutes in (11, 22):
        t = now + timedelta(minutes=minutes)
        monkeypatch.setattr(mail_verify, "utcnow", lambda t=t: t)
        assert resend().status_code == 200
    assert len(_verify_mails(smtp, addr)) == 3
    # 1 人の利用者から同じアドレスへは 24 時間に 3 回まで
    t = now + timedelta(minutes=40)
    monkeypatch.setattr(mail_verify, "utcnow", lambda: t)
    assert resend().status_code == 429
    # ほかの利用者（本人など）は、v が自分の枠を使い切っていても、そのアドレスへ確認のメールを送れる（12/14 のレビュー）
    r = _put(c, op["h"], addr)
    assert r.status_code == 200 and r.json()["verify_mail"] == {addr: "sending"}
    assert len(_verify_mails(smtp, addr)) == 4
    st = _state(c, op["h"], addr)
    assert st["last_error"] is None and st["last_sent_at"]
    # op も自分の枠（10 分に 1 通）に当たる。制限に当たった回は last_error を書かない（理由は再送の 429 の本文で返す）
    r = c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=op["h"])
    assert r.status_code == 429 and "続けて送れません" in r.json()["detail"]
    assert _state(c, op["h"], addr)["last_error"] is None
    # ローカル部の + から後ろを変えても、同じアドレスとして数える（確認済みかどうかは完全一致のまま）
    plus = addr.replace("@", "+2@")
    assert _put(c, op["h"], plus).status_code == 200 and mail_verify.limit_key(plus) == addr
    r = c.post("/api/notifications/me/verify-mail/resend", json={"address": plus}, headers=op["h"])
    assert r.status_code == 429
    assert len(_verify_mails(smtp, addr)) == 4 and not _verify_mails(smtp, plus)
    # 24 時間たてば送れる
    t2 = now + timedelta(hours=24, minutes=1)
    monkeypatch.setattr(mail_verify, "utcnow", lambda: t2)
    assert resend().status_code == 200
    monkeypatch.setattr(mail_verify, "utcnow", utcnow)
    _clear_sends()

    # 1 人の利用者は 1 時間に 5 通まで（宛先を変えて登録し直しても、制限は外れない）
    smtp.sent.clear()
    for i in range(7):
        assert _put(c, v["h"], f"u{i}-{uuid.uuid4().hex[:4]}@example.test").status_code == 200
    assert len(smtp.sent) == mail_verify.USER_PER_HOUR
    _clear_sends()

    # システム全体の上限
    monkeypatch.setattr(mail_verify, "GLOBAL_PER_HOUR", 2)
    monkeypatch.setattr(mail_verify, "_global_warned_at", None)
    smtp.sent.clear()
    with caplog.at_level("WARNING", logger="app.services.mail_verify"):
        r = _put(c, op["h"], ",".join(f"g{i}-{uuid.uuid4().hex[:4]}@example.test" for i in range(4)))
    assert len(r.json()["verify_mail"]) == 4 and len(smtp.sent) == 2
    # 全体の上限に達したことは、アプリのログに 1 回だけ警告する
    assert len([x for x in caplog.records if "システム全体の上限" in x.getMessage()]) == 1
    for u in (v, op):
        _put(c, u["h"], "", mode="inherit")


def test_admin_addresses_are_verified_and_change_resets(api, smtp):
    c, admin, v = api["c"], api["admin"], api["viewer"]
    addr = f"adm-{uuid.uuid4().hex[:6]}@example.test"
    r = _put(c, admin, addr)
    assert r.status_code == 200 and r.json()["verify_mail"] is None and r.json()["email_verify"][0]["verified"] is True
    assert smtp.sent == [] and _rows(_admin_id(c, admin))[addr].verified_via == "admin"
    _put(c, admin, "", mode="inherit")

    # グループの通知先（管理者だけが設定できる）は確認なしで送る
    g = c.post("/api/notifications/groups", json={"name": f"mv-{uuid.uuid4().hex[:6]}", "member_ids": [v["id"]],
                                                  "notification": {"mode": "custom", "email_to": addr, "on_system": True}},
               headers=admin)
    assert g.status_code == 201, g.text
    g = g.json()
    smtp.sent.clear()
    _system()
    assert addr in [m["To"] for _, m in smtp.sent]
    c.delete(f"/api/notifications/groups/{g['id']}", headers=admin)

    # アドレスを変えると確認待ちに戻る（外して登録し直しても、確認からやり直し）
    a1 = f"chg-{uuid.uuid4().hex[:6]}@example.test"
    _put(c, v["h"], a1)
    confirm_mail(c, v["h"], smtp.sent, a1)
    assert _rows(v["id"])[a1].status == "verified"
    a2 = f"chg2-{uuid.uuid4().hex[:6]}@example.test"
    r = _put(c, v["h"], a2).json()
    assert r["email_verify"] == [{**r["email_verify"][0], "address": a2, "verified": False}]
    assert a1 not in _rows(v["id"])
    _clear_sends()
    r = _put(c, v["h"], f"{a1}\n{a2}").json()
    assert {x["address"]: x["verified"] for x in r["email_verify"]} == {a1: False, a2: False}
    # 大文字小文字違いの同じアドレスは同じ扱い。ほかの項目だけの保存（email_to を省略）では変わらない
    _put(c, v["h"], a1.upper())
    assert set(_rows(v["id"])) == {a1}
    r = c.put("/api/notifications/me", json={"mode": "custom", "on_system": True, "on_change": False}, headers=v["h"])
    assert r.status_code == 200 and r.json()["email_verify"][0]["verified"] is False
    _put(c, v["h"], "", mode="inherit")


def _admin_id(c, admin):
    return c.get("/api/auth/me", headers=admin).json()["id"]


def test_disabled_setting_sends_as_before(api, smtp, monkeypatch):
    c, v = api["c"], api["viewer"]
    monkeypatch.setattr(settings, "MAIL_VERIFY_RECIPIENTS", False)
    addr = f"off-{uuid.uuid4().hex[:6]}@example.test"
    r = _put(c, v["h"], addr)
    assert r.status_code == 200 and r.json()["verify_mail"] is None and r.json()["email_verify"] == []
    assert smtp.sent == []  # 確認のメールは送らない
    assert c.post("/api/notifications/me/test", headers=v["h"]).json()["results"] == {f"email:{addr}": "ok"}
    smtp.sent.clear()
    _system()
    assert addr in [m["To"] for _, m in smtp.sent]
    assert c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=v["h"]).status_code == 400
    # true に戻すと、false の間に登録した宛先は確認待ち（送らない）
    monkeypatch.setattr(settings, "MAIL_VERIFY_RECIPIENTS", True)
    smtp.sent.clear()
    _system()
    assert addr not in [m["To"] for _, m in smtp.sent]
    assert c.get("/api/notifications/me", headers=v["h"]).json()["email_verify"][0]["verified"] is False
    # 画面から確認のメールを送って確かめられる
    assert c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=v["h"]).status_code == 200
    confirm_mail(c, v["h"], smtp.sent, addr)
    _put(c, v["h"], "", mode="inherit")


def test_registration_succeeds_when_sending_fails(api, smtp):
    c, v = api["c"], api["viewer"]
    addr = f"fail-{uuid.uuid4().hex[:6]}@example.test"
    smtp.auth_fail = b"5.7.8 Username and Password not accepted."
    r = _put(c, v["h"], addr)
    assert r.status_code == 200 and r.json()["email_to"] == [addr]
    assert r.json()["verify_mail"] == {addr: "sending"} and _rows(v["id"])[addr].status == "pending"
    assert "認証に失敗" in _state(c, v["h"], addr)["last_error"]  # 送れなかった理由は読み直すと分かる
    # 直ったら送り直せる（失敗した回も数に入るので、間隔を空ける）
    smtp.auth_fail = None
    _clear_sends()
    assert c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=v["h"]).status_code == 200
    confirm_mail(c, v["h"], smtp.sent, addr)
    # メールサーバーの検査で弾かれる（無効にした）ときも、保存済みの宛先はそのまま。再送は理由を返し、回数に数えない
    async def disable(on):
        async with AsyncSessionLocal() as db:
            from app.models.mail import MailServer
            (await db.get(MailServer, "default")).enabled = on
            await db.commit()
    a2 = f"fail2-{uuid.uuid4().hex[:6]}@example.test"
    _clear_sends()
    _put(c, v["h"], f"{addr}\n{a2}")
    asyncio.run(disable(False))
    for _ in range(3):
        r = c.post("/api/notifications/me/verify-mail/resend", json={"address": a2}, headers=v["h"])
        assert r.status_code == 400 and "無効" in r.json()["detail"]
    asyncio.run(disable(True))
    _put(c, v["h"], "", mode="inherit")


def test_mail_with_hostile_username_and_link(monkeypatch):
    """利用者名に改行・制御文字・URL があっても、件名・ヘッダー・本文を壊さず、リンクにしない。リンクは PUBLIC_URL から作る"""
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://ncm.example.test/")
    user = SimpleNamespace(username="evil\r\nBcc: x@example.test\x00‮ https://phish.example/login www.phish.example")
    token = mail_verify._new_token()
    p = mail_verify.build_payload(user, token, utcnow())
    cfg = mail.MailConfig(enabled=True, from_address="notify@example.test", subject_prefix="[NCM]")
    m = mail.build_message(cfg, "ops@example.test", p["title"], p["facts"], p["body"], p["url"], p["link_text"])
    assert m["Subject"] == "[NCM] メールアドレスの確認" and m["Bcc"] is None and m["To"] == "ops@example.test"
    text = m.get_body(("plain",)).get_content()
    page = m.get_body(("html",)).get_content()
    assert "\x00" not in text and "‮" not in text and "Bcc: x@example.test" in text.replace("\n", " ")
    for part in (text, page):
        assert "https://phish" not in part and "www.phish" not in part
    url = f"https://ncm.example.test/verify-mail?token={token}"
    assert f"確認の画面を開く: {url}" in text and f'href="{url}"' in page
    assert f"確認コード: {mail_verify.format_code(token)}" in text and "無視してください" in text
    # 利用者名の行は 1 行（改行で本文を偽の段落にできない）
    line = next(x for x in text.splitlines() if "の利用者「" in x)
    assert "Bcc" in line and len(mail_verify.safe_name(user.username)) <= 70
    # PUBLIC_URL が無ければリンクは無く、コードの入力を案内する
    monkeypatch.setattr(settings, "PUBLIC_URL", "")
    p = mail_verify.build_payload(user, token, utcnow())
    assert p["url"] is None and "確認コードを入力" in p["body"]


# ---------------------------------------------------------------- レビューの指摘（#30 の続き）


def test_turning_back_on_keeps_admin_addresses_and_drops_removed(api, smtp, monkeypatch):
    """false → true: false の間に管理者が登録した宛先は確認なしで送る。false の間に外した宛先の確認済みは残らない"""
    c, admin, v = api["c"], api["admin"], api["viewer"]
    a_adm = f"adm-off-{uuid.uuid4().hex[:6]}@example.test"
    a_v = f"v-off-{uuid.uuid4().hex[:6]}@example.test"
    a_v2 = f"v2-off-{uuid.uuid4().hex[:6]}@example.test"
    _put(c, v["h"], a_v)
    confirm_mail(c, v["h"], smtp.sent, a_v)
    monkeypatch.setattr(settings, "MAIL_VERIFY_RECIPIENTS", False)
    assert _put(c, admin, a_adm).status_code == 200
    assert _put(c, v["h"], a_v2).status_code == 200  # a_v を外す（false の間も行は消す）
    assert a_v not in _rows(v["id"]) and a_adm not in _rows(_admin_id(c, admin))
    monkeypatch.setattr(settings, "MAIL_VERIFY_RECIPIENTS", True)
    smtp.sent.clear()
    _system()
    to = [m["To"] for _, m in smtp.sent]
    assert a_adm in to and a_v2 not in to  # 管理者の宛先は行が無くても送る。閲覧者の宛先は確認待ち
    assert c.get("/api/notifications/me", headers=admin).json()["email_verify"][0]["verified"] is True
    r = c.post("/api/notifications/me/verify-mail/resend", json={"address": a_adm}, headers=admin)
    assert r.status_code == 200 and r.json()["verified"] is True and "確認なし" in r.json()["message"]
    # 外した宛先をもう一度登録すると、確認からやり直し
    _clear_sends()
    _put(c, v["h"], a_v)
    assert _rows(v["id"])[a_v].status == "pending"
    _put(c, admin, "", mode="inherit")
    _put(c, v["h"], "", mode="inherit")


def test_verify_mail_keys_match_addresses_as_typed(api, smtp):
    c, v = api["c"], api["viewer"]
    addr = f"Upper-{uuid.uuid4().hex[:6]}@Example.test"
    smtp.auth_fail = b"5.7.8 Username and Password not accepted."
    r = _put(c, v["h"], addr).json()
    assert list(r["verify_mail"]) == [addr] and r["email_verify"][0]["address"] == addr
    assert "認証に失敗" in _state(c, v["h"], addr)["last_error"]
    smtp.auth_fail = None
    _put(c, v["h"], "", mode="inherit")


def test_deleting_user_removes_verification_rows(api, smtp):
    c, admin = api["c"], api["admin"]
    name = f"mv-del-{uuid.uuid4().hex[:6]}"
    uid = c.post("/api/users/", json={"username": name, "password": PW, "role": "viewer"}, headers=admin).json()["id"]
    _put(c, login(c, name), f"del-{uuid.uuid4().hex[:6]}@example.test")
    assert len(_rows(uid)) == 1
    assert c.delete(f"/api/users/{uid}", headers=admin).status_code == 204
    assert _rows(uid) == {}


def test_concurrent_sends_and_saves_on_postgresql(monkeypatch):
    """PostgreSQL（READ COMMITTED）で、同じアドレスへの確認のメールを 20 本同時に送らせても 1 通だけ。
    同じ利用者が同じ新しいアドレスで同時に保存しても、一意の制約の違反（500）にならない"""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from test_metrics import _pg_server

    from app.models.base import Base
    from app.models.user import User

    port, stop = _pg_server()
    sent = []
    monkeypatch.setattr(mail, "send_notification", lambda cfg, to, payload: sent.append(to))

    async def cfg(db):
        return mail.MailConfig(enabled=True, auth="none", host="smtp.example.test", from_address="n@example.test")
    monkeypatch.setattr(mail, "load_config", cfg)
    try:
        async def go():
            engine = create_async_engine(f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres", pool_size=25)
            try:
                async with engine.begin() as conn:
                    await conn.run_sync(Base.metadata.create_all)
                Session = async_sessionmaker(engine, expire_on_commit=False)
                async with Session() as db:
                    db.add(User(id="u1", username="u1", hashed_password="h", role="viewer", is_active=True))
                    await db.commit()

                async def save():
                    async with Session() as db:
                        user = await db.get(User, "u1")
                        out = await mail_verify.sync_addresses(db, user, ["race@example.test"])
                        await db.commit()
                        return out
                saved = await asyncio.gather(*(save() for _ in range(5)))

                async def send():
                    async with Session() as db:
                        return (await mail_verify.send_verification(db, await db.get(User, "u1"), "race@example.test"))[0]
                results = await asyncio.gather(*(send() for _ in range(20)))
                async with Session() as db:
                    rows = (await db.execute(select(MailAddressVerification))).scalars().all()
                return saved, results, rows
            finally:
                await engine.dispose()
        saved, results, rows = asyncio.run(go())
    finally:
        stop()
    assert sum(len(x) for x in saved) == 1 and len(rows) == 1  # 行は 1 つ。確認のメールを送るのは先に入れた 1 回だけ
    assert results.count("sent") == 1 and results.count("limited") == 19 and sent == ["race@example.test"]
    # 制限に当たった 19 本が、送れた 1 本の結果を上書きしない
    assert rows[0].last_error is None and rows[0].last_sent_at is not None and rows[0].token_hash


def test_quick_resend_keeps_delivered_state_and_audits_save(api, smtp):
    """保存 → 確認のメールが届く → すぐ再送（429）でも、状態は「送れませんでした」にならない。保存のあとの送信は監査ログに残る"""
    c, v, admin = api["c"], api["viewer"], api["admin"]
    addr = f"quick-{uuid.uuid4().hex[:6]}@example.test"
    assert _put(c, v["h"], addr).status_code == 200
    assert len(_verify_mails(smtp, addr)) == 1
    r = c.post("/api/notifications/me/verify-mail/resend", json={"address": addr}, headers=v["h"])
    assert r.status_code == 429
    st = _state(c, v["h"], addr)
    assert st["last_error"] is None and st["last_sent_at"] and st["expires_at"]
    confirm_mail(c, v["h"], smtp.sent, addr)  # 最初のメールのコードは有効のまま
    items = c.get("/api/audit/logs", params={"action": "notify.verify_send"}, headers=admin).json()["items"]
    mine = [x for x in items if x["target_id"] == v["id"]]
    assert mine and addr not in str(mine)
    details = [json.loads(x["detail"]) for x in mine if x["detail"]]
    assert {"count": 1, "sent": 1, "limited": 0, "failed": 0, "when": "保存のあと"} in details, details
    _put(c, v["h"], "", mode="inherit")


def test_demoted_or_disabled_admin_addresses_are_not_sent(api, smtp, monkeypatch):
    """確認の行が無い管理者の宛先は、降格・無効にしたあとは送らない（判定は「いま有効な管理者か」）"""
    c, admin = api["c"], api["admin"]
    name = f"mv-adm-{uuid.uuid4().hex[:6]}"
    uid = c.post("/api/users/", json={"username": name, "password": PW, "role": "admin",
                                              "confirm_password": ADMIN_PW}, headers=admin).json()["id"]
    h = login(c, name)
    addr = f"exadm-{uuid.uuid4().hex[:6]}@example.test"
    monkeypatch.setattr(settings, "MAIL_VERIFY_RECIPIENTS", False)  # 行を作らずに登録する
    assert _put(c, h, addr).status_code == 200
    monkeypatch.setattr(settings, "MAIL_VERIFY_RECIPIENTS", True)
    assert addr not in _rows(uid)

    def sent_to():
        smtp.sent.clear()
        _system()
        return addr in [m["To"] for _, m in smtp.sent]
    assert sent_to()  # いま管理者なら送る
    assert c.patch(f"/api/users/{uid}", json={"role": "viewer"}, headers=admin).status_code == 200
    assert not sent_to()  # 降格したら送らない
    assert c.patch(f"/api/users/{uid}", json={"role": "admin", "is_active": False,
                                                       "confirm_password": ADMIN_PW}, headers=admin).status_code == 200
    assert not sent_to()  # 無効にした管理者にも送らない
    c.delete(f"/api/users/{uid}", headers=admin)


# ---------------------------------------------------------------- 12/14 のレビュー: 枠の分け方・正規化・管理者による確認済み


@pytest.mark.parametrize(("a", "b"), [
    ("a.b@gmail.com", "ab@gmail.com"),
    ("A.B+news@GMail.com", "ab@gmail.com"),
    ("a.b.c@googlemail.com", "abc@gmail.com"),
    ("  User01+x@Example.Test ", "user01@example.test"),
    ("ｕｓｅｒ01@ｅｘａｍｐｌｅ.test", "user01@example.test"),  # 全角（NFKC で半角に）
    ("user01@example.test.", "user01@example.test"),
])
def test_limit_key_counts_same_mailbox_once(a, b):
    assert mail_verify.limit_key(a) == b


def test_limit_key_does_not_merge_other_domains_dots():
    # gmail 以外のドメインのドットは別のアドレスのまま（first.last@ と firstlast@ が別人のことがある）
    assert mail_verify.limit_key("first.last@example.test") != mail_verify.limit_key("firstlast@example.test")
    assert mail_verify.limit_key("ops-a@example.test") != mail_verify.limit_key("ops-b@example.test")


def test_other_user_cannot_exhaust_owner_and_address_cap_holds(api, smtp, monkeypatch):
    """閲覧者が同僚のアドレスで自分の枠（24 時間に 3 通）を使い切っても、本人は送れる。アドレス全体の上限は効く"""
    c, v, v2, op = api["c"], api["viewer"], api["viewer2"], api["operator"]
    _clear_sends()
    smtp.sent.clear()
    base = f"own{uuid.uuid4().hex[:6]}"
    victim = f"{base}@gmail.com"
    monkeypatch.setattr(mail, "check_address", lambda addr, allowed: None)  # gmail.com を宛先に使えるようにする
    # 攻撃する側: ドットを変えたアドレスで 3 通（ドット違いも同じアドレスとして数える）
    now = utcnow()
    for i, minutes in enumerate((0, 11, 22)):
        t = now + timedelta(minutes=minutes)
        monkeypatch.setattr(mail_verify, "utcnow", lambda t=t: t)
        dotted = f"{base[:2]}.{base[2:]}@gmail.com" if i % 2 else f"{base[:3]}.{base[3:]}+{i}@gmail.com"
        assert _put(c, v["h"], dotted).status_code == 200
    assert len(smtp.sent) == 3
    t = now + timedelta(minutes=33)
    monkeypatch.setattr(mail_verify, "utcnow", lambda: t)
    r = c.post("/api/notifications/me/verify-mail/resend", json={"address": dotted}, headers=v["h"])
    assert r.status_code == 429  # 攻撃する側は自分の枠を使い切った
    # 本人は送れて、確かめられる
    assert _put(c, op["h"], victim).status_code == 200
    assert len(smtp.sent) == 4
    confirm_mail(c, op["h"], smtp.sent, victim)
    assert _rows(op["id"])[victim].status == "verified"

    # アドレス全体の上限（何人で送っても 1 つのアドレスへは 24 時間に ADDRESS_TOTAL_PER_DAY 通・2 分に 1 通）
    _clear_sends()
    smtp.sent.clear()
    monkeypatch.setattr(mail_verify, "ADDRESS_TOTAL_PER_DAY", 2)
    target = f"cap-{uuid.uuid4().hex[:6]}@example.test"
    monkeypatch.setattr(mail_verify, "utcnow", lambda: now)
    assert _put(c, v["h"], target).status_code == 200
    # 2 分以内は、別の利用者でも同じアドレスへは送らない
    assert _put(c, v2["h"], target).status_code == 200
    r = c.post("/api/notifications/me/verify-mail/resend", json={"address": target}, headers=v2["h"])
    assert r.status_code == 429 and 0 < int(r.headers["Retry-After"]) <= 121
    t3 = now + timedelta(minutes=3)
    monkeypatch.setattr(mail_verify, "utcnow", lambda: t3)
    assert c.post("/api/notifications/me/verify-mail/resend", json={"address": target}, headers=v2["h"]).status_code == 200
    t4 = now + timedelta(minutes=6)
    monkeypatch.setattr(mail_verify, "utcnow", lambda: t4)
    assert _put(c, op["h"], target).status_code == 200
    r = c.post("/api/notifications/me/verify-mail/resend", json={"address": target}, headers=op["h"])
    assert r.status_code == 429  # アドレス全体で 2 通を使い切った
    assert len(_verify_mails(smtp, target)) == 2
    monkeypatch.setattr(mail_verify, "utcnow", utcnow)
    _clear_sends()
    for u in (v, v2, op):
        _put(c, u["h"], "", mode="inherit")


def test_admin_can_mark_other_users_address_verified(api, smtp):
    """管理者は、ほかの利用者の宛先を確認済みにできる（監査ログに残る。アドレスそのものは残さない）。管理者以外はできない"""
    c, admin, v, v2 = api["c"], api["admin"], api["viewer"], api["viewer2"]
    addr = f"appr-{uuid.uuid4().hex[:6]}@example.test"
    assert _put(c, v["h"], addr).status_code == 200
    url = f"/api/notifications/users/{v['id']}/email-verify"
    # 管理者以外は見られない・確認済みにできない（本人も自分の宛先をこの経路では確認済みにできない）
    for h in (v["h"], v2["h"], api["operator"]["h"]):
        assert c.get(url, headers=h).status_code == 403
        assert c.post(f"{url}/approve", json={"address": addr}, headers=h).status_code == 403
    assert _rows(v["id"])[addr].status == "pending"
    st = c.get(url, headers=admin).json()
    assert st["username"] == v["name"] and not st["is_admin"] and st["enabled"]
    assert [(x["address"], x["verified"]) for x in st["email_verify"]] == [(addr, False)]
    # 登録されていないアドレス・存在しない利用者
    assert c.post(f"{url}/approve", json={"address": "nobody@example.test"}, headers=admin).status_code == 404
    r = c.post(f"/api/notifications/users/{uuid.uuid4()}/email-verify/approve", json={"address": addr}, headers=admin)
    assert r.status_code == 404
    # 確認済みにする（大文字小文字の違いも同じアドレス）。確認のメールのトークンは使えなくなる
    r = c.post(f"{url}/approve", json={"address": addr.upper()}, headers=admin)
    assert r.status_code == 200 and r.json() == {"ok": True, "address": addr, "already": False}
    row = _rows(v["id"])[addr]
    assert row.status == "verified" and row.verified_via == "admin_ok" and row.token_hash is None
    assert c.get("/api/notifications/me", headers=v["h"]).json()["email_verify"][0]["verified"] is True
    smtp.sent.clear()
    _system()
    assert addr in [m["To"] for _, m in smtp.sent]
    # もう一度押しても何も変えない（監査ログも増やさない）
    assert c.post(f"{url}/approve", json={"address": addr}, headers=admin).json()["already"] is True
    logs = [x for x in c.get("/api/audit/logs", params={"action": "notify.verify_admin"}, headers=admin).json()["items"]
            if x["target_id"] == v["id"]]
    assert len(logs) == 1 and logs[0]["username"] == "admin" and addr not in str(logs)
    assert json.loads(logs[0]["detail"]) == {"to_domain": "example.test"}
    # API トークンでは使えない
    tok = c.post("/api/auth/tokens", json={"name": f"t-{uuid.uuid4().hex[:4]}", "scope": "full", "days": 1,
                                           "password": ADMIN_PW}, headers=admin)
    assert tok.status_code == 201, tok.text
    th = {"Authorization": f"Bearer {tok.json()['token']}"}
    assert c.get(url, headers=th).status_code == 403
    assert c.post(f"{url}/approve", json={"address": addr}, headers=th).status_code == 403
    c.delete(f"/api/auth/tokens/{tok.json()['id']}", headers=admin)
    _put(c, v["h"], "", mode="inherit")


@pytest.mark.parametrize("other_status", ["pending", "verified"])
def test_admin_approve_survives_concurrent_row_creation(api, smtp, monkeypatch, other_status):
    """確認の行を読んでから作るまでの間に、ほかの操作が同じ行を作っても 500 にしない（先に入った行を使う）"""
    c, v = api["c"], api["viewer"]
    addr = f"race-{uuid.uuid4().hex[:6]}@example.test"
    monkeypatch.setattr(settings, "MAIL_VERIFY_RECIPIENTS", False)  # 確認の行を作らずに登録する
    assert _put(c, v["h"], addr).status_code == 200
    monkeypatch.setattr(settings, "MAIL_VERIFY_RECIPIENTS", True)
    assert addr not in _rows(v["id"])

    async def go():
        from app.models.user import User
        async with AsyncSessionLocal() as db:
            target = await db.get(User, v["id"])
            orig = db.execute
            state = {"done": False}

            async def execute(stmt, *a, **kw):
                res = await orig(stmt, *a, **kw)
                # 確認の行を読んだ直後に、別のセッションが同じ行を作る
                if not state["done"] and "mail_address_verifications" in str(stmt) and str(stmt).lstrip().startswith("SELECT"):
                    state["done"] = True
                    async with AsyncSessionLocal() as other:
                        other.add(MailAddressVerification(user_id=v["id"], address=addr, status=other_status,
                                                          created_at=utcnow(), send_count=0, failed_attempts=0))
                        await other.commit()
                return res
            monkeypatch.setattr(db, "execute", execute)
            out = await mail_verify.approve_by_admin(db, target, addr)
            await db.commit()
            return out
    assert asyncio.run(go()) == (addr, other_status == "verified")
    row = _rows(v["id"])[addr]
    assert row.status == "verified" and (other_status == "verified" or row.verified_via == "admin_ok")
    _put(c, v["h"], "", mode="inherit")


def test_admin_approve_conflict_is_409(api, smtp, monkeypatch):
    """読み直しても行が見つからない（同時の操作で消された）ときは 500 ではなく 409"""
    from sqlalchemy.exc import IntegrityError
    c, admin, v = api["c"], api["admin"], api["viewer"]

    async def conflict(db, target, addr):
        raise IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed"))
    monkeypatch.setattr(mail_verify, "approve_by_admin", conflict)
    r = c.post(f"/api/notifications/users/{v['id']}/email-verify/approve", json={"address": "x@example.test"},
               headers=admin)
    assert r.status_code == 409 and "重なりました" in r.json()["detail"]
