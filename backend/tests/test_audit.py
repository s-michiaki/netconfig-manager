"""監査ログ（操作履歴・ターミナルの記録）のテスト"""
import asyncio
import json
import time
import uuid
from datetime import timedelta
from pathlib import Path

import fake_sshd
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.main import app
from app.models.audit import AuditLog, TerminalSession
from app.services.audit import purge_old


def login(c, username, password):
    r = c.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        assert c.post("/api/users/", json={"username": "aud-op", "password": "password-1234", "role": "operator"},
                      headers=admin).status_code == 201
        yield {"c": c, "admin": admin, "op": login(c, "aud-op", "password-1234")}


def logs(c, h, **params):
    r = c.get("/api/audit/logs", params=params, headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def test_only_admin_can_read(ctx):
    c = ctx["c"]
    assert c.get("/api/audit/logs", headers=ctx["op"]).status_code == 403
    assert c.get("/api/audit/terminal-sessions", headers=ctx["op"]).status_code == 403
    assert "device.update" in c.get("/api/audit/actions", headers=ctx["admin"]).json()


def test_login_and_failed_login(ctx):
    c, admin = ctx["c"], ctx["admin"]
    assert c.post("/api/auth/token", data={"username": "aud-op", "password": "wrong-pass-0"}).status_code == 401
    assert c.post("/api/auth/token", data={"username": "nobody-x", "password": "wrong-pass-0"}).status_code == 401
    failed = logs(c, admin, action="auth.login_failed")["items"]
    reasons = {(x["username"], json.loads(x["detail"])["reason"]) for x in failed}
    assert ("aud-op", "パスワード誤り") in reasons and ("nobody-x", "ユーザーが存在しない") in reasons
    assert all(not x["success"] for x in failed)
    ok = logs(c, admin, action="auth.login", username="aud-op")["items"]
    assert ok and ok[0]["ip"]


def test_device_changes_without_secrets(ctx):
    c, admin = ctx["c"], ctx["admin"]
    name = f"aud-{uuid.uuid4().hex[:6]}"
    d = c.post("/api/devices/", json=dict(name=name, hostname="10.7.0.1", platform="cisco_ios",
                                          username="u", password="Secret-PW-123"), headers=admin).json()
    c.put(f"/api/devices/{d['id']}", json={"password": "New-Secret-456", "description": "コア"}, headers=admin)
    c.delete(f"/api/devices/{d['id']}", headers=admin)
    items = logs(c, admin, action="device.", q=name)["items"]
    assert [x["action"] for x in items] == ["device.delete", "device.update", "device.create"]
    assert all(x["username"] == "admin" and x["target_name"] == name for x in items)
    upd = json.loads(items[1]["detail"])
    assert upd["password"] == "（変更）" and upd["description"] == "コア"
    blob = json.dumps(items, ensure_ascii=False)
    assert "Secret-PW-123" not in blob and "New-Secret-456" not in blob
    # 失敗した操作（ロールバック）は残らない
    c.post("/api/devices/", json=dict(name="dup-aud", hostname="10.7.0.2", platform="cisco_ios", username="u",
                                      password="p"), headers=admin)
    c.post("/api/devices/", json=dict(name="dup-aud", hostname="10.7.0.3", platform="cisco_ios", username="u",
                                      password="p"), headers=admin)
    assert logs(c, admin, action="device.create", q="dup-aud")["total"] == 1


def test_paging_and_filters(ctx):
    c, admin = ctx["c"], ctx["admin"]
    page = logs(c, admin, limit=2, offset=0)
    assert len(page["items"]) == 2 and page["total"] >= 2
    assert logs(c, admin, failed_only=True)["total"] >= 2
    future = (utcnow() + timedelta(days=1)).isoformat()
    assert logs(c, admin, since=future)["total"] == 0


def test_terminal_session_is_recorded(ctx):
    c, admin = ctx["c"], ctx["admin"]
    port, _, _ = fake_sshd.start()
    d = c.post("/api/devices/", json=dict(name=f"tr-{port}", hostname="127.0.0.1", port=port, platform="cisco_ios",
                                          username="admin", password="pw"), headers=admin).json()
    token = admin["Authorization"].split()[1]
    with c.websocket_connect(f"/api/terminal/ws/{d['id']}") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token, "cols": 100, "rows": 30}))
        assert "R1#" in ws.receive_text()
        ws.send_text(json.dumps({"type": "input", "data": "show running-config\r"}))
        buf = ""
        deadline = time.time() + 10
        while "description" not in buf and time.time() < deadline:
            buf += ws.receive_text()
        ws.send_text(json.dumps({"type": "resize", "cols": 140, "rows": 40}))
        time.sleep(0.3)
    # 切断後の記録の保存を待つ
    for _ in range(50):
        s = c.get("/api/audit/terminal-sessions", params={"device": f"tr-{port}"}, headers=admin).json()
        if s["items"] and s["items"][0]["ended_at"]:
            break
        time.sleep(0.1)
    item = s["items"][0]
    assert item["username"] == "admin" and item["device_host"] == "127.0.0.1"
    assert item["end_reason"] == "利用者が切断" and item["has_recording"] and item["bytes_out"] > 0
    rec = c.get(f"/api/audit/terminal-sessions/{item['id']}/recording", headers=admin)
    assert rec.status_code == 200
    assert rec.headers["cache-control"] == "no-store"  # 機器の画面の記録はキャッシュさせない
    lines = rec.text.splitlines()
    header = json.loads(lines[0])
    assert header["version"] == 2 and header["width"] == 100 and header["height"] == 30
    events = [json.loads(x) for x in lines[1:]]
    out = "".join(e[2] for e in events if e[1] == "o")
    assert "hostname R1" in out and "日本語の説明" in out
    assert any(e[1] == "r" and e[2] == "140x40" for e in events)
    assert all(e[1] != "i" for e in events)  # キー入力は記録しない
    # ファイルは暗号化して保存している（そのままでは読めない）
    f = next(Path(settings.TERMINAL_LOG_PATH).rglob(f"{item['id']}.cast.enc"))
    raw = f.read_text(encoding="utf-8")
    assert "hostname" not in raw and raw.startswith("gAAAA")
    acts = [x["action"] for x in logs(c, admin, q=f"tr-{port}")["items"]]
    assert "terminal.open" in acts and "terminal.close" in acts
    assert logs(c, admin, action="audit.view_recording")["total"] >= 1
    # 他人（オペレーター）は記録を読めない
    assert c.get(f"/api/audit/terminal-sessions/{item['id']}/recording", headers=ctx["op"]).status_code == 403


def test_terminal_connect_failure_is_logged(ctx):
    c, admin = ctx["c"], ctx["admin"]
    d = c.post("/api/devices/", json=dict(name=f"tf-{uuid.uuid4().hex[:4]}", hostname="127.0.0.1", port=1,
                                          platform="cisco_ios", username="u", password="p"), headers=admin).json()
    token = admin["Authorization"].split()[1]
    with c.websocket_connect(f"/api/terminal/ws/{d['id']}") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token}))
        assert "失敗" in ws.receive_text()
    items = logs(c, admin, action="terminal.open", q=d["name"])["items"]
    assert items and not items[0]["success"] and "error" in json.loads(items[0]["detail"])


def test_recording_limit(ctx, monkeypatch):
    from app.services.audit import TerminalRecorder
    monkeypatch.setattr(settings, "TERMINAL_LOG_MAX_BYTES", 2000)
    r = TerminalRecorder(str(uuid.uuid4()), utcnow(), 80, 24, "t")
    for _ in range(100):
        r.output("x" * 100)
    r.close()
    assert r.truncated and r.bytes <= 2000
    from app.services.audit import read_recording
    assert "記録の上限" in read_recording(Path(r.path)) and r.path.name.endswith(".cast.enc")


def test_plain_recordings_and_encrypt_tool(ctx, monkeypatch):
    """平文の記録（以前のバージョン・TERMINAL_LOG_ENCRYPT=false）も読め、ツールで暗号化できる"""
    import asyncio

    from app.core.database import AsyncSessionLocal
    from app.models.audit import TerminalSession
    from app.services.audit import TerminalRecorder
    from app.tools import encrypt_recordings
    c, admin = ctx["c"], ctx["admin"]
    monkeypatch.setattr(settings, "TERMINAL_LOG_ENCRYPT", False)
    sid = str(uuid.uuid4())
    r = TerminalRecorder(sid, utcnow(), 80, 24, "plain")
    r.output("show running-config\r\nhostname PLAIN\r\n")
    r.close()
    assert r.rel_path.endswith(f"{sid}.cast") and "hostname PLAIN" in Path(r.path).read_text(encoding="utf-8")

    async def add():
        async with AsyncSessionLocal() as db:
            db.add(TerminalSession(id=sid, started_at=utcnow(), log_file=r.rel_path, bytes_out=10, truncated=False,
                                   username="admin", device_name="plain-sw", device_host="10.0.0.1", ip="127.0.0.1"))
            await db.commit()
    asyncio.run(add())
    assert "hostname PLAIN" in c.get(f"/api/audit/terminal-sessions/{sid}/recording", headers=admin).text
    # 既存の平文の記録を暗号化（DB の参照も差し替わり、引き続き閲覧できる）
    asyncio.run(encrypt_recordings.main())
    assert not Path(r.path).exists()
    enc = Path(str(r.path) + ".enc")
    assert "hostname PLAIN" not in enc.read_text(encoding="utf-8")
    rec = c.get(f"/api/audit/terminal-sessions/{sid}/recording", headers=admin)
    assert rec.status_code == 200 and "hostname PLAIN" in rec.text and json.loads(rec.text.splitlines()[0])["title"] == "plain"


def test_purge_old(ctx):
    async def run():
        old = utcnow() - timedelta(days=400)
        sid = str(uuid.uuid4())
        f = Path(settings.TERMINAL_LOG_PATH) / "old" / f"{sid}.cast"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("{}\n")
        async with AsyncSessionLocal() as db:
            db.add(AuditLog(id=str(uuid.uuid4()), at=old, action="auth.login", success=True))
            db.add(TerminalSession(id=sid, started_at=old, log_file=f"old/{sid}.cast", bytes_out=0, truncated=False,
                                   cols=80, rows=24))
            await db.commit()
            result = await purge_old(db)
        return result, f.exists()

    result, exists = asyncio.run(run())
    assert result["audit_logs"] >= 1 and result["terminal_sessions"] >= 1 and not exists


def test_terminal_closed_by_device(ctx):
    c, admin = ctx["c"], ctx["admin"]
    port, _, _ = fake_sshd.start()
    d = c.post("/api/devices/", json=dict(name=f"te-{port}", hostname="127.0.0.1", port=port, platform="cisco_ios",
                                          username="admin", password="pw"), headers=admin).json()
    token = admin["Authorization"].split()[1]
    with c.websocket_connect(f"/api/terminal/ws/{d['id']}") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": token}))
        assert "R1#" in ws.receive_text()
        ws.send_text(json.dumps({"type": "input", "data": "exit\r"}))
        buf = ""
        deadline = time.time() + 10
        while "セッションが終了" not in buf and time.time() < deadline:
            buf += ws.receive_text()
    for _ in range(50):
        s = c.get("/api/audit/terminal-sessions", params={"device": f"te-{port}"}, headers=admin).json()["items"]
        if s and s[0]["ended_at"]:
            break
        time.sleep(0.1)
    assert s[0]["end_reason"] == "機器側で終了"


def test_csv_export(ctx):
    import csv
    import io
    c, admin, op = ctx["c"], ctx["admin"], ctx["op"]
    assert c.get("/api/audit/logs/export", headers=op).status_code == 403
    assert c.get("/api/audit/terminal-sessions/export", headers=op).status_code == 403
    # 数式として解釈される名前の機器を作って、絞り込み付きで出力する
    name = f"=cmd|{uuid.uuid4().hex[:6]}"
    c.post("/api/devices/", json={"name": name, "hostname": "10.9.9.9", "platform": "cisco_ios",
                                  "username": "u", "password": "secret-pw"}, headers=admin)
    r = c.get("/api/audit/logs/export", params={"action": "device.create", "q": name}, headers=admin)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/csv")
    assert 'filename="audit_logs_' in r.headers["content-disposition"]
    assert r.content.startswith("﻿".encode())
    assert r.headers["cache-control"] == "no-store"
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert rows[0][0].startswith("日時（") and rows[0][2] == "操作"
    assert len(rows) == 2
    row = rows[1]
    assert row[1] == "admin" and row[3] == "device.create" and row[5] == "'" + name and row[9] == "成功"
    assert "secret-pw" not in r.text
    # 出力したことが記録される
    exp = logs(c, admin, action="audit.export")["items"][0]
    d = json.loads(exp["detail"])
    assert d["kind"] == "操作履歴" and d["rows"] == 1 and d["q"] == name

    r = c.get("/api/audit/terminal-sessions/export", headers=admin)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    head = next(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert head[3] == "ユーザー" and head[-1] == "記録の打ち切り"


def _long_export_log(n=60):
    """config.export のように detail が長い記録（4,000 文字を超える）を 1 件作る"""
    detail = json.dumps({"scope": "all", "exported": [{"id": str(i), "name": f"Core-SW{i:03d}", "commit": "a" * 8}
                                                       for i in range(n * 3)]}, ensure_ascii=False)
    log_id = str(uuid.uuid4())

    async def add():
        async with AsyncSessionLocal() as db:
            db.add(AuditLog(id=log_id, at=utcnow(), username="admin", action="config.export", detail=detail, success=True))
            await db.commit()
    asyncio.run(add())
    return log_id, detail


def test_list_cuts_long_detail_and_get_returns_full(ctx):
    c, admin, op = ctx["c"], ctx["admin"], ctx["op"]
    log_id, detail = _long_export_log()
    assert len(detail) > 4000
    item = next(x for x in logs(c, admin, action="config.export", limit=500)["items"] if x["id"] == log_id)
    assert len(item["detail"]) == 4000 and item["detail_truncated"] is True
    short = logs(c, admin, action="audit.export", limit=1)["items"]
    assert not short or short[0]["detail_truncated"] is False  # 短いものは切らない
    r = c.get(f"/api/audit/logs/{log_id}", headers=admin)
    assert r.status_code == 200 and r.json()["detail"] == detail
    assert c.get(f"/api/audit/logs/{log_id}", headers=op).status_code == 403  # 権限は一覧と同じ
    assert c.get("/api/audit/logs/no-such-id", headers=admin).status_code == 404
    # 絞り込み（詳細の部分一致）は全文に対して効く
    assert any(x["id"] == log_id for x in logs(c, admin, q="Core-SW170", limit=500)["items"])
    assert c.get("/api/audit/logs/export", headers=admin).status_code == 200  # /logs/export が {log_id} に取られない


def test_csv_cell_is_cut(ctx, monkeypatch):
    import csv
    import io

    from app.api import audit as audit_api
    c, admin = ctx["c"], ctx["admin"]
    _, detail = _long_export_log(n=4000)
    assert len(detail) > audit_api.CSV_CELL_MAX
    r = c.get("/api/audit/logs/export", params={"action": "config.export"}, headers=admin)
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    cells = [row[7] for row in rows[1:]]
    assert max(len(x) for x in cells) <= audit_api.CSV_CELL_MAX
    assert any(x.endswith(audit_api.CSV_CUT_MARK) for x in cells)


def test_since_until_with_timezone(ctx):
    """since / until のタイムゾーン付きの入力（+09:00 など）は UTC に直して比べる。タイムゾーンなしは UTC とみなす"""
    from datetime import UTC, timezone

    c, admin = ctx["c"], ctx["admin"]
    tag = uuid.uuid4().hex[:8]
    at = utcnow().replace(microsecond=0) - timedelta(hours=3)
    sid = str(uuid.uuid4())

    async def add():
        async with AsyncSessionLocal() as db:
            db.add(AuditLog(at=at, username="admin", action="device.update", target_name=f"tz-{tag}", success=True))
            db.add(TerminalSession(id=sid, started_at=at, username="admin", device_name=f"tz-{tag}",
                                   device_host="192.0.2.9", bytes_out=0, truncated=False))
            await db.commit()
    asyncio.run(add())
    jst = timezone(timedelta(hours=9))
    local = at.replace(tzinfo=UTC).astimezone(jst)  # 同じ時刻を +09:00 で書いたもの

    def found(since, until):
        a = logs(c, admin, q=f"tz-{tag}", since=since.isoformat(), until=until.isoformat())["total"]
        r = c.get("/api/audit/terminal-sessions", params={"device": f"tz-{tag}", "since": since.isoformat(),
                                                          "until": until.isoformat()}, headers=admin)
        assert r.status_code == 200, r.text
        return a, r.json()["total"]

    minute = timedelta(minutes=1)
    assert found(local - minute, local + minute) == (1, 1)  # +09:00 の入力（以前は 9 時間ずれて 0 件）
    assert found(local + minute, local + 2 * minute) == (0, 0)
    assert found(at - minute, at + minute) == (1, 1)  # タイムゾーンなしは今までどおり UTC
    assert found(at.replace(tzinfo=UTC) - minute, at.replace(tzinfo=UTC) + minute) == (1, 1)  # Z 付き（画面）


def test_offset_has_upper_limit(ctx):
    c, admin = ctx["c"], ctx["admin"]
    assert c.get("/api/audit/logs", params={"offset": 100_000}, headers=admin).status_code == 200
    assert c.get("/api/audit/logs", params={"offset": 100_001}, headers=admin).status_code == 422
    assert c.get("/api/audit/terminal-sessions", params={"offset": 100_001}, headers=admin).status_code == 422


def test_記録が止まった理由は_終了時刻の近くの操作履歴だけから読む(ctx):
    """途中までの行が離れた日時にあっても、間の期間の操作履歴は読まない。行が多くても、すべての行の理由が出る"""
    from app.api.audit import STOP_REASON_BATCH
    c, tag, base, n = ctx["c"], uuid.uuid4().hex[:6], utcnow() - timedelta(days=300), STOP_REASON_BATCH * 2 + 5
    ids = [str(uuid.uuid4()) for _ in range(n)]

    def close(i, at, why):
        return AuditLog(at=at, action="terminal.close", target_type="device", target_id=f"dev-{tag}", success=True,
                        detail=json.dumps({"session_id": ids[i], "recording": why}))

    async def seed():
        async with AsyncSessionLocal() as db:
            for i in range(n):
                end = base + timedelta(days=i)
                db.add(TerminalSession(id=ids[i], username="u", device_id=f"dev-{tag}", device_name=f"stop-{tag}",
                                       started_at=end - timedelta(minutes=1), ended_at=end, bytes_out=1, truncated=True))
                if i:  # 最初の行だけ、近くに理由の記録が無い
                    db.add(close(i, end + timedelta(seconds=1), "limit"))
            db.add(close(0, base + timedelta(hours=12), "write_failed"))  # 終了時刻から離れた記録
            await db.commit()
    asyncio.run(seed())
    r = c.get("/api/audit/terminal-sessions", params={"device": f"stop-{tag}", "limit": 500}, headers=ctx["admin"])
    got = {x["id"]: x["recording_stopped"] for x in r.json()["items"]}
    assert got == {ids[0]: None, **dict.fromkeys(ids[1:], "limit")}
