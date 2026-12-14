"""認証情報プロファイル: 使っている機器の一覧と、別のプロファイルへのまとめての付け替えのテスト"""
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.exc import StaleDataError

from app.api import credential_profiles as profiles_api
from app.api import devices as devices_api
from app.api.deps import SESSION_REQUIRED
from app.main import app

PW = "password-1234"
ADMIN_PW = "initial-pass-123"


def login(c, u, p=PW):
    return {"Authorization": f"Bearer {c.post('/api/auth/token', data={'username': u, 'password': p}).json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        root = login(c, "admin", ADMIN_PW)
        t = uuid.uuid4().hex[:6]
        users = {}
        for key, role in (("owner", "admin"), ("usr", "admin"), ("other", "admin"), ("op", "operator"),
                          ("viewer", "viewer")):
            body = {"username": f"rs-{key}-{t}", "password": PW, "role": role}
            if role == "admin":
                body["confirm_password"] = ADMIN_PW
            u = c.post("/api/users/", json=body, headers=root).json()
            users[key] = {"id": u["id"], "name": u["username"], "h": login(c, u["username"])}
        # usr は「使用」のユーザーグループに入れる（プロファイルごとに共有するかを変える）
        g = c.post("/api/notifications/groups", json={"name": f"rs-use-{t}", "member_ids": [users["usr"]["id"]]},
                   headers=root).json()["id"]
        yield {"c": c, "root": root, "t": t, "users": users, "group": g,
               **{k: v["h"] for k, v in users.items()}}
        # 後片付け: 共有の DB に作った機器・プロファイル・グループ・ユーザーを消す
        for d in c.get("/api/devices/", headers=root).json():
            if d["name"].startswith("rs-"):
                c.delete(f"/api/devices/{d['id']}", headers=root)
        for p in c.get("/api/credential-profiles/", headers=root).json():
            if p["name"].startswith("rs-"):
                if not p["can_manage"]:
                    c.post(f"/api/credential-profiles/{p['id']}/takeover", headers=root)
                c.delete(f"/api/credential-profiles/{p['id']}", headers=root)
        for jh in c.get("/api/jump-hosts/", headers=root).json():
            if jh["name"].startswith("rs-"):
                c.delete(f"/api/jump-hosts/{jh['id']}", headers=root)
        for dg in c.get("/api/device-groups/", headers=root).json():
            if dg["name"].startswith("rs-"):
                c.delete(f"/api/device-groups/{dg['id']}", headers=root)
        c.delete(f"/api/notifications/groups/{g}", headers=root)
        for v in users.values():
            c.delete(f"/api/users/{v['id']}", headers=root)


def profile(ctx, name, use=False, h=None, manage=False):
    """owner のプロファイルを作る（use=True なら usr のグループに使用を、manage=True なら管理を許可する）"""
    c = ctx["c"]
    r = c.post("/api/credential-profiles/", headers=h or ctx["owner"], json={
        "name": f"rs-{name}-{uuid.uuid4().hex[:6]}", "username": "netops", "password": "Profile-Secret-1",
        "enable_secret": "Enable-Secret-1", "use_group_ids": [ctx["group"]] if use else [],
        "manage_group_ids": [ctx["group"]] if manage else []})
    assert r.status_code == 201, r.text
    return r.json()


def device(ctx, name, profile_id, **kw):
    r = ctx["c"].post("/api/devices/", headers=ctx["owner"], json={
        "name": f"rs-{name}-{uuid.uuid4().hex[:6]}", "hostname": "192.0.2.20", "platform": "cisco_ios",
        "credential_profile_id": profile_id, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def reassign(ctx, h, source, body):
    return ctx["c"].post(f"/api/credential-profiles/{source}/reassign", json=body, headers=h)


def profile_of(ctx, device_id):
    return ctx["c"].get(f"/api/devices/{device_id}", headers=ctx["root"]).json()["credential_profile_id"]


def audit_items(ctx, action, q):
    items = ctx["c"].get("/api/audit/logs", params={"action": action, "q": q, "limit": 200},
                         headers=ctx["root"]).json()["items"]
    for x in items:  # detail は JSON の文字列で返る
        x["detail"] = json.loads(x["detail"]) if isinstance(x["detail"], str) else x["detail"]
    return items


@pytest.fixture
def sent(monkeypatch):
    """所有者への通知（応答のあとに送るもの）を記録する"""
    calls = []

    async def fake(owner_id, title, body, facts):
        calls.append({"owner_id": owner_id, "title": title, "facts": dict(facts)})
        return {"sent": 1, "failed": 0}

    monkeypatch.setattr(devices_api, "notify_profile_owner", fake)
    return calls


# ---------------------------------------------------------------- 使っている機器の一覧


def test_使っている機器の一覧_閲覧者も見られて秘密は入らない(ctx):
    c = ctx["c"]
    a = profile(ctx, "list")
    dg = c.post("/api/device-groups/", json={"name": f"rs-g-{ctx['t']}"}, headers=ctx["root"]).json()
    d1 = device(ctx, "l1", a["id"], group_id=dg["id"])
    d2 = device(ctx, "l2", a["id"], is_active=False)
    for h in (ctx["viewer"], ctx["op"], ctx["other"]):  # 一覧と同じく、機器を閲覧できる人なら見られる
        r = c.get(f"/api/credential-profiles/{a['id']}/devices", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["total"] == 2 and [x["id"] for x in body["items"]] == sorted(
            [d1["id"], d2["id"]], key=lambda i: next(x["name"] for x in (d1, d2) if x["id"] == i))
        row = next(x for x in body["items"] if x["id"] == d1["id"])
        assert row["group_name"] == dg["name"] and row["hostname"] == "192.0.2.20" and row["is_active"] is True
        assert next(x for x in body["items"] if x["id"] == d2["id"])["is_active"] is False
        # 認証情報・暗号化された値は入れない（項目そのものが無い）
        assert set(row) == {"id", "name", "hostname", "platform", "group_id", "group_name", "is_active"}
        assert "Secret" not in r.text and "gAAAA" not in r.text and "netops" not in r.text


def test_使っている機器の一覧_ページ分けと上限(ctx):
    c = ctx["c"]
    a = profile(ctx, "page")
    ids = [device(ctx, f"p{i}", a["id"])["id"] for i in range(3)]
    url = f"/api/credential-profiles/{a['id']}/devices"
    first = c.get(url, params={"limit": 2}, headers=ctx["viewer"]).json()
    second = c.get(url, params={"limit": 2, "offset": 2}, headers=ctx["viewer"]).json()
    assert first["total"] == second["total"] == 3 and len(first["items"]) == 2 and len(second["items"]) == 1
    assert {x["id"] for x in first["items"] + second["items"]} == set(ids)
    assert c.get(url, params={"limit": 501}, headers=ctx["viewer"]).status_code == 422
    assert c.get(url, params={"limit": 0}, headers=ctx["viewer"]).status_code == 422
    assert c.get(url, params={"offset": 100_001}, headers=ctx["viewer"]).status_code == 422
    assert c.get(url, params={"offset": 100_000}, headers=ctx["viewer"]).status_code == 200
    assert c.get(url, params={"offset": -1}, headers=ctx["viewer"]).status_code == 422
    assert c.get("/api/credential-profiles/none/devices", headers=ctx["viewer"]).status_code == 404


# ---------------------------------------------------------------- 付け替え: 事前確認・実行・監査・通知


def test_事前確認は何も書かず_実行で全部を付け替える_監査ログと通知はまとめて1通(ctx, sent):
    a, b = profile(ctx, "src", use=True), profile(ctx, "dst", use=True)
    d1, d2 = device(ctx, "r1", a["id"]), device(ctx, "r2", a["id"])
    before = len(audit_items(ctx, "device.update", d1["name"]))
    r = reassign(ctx, ctx["usr"], a["id"], {"to_profile_id": b["id"]})  # 既定は事前確認
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dry_run"] is True and body["changed"] == 0 and body["errors"] == []
    assert {x["id"] for x in body["devices"]} == {d1["id"], d2["id"]} and body["target"]["name"] == b["name"]
    assert profile_of(ctx, d1["id"]) == a["id"] and profile_of(ctx, d2["id"]) == a["id"]
    assert audit_items(ctx, "credential_profile.reassign", a["name"]) == []
    assert len(audit_items(ctx, "device.update", d1["name"])) == before and sent == []

    r = reassign(ctx, ctx["usr"], a["id"], {"to_profile_id": b["id"], "dry_run": False})
    assert r.status_code == 200, r.text
    assert r.json()["changed"] == 2
    assert profile_of(ctx, d1["id"]) == b["id"] and profile_of(ctx, d2["id"]) == b["id"]
    # 機器ごとの device.update（1 台ずつの編集と同じ形 + via）と、まとめの 1 件
    for d in (d1, d2):
        logs = audit_items(ctx, "device.update", d["name"])
        assert len(logs) == before + 1
        detail = logs[0]["detail"]
        assert detail["via"] == "profile_reassign" and detail["credential_profile"] == b["name"]
        assert detail["from_profile"] == a["name"] and detail["credential_profile_id"] == b["id"]
    summary = audit_items(ctx, "credential_profile.reassign", a["name"])
    assert len(summary) == 1 and summary[0]["detail"]["devices"] == 2 and summary[0]["detail"]["to"] == b["name"]
    assert summary[0]["detail"]["mode"] == "all"
    assert "Secret" not in str(summary) and "Secret" not in str(audit_items(ctx, "device.update", d1["name"]))
    # 付け替え先の所有者へ、まとめて 1 通（機器の名前を載せる）
    assert len(sent) == 1 and sent[0]["owner_id"] == ctx["users"]["owner"]["id"]
    assert "まとめての付け替え" in sent[0]["title"]
    assert d1["name"] in sent[0]["facts"]["機器"] and d2["name"] in sent[0]["facts"]["機器"]
    # 機器の認証情報は空のまま（プロファイルのものを使う）
    got = ctx["c"].get(f"/api/devices/{d1['id']}", headers=ctx["root"]).json()
    assert got["credential_profile_name"] == b["name"] and got["username"] == "netops"


def test_選んだ機器だけを付け替える_自分のプロファイルなら通知しない(ctx, sent):
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    d1, d2 = device(ctx, "s1", a["id"]), device(ctx, "s2", a["id"])
    r = reassign(ctx, ctx["owner"], a["id"], {"to_profile_id": b["id"], "device_ids": [d2["id"]], "dry_run": False})
    assert r.status_code == 200 and r.json()["changed"] == 1, r.text
    assert profile_of(ctx, d1["id"]) == a["id"] and profile_of(ctx, d2["id"]) == b["id"]
    assert audit_items(ctx, "credential_profile.reassign", a["name"])[0]["detail"]["mode"] == "selected"
    assert sent == []  # 自分の操作は通知しない（1 台ずつの編集と同じ）


def test_付け替え先に使えないプロファイルは選べない_1台も変わらない(ctx):
    a = profile(ctx, "src", use=True)
    b = profile(ctx, "dst")  # usr には共有していない
    d1, d2 = device(ctx, "u1", a["id"]), device(ctx, "u2", a["id"])
    r = reassign(ctx, ctx["usr"], a["id"], {"to_profile_id": b["id"]})
    assert r.status_code == 200
    errs = r.json()["errors"]
    assert {e["device_id"] for e in errs} == {d1["id"], d2["id"]} and "使用できません" in errs[0]["reason"]
    r = reassign(ctx, ctx["usr"], a["id"], {"to_profile_id": b["id"], "dry_run": False})
    assert r.status_code == 403
    detail = r.json()["detail"]
    assert "何も変更していません" in detail["message"] and len(detail["errors"]) == 2
    assert profile_of(ctx, d1["id"]) == a["id"] and profile_of(ctx, d2["id"]) == a["id"]
    assert audit_items(ctx, "credential_profile.reassign", a["name"]) == []


def test_使えないプロファイルの機器は付け替えられない(ctx):
    a = profile(ctx, "src")  # usr には共有していない
    b = profile(ctx, "dst", use=True)
    d = device(ctx, "f1", a["id"])
    r = reassign(ctx, ctx["usr"], a["id"], {"to_profile_id": b["id"]})
    assert r.status_code == 200 and "付け替え元" in r.json()["errors"][0]["reason"]
    r = reassign(ctx, ctx["usr"], a["id"], {"to_profile_id": b["id"], "dry_run": False})
    assert r.status_code == 403 and "付け替え元" in r.json()["detail"]["errors"][0]["reason"]
    assert profile_of(ctx, d["id"]) == a["id"]
    # どちらも使えない人・オペレーター・閲覧者
    assert reassign(ctx, ctx["other"], a["id"], {"to_profile_id": b["id"], "dry_run": False}).status_code == 403
    for h in (ctx["op"], ctx["viewer"]):
        assert reassign(ctx, h, a["id"], {"to_profile_id": b["id"]}).status_code == 403
    assert profile_of(ctx, d["id"]) == a["id"]


def test_付け替え先の指定の検証(ctx):
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    d = device(ctx, "v1", a["id"])
    h = ctx["owner"]
    # プロファイルなし（機器ごとの認証情報）へは付け替えられない
    for bad in ({"to_profile_id": None}, {"to_profile_id": ""}, {}, {"to_profile_id": b["id"], "device_ids": []},
                {"to_profile_id": b["id"], "extra": 1}):
        assert reassign(ctx, h, a["id"], {**bad, "dry_run": False}).status_code == 422, bad
    assert reassign(ctx, h, a["id"], {"to_profile_id": "none"}).status_code == 422  # 事前確認
    assert reassign(ctx, h, a["id"], {"to_profile_id": "none", "dry_run": False}).status_code == 409  # 実行
    assert reassign(ctx, h, "none", {"to_profile_id": b["id"]}).status_code == 404
    # 同じプロファイルへの付け替えは何もしない
    r = reassign(ctx, h, a["id"], {"to_profile_id": a["id"], "dry_run": False})
    assert r.status_code == 200 and r.json()["changed"] == 0 and r.json()["devices"] == []
    assert audit_items(ctx, "credential_profile.reassign", a["name"]) == [] and profile_of(ctx, d["id"]) == a["id"]


def test_上限(ctx, monkeypatch):
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    ids = [device(ctx, f"m{i}", a["id"])["id"] for i in range(3)]
    h = ctx["owner"]
    too_many = [str(uuid.uuid4()) for _ in range(profiles_api.MAX_REASSIGN + 1)]
    assert reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "device_ids": too_many}).status_code == 422
    monkeypatch.setattr(profiles_api, "MAX_REASSIGN", 2)
    r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "dry_run": False})  # 全部 = 3 台
    assert r.status_code == 422 and "2 台まで" in r.json()["detail"]
    assert reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "device_ids": ids[:2], "dry_run": False}).status_code == 200
    assert [profile_of(ctx, i) for i in ids] == [b["id"], b["id"], a["id"]]


# ---------------------------------------------------------------- 同時の変更・途中の失敗


def test_確認のあとで機器が変わった消えたら409_何も変えない(ctx):
    c, h = ctx["c"], ctx["owner"]
    a, b, other = profile(ctx, "src"), profile(ctx, "dst"), profile(ctx, "oth")
    d1, d2, d3 = device(ctx, "c1", a["id"]), device(ctx, "c2", a["id"]), device(ctx, "c3", a["id"])
    ids = [d1["id"], d2["id"], d3["id"]]
    # 確認のあとで、別の操作が 1 台を別のプロファイルへ移し、1 台を消した
    assert c.put(f"/api/devices/{d2['id']}", json={"credential_profile_id": other["id"]}, headers=h).status_code == 200
    assert c.delete(f"/api/devices/{d3['id']}", headers=h).status_code == 204
    r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "device_ids": ids})
    reasons = {e["device_id"]: e["reason"] for e in r.json()["errors"]}
    assert "使っていません" in reasons[d2["id"]] and "見つかりません" in reasons[d3["id"]]
    r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "device_ids": ids, "dry_run": False})
    assert r.status_code == 409 and "やり直して" in r.json()["detail"], r.text
    assert profile_of(ctx, d1["id"]) == a["id"] and profile_of(ctx, d2["id"]) == other["id"]


def _snapshot(ctx, ids):
    return [profile_of(ctx, i) for i in ids]


def _fail_second_apply(monkeypatch, exc):
    """2 台目の付け替えを、実物を呼んで実際に書いたあとで失敗させる"""
    real, calls = devices_api._apply_device_update, []

    async def failing(*a, **kw):
        calls.append(1)
        out = await real(*a, **kw)
        if len(calls) == 2:
            await a[0].flush()
            raise exc
        return out

    monkeypatch.setattr(devices_api, "_apply_device_update", failing)
    return calls


class _LockError(Exception):
    """PostgreSQL のロックの衝突に見せかけた元の例外（asyncpg のアダプターと同じく pgcode を持つ）"""

    def __init__(self, code):
        super().__init__(code)
        self.pgcode = code


@pytest.mark.parametrize("exc,status", [
    (devices_api.HTTPException(status_code=422, detail="テスト用の失敗"), 422),
    (devices_api.HTTPException(status_code=403, detail="テスト用の拒否"), 403),
    (devices_api.HTTPException(status_code=404, detail="Device not found"), 409),
    (StaleDataError("gone"), 409),
    (IntegrityError("x", None, Exception("fk")), 409),
    (OperationalError("x", None, _LockError("40P01")), 409),  # デッドロック
    (OperationalError("x", None, _LockError("55P03")), 409),  # ロックの時間切れ
    (DBAPIError("x", None, _LockError("40001")), 409),  # 直列化の失敗
])
def test_途中の1台で失敗したら何も残らない_通知も監査ログも無い(ctx, monkeypatch, sent, exc, status):
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    devs = [device(ctx, f"x{i}", a["id"]) for i in range(3)]
    ids = [d["id"] for d in devs]
    calls = _fail_second_apply(monkeypatch, exc)
    r = reassign(ctx, ctx["owner"], a["id"], {"to_profile_id": b["id"], "dry_run": False})
    assert r.status_code == status and len(calls) == 2, r.text
    assert "何も変更していません" in str(r.json()["detail"]) and "Device not found" not in r.text
    monkeypatch.undo()
    assert _snapshot(ctx, ids) == [a["id"]] * 3
    assert audit_items(ctx, "credential_profile.reassign", a["name"]) == []
    for d in devs:  # 1 台目の device.update も残っていない
        assert audit_items(ctx, "device.update", d["name"]) == []
    assert sent == []


def test_ロックの衝突でないDBのエラーはそのまま上げて何も残らない(ctx, monkeypatch, sent):
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    devs = [device(ctx, f"o{i}", a["id"]) for i in range(2)]
    _fail_second_apply(monkeypatch, OperationalError("x", None, _LockError("08006")))
    with TestClient(app, raise_server_exceptions=False) as c2:
        r = c2.post(f"/api/credential-profiles/{a['id']}/reassign", headers=ctx["owner"],
                    json={"to_profile_id": b["id"], "dry_run": False})
    assert r.status_code == 500
    monkeypatch.undo()
    assert _snapshot(ctx, [d["id"] for d in devs]) == [a["id"]] * 2 and sent == []
    assert audit_items(ctx, "device.update", devs[0]["name"]) == []


def test_予期しない例外でも何も残らない(ctx, monkeypatch, sent):
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    devs = [device(ctx, f"e{i}", a["id"]) for i in range(2)]
    _fail_second_apply(monkeypatch, RuntimeError("テスト用の予期しない失敗"))
    with pytest.raises(RuntimeError):
        reassign(ctx, ctx["owner"], a["id"], {"to_profile_id": b["id"], "dry_run": False})
    monkeypatch.undo()
    assert _snapshot(ctx, [d["id"] for d in devs]) == [a["id"]] * 2 and sent == []
    assert audit_items(ctx, "device.update", devs[0]["name"]) == []
    assert audit_items(ctx, "credential_profile.reassign", a["name"]) == []


def test_ロックの衝突の判定():
    assert profiles_api._is_lock_conflict(OperationalError("x", None, _LockError("40P01")))
    assert not profiles_api._is_lock_conflict(OperationalError("x", None, _LockError("23503")))
    inner = _LockError("55P03")
    wrapped = Exception("adapted")
    wrapped.__cause__ = inner  # asyncpg のアダプターの元の例外（sqlstate）
    inner.sqlstate, inner.pgcode = "55P03", None
    assert profiles_api._is_lock_conflict(DBAPIError("x", None, wrapped))


def test_最後のcommitで付け替え先が消えていたら409_何も残らない(ctx, monkeypatch):
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    ids = [device(ctx, f"y{i}", a["id"])["id"] for i in range(2)]
    real_commit = AsyncSession.commit

    async def commit(self, *a_, **kw):
        await self.flush()
        raise IntegrityError("x", None, Exception("fk"))  # 外部キー違反（付け替え先がほかの操作で消えた）

    monkeypatch.setattr(AsyncSession, "commit", commit)
    r = reassign(ctx, ctx["owner"], a["id"], {"to_profile_id": b["id"], "dry_run": False})
    monkeypatch.setattr(AsyncSession, "commit", real_commit)
    assert r.status_code == 409 and "やり直して" in r.json()["detail"]
    assert _snapshot(ctx, ids) == [a["id"]] * 2


def test_重複した指定は1台として扱う_接続先は変わらない(ctx):
    c, h = ctx["c"], ctx["owner"]
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    jh = c.post("/api/jump-hosts/", headers=ctx["root"], json={
        "name": f"rs-jh-{uuid.uuid4().hex[:6]}", "hostname": "192.0.2.250", "username": "jump", "password": "Jump-Pw-1"})
    assert jh.status_code == 201, jh.text
    d1 = device(ctx, "k1", a["id"], port=2222, jump_host_id=jh.json()["id"], hostname="192.0.2.41")
    d2 = device(ctx, "k2", a["id"])
    before = {d["id"]: c.get(f"/api/devices/{d['id']}", headers=h).json() for d in (d1, d2)}
    r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "device_ids": [d1["id"], d1["id"], d2["id"]],
                                   "dry_run": False})
    assert r.status_code == 200 and r.json()["changed"] == 2 and len(r.json()["devices"]) == 2, r.text
    for d in (d1, d2):
        assert len(audit_items(ctx, "device.update", d["name"])) == 1
        after = c.get(f"/api/devices/{d['id']}", headers=h).json()
        for k in ("hostname", "port", "jump_host_id", "group_id", "is_active", "name", "platform"):
            assert after[k] == before[d["id"]][k], k
        assert after["credential_profile_id"] == b["id"]


def test_付け替え先は管理の共有でもよい(ctx):
    a = profile(ctx, "src", use=True)
    b = profile(ctx, "dst", manage=True)
    d = device(ctx, "g1", a["id"])
    r = reassign(ctx, ctx["usr"], a["id"], {"to_profile_id": b["id"], "dry_run": False})
    assert r.status_code == 200 and r.json()["changed"] == 1, r.text
    assert profile_of(ctx, d["id"]) == b["id"]


def test_全部を指定した実行で事前確認の台数と違えば409(ctx):
    h = ctx["owner"]
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    d1 = device(ctx, "n1", a["id"])
    assert reassign(ctx, h, a["id"], {"to_profile_id": b["id"]}).json()["devices"][0]["id"] == d1["id"]  # 1 台
    d2 = device(ctx, "n2", a["id"])  # 事前確認のあとで増えた
    r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "expected_count": 1, "dry_run": False})
    assert r.status_code == 409 and "やり直して" in r.json()["detail"]
    assert profile_of(ctx, d1["id"]) == a["id"] and profile_of(ctx, d2["id"]) == a["id"]
    r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "expected_count": 2, "dry_run": False})
    assert r.status_code == 200 and r.json()["changed"] == 2
    assert reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "expected_count": -1}).status_code == 422
    # expected_count は device_ids を省いたときだけ（一緒に指定すると 422）
    r = reassign(ctx, h, b["id"], {"to_profile_id": a["id"], "device_ids": [d1["id"]], "expected_count": 1,
                                   "dry_run": False})
    assert r.status_code == 422 and profile_of(ctx, d1["id"]) == b["id"]


def test_事前確認のあとで付け替え先が消えたら実行は409_事前確認は422(ctx):
    c, h = ctx["c"], ctx["owner"]
    a, b = profile(ctx, "src"), profile(ctx, "dst")
    d = device(ctx, "z1", a["id"])
    assert reassign(ctx, h, a["id"], {"to_profile_id": b["id"]}).status_code == 200
    assert c.delete(f"/api/credential-profiles/{b['id']}", headers=h).status_code == 204  # ほかの操作が消した
    r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "dry_run": False})
    assert r.status_code == 409 and "やり直して" in r.json()["detail"], r.text
    r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"]})
    assert r.status_code == 422 and "存在しません" in r.json()["detail"]
    assert profile_of(ctx, d["id"]) == a["id"]


# ---------------------------------------------------------------- API トークン


def test_APIトークン_一覧は使えて_付け替えはログインが必要(ctx):
    c, root = ctx["c"], ctx["root"]
    a, b = profile(ctx, "src", h=root), profile(ctx, "dst", h=root)
    d = ctx["c"].post("/api/devices/", headers=root, json={
        "name": f"rs-tk-{uuid.uuid4().hex[:6]}", "hostname": "192.0.2.21", "platform": "cisco_ios",
        "credential_profile_id": a["id"]}).json()
    made = []
    try:
        for scope in ("full", "read"):
            r = c.post("/api/auth/tokens", json={"name": f"rs-{scope}", "scope": scope, "days": 1,
                                                 "password": ADMIN_PW}, headers=root)
            assert r.status_code == 201, r.text
            made.append(r.json()["id"])
            h = {"Authorization": f"Bearer {r.json()['token']}"}
            got = c.get(f"/api/credential-profiles/{a['id']}/devices", headers=h)
            assert got.status_code == 200 and got.json()["total"] == 1
            for dry in (True, False):
                r = reassign(ctx, h, a["id"], {"to_profile_id": b["id"], "dry_run": dry})
                assert r.status_code == 403 and r.json()["detail"] == SESSION_REQUIRED, r.text
        assert profile_of(ctx, d["id"]) == a["id"]
    finally:
        for i in made:
            c.delete(f"/api/auth/tokens/{i}", headers=root)


# ---------------------------------------------------------------- PostgreSQL で 2 つのセッションを使った確かめ


def _pg_reassign(scenario):
    """一時的な PostgreSQL 16 に表を作り、付け替え（session A）と、ほかの操作（session X）を同時に動かす"""
    import asyncio

    from fastapi import BackgroundTasks, HTTPException
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from test_metrics import _pg_server

    from app.models.base import Base
    from app.models.device import CredentialProfile, Device
    from app.models.user import User
    from app.services.audit import Audit

    port, stop = _pg_server()

    async def go():
        engine = create_async_engine(f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres")
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            mk = async_sessionmaker(engine, expire_on_commit=False)
            ids = {k: str(uuid.uuid4()) for k in ("user", "src", "dst", "d", "e")}
            async with mk() as db:
                db.add(User(id=ids["user"], username="pg-admin", hashed_password="x", role="admin"))
                await db.flush()
                for k in ("src", "dst"):
                    db.add(CredentialProfile(id=ids[k], name=f"pg-{k}", username="netops", password="Pw-1",
                                             owner_id=ids["user"]))
                await db.flush()
                db.add(Device(id=ids["d"], name="pg-d", hostname="192.0.2.60", platform="cisco_ios",
                              credential_profile_id=ids["src"]))
                db.add(Device(id=ids["e"], name="pg-e", hostname="192.0.2.61", platform="cisco_ios",
                              username="u", password="Pw-2"))
                await db.commit()
            async with mk() as x, mk() as a:
                await x.execute(text("BEGIN"))
                await scenario(x, ids)  # ほかの操作（コミットせずにロックを持ったまま）
                await a.execute(text("SET lock_timeout = '1s'"))
                user = await a.get(User, ids["user"])
                payload = profiles_api.ReassignRequest(to_profile_id=ids["dst"], dry_run=False)
                try:
                    out = await profiles_api.reassign_devices(ids["src"], payload, BackgroundTasks(), a,
                                                              Audit(a, user, None))
                    result = ("ok", out.changed)
                except HTTPException as e:
                    result = (e.status_code, e.detail)
                await x.rollback()
            async with mk() as db:
                now = (await db.execute(text("SELECT credential_profile_id FROM devices WHERE id = :i"),
                                        {"i": ids["d"]})).scalar()
            return result, now == ids["dst"]
        finally:
            await engine.dispose()

    try:
        return asyncio.run(go())
    finally:
        stop()


def test_postgresql_同時に機器を付け替え先へ移す操作とぶつからない():
    """ほかの操作が機器を付け替え先 T へ移している最中（外部キーの確かめで T の行に KEY SHARE）でも、付け替えは T を
    FOR NO KEY UPDATE（削除と、プロファイルの行の更新＝引き継ぎ・編集を待たせる。機器の編集の外部キーの確かめとは
    ぶつからない）で押さえるので待たずに進む（FOR UPDATE だと待ってデッドロック・時間切れになりうる）"""
    from sqlalchemy import text

    async def scenario(x, ids):
        await x.execute(text("UPDATE devices SET credential_profile_id = :t, username = NULL, password = NULL "
                             "WHERE id = :e"), {"t": ids["dst"], "e": ids["e"]})

    result, moved = _pg_reassign(scenario)
    assert result == ("ok", 1) and moved


def test_postgresql_機器の行のロックが取れなければ409で何も変えない():
    from sqlalchemy import text

    async def scenario(x, ids):
        await x.execute(text("SELECT id FROM devices WHERE id = :d FOR UPDATE"), {"d": ids["d"]})

    result, moved = _pg_reassign(scenario)
    assert result[0] == 409 and "やり直して" in result[1] and not moved
