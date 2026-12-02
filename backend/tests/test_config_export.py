"""最新コンフィグの一括ダウンロード（POST /api/configs/export）のテスト

テスト用の DB・コンフィグのリポジトリはファイルをまたいで共有なので、ほかのテストの機器の数には左右されないように、
「自分が作った機器が含まれるか」「自分のグループの中身がちょうど合うか」で確かめる
"""
import asyncio
import csv
import io
import json
import threading
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.services import config_export as ce
from app.services import config_service as cs


@pytest.fixture(scope="module")
def client():
    from unittest import mock
    with mock.patch("app.api.devices.collect_device_config"), mock.patch("app.api.devices.collect_all_devices"), \
            TestClient(app) as c:
        yield c


def _login(c, username, password):
    r = c.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def env(client):
    admin = _login(client, "admin", "initial-pass-123")
    for name, role in [("cfgexp-view", "viewer"), ("cfgexp-op", "operator")]:
        r = client.post("/api/users/", json={"username": name, "password": "password-1234", "role": role}, headers=admin)
        assert r.status_code == 201, r.text
    groups = {}
    for gname in ("cfgexp-拠点A", "cfgexp-拠点B"):
        r = client.post("/api/device-groups/", json={"name": gname}, headers=admin)
        assert r.status_code == 201, r.text
        groups[gname] = r.json()["id"]
    made: list[str] = []

    def dev(name, host, group=None, config="hostname x\nsnmp-server community secret-ro RO\n", **kw):
        r = client.post("/api/devices/", json=dict(name=name, hostname=host, platform="cisco_ios", username="u",
                                                   password="p", group_id=group, **kw), headers=admin)
        assert r.status_code == 201, r.text
        did = r.json()["id"]
        made.append(did)
        if config is not None:
            cs.save_config(did, config, "manual")
        return did

    ids = {
        "a1": dev("cfgexp-A1", "192.0.2.11", groups["cfgexp-拠点A"], "hostname Core-SW01\n"),
        "a2": dev("cfgexp-A2", "192.0.2.12", groups["cfgexp-拠点A"], "hostname a2\n"),
        "b1": dev("cfgexp-B1", "192.0.2.21", groups["cfgexp-拠点B"], "hostname b1\n"),
        "none": dev("cfgexp-未分類", "192.0.2.31", None, "hostname none\n"),
        "empty": dev("cfgexp-収集前", "192.0.2.32", groups["cfgexp-拠点B"], None),
        "off": dev("cfgexp-無効", "192.0.2.33", groups["cfgexp-拠点B"], "hostname off\n", is_active=False),
    }
    yield {"admin": admin, "viewer": _login(client, "cfgexp-view", "password-1234"), "groups": groups, "ids": ids,
           "dev": dev}
    for did in made:
        client.delete(f"/api/devices/{did}", headers=admin)
    for gid in groups.values():
        client.delete(f"/api/device-groups/{gid}", headers=admin)


@pytest.fixture(autouse=True)
def _clean_slots():
    ce._running.clear()
    yield
    ce._running.clear()


def _export(client, headers, **body):
    return client.post("/api/configs/export", json=body, headers=headers)


def _zip(r) -> zipfile.ZipFile:
    assert r.status_code == 200, r.text
    return zipfile.ZipFile(io.BytesIO(r.content))


def _rows(z: zipfile.ZipFile) -> dict[str, dict]:
    text = z.read(ce.LIST_NAME).decode("utf-8-sig")
    return {row["機器名"]: row for row in csv.DictReader(io.StringIO(text))}


def _cfgs(z) -> list[str]:
    return [n for n in z.namelist() if n.endswith(".cfg")]


# ---------------------------------------------------------------- 対象の 3 通りと中身


def test_all_devices_contains_mine_and_headers(client, env):
    r = _export(client, env["viewer"], scope="all")  # 閲覧者でも保存できる（1 台分のダウンロードと同じ権限）
    z = _zip(r)
    assert r.headers["content-type"] == "application/zip"
    assert r.headers["content-disposition"].startswith('attachment; filename="netconfig-configs-')
    import re
    assert re.search(r'netconfig-configs-\d{8}-\d{4}\.zip"', r.headers["content-disposition"])
    assert int(r.headers["content-length"]) == len(r.content)
    assert z.namelist()[0] == ce.LIST_NAME  # 一覧が先頭
    names = z.namelist()
    assert "cfgexp-拠点A/cfgexp-A1.cfg" in names and "cfgexp-拠点B/cfgexp-B1.cfg" in names
    assert "_未分類/cfgexp-未分類.cfg" in names
    assert "cfgexp-拠点B/cfgexp-無効.cfg" in names  # 無効な機器もコンフィグがあれば含める
    assert z.read("cfgexp-拠点A/cfgexp-A1.cfg").decode() == "hostname Core-SW01\n"
    assert ce.NOTICE_NAME in names and "注意" in z.read(ce.NOTICE_NAME).decode()


def test_list_csv_and_missing_config(client, env):
    z = _zip(_export(client, env["admin"], scope="all"))
    rows = _rows(z)
    a1 = rows["cfgexp-A1"]
    full = cs.get_config_version(env["ids"]["a1"])
    assert a1["ホスト / IP"] == "192.0.2.11" and a1["グループ"] == "cfgexp-拠点A" and a1["状態"] == "OK"
    assert a1["世代"] == full["full_hash"][:7] and a1["ファイルのパス"] == "cfgexp-拠点A/cfgexp-A1.cfg"
    assert a1["機種"] == "Cisco IOS" or a1["機種"]
    assert len(a1["最新の収集日時"]) == 19
    empty = rows["cfgexp-収集前"]
    assert empty["状態"] == "コンフィグなし" and empty["ファイルのパス"] == "" and empty["世代"] == ""
    assert "cfgexp-拠点B/cfgexp-収集前.cfg" not in z.namelist()  # ファイルは作らない
    assert rows["cfgexp-無効"]["状態"] == "OK"


def test_groups_scope_exact(client, env):
    gA, gB = env["groups"]["cfgexp-拠点A"], env["groups"]["cfgexp-拠点B"]
    z = _zip(_export(client, env["admin"], scope="groups", group_ids=[gA]))
    assert sorted(_cfgs(z)) == ["cfgexp-拠点A/cfgexp-A1.cfg", "cfgexp-拠点A/cfgexp-A2.cfg"]
    z = _zip(_export(client, env["admin"], scope="groups", group_ids=[gA, gB, "none"]))
    assert "cfgexp-拠点B/cfgexp-B1.cfg" in _cfgs(z) and "_未分類/cfgexp-未分類.cfg" in _cfgs(z)
    assert set(_rows(z)) >= {"cfgexp-収集前", "cfgexp-A1"}
    z = _zip(_export(client, env["admin"], scope="groups", group_ids=["none"]))
    assert "_未分類/cfgexp-未分類.cfg" in _cfgs(z) and not any(n.startswith("cfgexp-拠点") for n in z.namelist())


def test_devices_scope_exact(client, env):
    ids = env["ids"]
    z = _zip(_export(client, env["admin"], scope="devices", device_ids=[ids["a1"], ids["none"], ids["empty"]]))
    assert sorted(_cfgs(z)) == ["_未分類/cfgexp-未分類.cfg", "cfgexp-拠点A/cfgexp-A1.cfg"]
    assert set(_rows(z)) == {"cfgexp-A1", "cfgexp-未分類", "cfgexp-収集前"}


def test_bad_selection(client, env):
    h = env["admin"]
    assert _export(client, h, scope="groups", group_ids=[]).status_code == 422
    assert _export(client, h, scope="devices", device_ids=[]).status_code == 422
    assert _export(client, h, scope="groups", group_ids=["nope"]).status_code == 422
    assert _export(client, h, scope="devices", device_ids=[env["ids"]["a1"], "nope"]).status_code == 422
    assert _export(client, h, scope="what").status_code == 422
    assert ce._running == {}  # 失敗しても枠を返している


# ---------------------------------------------------------------- ファイル名の無害化

def test_path_sanitizing_and_duplicates(client, env):
    mk = env["dev"]
    ids = [
        mk("../../etc/passwd", "192.0.2.41"), mk("/abs/path", "192.0.2.42"), mk("ctl\x07\x1bname", "192.0.2.43"),
        mk("..", "192.0.2.44"), mk(".hidden", "192.0.2.45"), mk("a/b", "192.0.2.46"), mk("a_b", "192.0.2.47"),
        mk("A_B", "192.0.2.48"), mk("x" * 128, "192.0.2.49"), mk("trail. ", "192.0.2.50"),
    ]
    z = _zip(_export(client, env["admin"], scope="devices", device_ids=ids))
    cfgs = _cfgs(z)
    assert len(cfgs) == len(ids)
    for n in cfgs:
        assert n.startswith("_未分類/") and n.count("/") == 1  # 入れ子のパスにならない
        assert not n.startswith("/") and ".." not in n.split("/") and not n.split("/")[-1].startswith(".")
        assert not any(ord(ch) < 32 or ord(ch) == 127 for ch in n)
        assert len(n.split("/")[-1]) <= 130
    assert len({n.lower() for n in cfgs}) == len(cfgs)  # 大文字小文字の違いも含めて重ならない
    # a/b・a_b・A_B はどれも a_b になる（大文字小文字の違いも同じ名前として扱う）ので、-2・-3 を付けて分ける
    assert {n.lower() for n in cfgs if n.lower().startswith("_未分類/a_b")} == {
        "_未分類/a_b.cfg", "_未分類/a_b-2.cfg", "_未分類/a_b-3.cfg"}
    # 一覧のパスは ZIP の中の実際の名前と合う
    assert {r["ファイルのパス"] for r in _rows(z).values() if r["状態"] == "OK"} == set(cfgs)
    for did in ids:
        client.delete(f"/api/devices/{did}", headers=env["admin"])


def test_group_name_is_sanitized(client, env):
    r = client.post("/api/device-groups/", json={"name": "../東京/本社:1"}, headers=env["admin"])
    gid = r.json()["id"]
    did = env["dev"]("cfgexp-g", "192.0.2.60", gid)
    z = _zip(_export(client, env["admin"], scope="groups", group_ids=[gid]))
    assert _cfgs(z) == ["_東京_本社_1/cfgexp-g.cfg"]
    assert all(".." not in n.split("/") for n in z.namelist())
    client.delete(f"/api/devices/{did}", headers=env["admin"])
    client.delete(f"/api/device-groups/{gid}", headers=env["admin"])


def test_layout_function_unit():
    t = [ce.Target(str(i), n, "h", "cisco_ios", None) for i, n in enumerate(["x", "X", "x"])]
    assert sorted(p.lower() for p in ce.layout(t)) == ["_未分類/x-2.cfg", "_未分類/x-3.cfg", "_未分類/x.cfg"]


# ---------------------------------------------------------------- 権限・監査・API トークン

def test_auth_required(client, env):
    assert client.post("/api/configs/export", json={"scope": "all"}).status_code == 401


def test_audit_log(client, env):
    admin = env["admin"]
    r = _export(client, admin, scope="devices", device_ids=[env["ids"]["a1"], env["ids"]["empty"]])
    assert r.status_code == 200
    log = client.get("/api/audit/logs", params={"action": "config.export"}, headers=admin).json()["items"][0]
    assert log["username"] == "admin" and log["action"] == "config.export"
    d = json.loads(log["detail"])
    assert d["scope"] == "devices" and d["devices"] == 2 and d["files"] == 1 and d["no_config"] == 1
    assert d["bytes"] == len(r.content) and d["raw_bytes"] == len("hostname Core-SW01\n")
    assert "config.export" in client.get("/api/audit/actions", headers=admin).json()


def test_api_token(client, env):
    for scope, status in (("full", 200), ("read", 403)):  # 範囲が read のトークンは GET しか使えない
        r = client.post("/api/auth/tokens", json={"name": f"exp-{scope}", "scope": scope, "days": 1,
                                                    "password": "initial-pass-123"}, headers=env["admin"])
        assert r.status_code == 201, r.text
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        assert _export(client, h, scope="devices", device_ids=[env["ids"]["a1"]]).status_code == status


# ---------------------------------------------------------------- 同時実行・上限・後始末

def test_concurrency_limits(client, env):
    me = client.get("/api/auth/me", headers=env["admin"]).json()["id"]
    ce._running[me] = 1  # 自分の前の保存が終わっていない
    r = _export(client, env["admin"], scope="all")
    assert r.status_code == 429 and "前の" in r.json()["detail"]
    ce._running.clear()
    ce._running.update({"other-1": 1, "other-2": 1})  # 全体で上限（既定 2）
    r = _export(client, env["admin"], scope="all")
    assert r.status_code == 429 and "ほかの人" in r.json()["detail"]
    assert ce._running == {"other-1": 1, "other-2": 1}  # 断られても数は増えない
    ce._running.clear()
    assert _export(client, env["admin"], scope="devices", device_ids=[env["ids"]["a1"]]).status_code == 200
    assert ce._running == {}  # 終われば枠が戻る


def test_too_large(client, env, monkeypatch):
    monkeypatch.setattr(ce, "max_bytes", lambda: 10)
    r = _export(client, env["admin"], scope="devices", device_ids=[env["ids"]["a1"], env["ids"]["a2"]])
    assert r.status_code == 413 and "大きすぎ" in r.json()["detail"]
    assert ce._running == {}


def test_default_limit_setting():
    assert settings.CONFIG_EXPORT_MAX_MB == 500 and settings.CONFIG_EXPORT_MAX_CONCURRENT == 2


class _Spy:
    """tempfile.TemporaryFile で作られた一時ファイルを覚えておく"""
    def __init__(self, monkeypatch):
        import tempfile
        self.files = []
        real = tempfile.TemporaryFile

        def make(*a, **kw):
            f = real(*a, **kw)
            self.files.append(f)
            return f
        monkeypatch.setattr(ce.tempfile, "TemporaryFile", make)


def test_temp_file_closed_after_success_and_failure(client, env, monkeypatch):
    spy = _Spy(monkeypatch)
    assert _export(client, env["admin"], scope="devices", device_ids=[env["ids"]["a1"]]).status_code == 200
    monkeypatch.setattr(ce, "max_bytes", lambda: 10)
    assert _export(client, env["admin"], scope="devices", device_ids=[env["ids"]["a1"]]).status_code == 413
    assert len(spy.files) == 2 and all(f.closed for f in spy.files)


def test_build_cancel_closes_file(env, monkeypatch):
    spy = _Spy(monkeypatch)
    ev = threading.Event()
    ev.set()
    t = [ce.Target(env["ids"]["a1"], "cfgexp-A1", "192.0.2.11", "cisco_ios", None)]
    with pytest.raises(ce.ExportCancelled):
        ce.build_zip(t, ev)
    assert len(spy.files) == 1 and spy.files[0].closed


class _Req:
    """is_disconnected が決まった値を返す偽の request"""
    def __init__(self, disconnected=False):
        self.disconnected = disconnected

    async def is_disconnected(self):
        return self.disconnected


def _direct(env, fn):
    """エンドポイントの関数を、偽の request で直接呼ぶ（fn(api, db, admin_user, audit_cls)）"""
    from sqlalchemy import select

    from app.api import configs as api
    from app.core.database import AsyncSessionLocal
    from app.models.user import User
    from app.services.audit import Audit

    async def run():
        async with AsyncSessionLocal() as db:
            admin = (await db.execute(select(User).where(User.username == "admin"))).scalar_one()
            return await fn(api, db, admin, Audit(db, admin, None))
    return asyncio.run(run())


def test_cancel_midway_stops_thread_and_releases(env, monkeypatch):
    """処理の取り消し（ハンドラーの cancel）: スレッドが途中で止まり、一時ファイルが閉じ、枠が戻る"""
    spy = _Spy(monkeypatch)
    started, go = threading.Event(), threading.Event()
    real = ce.read_meta

    def slow(device_id):
        started.set()
        go.wait(5)
        return real(device_id)

    monkeypatch.setattr(ce, "read_meta", slow)

    async def fn(api, db, admin, audit):
        body = api.ExportRequest(scope="devices", device_ids=[env["ids"]["a1"], env["ids"]["a2"]])
        task = asyncio.ensure_future(api.export_configs(body, _Req(), db, audit, admin))
        while not started.is_set():
            await asyncio.sleep(0.01)
        task.cancel()
        go.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        for _ in range(200):
            if not ce._running and spy.files and spy.files[0].closed:
                break
            await asyncio.sleep(0.02)
    _direct(env, fn)
    assert ce._running == {} and spy.files and all(f.closed for f in spy.files)


def test_disconnect_is_noticed_while_building(env, monkeypatch):
    """取り消されなくても、1 秒ごとの確認で切断に気づき、スレッドを止めて枠と一時ファイルを返す"""
    from app.api import configs as api
    monkeypatch.setattr(api, "DISCONNECT_CHECK_SEC", 0.05)
    spy = _Spy(monkeypatch)
    started, go = threading.Event(), threading.Event()
    seen = []
    real = ce.read_meta

    def slow(device_id):
        started.set()
        go.wait(5)
        seen.append(device_id)
        return real(device_id)

    monkeypatch.setattr(ce, "read_meta", slow)
    req = _Req(disconnected=True)

    async def fn(api_, db, admin, audit):
        body = api_.ExportRequest(scope="devices", device_ids=[env["ids"]["a1"], env["ids"]["a2"], env["ids"]["b1"]])
        task = asyncio.ensure_future(api_.export_configs(body, req, db, audit, admin))
        res = await asyncio.wait_for(task, 5)  # スレッドの完了を待たずに返る
        assert res.status_code == 499
        assert ce._running  # スレッドが終わるまで枠は返さない
        go.set()
        for _ in range(200):
            if not ce._running and spy.files and spy.files[0].closed:
                break
            await asyncio.sleep(0.02)
    _direct(env, fn)
    assert len(seen) == 1  # 最初の機器で止まり、残りの機器は読まない
    assert ce._running == {} and all(f.closed for f in spy.files)


def test_slot_is_kept_until_response_is_sent(env):
    """枠は、ZIP を作り終えた時点ではなく、応答を送り終えた（途中で切れた・一度も読まれない）ときに返す"""
    import gc

    async def fn(api, db, admin, audit):
        def body():
            return api.ExportRequest(scope="devices", device_ids=[env["ids"]["a1"]])
        # 1. 最後まで読む
        r = await api.export_configs(body(), _Req(), db, audit, admin)
        assert ce._running == {admin.id: 1}  # 作り終えても、まだ送っていない
        with pytest.raises(HTTPException) as busy:  # 次の保存は断られる
            await api.export_configs(body(), _Req(), db, audit, admin)
        assert busy.value.status_code == 429
        data = b"".join([c async for c in r.body_iterator])
        assert zipfile.ZipFile(io.BytesIO(data)).namelist()[0] == ce.LIST_NAME
        assert ce._running == {}
        # 2. 送信の途中で切れた（読みかけで閉じる）
        r = await api.export_configs(body(), _Req(), db, audit, admin)
        it = r.body_iterator
        await it.__anext__()
        await it.aclose()
        assert ce._running == {}
        # 3. 一度も読まれずに捨てられた
        r = await api.export_configs(body(), _Req(), db, audit, admin)
        assert ce._running == {admin.id: 1}
        del r
        gc.collect()
        assert ce._running == {}
        # 4. 背景処理（送信後の後始末）でも返る
        r = await api.export_configs(body(), _Req(), db, audit, admin)
        await r.background()
        assert ce._running == {}
    from fastapi import HTTPException
    _direct(env, fn)


def test_slot_released_on_errors(client, env, monkeypatch):
    assert _export(client, env["admin"], scope="devices", device_ids=["nope"]).status_code == 422
    assert ce._running == {}
    monkeypatch.setattr(ce, "max_bytes", lambda: 1)
    assert _export(client, env["admin"], scope="all").status_code == 413
    assert ce._running == {}
    monkeypatch.undo()
    real = ce.read_content
    monkeypatch.setattr(ce, "read_content", lambda *a: None)
    assert _export(client, env["admin"], scope="devices", device_ids=[env["ids"]["a1"]]).status_code == 409
    assert ce._running == {}
    monkeypatch.setattr(ce, "read_content", real)
    monkeypatch.setattr(ce, "build_zip", lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
    with TestClient(app, raise_server_exceptions=False) as c2:
        assert _export(c2, env["admin"], scope="all").status_code == 500
    assert ce._running == {}


# ---------------------------------------------------------------- 監査の detail・Windows の予約名・パスの長さ

def test_audit_detail_lists_what_was_exported(client, env):
    ids = env["ids"]
    r = _export(client, env["admin"], scope="devices", device_ids=[ids["a1"], ids["empty"]])
    assert r.status_code == 200
    log = client.get("/api/audit/logs", params={"action": "config.export"}, headers=env["admin"]).json()["items"][0]
    d = json.loads(log["detail"])
    full = cs.get_config_version(ids["a1"])["full_hash"]
    assert d["device_ids"] == [ids["a1"], ids["empty"]] and d["group_ids"] == []
    assert d["exported"] == [{"id": ids["a1"], "name": "cfgexp-A1", "commit": full[:8]}]  # 実際に入れた機器だけ
    assert "truncated" not in d
    r = _export(client, env["admin"], scope="groups", group_ids=[env["groups"]["cfgexp-拠点A"]])
    d = json.loads(client.get("/api/audit/logs", params={"action": "config.export"}, headers=env["admin"]).json()["items"][0]["detail"])
    assert d["group_ids"] == [env["groups"]["cfgexp-拠点A"]] and {x["name"] for x in d["exported"]} == {"cfgexp-A1", "cfgexp-A2"}


def test_audit_detail_is_capped_and_stays_valid_json(client, env, monkeypatch):
    from app.api import configs as api
    monkeypatch.setattr(api, "EXPORT_AUDIT_MAX_ITEMS", 2)
    r = _export(client, env["admin"], scope="all")
    assert r.status_code == 200
    log = client.get("/api/audit/logs", params={"action": "config.export"}, headers=env["admin"]).json()["items"][0]
    d = json.loads(log["detail"])  # 途中で切れず、JSON のまま読める
    assert len(d["exported"]) == 2 and d["truncated"] is True and d["exported_total"] == d["files"] >= 5
    csv_text = client.get("/api/audit/logs/export", params={"action": "config.export"}, headers=env["admin"]).text
    assert "exported_total" in csv_text  # CSV 出力にも全体が入る


def test_audit_detail_long_list_is_not_cut_at_default_limit(client, env, monkeypatch):
    from app.api import configs as api
    monkeypatch.setattr(api, "EXPORT_AUDIT_MAX_ITEMS", 1000)
    mk = env["dev"]
    ids = [mk(f"cfgexp-long-{i:03d}-" + "x" * 60, f"192.0.2.{100 + i % 100}") for i in range(60)]
    try:
        assert _export(client, env["admin"], scope="devices", device_ids=ids).status_code == 200
        log = client.get("/api/audit/logs", params={"action": "config.export"}, headers=env["admin"]).json()["items"][0]
        # 一覧は 4,000 文字で切って印を付ける。全文は 1 件を取る API で、途中で切れずに JSON のまま読める
        assert len(log["detail"]) == 4000 and log["detail_truncated"] is True
        full = client.get(f"/api/audit/logs/{log['id']}", headers=env["admin"]).json()["detail"]
        assert len(full) > 4000 and len(json.loads(full)["exported"]) == 60
    finally:
        for i in ids:
            client.delete(f"/api/devices/{i}", headers=env["admin"])


def test_windows_reserved_names_and_path_length():
    def t(i, name, group=None):
        return ce.Target(str(i), name, "h", "cisco_ios", group)
    paths = list(ce.layout([t(1, "NUL"), t(2, "com1"), t(3, "Lpt9"), t(4, "con.x"), t(5, "CONSOLE"), t(6, "x", "CON"),
                            t(7, "y", "aux"), t(8, "COM0"), t(9, "z", "Prn")]))
    low = {p.lower() for p in paths}
    assert {"_未分類/_nul.cfg", "_未分類/_com1.cfg", "_未分類/_lpt9.cfg", "_未分類/_con.x.cfg", "_con/x.cfg", "_aux/y.cfg",
            "_prn/z.cfg"} <= low
    assert "_未分類/console.cfg" in low and "_未分類/_com0.cfg" in low  # CONSOLE は変えない。COM0 は予約名として扱う
    # 長い名前: パス全体が 200 文字以内。切り詰めで同名になったら一意にする
    long_group, long_name = "g" * 300, "n" * 300
    ts = [t(i, long_name + str(i), long_group) for i in range(12)] + [t(99, "y" * 400, "z" * 150)]
    out = ce.layout(ts)
    assert len(out) == 13 and all(len(p) <= 200 for p in out)
    assert len({p.lower() for p in out}) == 13  # 切り詰めた名前どうしも -2・-3… で分かれる
    assert all(p.endswith(".cfg") for p in out)
    # 予約名が切り詰めで生まれても、先頭の「_」を付けたうえで 200 文字以内
    assert all(len(p) <= 200 for p in ce.layout([t(1, "NUL" + "a" * 300)]))


def test_reserved_names_in_zip(client, env):
    mk = env["dev"]
    r = client.post("/api/device-groups/", json={"name": "CON"}, headers=env["admin"])
    gid = r.json()["id"]
    d1, d2 = mk("NUL", "192.0.2.70", gid), mk("COM1", "192.0.2.71", None)
    try:
        z = _zip(_export(client, env["admin"], scope="devices", device_ids=[d1, d2]))
        assert sorted(_cfgs(z)) == ["_CON/_NUL.cfg", "_未分類/_COM1.cfg"]
        assert {r_["ファイルのパス"] for r_ in _rows(z).values()} == set(_cfgs(z))  # 一覧のパスも同じ
    finally:
        for i in (d1, d2):
            client.delete(f"/api/devices/{i}", headers=env["admin"])
        client.delete(f"/api/device-groups/{gid}", headers=env["admin"])


def test_reserved_names_with_trailing_dots_and_superscripts():
    def paths(*names):
        return {p.lower() for p in ce.layout([ce.Target(str(i), n, "h", "cisco_ios", None) for i, n in enumerate(names)])}
    got = paths("NUL .", "AUX .", "COM1 .", "con . .", "COM\u00b9", "lpt\u00b2.x", "COM\u00b3 ", "nul ")
    assert got == {"_未分類/_nul.cfg", "_未分類/_aux.cfg", "_未分類/_com1.cfg", "_未分類/_con.cfg", "_未分類/_com\u00b9.cfg",
                   "_未分類/_lpt\u00b2.x.cfg", "_未分類/_com\u00b3.cfg", "_未分類/_nul-2.cfg"}
    assert paths("COMX", "NULL") == {"_未分類/comx.cfg", "_未分類/null.cfg"}


def test_reserved_names_com0_conin_and_superset_of_csv_export():
    from app.core.csv_export import _WINDOWS_RESERVED as csv_reserved
    for n in ("COM0", "lpt0", "CONIN$", "conout$", "CONIN$.txt"):
        assert ce._WINDOWS_RESERVED.match(n), n
        assert ce._clean(n, 100).startswith("_"), n
    # csv_export.py が予約名とする名前は、この ZIP でも必ず予約名として扱う
    for n in ["con", "PRN", "aux.x", "nul", *[f"com{i}" for i in range(10)], *[f"LPT{i}" for i in range(10)]]:
        assert csv_reserved.match(n) and ce._WINDOWS_RESERVED.match(n), n
