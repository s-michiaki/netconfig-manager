"""構成図（トポロジー）API のテスト"""
import json
import sqlite3
import uuid

import pytest
from conftest import TMP
from fastapi.testclient import TestClient

from app.main import app


def login(client, username, password):
    r = client.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        for name, role in [("topo-op", "operator"), ("topo-view", "viewer")]:
            assert c.post("/api/users/", json={"username": name, "password": "password-1234", "role": role},
                          headers=admin).status_code == 201
        devs = []
        for i in range(4):
            d = c.post("/api/devices/", json=dict(name=f"topo-{uuid.uuid4().hex[:6]}", hostname=f"10.8.0.{i + 1}",
                                                  platform="cisco_ios", username="u", password="p"), headers=admin)
            devs.append(d.json()["id"])
        yield {
            "c": c, "admin": admin, "op": login(c, "topo-op", "password-1234"),
            "view": login(c, "topo-view", "password-1234"), "devs": devs,
        }


def sample(devs):
    return {
        "nodes": [
            {"id": "n1", "type": "device", "x": 0, "y": 0, "device_id": devs[0], "icon": "l3switch"},
            {"id": "n2", "type": "device", "x": 200, "y": 0, "device_id": devs[1]},
            {"id": "c1", "type": "cloud", "x": 100, "y": -150, "w": 140, "h": 70, "label": "Internet"},
            {"id": "u1", "type": "unmanaged", "x": 400, "y": 0, "label": "ISPルーター", "note": "203.0.113.1", "icon": "router"},
            {"id": "t1", "type": "text", "x": 0, "y": 200, "label": "本社 2F", "font_size": "l", "color": "#e4e6f0"},
            {"id": "g1", "type": "group", "x": -40, "y": -40, "w": 400, "h": 200, "label": "DMZ", "color": "#4f8ef7"},
        ],
        "edges": [
            {"id": "e1", "source": "n1", "target": "n2", "source_port": "Gi1/0/1", "target_port": "Gi0/1",
             "label": "Po1", "line_style": "solid"},
            {"id": "e2", "source": "c1", "target": "n1", "line_style": "dashed"},
            {"id": "e3", "source": "n2", "target": "u1", "source_port": "Gi0/2", "target_port": "LAN1"},
        ],
        "viewport": {"x": 10, "y": 20, "zoom": 1.2},
    }


def test_crud_and_roles(ctx):
    c, admin, op, view, devs = ctx["c"], ctx["admin"], ctx["op"], ctx["view"], ctx["devs"]
    # viewer は閲覧のみ
    assert c.post("/api/topology/maps", json={"name": "v"}, headers=view).status_code == 403
    r = c.post("/api/topology/maps", json={"name": "本社ネットワーク", "description": "1F〜4F"}, headers=op)
    assert r.status_code == 201, r.text
    m = r.json()
    assert m["version"] == 1 and m["data"]["nodes"] == [] and m["updated_by"] == "topo-op"
    assert c.post("/api/topology/maps", json={"name": "本社ネットワーク"}, headers=op).status_code == 409

    url = f"/api/topology/maps/{m['id']}"
    r = c.put(url, json={"version": 1, "data": sample(devs)}, headers=op)
    assert r.status_code == 200, r.text
    m2 = r.json()
    assert m2["version"] == 2
    assert len(m2["data"]["nodes"]) == 6 and len(m2["data"]["edges"]) == 3
    u = next(n for n in m2["data"]["nodes"] if n["id"] == "u1")
    assert u["type"] == "unmanaged" and u["note"] == "203.0.113.1" and u["icon"] == "router"
    assert m2["data"]["edges"][0]["source_port"] == "Gi1/0/1"
    assert m2["data"]["viewport"]["zoom"] == 1.2
    assert m2["data"]["nodes"][0]["icon"] == "l3switch" and m2["data"]["nodes"][1]["icon"] is None
    assert set(m2["devices"]) == {devs[0], devs[1]}
    assert m2["devices"][devs[0]]["status"] == "never"

    # 古い version での保存は 409（他の人の変更を上書きしない）
    r = c.put(url, json={"version": 1, "data": {"nodes": [], "edges": []}}, headers=admin)
    assert r.status_code == 409 and "topo-op" in r.json()["detail"]
    # 名前だけ変更（data は変わらない）
    r = c.put(url, json={"version": 2, "name": "本社"}, headers=admin)
    assert r.json()["name"] == "本社" and len(r.json()["data"]["nodes"]) == 6

    # viewer は読めるが書けない
    assert c.get(url, headers=view).status_code == 200
    assert c.put(url, json={"version": 3, "name": "x"}, headers=view).status_code == 403
    lst = c.get("/api/topology/maps", headers=view).json()
    s = next(x for x in lst if x["id"] == m["id"])
    assert s["node_count"] == 6 and s["device_count"] == 2  # 非管理機器は登録機器数に含めない

    # 複製
    r = c.post("/api/topology/maps", json={"name": "本社（コピー）", "copy_from": m["id"]}, headers=op)
    assert r.status_code == 201 and len(r.json()["data"]["nodes"]) == 6

    # 削除
    assert c.delete(url, headers=view).status_code == 403
    assert c.delete(url, headers=op).status_code == 204
    assert c.get(url, headers=admin).status_code == 404


@pytest.mark.parametrize("mutate,msg", [
    (lambda d: d["nodes"].append(dict(d["nodes"][0])), "ノードIDが重複"),
    (lambda d: d["nodes"].append({"id": "n9", "type": "device", "x": 0, "y": 0, "device_id": d["nodes"][0]["device_id"]}),
     "同じ機器"),
    (lambda d: d["nodes"].append({"id": "n9", "type": "device", "x": 0, "y": 0}), "device_id"),
    (lambda d: d["edges"].append({"id": "e9", "source": "n1", "target": "zz"}), "存在しないノード"),
    (lambda d: d["edges"].append({"id": "e9", "source": "n1", "target": "n1"}), "同じノード"),
    (lambda d: d["nodes"][2].update(color="red; background:url(x)"), None),
    (lambda d: d["nodes"][0].update(id="<script>"), None),
    (lambda d: d["nodes"][3].update(note="x" * 201), None),
    (lambda d: d["nodes"][3].update(icon="toaster"), None),
])
def test_validation(ctx, mutate, msg):
    c, op, devs = ctx["c"], ctx["op"], ctx["devs"]
    m = c.post("/api/topology/maps", json={"name": f"v-{uuid.uuid4().hex[:6]}"}, headers=op).json()
    data = sample(devs)
    mutate(data)
    r = c.put(f"/api/topology/maps/{m['id']}", json={"version": 1, "data": data}, headers=op)
    assert r.status_code == 422, r.text
    if msg:
        assert msg in r.text


def test_device_status_and_deleted_device(ctx):
    c, admin, op, devs = ctx["c"], ctx["admin"], ctx["op"], ctx["devs"]
    m = c.post("/api/topology/maps", json={"name": f"s-{uuid.uuid4().hex[:6]}"}, headers=op).json()
    data = {
        "nodes": [{"id": f"n{i}", "type": "device", "x": i * 100, "y": 0, "device_id": d} for i, d in enumerate(devs)],
        "edges": [{"id": "e1", "source": "n2", "target": "n3"}, {"id": "e2", "source": "n0", "target": "n1"}],
    }
    url = f"/api/topology/maps/{m['id']}"
    assert c.put(url, json={"version": 1, "data": data}, headers=op).status_code == 200

    db = sqlite3.connect(f"{TMP}/t.db")
    ins = "insert into collect_logs (id, device_id, status, message, started_at, finished_at) values (?,?,?,?,?,?)"
    # devs[0]: 成功（変更なし）。古い世代はあるが、最後の収集より前
    db.execute("insert into config_snapshots (id, device_id, commit_hash, collected_at, lines_added, lines_removed, "
               "triggered_by) values (?,?,?,?,?,?,?)",
               (str(uuid.uuid4()), devs[0], "a" * 40, "2026-10-29 08:00:05.000000", 1, 0, "manual"))
    db.execute(ins, (str(uuid.uuid4()), devs[0], "success", None, "2026-10-30 09:00:00.000000", "2026-10-30 09:00:10.000000"))
    # devs[1]: 最後の収集で新しい世代 → 変更あり
    db.execute(ins, (str(uuid.uuid4()), devs[1], "failed", "x", "2026-10-29 09:00:00.000000", None))
    db.execute(ins, (str(uuid.uuid4()), devs[1], "success", None, "2026-10-30 09:00:00.000000", "2026-10-30 09:00:10.000000"))
    db.execute("insert into config_snapshots (id, device_id, commit_hash, collected_at, lines_added, lines_removed, "
               "triggered_by) values (?,?,?,?,?,?,?)",
               (str(uuid.uuid4()), devs[1], "b" * 40, "2026-10-30 09:00:10.000000", 3, 1, "schedule"))
    # devs[2]: 最後の収集が失敗
    db.execute(ins, (str(uuid.uuid4()), devs[2], "success", None, "2026-10-29 09:00:00.000000", "2026-10-29 09:00:10.000000"))
    db.execute(ins, (str(uuid.uuid4()), devs[2], "failed", "タイムアウトまたは接続不可", "2026-10-30 09:00:00.000000",
                     "2026-10-30 09:00:30.000000"))
    db.commit()

    st = c.get(f"{url}/status", headers=ctx["view"]).json()
    assert st[devs[0]]["status"] == "ok"
    assert st[devs[1]]["status"] == "changed"
    assert st[devs[2]]["status"] == "failed" and "タイムアウト" in st[devs[2]]["last_message"]
    assert st[devs[3]]["status"] == "never"
    assert c.post("/api/topology/device-status", json=[devs[2]], headers=ctx["view"]).json()[devs[2]]["status"] == "failed"

    # 機器を削除すると、構成図からノードとその接続線が消える
    assert c.delete(f"/api/devices/{devs[3]}", headers=admin).status_code == 204
    got = c.get(url, headers=admin).json()
    assert [n["id"] for n in got["data"]["nodes"]] == ["n0", "n1", "n2"]
    assert [e["id"] for e in got["data"]["edges"]] == ["e2"]
    # 削除済み機器を含む古い画面から保存しても落とされる
    r = c.put(url, json={"version": got["version"], "data": data}, headers=op)
    assert r.status_code == 200 and len(r.json()["data"]["nodes"]) == 3


def test_logical_view(ctx):
    c, op, view, devs = ctx["c"], ctx["op"], ctx["view"], ctx["devs"]
    m = c.post("/api/topology/maps", json={"name": f"l-{uuid.uuid4().hex[:6]}"}, headers=op).json()
    assert m["logical"] == {"nodes": [], "edges": [], "viewport": None}
    url = f"/api/topology/maps/{m['id']}"
    # 物理構成を保存
    phys = {"nodes": [{"id": "n1", "type": "device", "x": 0, "y": 0, "device_id": devs[0]}], "edges": []}
    m = c.put(url, json={"version": 1, "data": phys}, headers=op).json()
    # 論理構成だけを保存（物理構成は変わらない）。同じ機器を論理構成にも置ける
    logical = {
        "nodes": [
            {"id": "r1", "type": "device", "x": 0, "y": 0, "device_id": devs[0], "note": "Lo0 10.255.0.1"},
            {"id": "r2", "type": "device", "x": 300, "y": 0, "device_id": devs[1]},
            {"id": "s1", "type": "segment", "x": -50, "y": 200, "w": 500, "h": 20, "label": "VLAN10 192.168.10.0/24",
             "color": "#34d399"},
            {"id": "o1", "type": "shape", "shape": "ellipse", "x": -80, "y": -60, "w": 520, "h": 200,
             "label": "OSPF Area 0", "fill": "#4f8ef7", "border_style": "dotted"},
            {"id": "p1", "type": "point", "x": 150, "y": 120},
        ],
        "edges": [
            {"id": "e1", "source": "r1", "target": "s1", "target_port": ".1", "routing": "step"},
            {"id": "e2", "source": "r2", "target": "p1", "arrow": "end", "width": "thick", "line_style": "dotted"},
            {"id": "e3", "source": "p1", "target": "s1", "routing": "curve", "arrow": "both"},
        ],
    }
    r = c.put(url, json={"version": m["version"], "logical": logical}, headers=op)
    assert r.status_code == 200, r.text
    got = r.json()
    assert [n["id"] for n in got["data"]["nodes"]] == ["n1"]
    assert len(got["logical"]["nodes"]) == 5 and got["logical"]["nodes"][0]["note"] == "Lo0 10.255.0.1"
    assert got["logical"]["nodes"][3]["shape"] == "ellipse" and got["logical"]["edges"][1]["arrow"] == "end"
    assert set(got["devices"]) == {devs[0], devs[1]}  # 論理構成だけに置いた機器の状態も返す
    assert set(c.get(f"{url}/status", headers=view).json()) == {devs[0], devs[1]}
    s = next(x for x in c.get("/api/topology/maps", headers=view).json() if x["id"] == m["id"])
    assert s["node_count"] == 1 and s["logical_node_count"] == 5 and s["device_count"] == 2
    # 複製すると論理構成も複製される
    r = c.post("/api/topology/maps", json={"name": f"lc-{uuid.uuid4().hex[:6]}", "copy_from": m["id"]}, headers=op)
    assert len(r.json()["logical"]["nodes"]) == 5
    # 不正な値
    bad = {**logical, "nodes": [*logical["nodes"][:4], {"id": "x", "type": "shape", "shape": "star", "x": 0, "y": 0}]}
    assert c.put(url, json={"version": got["version"], "logical": bad}, headers=op).status_code == 422


def test_concurrent_saves_from_same_version(ctx, monkeypatch):
    """同じ version から 2 人が同時に保存すると、通るのは 1 人だけで、もう 1 人は 409（上書きしない）"""
    import asyncio

    import httpx

    from app.api import topology

    c, op, admin, devs = ctx["c"], ctx["op"], ctx["admin"], ctx["devs"]
    m = c.post("/api/topology/maps", json={"name": f"同時保存-{uuid.uuid4().hex[:6]}"}, headers=op).json()
    url = f"/api/topology/maps/{m['id']}"
    real = topology._existing_devices

    async def slow(db, ids):
        # version の確認のあと、commit の前で少し待つ（2 つの保存が確実に重なるように）
        await asyncio.sleep(0.3)
        return await real(db, ids)

    monkeypatch.setattr(topology, "_existing_devices", slow)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as ac:
            body = {"version": m["version"], "data": sample(devs)}
            return await asyncio.gather(ac.put(url, json=body, headers=op), ac.put(url, json=body, headers=admin))

    rs = asyncio.run(run())
    assert sorted(r.status_code for r in rs) == [200, 409], [r.text for r in rs]
    ok = next(r for r in rs if r.status_code == 200).json()
    lost = next(r for r in rs if r.status_code == 409).json()
    assert ok["version"] == m["version"] + 1 and "先にこの構成図を保存しています" in lost["detail"]
    assert c.get(url, headers=admin).json()["version"] == m["version"] + 1
    # 409 の後でも、最新の version からなら保存できる
    assert c.put(url, json={"version": ok["version"], "name": m["name"] + "-2"}, headers=admin).status_code == 200


def test_claim_version_on_postgresql():
    """PostgreSQL で、同じ version の確認と +1 を同時に行っても、通るのは 1 つだけ（行ロックを待って評価し直す）"""
    import asyncio

    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from test_metrics import _pg_server

    from app.api.topology import claim_version
    from app.models.base import Base
    from app.models.topology import TopologyMap

    port, stop = _pg_server()
    try:
        async def go():
            engine = create_async_engine(f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres")
            try:
                async with engine.begin() as conn:
                    await conn.run_sync(Base.metadata.create_all)
                Session = async_sessionmaker(engine, expire_on_commit=False)
                async with Session() as db:
                    db.add(TopologyMap(id="m1", name="m1", version=1))
                    await db.commit()

                async def save():
                    async with Session() as s:
                        ok = await claim_version(s, "m1", 1)
                        await asyncio.sleep(0.3)  # 行ロックを持ったまま、もう一方を待たせる
                        await s.commit()
                        return ok

                results = await asyncio.gather(save(), save())
                async with Session() as s:
                    version = (await s.get(TopologyMap, "m1")).version
                return results, version
            finally:
                await engine.dispose()
        results, version = asyncio.run(go())
    finally:
        stop()
    assert sorted(results) == [False, True] and version == 2


@pytest.mark.parametrize("column", ["data", "logical_data"])
def test_unreadable_data_is_not_overwritten(ctx, column, caplog):
    """保存データを読めない構成図は、空の図を返さずエラーにして、上書き・複製もしない"""
    c, op, devs = ctx["c"], ctx["op"], ctx["devs"]
    name = f"b-{uuid.uuid4().hex[:6]}"
    m = c.post("/api/topology/maps", json={"name": name}, headers=op).json()
    url = f"/api/topology/maps/{m['id']}"
    broken = '{"nodes": [{"id": "n1", "type": "unknown", "x": 0, "y": 0}], "edges": []}'
    db = sqlite3.connect(f"{TMP}/t.db")
    db.execute(f"update topology_maps set {column} = ? where id = ?", (broken, m["id"]))
    db.commit()

    r = c.get(url, headers=op)
    detail = r.json()["detail"]
    assert r.status_code == 500 and detail["code"] == "topology_unreadable" and "保存データを読めません" in detail["message"]
    assert m["id"] in caplog.text
    assert c.get(f"{url}/status", headers=op).status_code == 500
    for body in ({"data": sample(devs)}, {"logical": sample(devs)}, {"name": name + "-x"}):
        assert c.put(url, json={"version": 1, **body}, headers=op).status_code == 500
    assert c.post("/api/topology/maps", json={"name": name + "-c", "copy_from": m["id"]}, headers=op).status_code == 500
    row = db.execute(f"select name, version, {column} from topology_maps where id = ?", (m["id"],)).fetchone()
    assert row == (name, 1, broken)
    lst = c.get("/api/topology/maps", headers=op)
    assert lst.status_code == 200 and name + "-c" not in [x["name"] for x in lst.json()]
    assert c.delete(url, headers=op).status_code == 204  # 削除はできる
    db.close()


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity", "1e999"])
@pytest.mark.parametrize("node", ['{"id": "n1", "type": "cloud", "x": %s, "y": 0}', '{"id": "n1", "x": %s, "y": 0}'])
def test_non_finite_coordinates_are_rejected(ctx, value, node):
    c, op = ctx["c"], ctx["op"]
    m = c.post("/api/topology/maps", json={"name": f"n-{uuid.uuid4().hex[:6]}"}, headers=op).json()
    body = '{"version": 1, "data": {"nodes": [%s], "edges": []}}' % (node % value)
    r = c.put(f"/api/topology/maps/{m['id']}", content=body,
              headers={**op, "Content-Type": "application/json"})
    assert r.status_code == 422, r.text


def test_unreadable_data_log_is_short(ctx, caplog):
    """壊れたノードが多くても、ログは件数と先頭の場所・理由だけ（入力の値は出さない）"""
    c, op = ctx["c"], ctx["op"]
    m = c.post("/api/topology/maps", json={"name": f"big-{uuid.uuid4().hex[:6]}"}, headers=op).json()
    node = '{"id": "n%d", "type": "unknown-marker", "x": 0, "y": 0, "label": "label-marker"}'
    broken = json.dumps({"nodes": [json.loads(node % i) for i in range(500)], "edges": []})
    db = sqlite3.connect(f"{TMP}/t.db")
    db.execute("update topology_maps set data = ? where id = ?", (broken, m["id"]))
    db.commit()
    caplog.clear()
    assert c.get(f"/api/topology/maps/{m['id']}", headers=op).status_code == 500
    log = next(r.getMessage() for r in caplog.records if m["id"] in r.getMessage())
    assert "500 件" in log and "nodes.4.type" in log and "nodes.5." not in log
    assert "marker" not in log and len(log) < 2000
    assert c.delete(f"/api/topology/maps/{m['id']}", headers=op).status_code == 204
    db.close()
