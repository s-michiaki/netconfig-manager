"""機器の絞り込み（tag・location・owner）・タグのまとめての付け外し・タグの管理（名前の変更・統合）のテスト

テスト用の DB はファイル間で共有なので、自分で作った機器・タグには接頭辞（ops-<乱数>）を付ける
"""
import asyncio
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.models.device import Device, DeviceTag, Tag
from app.services import device_tags


def login(c, u, p):
    return {"Authorization": f"Bearer {c.post('/api/auth/token', data={'username': u, 'password': p}).json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        for name, role in (("ops-op", "operator"), ("ops-viewer", "viewer")):
            c.post("/api/users/", json={"username": name, "password": "password-1234", "role": role}, headers=admin)
        made: list[str] = []
        yield {"c": c, "admin": admin, "op": login(c, "ops-op", "password-1234"),
               "viewer": login(c, "ops-viewer", "password-1234"), "made": made}
        for did in made:
            c.delete(f"/api/devices/{did}", headers=admin)


@pytest.fixture
def px():
    return f"ops-{uuid.uuid4().hex[:6]}"


def make(ctx, name, **kw):
    body = dict(name=name, hostname="192.0.2.10", platform="cisco_ios", username="u", password="p")
    body.update(kw)
    r = ctx["c"].post("/api/devices/", json=body, headers=ctx["admin"])
    assert r.status_code == 201, r.text
    ctx["made"].append(r.json()["id"])
    return r.json()


def names(ctx, px, **params):
    r = ctx["c"].get("/api/devices/", params=params, headers=ctx["admin"])
    assert r.status_code == 200, r.text
    return sorted(d["name"] for d in r.json() if d["name"].startswith(px))


def tag_of(ctx, name):
    return next((t for t in ctx["c"].get("/api/devices/tags", headers=ctx["admin"]).json() if t["name"] == name), None)


def tags_of(ctx, device_id):
    return ctx["c"].get(f"/api/devices/{device_id}", headers=ctx["admin"]).json()["tags"]


def test_list_filter_tag_and_or(ctx, px):
    a = make(ctx, f"{px}-a", tags=[f"{px}-本番", f"{px}-コア"], location="本社 3F サーバー室", owner="ネットワーク担当")
    make(ctx, f"{px}-b", tags=[f"{px}-本番"], location="拠点A 1F", owner="運用チーム")
    make(ctx, f"{px}-c", tags=[f"{px}-検証"])
    make(ctx, f"{px}-d")
    # 引数なし: 今までどおり全件
    assert names(ctx, px) == [f"{px}-a", f"{px}-b", f"{px}-c", f"{px}-d"]
    assert names(ctx, px, tag=[f"{px}-本番"]) == [f"{px}-a", f"{px}-b"]
    assert names(ctx, px, tag=[f"{px}-本番", f"{px}-コア"]) == [f"{px}-a"]  # 既定は AND
    assert names(ctx, px, tag=[f"{px}-本番", f"{px}-コア"], tag_mode="all") == [f"{px}-a"]
    assert names(ctx, px, tag=[f"{px}-コア", f"{px}-検証"], tag_mode="any") == [f"{px}-a", f"{px}-c"]
    assert names(ctx, px, tag=[f"{px}-本番", f"{px}-無い"]) == []  # AND: 無いタグを含めば 0 件
    assert names(ctx, px, tag=[f"{px}-コア", f"{px}-無い"], tag_mode="any") == [f"{px}-a"]  # OR: 無いタグは無視
    assert names(ctx, px, tag=["", "  "]) == [f"{px}-a", f"{px}-b", f"{px}-c", f"{px}-d"]  # 空は絞り込まない
    # 応答の形は変わらない
    got = ctx["c"].get("/api/devices/", params={"tag": f"{px}-コア"}, headers=ctx["admin"]).json()
    assert [x["id"] for x in got if x["name"].startswith(px)] == [a["id"]] and got[0]["tags"]
    assert ctx["c"].get("/api/devices/", params={"tag_mode": "xor"}, headers=ctx["admin"]).status_code == 422


def test_list_filter_width_case_and_text(ctx, px):
    make(ctx, f"{px}-a", tags=[f"{px}-Core１"], location="本社 3F サーバー室", owner="ネットワーク担当")
    make(ctx, f"{px}-b", tags=[f"{px}-core2"], location="拠点A 1F", owner="運用チーム")
    # 全角と半角・大文字と小文字・前後や途中の空白の違いは同じタグ
    assert names(ctx, px, tag=f"  {px}-CORE1 ") == [f"{px}-a"]
    assert names(ctx, px, tag=f"{px}-ＣＯＲＥ２") == [f"{px}-b"]
    # location・owner は部分一致（大文字小文字・全角半角を区別しない）
    assert names(ctx, px, location="サーバー室") == [f"{px}-a"]
    assert names(ctx, px, location="拠点ａ") == [f"{px}-b"]
    assert names(ctx, px, owner="運用") == [f"{px}-b"]
    assert names(ctx, px, location="本社", owner="運用") == []  # 組み合わせは AND
    assert names(ctx, px, location="本社", tag=f"{px}-core1") == [f"{px}-a"]
    assert names(ctx, px, location="%") == []  # ワイルドカードとして扱わない


def test_export_filter_and_token_policy(ctx, px):
    c = ctx["c"]
    make(ctx, f"{px}-a", tags=[f"{px}-x"], location="拠点A")
    make(ctx, f"{px}-b", tags=[f"{px}-y"])
    r = c.get("/api/devices/export", params={"tag": f"{px}-X"}, headers=ctx["admin"])
    assert r.status_code == 200
    text = r.content.decode("utf-8-sig")
    assert f"{px}-a" in text and f"{px}-b" not in text
    full = c.get("/api/devices/export", headers=ctx["admin"]).content.decode("utf-8-sig")
    assert f"{px}-a" in full and f"{px}-b" in full
    for role in ("viewer", "op"):  # 権限は今の一覧・台帳と同じ
        assert c.get("/api/devices/", params={"tag": "x"}, headers=ctx[role]).status_code == 200
    assert c.get("/api/devices/", params={"tag": "x"}).status_code == 401


def test_bulk_add_remove_and_audit(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    a = make(ctx, f"{px}-a", tags=[f"{px}-old", f"{px}-keep"])
    b = make(ctx, f"{px}-b", tags=[f"{px}-old"])
    d = make(ctx, f"{px}-d")
    r = c.post("/api/devices/tags/bulk", json={"device_ids": [a["id"], b["id"], d["id"], a["id"]],
                                               "add": [f"{px}-New", f"{px}-ｋｅｅｐ"], "remove": [f"{px}-OLD"]},
              headers=admin)
    assert r.status_code == 200, r.text
    assert r.json() == {"devices": 3, "changed": 3}
    assert tags_of(ctx, a["id"]) == sorted([f"{px}-keep", f"{px}-New"], key=str.casefold)  # keep は同一視されて 1 つのまま
    assert tags_of(ctx, b["id"]) == sorted([f"{px}-keep", f"{px}-New"], key=str.casefold)
    assert tag_of(ctx, f"{px}-old") is None  # どこにも付いていなくなったタグは消える
    assert tag_of(ctx, f"{px}-New")["device_count"] == 3
    # 付け外しが何も変えないなら changed は 0
    r = c.post("/api/devices/tags/bulk", json={"device_ids": [a["id"]], "add": [f"{px}-new"]}, headers=admin)
    assert r.json() == {"devices": 1, "changed": 0}
    # 監査ログに 1 件（機器の数と付け外ししたタグ）
    items = c.get("/api/audit/logs", params={"action": "device.tags_bulk", "q": f"{px}-New"}, headers=admin).json()["items"]
    assert len(items) == 2  # 1 回目と、何も変えなかった 2 回目（呼ぶたびに 1 件）
    detail = json.loads(items[-1]["detail"])
    assert detail["devices"] == 3 and detail["changed"] == 3
    assert detail["add"] == [f"{px}-New", f"{px}-ｋｅｅｐ"]
    assert detail["remove"] == [f"{px}-old"]  # 入力の表記ではなく、実際に外したタグの表記
    assert sorted(detail["device_names"]) == [f"{px}-a", f"{px}-b", f"{px}-d"] and "device_more" not in detail


def test_bulk_validation_and_permissions(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    a = make(ctx, f"{px}-a", tags=[f"{px}-t"])
    url = "/api/devices/tags/bulk"
    for role in ("viewer", "op"):  # 機器の編集と同じ（管理者のみ）
        assert c.post(url, json={"device_ids": [a["id"]], "add": ["z"]}, headers=ctx[role]).status_code == 403
    assert c.post(url, json={"device_ids": [a["id"]], "add": ["z"]}).status_code == 401
    assert tags_of(ctx, a["id"]) == [f"{px}-t"]
    assert c.post(url, json={"device_ids": [], "add": ["z"]}, headers=admin).status_code == 422
    assert c.post(url, json={"device_ids": [a["id"]]}, headers=admin).status_code == 422  # 付けも外しもしない
    assert c.post(url, json={"device_ids": [a["id"]], "add": ["Ａ"], "remove": ["a"]}, headers=admin).status_code == 422
    assert c.post(url, json={"device_ids": [a["id"]], "add": ["a;b"]}, headers=admin).status_code == 422
    assert c.post(url, json={"device_ids": [a["id"]], "add": ["x" * 31]}, headers=admin).status_code == 422
    # 存在しない機器が 1 台でもあれば、何も変えない
    r = c.post(url, json={"device_ids": [a["id"], str(uuid.uuid4())], "add": [f"{px}-n"]}, headers=admin)
    assert r.status_code == 404
    assert tags_of(ctx, a["id"]) == [f"{px}-t"] and tag_of(ctx, f"{px}-n") is None


def test_bulk_over_limit_changes_nothing(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    full = make(ctx, f"{px}-full", tags=[f"{px}-{i}" for i in range(10)])
    ok = make(ctx, f"{px}-ok", tags=[f"{px}-0"])
    r = c.post("/api/devices/tags/bulk", json={"device_ids": [ok["id"], full["id"]], "add": [f"{px}-new"]}, headers=admin)
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert detail["over_limit"] == [{"id": full["id"], "name": f"{px}-full", "count": 11}]
    assert tags_of(ctx, ok["id"]) == [f"{px}-0"] and tag_of(ctx, f"{px}-new") is None  # ok の機器にも付かない
    # 外すのと同時なら、上限の中に収まる
    r = c.post("/api/devices/tags/bulk", json={"device_ids": [ok["id"], full["id"]], "add": [f"{px}-new"],
                                               "remove": [f"{px}-1"]}, headers=admin)
    assert r.status_code == 200 and tag_of(ctx, f"{px}-new")["device_count"] == 2


def test_bulk_total_limit_changes_nothing(ctx, px, monkeypatch):
    c, admin = ctx["c"], ctx["admin"]
    a = make(ctx, f"{px}-a", tags=[f"{px}-t"])
    total = len(c.get("/api/devices/tags", headers=admin).json())
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", total + 1)
    r = c.post("/api/devices/tags/bulk", json={"device_ids": [a["id"]], "add": [f"{px}-n1", f"{px}-n2"]}, headers=admin)
    assert r.status_code == 422 and "上限" in r.json()["detail"]
    assert tags_of(ctx, a["id"]) == [f"{px}-t"] and tag_of(ctx, f"{px}-n1") is None


def test_rename_merge_and_permissions(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    a = make(ctx, f"{px}-a", tags=[f"{px}-旧", f"{px}-共通"])
    b = make(ctx, f"{px}-b", tags=[f"{px}-旧"])
    old = tag_of(ctx, f"{px}-旧")
    assert old["device_count"] == 2
    for role in ("viewer", "op"):
        assert c.patch(f"/api/devices/tags/{old['id']}", json={"name": "x"}, headers=ctx[role]).status_code == 403
    assert c.patch(f"/api/devices/tags/{old['id']}", json={"name": "x"}).status_code == 401
    # 表記だけの変更（鍵が同じ）。id は変わらない
    r = c.patch(f"/api/devices/tags/{old['id']}", json={"name": f"  {px}-新   名 "}, headers=admin)
    assert r.status_code == 200, r.text
    assert r.json()["id"] == old["id"] and r.json()["name"] == f"{px}-新 名" and r.json()["merged"] is False
    assert tag_of(ctx, f"{px}-旧") is None and tag_of(ctx, f"{px}-新 名")["device_count"] == 2
    assert f"{px}-新 名" in tags_of(ctx, a["id"])
    # 大文字小文字・全角半角だけの変更も、表記の変更（統合にならない）
    r = c.patch(f"/api/devices/tags/{old['id']}", json={"name": f"{px}-新 名".upper()}, headers=admin)
    assert r.json()["merged"] is False and r.json()["id"] == old["id"]
    # 統合: 共通とぶつかる。両方が付いていた機器 a は 1 つにまとまり、b は付け替わる。残る表記は先にあったほう
    common = tag_of(ctx, f"{px}-共通")
    r = c.patch(f"/api/devices/tags/{old['id']}", json={"name": f"{px}-共通".upper()}, headers=admin)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["merged"] is True and body["id"] == common["id"] and body["name"] == f"{px}-共通"
    assert body["device_count"] == 2 and body["moved"] == 1
    assert tags_of(ctx, a["id"]) == [f"{px}-共通"] and tags_of(ctx, b["id"]) == [f"{px}-共通"]
    assert tag_of(ctx, f"{px}-共通")["device_count"] == 2
    # 監査ログ
    items = c.get("/api/audit/logs", params={"action": "device.tag_rename", "q": f"{px}-共通"}, headers=admin).json()["items"]
    assert len(items) == 1 and json.loads(items[0]["detail"])["merged"] is True
    # 存在しない・使えない名前
    assert c.patch(f"/api/devices/tags/{old['id']}", json={"name": "z"}, headers=admin).status_code == 404
    assert c.patch(f"/api/devices/tags/{common['id']}", json={"name": "  "}, headers=admin).status_code == 422
    assert c.patch(f"/api/devices/tags/{common['id']}", json={"name": "a,b"}, headers=admin).status_code == 422
    assert c.patch(f"/api/devices/tags/{common['id']}", json={"name": "x" * 31}, headers=admin).status_code == 422


def test_merge_never_exceeds_per_device_limit(ctx, px):
    """10 個持つ機器でも、両方が付いていれば統合で 9 個に減るだけ。片方だけなら個数は変わらない"""
    c, admin = ctx["c"], ctx["admin"]
    d = make(ctx, f"{px}-full", tags=[f"{px}-{i}" for i in range(10)])
    r = c.patch(f"/api/devices/tags/{tag_of(ctx, f'{px}-0')['id']}", json={"name": f"{px}-1"}, headers=admin)
    assert r.status_code == 200 and r.json()["merged"] is True
    assert len(tags_of(ctx, d["id"])) == 9
    r = c.patch(f"/api/devices/tags/{tag_of(ctx, f'{px}-2')['id']}", json={"name": f"{px}-new"}, headers=admin)
    assert r.status_code == 200 and len(tags_of(ctx, d["id"])) == 9


def test_rename_race_on_postgresql():
    """PostgreSQL で、同じ名前へ向けた名前の変更・付け外しを同時に行っても、一意制約の違反にならず、タグは 1 つだけ残る"""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from test_metrics import _pg_server

    from app.models.base import Base

    port, stop = _pg_server()
    try:
        async def go():
            engine = create_async_engine(f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres", pool_size=20)
            try:
                async with engine.begin() as conn:
                    await conn.run_sync(Base.metadata.create_all)
                Session = async_sessionmaker(engine, expire_on_commit=False)
                async with Session() as db:
                    ids = []
                    for i in range(6):
                        db.add(Device(id=f"d{i}", name=f"d{i}", hostname="192.0.2.1", platform="cisco_ios"))
                    await db.commit()
                    for i in range(6):
                        await device_tags.lock_tag_writes(db)
                        await device_tags.set_device_tags(db, f"d{i}", [f"t{i % 3}"])
                        await db.commit()
                    ids = [t.id for t in (await db.execute(select(Tag).order_by(Tag.name))).scalars()]

                async def rename(tag_id):
                    async with Session() as s:
                        await device_tags.lock_tag_writes(s)
                        try:
                            out = await device_tags.rename_tag(s, tag_id, "Z")
                        except device_tags.TagNotFound:
                            await s.rollback()
                            return "gone"
                        await s.commit()
                        return out["merged"]

                async def bulk():
                    async with Session() as s:
                        await device_tags.lock_tag_writes(s)
                        out = await device_tags.bulk_change_tags(s, ["d0", "d1", "d2"], ["z", "extra"], [])
                        await s.commit()
                        return out

                results = await asyncio.gather(*(rename(i) for i in ids), bulk(), bulk(), return_exceptions=True)
                async with Session() as s:
                    tags = (await s.execute(select(Tag))).scalars().all()
                    links = [(x.device_id, x.tag_id) for x in (await s.execute(select(DeviceTag))).scalars()]
                return results, tags, links
            finally:
                await engine.dispose()
        results, tags, links = asyncio.run(go())
    finally:
        stop()
    assert not [r for r in results if isinstance(r, Exception)], results
    assert sorted(t.name_key for t in tags) == ["extra", "z"]  # 付いていないタグは残らない。z は 1 つだけ
    z = next(t for t in tags if t.name_key == "z")
    assert {d for d, t in links if t == z.id} == {f"d{i}" for i in range(6)}


def test_bulk_remove_length_and_audit_truncation(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    a = make(ctx, f"{px}-a", tags=[f"{px}-t"])
    url = "/api/devices/tags/bulk"
    assert c.post(url, json={"device_ids": [a["id"]], "remove": ["x" * 101]}, headers=admin).status_code == 422
    assert c.post(url, json={"device_ids": [a["id"]], "remove": ["x" * 100]}, headers=admin).status_code == 200
    # 無いタグを外しても、監査ログの remove には出ない
    c.post(url, json={"device_ids": [a["id"]], "remove": ["x", f"{px}-T"]}, headers=admin)
    items = c.get("/api/audit/logs", params={"action": "device.tags_bulk", "q": f"{px}-a"}, headers=admin).json()["items"]
    assert json.loads(items[0]["detail"])["remove"] == [f"{px}-t"]
    # 機器が 10 台を超えると、先頭 10 台と残りの数
    devs = [make(ctx, f"{px}-m{i:02d}") for i in range(12)]
    r = c.post(url, json={"device_ids": [d["id"] for d in devs], "add": [f"{px}-many"]}, headers=admin)
    assert r.status_code == 200
    items = c.get("/api/audit/logs", params={"action": "device.tags_bulk", "q": f"{px}-many"}, headers=admin).json()["items"]
    detail = json.loads(items[0]["detail"])
    assert len(detail["device_names"]) == 10 and detail["device_more"] == 2


def test_bulk_remove_only_ignores_total_limit(ctx, px, monkeypatch):
    """全体の種類の上限は、種類が増える操作のときだけ検査する。既に超えていても、外すだけなら通る"""
    c, admin = ctx["c"], ctx["admin"]
    a = make(ctx, f"{px}-a", tags=[f"{px}-t", f"{px}-u"])
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", 1)  # 既に超えている状態
    assert c.post("/api/devices/tags/bulk", json={"device_ids": [a["id"]], "remove": [f"{px}-t"]},
                  headers=admin).status_code == 200
    assert c.post("/api/devices/tags/bulk", json={"device_ids": [a["id"]], "add": [f"{px}-new"]},
                  headers=admin).status_code == 422
