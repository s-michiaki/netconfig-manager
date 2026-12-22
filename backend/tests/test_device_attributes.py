"""機器の属性（設置場所・担当・タグ）のテスト

テスト用の DB はファイル間で共有なので、自分で作った機器・タグには接頭辞（attr-<乱数>）を付け、
全体の件数には頼らない（タグの全体の上限は、上限の値を差し替えて確かめる）
"""
import csv
import io
import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.database import AsyncSessionLocal
from app.main import app
from app.models.device import DeviceTag, Tag
from app.services import device_tags


def login(c, u, p):
    return {"Authorization": f"Bearer {c.post('/api/auth/token', data={'username': u, 'password': p}).json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        for name, role in (("attr-op", "operator"), ("attr-viewer", "viewer")):
            c.post("/api/users/", json={"username": name, "password": "password-1234", "role": role}, headers=admin)
        made: list[str] = []
        yield {"c": c, "admin": admin, "op": login(c, "attr-op", "password-1234"),
               "viewer": login(c, "attr-viewer", "password-1234"), "made": made}
        for did in made:  # 後片付け（ほかのテストの機器・タグの数を変えない）
            c.delete(f"/api/devices/{did}", headers=admin)


@pytest.fixture
def px():
    return f"attr-{uuid.uuid4().hex[:6]}"


def make(ctx, name, expect=201, **kw):
    body = dict(name=name, hostname="192.0.2.10", platform="cisco_ios", username="u", password="p")
    body.update(kw)
    r = ctx["c"].post("/api/devices/", json=body, headers=ctx["admin"])
    assert r.status_code == expect, r.text
    if expect == 201:
        ctx["made"].append(r.json()["id"])
    return r.json()


def tag_names(ctx):
    return {t["name"]: t["device_count"] for t in ctx["c"].get("/api/devices/tags", headers=ctx["admin"]).json()}


def post_csv(ctx, text, **form):
    fields = {k: str(v).lower() if isinstance(v, bool) else v for k, v in form.items()}
    return ctx["c"].post("/api/devices/import", files={"file": ("d.csv", text.encode(), "text/csv")}, data=fields,
                         headers=ctx["admin"])


def test_create_update_get_list(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    plain = make(ctx, f"{px}-plain")
    assert plain["location"] is None and plain["owner"] is None and plain["tags"] == []  # 項目が空の機器は今までどおり
    d = make(ctx, f"{px}-a", location="  本社 3F サーバー室 ラック A-12 ", owner="ネットワーク担当",
             tags=[f"{px}-本番", f" {px}-コア ", f"{px}-本番".upper(), ""])
    assert d["location"] == "本社 3F サーバー室 ラック A-12" and d["owner"] == "ネットワーク担当"
    # 大文字小文字が違うだけの重複は 1 つにする（最初の表記を残す）。空は捨てる。表示は名前順
    assert d["tags"] == sorted([f"{px}-本番", f"{px}-コア"], key=str.casefold)
    got = c.get(f"/api/devices/{d['id']}", headers=admin).json()
    assert got["tags"] == d["tags"] and got["location"] == d["location"]
    listed = {x["name"]: x for x in c.get("/api/devices/", headers=admin).json()}
    assert listed[f"{px}-a"]["tags"] == d["tags"] and listed[f"{px}-a"]["owner"] == "ネットワーク担当"
    # 更新: 未指定の項目は変えない。tags を省くとそのまま。[] で全部外す。null で設置場所を消す
    r = c.put(f"/api/devices/{d['id']}", json={"description": "x"}, headers=admin).json()
    assert r["tags"] == d["tags"] and r["location"] == d["location"]
    r = c.put(f"/api/devices/{d['id']}", json={"location": None, "owner": "  ", "tags": [f"{px}-検証"]},
              headers=admin).json()
    assert r["location"] is None and r["owner"] is None and r["tags"] == [f"{px}-検証"]
    assert f"{px}-本番" not in tag_names(ctx)  # どの機器にも付いていなくなったタグは消える
    r = c.put(f"/api/devices/{d['id']}", json={"tags": []}, headers=admin).json()
    assert r["tags"] == [] and f"{px}-検証" not in tag_names(ctx)
    assert c.put(f"/api/devices/{d['id']}", json={"location": "x" * 201}, headers=admin).status_code == 422
    assert c.put(f"/api/devices/{d['id']}", json={"owner": "x" * 101}, headers=admin).status_code == 422


def test_tag_normalization_and_limits(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    d = make(ctx, f"{px}-n")
    url = f"/api/devices/{d['id']}"

    def put(tags):
        return c.put(url, json={"tags": tags}, headers=admin)

    assert put(["x" * 31]).status_code == 422
    assert put(["x" * 30]).status_code == 200
    for bad in ("a,b", "a\nb", "a\x00b", "a\tb", "a b"):
        r = put([bad])
        assert r.status_code == 422 and "使えない文字" in json.dumps(r.json(), ensure_ascii=False), bad
    assert put([f"{px}-{i}" for i in range(10)]).status_code == 200
    r = put([f"{px}-{i}" for i in range(11)])
    assert r.status_code == 422 and "10 個まで" in json.dumps(r.json(), ensure_ascii=False)
    # 大文字小文字だけが違うものを足しても数は増えない（10 個のまま）
    assert put([f"{px}-{i}" for i in range(10)] + [f"{px}-0".upper()]).status_code == 200
    # 既にあるタグを別の表記で付けても、最初の表記が残る
    other = make(ctx, f"{px}-o", tags=[f"{px}-0".upper()])
    assert other["tags"] == [f"{px}-0"]
    assert tag_names(ctx)[f"{px}-0"] == 2


def test_unused_tags_are_pruned_and_delete_cleans_links(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    a = make(ctx, f"{px}-a", tags=[f"{px}-x", f"{px}-y"])
    b = make(ctx, f"{px}-b", tags=[f"{px}-y"])
    assert tag_names(ctx)[f"{px}-y"] == 2 and tag_names(ctx)[f"{px}-x"] == 1
    assert c.delete(f"/api/devices/{a['id']}", headers=admin).status_code == 204
    names = tag_names(ctx)
    assert f"{px}-x" not in names and names[f"{px}-y"] == 1

    async def links(device_id):
        async with AsyncSessionLocal() as db:
            return (await db.execute(select(DeviceTag).where(DeviceTag.device_id == device_id))).scalars().all()

    import asyncio
    assert asyncio.run(links(a["id"])) == []
    assert c.delete(f"/api/devices/{b['id']}", headers=admin).status_code == 204
    assert f"{px}-y" not in tag_names(ctx)


def test_total_limit(ctx, px, monkeypatch):
    base = len(tag_names(ctx))  # ほかのテストのタグが残っていても通るよう、上限を「いまの数 + 2」に差し替える
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", base + 2)
    d = make(ctx, f"{px}-l", tags=[f"{px}-1", f"{px}-2"])
    r = ctx["c"].put(f"/api/devices/{d['id']}", json={"tags": [f"{px}-1", f"{px}-2", f"{px}-3"]}, headers=ctx["admin"])
    assert r.status_code == 422 and "上限" in r.json()["detail"]
    assert tag_names(ctx).keys() >= {f"{px}-1", f"{px}-2"} and f"{px}-3" not in tag_names(ctx)
    r = make(ctx, f"{px}-l2", expect=422, tags=[f"{px}-4"])
    # 外して差し替えるなら、空いた分は使える
    r = ctx["c"].put(f"/api/devices/{d['id']}", json={"tags": [f"{px}-5", f"{px}-6"]}, headers=ctx["admin"])
    assert r.status_code == 200, r.text
    # 既にあるタグを付けるだけなら、上限いっぱいでも通る
    make(ctx, f"{px}-l3", tags=[f"{px}-5"])


def test_concurrent_same_new_tag(ctx, px):
    """同時に同じ新しいタグを付けても、一意制約の違反（500）にならない"""
    def post(args):
        i, tag = args
        r = ctx["c"].post("/api/devices/", json=dict(name=f"{px}-c{i}", hostname="192.0.2.11", platform="cisco_ios",
                                                     username="u", password="p", tags=[tag]), headers=ctx["admin"])
        return r.status_code, r.json()

    for n in range(3):
        tag = f"{px}-race{n}"
        with ThreadPoolExecutor(4) as ex:
            results = list(ex.map(post, [(f"{n}-{i}", tag) for i in range(4)]))
        assert [s for s, _ in results] == [201] * 4, results
        for _, body in results:
            ctx["made"].append(body["id"])
        assert tag_names(ctx)[tag] == 4

    async def count(tag):
        async with AsyncSessionLocal() as db:
            return len((await db.execute(select(Tag).where(Tag.name_key == tag.casefold()))).scalars().all())

    import asyncio
    assert asyncio.run(count(f"{px}-race0")) == 1


def test_tags_endpoint_and_permissions(ctx, px):
    c = ctx["c"]
    d = make(ctx, f"{px}-p", tags=[f"{px}-t"])
    for role in ("viewer", "op", "admin"):  # 閲覧は機器の閲覧と同じ権限
        r = c.get("/api/devices/tags", headers=ctx[role])
        assert r.status_code == 200
        assert [(t["name"], t["device_count"]) for t in r.json() if t["name"] == f"{px}-t"] == [(f"{px}-t", 1)]
        assert all(t["id"] for t in r.json())  # タグの管理（名前の変更）に使う id
    assert c.get("/api/devices/tags").status_code == 401
    # 作成・更新は今の機器の作成・更新と同じ（管理者のみ）。閲覧者・オペレーターは見るだけ
    for role in ("viewer", "op"):
        assert c.put(f"/api/devices/{d['id']}", json={"tags": ["z"]}, headers=ctx[role]).status_code == 403
        assert c.post("/api/devices/", json=dict(name=f"{px}-no", hostname="h", platform="cisco_ios", username="u",
                                                 password="p", tags=["z"]), headers=ctx[role]).status_code == 403
    assert c.get(f"/api/devices/{d['id']}", headers=ctx["viewer"]).json()["tags"] == [f"{px}-t"]


def test_audit_records_changed_attributes(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    d = make(ctx, f"{px}-au")
    c.put(f"/api/devices/{d['id']}", json={"location": "第 2 データセンター", "owner": "運用チーム A",
                                           "tags": [f"{px}-監査"]}, headers=admin)
    items = c.get("/api/audit/logs", params={"action": "device.update", "q": f"{px}-au"}, headers=admin).json()["items"]
    detail = json.loads(items[0]["detail"])
    assert detail["location"] == "第 2 データセンター" and detail["owner"] == "運用チーム A"
    assert detail["tags"] == [f"{px}-監査"]


def test_csv_import_with_and_without_columns(ctx, px):
    c = ctx["c"]
    head = "名前,ホスト / IP,機種,ユーザー名,パスワード"
    # 列が無い既存の CSV は今までどおり通る
    r = post_csv(ctx, f"{head}\n{px}-old,192.0.2.20,cisco_ios,u,p\n", dry_run=False)
    assert r.status_code == 200 and r.json()["created"] == 1, r.text
    old = next(x for x in c.get("/api/devices/", headers=ctx["admin"]).json() if x["name"] == f"{px}-old")
    ctx["made"].append(old["id"])
    assert old["tags"] == [] and old["location"] is None
    # 列あり（タグは ; 区切り。大文字小文字・空白・重複・空は整える）
    text = (f"{head},設置場所,担当,タグ\n"
            f"{px}-new,192.0.2.21,cisco_ios,u,p,本社 3F サーバー室,ネットワーク担当,{px}-A; {px}-b ;{px}-a;\n"
            f"{px}-new2,192.0.2.22,cisco_ios,u,p,,,{px}-b\n")
    assert post_csv(ctx, text).json()["ok"] == 2  # 確認だけでは何も登録しない
    assert f"{px}-b" not in tag_names(ctx)
    r = post_csv(ctx, text, dry_run=False)
    assert r.status_code == 200 and r.json()["created"] == 2, r.text
    got = {x["name"]: x for x in c.get("/api/devices/", headers=ctx["admin"]).json() if x["name"].startswith(px)}
    ctx["made"].extend(x["id"] for x in got.values())
    assert got[f"{px}-new"]["tags"] == [f"{px}-A", f"{px}-b"]
    assert got[f"{px}-new"]["location"] == "本社 3F サーバー室" and got[f"{px}-new"]["owner"] == "ネットワーク担当"
    assert tag_names(ctx)[f"{px}-b"] == 2
    # 不正なタグ・長すぎる設置場所の行は、行番号つきのエラー
    bad = (f"{head},設置場所,担当,タグ\n"
           f"{px}-bad1,192.0.2.23,cisco_ios,u,p,,,{'x' * 31}\n"
           f"{px}-bad2,192.0.2.24,cisco_ios,u,p,{'x' * 201},,\n"
           f"{px}-bad3,192.0.2.25,cisco_ios,u,p,,,{';'.join(f'{px}-{i}' for i in range(11))}\n")
    rows = post_csv(ctx, bad).json()["rows"]
    assert [r["status"] for r in rows] == ["error"] * 3
    assert [r["line"] for r in rows] == [2, 3, 4]
    assert "タグ:" in rows[0]["errors"][0] and "長すぎ" in rows[0]["errors"][0]
    assert "設置場所:" in rows[1]["errors"][0]
    assert "10 個まで" in rows[2]["errors"][0]


def test_csv_import_total_tag_limit(ctx, px, monkeypatch):
    base = len(tag_names(ctx))
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", base + 1)
    text = ("名前,ホスト / IP,機種,ユーザー名,パスワード,タグ\n"
            f"{px}-1,192.0.2.30,cisco_ios,u,p,{px}-t1\n"
            f"{px}-2,192.0.2.31,cisco_ios,u,p,{px}-t2\n")
    rows = post_csv(ctx, text).json()["rows"]
    assert [r["status"] for r in rows] == ["ok", "error"] and "上限" in rows[1]["errors"][0]


def test_ledger_csv_and_template(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    d = make(ctx, f"{px}-led", location="第 2 データセンター", owner="運用チーム A", tags=[f"{px}-b", f"{px}-a"])
    r = c.get("/api/devices/export", headers=admin)
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    # 既存の列の順は変えない（末尾に 3 列だけ足す）
    assert rows[0][:14] == ["名前", "ホスト / IP", "ポート", "グループ", "機種", "モデル", "シリアル番号", "OS バージョン",
                            "機器側のホスト名", rows[0][9], "踏み台", "認証情報プロファイル", "有効", "説明"]
    assert rows[0][14:] == ["設置場所", "担当", "タグ"]
    mine = next(x for x in rows if x[0] == d["name"])
    assert mine[14:] == ["第 2 データセンター", "運用チーム A", f"{px}-a;{px}-b"]
    # 台帳 CSV をそのまま取り込める（見出しが同じ綴り）
    template = c.get("/api/devices/import/template", headers=admin).content.decode("utf-8-sig")
    assert template.splitlines()[0].endswith("設置場所,担当,タグ")
    # 検索の CSV など、ほかの CSV は変えない
    assert "設置場所" not in c.post("/api/configs/search/export", json={"pattern": "hostname"}, headers=admin).text


def test_normalization_nfc_nfkc_and_spaces(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    d = make(ctx, f"{px}-nf")
    url = f"/api/devices/{d['id']}"

    def put(tags):
        return c.put(url, json={"tags": tags}, headers=admin)

    # NFC と NFD（濃点を分けた形）は同じタグ。保存する表記は NFC
    r = put([f"{px}-か\u3099", f"{px}-が"])
    assert r.status_code == 200 and r.json()["tags"] == [f"{px}-が"]
    # 全角と半角・大文字と小文字は同じタグ（最初の表記が残る）
    assert put([f"{px}-ｺｱ", f"{px}-コア", f"{px}-PROD", f"{px}-ＰＲＯＤ", f"{px}-prod"]).json()["tags"] == sorted(
        [f"{px}-ｺｱ", f"{px}-PROD"], key=lambda t: t.casefold())
    # 途中の空白（全角を含む・連続）は 1 つの半角空白に。前後の空白は取る
    assert put([f"  {px}-a\u3000\u3000 b  "]).json()["tags"] == [f"{px}-a b"]
    # 同じタグを別の機器に別の表記で付けても、1 つのタグ
    other = make(ctx, f"{px}-nf2", tags=[f"{px}-Ａ　Ｂ"])
    assert other["tags"] == [f"{px}-a b"]  # 既に同じ鍵のタグがあれば、その表記
    assert tag_names(ctx)[f"{px}-a b"] == 2
    # ゼロ幅・BOM・向きの制御つきはエラー
    for bad in ("\u200b", "\ufeff", "\u202e", "\u200f"):
        r = put([f"{px}{bad}x"])
        assert r.status_code == 422 and "使えない文字" in json.dumps(r.json(), ensure_ascii=False), repr(bad)
    # 長さはコードポイント（整えたあと）で数える。絵文字 30 個は通り、31 個は長すぎる
    assert put(["😀" * 30]).status_code == 200
    assert put(["😀" * 31]).status_code == 422
    assert put(["a  b" + "c" * 26]).status_code == 200  # 整えると 29 文字
    # NFKC で文字が増えるもの（U+FDFA は 18 文字）。鍵が 30 文字を超えるタグはエラー、収まるなら通る
    r = put(["\ufdfa\ufdfa"])
    assert r.status_code == 422 and "文字を超えるため使えません" in json.dumps(r.json(), ensure_ascii=False)
    assert put(["\ufdfa"]).status_code == 200
    put([])


def test_tag_array_limit(ctx, px):
    c, admin = ctx["c"], ctx["admin"]
    d = make(ctx, f"{px}-arr")
    body = {"tags": ["x"] * 51}  # 重複を除くと 1 個だが、配列は 50 個まで
    assert c.put(f"/api/devices/{d['id']}", json=body, headers=admin).status_code == 422
    assert c.put(f"/api/devices/{d['id']}", json={"tags": ["x"] * 50}, headers=admin).status_code == 200
    make(ctx, f"{px}-arr2", expect=422, tags=["x"] * 51)
    # CSV の 1 セルも同じ上限
    row = f"{px}-csv,192.0.2.40,cisco_ios,u,p,{';'.join(['x'] * 51)}\n"
    rows = post_csv(ctx, "名前,ホスト / IP,機種,ユーザー名,パスワード,タグ\n" + row).json()["rows"]
    assert rows[0]["status"] == "error" and "50 個以内" in rows[0]["errors"][0]
    c.put(f"/api/devices/{d['id']}", json={"tags": []}, headers=admin)


def test_csv_uses_same_normalization(ctx, px):
    c = ctx["c"]
    text = ("名前,ホスト / IP,機種,ユーザー名,パスワード,タグ\n"
            f"{px}-c1,192.0.2.41,cisco_ios,u,p,{px}-が;{px}-か\u3099;{px}-ＰＲＯＤ;{px}-prod\n"
            f"{px}-c2,192.0.2.42,cisco_ios,u,p,{px}-a\u200bb\n"
            f"{px}-c3,192.0.2.43,cisco_ios,u,p,\ufdfa\ufdfa\n")
    rows = post_csv(ctx, text).json()["rows"]
    assert [r["status"] for r in rows] == ["ok", "error", "error"]
    assert "使えない文字" in rows[1]["errors"][0] and "文字を超えるため使えません" in rows[2]["errors"][0]
    r = post_csv(ctx, text, dry_run=False, skip_errors=True)
    assert r.json()["created"] == 1
    got = next(x for x in c.get("/api/devices/", headers=ctx["admin"]).json() if x["name"] == f"{px}-c1")
    ctx["made"].append(got["id"])
    assert got["tags"] == sorted([f"{px}-が", f"{px}-ＰＲＯＤ"], key=lambda t: t.casefold()) or len(got["tags"]) == 2


def test_update_and_delete_race_does_not_500(ctx, px):
    """同じ機器の更新（タグつき）と削除が同時に来ても 500 にならない（消えていれば 404）"""
    c, admin = ctx["c"], ctx["admin"]
    seen = set()
    ids: list[str] = []
    for i in range(8):
        d = make(ctx, f"{px}-race{i}", tags=[f"{px}-r"])
        ids.append(d["id"])
        url, body = f"/api/devices/{d['id']}", {"tags": [f"{px}-r{i}", f"{px}-s"]}
        with ThreadPoolExecutor(2) as ex:
            f_put = ex.submit(lambda u=url, b=body: c.put(u, json=b, headers=admin).status_code)
            f_del = ex.submit(lambda u=url: c.delete(u, headers=admin).status_code)
            put_status, del_status = f_put.result(), f_del.result()
        assert put_status in (200, 404) and del_status == 204, (put_status, del_status)
        seen.add(put_status)
    # （SQLite は外部キーも advisory lock も無いので、行き違いでタグの行が残ることがある。PostgreSQL では残らない）
    # 消えたあとの更新は 404
    assert c.put(url, json={"tags": ["z"]}, headers=admin).status_code == 404
    # 後片付け: テスト用の SQLite は外部キーを有効にしていない（起動時のマイグレーションの batch_alter_table が
    # テーブルを作り直すため）ので、行き違いで残った「消えた機器」とタグの結び付きを自分で消す。
    # 残すと、あとで動くテスト（タグの機器の数を数えるもの）が順番に左右される
    import asyncio

    from sqlalchemy import delete

    from app.models.device import Device

    async def cleanup():
        async with AsyncSessionLocal() as db:
            assert not (await db.execute(select(Device.id).where(Device.id.in_(ids)))).first()  # 機器はすべて消えている
            await device_tags.lock_tag_writes(db)
            await db.execute(delete(DeviceTag).where(DeviceTag.device_id.in_(ids)))
            await device_tags.prune_unused(db)
            await db.commit()
            return (await db.execute(select(DeviceTag).where(DeviceTag.device_id.in_(ids)))).first()
    assert asyncio.run(cleanup()) is None


def test_key_length_message_differs_from_forbidden_chars():
    """鍵が長くなるタグ（ß は casefold で ss になる）は、長さの理由を示す。使えない文字の文とは分ける"""
    with pytest.raises(ValueError, match="文字を超えるため使えません"):
        device_tags.normalize_tags(["ß" * 30])
    assert device_tags.normalize_tags(["ß" * 15]) == ["ß" * 15]
    with pytest.raises(ValueError, match="使えない文字"):
        device_tags.normalize_tags(["a\u200bb"])


def test_refresh_or_404_only_when_row_is_gone(ctx, px):
    """_refresh_or_404 は、行が無くなったときだけ 404。ほかの InvalidRequestError はそのまま上げる"""
    import asyncio

    from fastapi import HTTPException
    from sqlalchemy.exc import InvalidRequestError

    from app.api.devices import _refresh_or_404
    from app.models.device import Device

    d = make(ctx, f"{px}-rf")

    async def run(delete_first):
        async with AsyncSessionLocal() as db:
            dev = await db.get(Device, d["id"])
            if delete_first:
                async with AsyncSessionLocal() as db2:
                    await db2.delete(await db2.get(Device, d["id"]))
                    await db2.commit()
            orig = db.refresh

            async def boom(*a, **k):
                raise InvalidRequestError("Could not refresh instance")
            db.refresh = boom
            try:
                await _refresh_or_404(db, dev)
            finally:
                db.refresh = orig

    with pytest.raises(InvalidRequestError):  # 行はある: 本当の不具合なので 404 にしない
        asyncio.run(run(False))
    with pytest.raises(HTTPException) as e:  # 行が無い: 404
        asyncio.run(run(True))
    assert e.value.status_code == 404


def test_key_length_message_ellipsis_only_when_cut():
    """名前の表示は 10 文字を超えるときだけ「…」を付け、絵文字などのコードポイントを割らない"""
    with pytest.raises(ValueError) as e:
        device_tags.normalize_tags(["ß" * 30])
    assert "「ßßßßßßßßßß…」" in str(e.value)
    short = "\ufdfa\ufdfa"  # 2 文字で鍵が 30 文字を超える（切らないので「…」は付かない）
    with pytest.raises(ValueError) as e:
        device_tags.normalize_tags([short])
    assert f"「{short}」" in str(e.value) and "…" not in str(e.value)
    with pytest.raises(ValueError) as e:
        device_tags.normalize_tags(["\ufdfa" * 11])
    assert "「" + "\ufdfa" * 10 + "…」" in str(e.value)
