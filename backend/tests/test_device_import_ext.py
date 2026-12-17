"""機器の CSV 一括登録の拡張（v1.82.0）: タグの上限の数え方・失敗の監査ログ・「外す」印・TSV・台帳 CSV の '"""
import asyncio
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from app.core.database import AsyncSessionLocal
from app.main import app
from app.services import device_import as di
from app.services import device_tags

HEADER = ("名前,ホスト / IP,ポート,グループ,機種,踏み台,認証情報プロファイル,有効,ユーザー名,パスワード,"
          "Enable パスワード,応答待ち時間（秒）,説明,設置場所,担当,タグ")
PW = "password-1234"


def login(c, u, p):
    return {"Authorization": f"Bearer {c.post('/api/auth/token', data={'username': u, 'password': p}).json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        yield {"c": c, "admin": admin}
        for d in c.get("/api/devices/", headers=admin).json():
            if d["name"].startswith("ext-"):
                c.delete(f"/api/devices/{d['id']}", headers=admin)
        for s in c.get("/api/schedules/", headers=admin).json():
            if s["name"].startswith("ext-"):
                c.delete(f"/api/schedules/{s['id']}", headers=admin)
        for g in c.get("/api/device-groups/", headers=admin).json():
            if g["name"].lstrip("'").startswith("ext-") or g["name"].lstrip("'=").startswith("ext-"):
                c.delete(f"/api/device-groups/{g['id']}", headers=admin)
        for jh in c.get("/api/jump-hosts/", headers=admin).json():
            if jh["name"].startswith("ext-"):
                c.delete(f"/api/jump-hosts/{jh['id']}", headers=admin)
        for p in c.get("/api/credential-profiles/", headers=admin).json():
            if p["name"].startswith("ext-") and p["can_manage"]:
                c.delete(f"/api/credential-profiles/{p['id']}", headers=admin)


def post(c, h, data, filename="d.csv", **form):
    if isinstance(data, str):
        data = data.encode("utf-8")
    fields = {k: str(v).lower() if isinstance(v, bool) else v for k, v in form.items()}
    return c.post("/api/devices/import", files={"file": (filename, data, "text/csv")}, data=fields, headers=h)


def make(c, h, name, **kw):
    body = dict(name=name, hostname="192.0.2.10", platform="cisco_ios", username="old-user", password="Old-Pass-1")
    body.update(kw)
    r = c.post("/api/devices/", json=body, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def get(c, h, device_id):
    return c.get(f"/api/devices/{device_id}", headers=h).json()


def audit_import(c, h):
    return c.get("/api/audit/logs", params={"action": "device.import", "limit": 5}, headers=h).json()["items"]


def attached_n() -> int:
    """全体の上限に数える種類の数。本体の上限の判定と同じ関数（device_tags.attached_count）で数える。
    機器の一覧 API では数えない（共有の DB に、ほかのテストが消した機器の付け外しの行が残ることがあるため）"""
    async def go():
        async with AsyncSessionLocal() as db:
            return await device_tags.attached_count(db)
    return asyncio.run(go())


def attached_keys(c, h) -> set[str]:
    return {device_tags.tag_key(t) for d in c.get("/api/devices/", headers=h).json() for t in d["tags"]}


# ---------------------------------------------------------------- 1. タグの全体の上限


def _ref_only_tag(c, h, t) -> str:
    """設定（スケジュール）から参照されているだけで、どの機器にも付いていないタグを作って、その名前を返す"""
    name = f"ext-ref-{t}"
    d = make(c, h, f"ext-{t}-seed", tags=[name])
    tag_id = next(x["id"] for x in c.get("/api/devices/tags", headers=h).json() if x["name"] == name)
    r = c.post("/api/schedules/", json={"name": f"ext-sch-{t}", "cron_expression": "13 3 * * *", "target": "tags",
                                        "tag_ids": [tag_id]}, headers=h)
    assert r.status_code == 201, r.text
    assert c.put(f"/api/devices/{d['id']}", json={"tags": []}, headers=h).status_code == 200
    assert device_tags.tag_key(name) not in attached_keys(c, h)  # 参照だけで残っている
    return name


def test_上限に参照だけのタグを数えない_付け直しは増える側に数える(ctx, monkeypatch):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    ref = _ref_only_tag(c, admin, t)
    n = attached_n()
    two = HEADER + (f"\next-{t}-a,192.0.2.1,,,cisco_ios,,,,u,p,,,,,,ext-n1-{t}\n"
                    f"ext-{t}-b,192.0.2.2,,,cisco_ios,,,,u,p,,,,,,ext-n2-{t}\n")
    # 上限ちょうどまで 1 種類だけ足せる（参照だけの ref は数えない）。2 行目は上限を超える
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", n + 1)
    pre = post(c, admin, two).json()
    assert [r["status"] for r in pre["rows"]] == ["ok", "error"] and "上限" in pre["rows"][1]["errors"][0]
    # 本登録も確認と同じ結果（正しい行だけ登録される）
    r = post(c, admin, two, dry_run=False, skip_errors=True, expected_plan=pre["plan_digest"])
    assert r.status_code == 200 and (r.json()["created"], r.json()["error"]) == (1, 1), r.text
    names = {d["name"] for d in c.get("/api/devices/", headers=admin).json()}
    assert f"ext-{t}-a" in names and f"ext-{t}-b" not in names
    # 参照だけのタグを CSV で機器に付けるのは、種類が増える側（いまは上限ちょうどなので弾かれる）
    one = HEADER + f"\next-{t}-c,192.0.2.3,,,cisco_ios,,,,u,p,,,,,,{ref}\n"
    assert post(c, admin, one).json()["rows"][0]["status"] == "error"
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", n + 2)
    pre = post(c, admin, one).json()
    assert pre["rows"][0]["status"] == "ok"
    assert post(c, admin, one, dry_run=False, expected_plan=pre["plan_digest"]).status_code == 200
    # 既に機器に付いているタグを付けるだけなら増えない（上限ちょうどでも通る）
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", attached_n())
    same = HEADER + f"\next-{t}-d,192.0.2.4,,,cisco_ios,,,,u,p,,,,,,{ref}\n"
    assert post(c, admin, same, dry_run=False).status_code == 200


def test_更新のタグの付け替えは外した分を減らして数える(ctx, monkeypatch):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    ref = _ref_only_tag(c, admin, t)
    a = make(c, admin, f"ext-{t}-a", tags=[f"ext-only-{t}"])  # この機器だけが持つタグ
    make(c, admin, f"ext-{t}-b")
    n = attached_n()
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", n)
    # 1 つ外して 1 つ付ける → 種類は増えない
    swap = HEADER + f"\next-{t}-a,,,,,,,,,,,,,,,{ref}\n"
    pre = post(c, admin, swap, on_duplicate="update").json()
    assert pre["rows"][0]["status"] == "update", pre
    assert post(c, admin, swap, on_duplicate="update", dry_run=False,
                expected_plan=pre["plan_digest"]).status_code == 200
    assert get(c, admin, a["id"])["tags"] == [ref]
    # 外さずに 1 つ足すと増える → 上限
    add = HEADER + f"\next-{t}-b,,,,,,,,,,,,,,,ext-new-{t}\n"
    assert post(c, admin, add, on_duplicate="update").json()["rows"][0]["status"] == "error"


# ---------------------------------------------------------------- 2. 本登録を止めたときの監査ログ


def test_照合の409は失敗として監査ログに1件残り_秘密は入らない(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    secret = f"Sec-{t}-xyz"
    text = HEADER + f"\next-{t}-a,192.0.2.71,,,cisco_ios,,,,u,{secret},,,,,,\n"
    pre = post(c, admin, text, on_duplicate="update").json()
    make(c, admin, f"ext-{t}-a")  # 確認のあとで別の人が同じ名前を登録した
    before = c.get("/api/audit/logs", params={"action": "device.import"}, headers=admin).json()["total"]
    r = post(c, admin, text, on_duplicate="update", dry_run=False, expected_plan=pre["plan_digest"])
    assert r.status_code == 409
    logs = c.get("/api/audit/logs", params={"action": "device.import"}, headers=admin).json()
    assert logs["total"] == before + 1
    item = logs["items"][0]
    assert item["success"] is False and item["action"] == "device.import"
    detail = json.loads(item["detail"])
    assert "確認のあとで状況が変わった" in detail["reason"] and detail["rows"] == 1 and detail["status"] == 409
    assert secret not in item["detail"] and pre["plan_digest"] not in item["detail"] and f"ext-{t}-a" not in item["detail"]
    # 確認だけ（dry_run）では何も残らない
    post(c, admin, text, on_duplicate="update")
    assert c.get("/api/audit/logs", params={"action": "device.import"}, headers=admin).json()["total"] == before + 1


def test_取り込みの途中の409も同じ失敗として1件残る(ctx):
    from sqlalchemy.exc import IntegrityError

    from app.api import devices as devices_api

    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    make(c, admin, f"ext-{t}-a")
    text = HEADER + f"\next-{t}-a,192.0.2.72,,,cisco_ios,,,,u,p,,,,,,\n"

    async def boom(*a, **kw):
        raise IntegrityError("x", None, Exception("dup"))
    orig = devices_api._apply_device_update
    devices_api._apply_device_update = boom
    try:
        before = c.get("/api/audit/logs", params={"action": "device.import"}, headers=admin).json()["total"]
        r = post(c, admin, text.replace("192.0.2.72", "192.0.2.73"), on_duplicate="update", dry_run=False)
    finally:
        devices_api._apply_device_update = orig
    assert r.status_code == 409
    logs = c.get("/api/audit/logs", params={"action": "device.import"}, headers=admin).json()
    assert logs["total"] == before + 1 and logs["items"][0]["success"] is False
    assert json.loads(logs["items"][0]["detail"])["cause"] == "conflict"


# ---------------------------------------------------------------- 3(a). 「外す」印


def test_外す印で値を外せる_確認と本登録と照合が合う(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    g = c.post("/api/device-groups/", json={"name": f"ext-g-{t}"}, headers=admin).json()
    jh = c.post("/api/jump-hosts/", json={"name": f"ext-jh-{t}", "hostname": "192.0.2.200", "username": "j",
                                         "password": "pw"}, headers=admin).json()
    d = make(c, admin, f"ext-{t}-a", group_id=g["id"], jump_host_id=jh["id"], description="説明", location="場所",
             owner="担当", tags=["タグ甲", "タグ乙"], port=2222)
    text = HEADER + f"\next-{t}-a,,,(なし),,（なし）,,,,,,,(NONE),(なし),(なし),(なし)\n"
    pre = post(c, admin, text, on_duplicate="update").json()
    row = pre["rows"][0]
    assert row["status"] == "update", pre
    assert set(row["changes"]) == {"グループ", "踏み台", "説明", "設置場所", "担当", "タグ"} == set(row["clears"])
    assert get(c, admin, d["id"])["group_id"] == g["id"]  # 確認では変えない
    r = post(c, admin, text, on_duplicate="update", dry_run=False, expected_plan=pre["plan_digest"])
    assert r.status_code == 200 and r.json()["updated"] == 1, r.text
    after = get(c, admin, d["id"])
    assert (after["group_id"], after["jump_host_id"], after["description"], after["location"], after["owner"],
            after["tags"]) == (None, None, None, None, None, [])
    assert after["port"] == 2222 and after["has_password"]  # ほかの項目は変わらない
    # 外したあとにもう一度 → 変えるものが無いのでスキップ
    again = post(c, admin, text, on_duplicate="update").json()
    assert again["rows"][0]["status"] == "skip" and again["rows"][0]["clears"] == []


def test_外す印_プロファイルを外すにはユーザー名とパスワードが要る(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    p = c.post("/api/credential-profiles/", json={"name": f"ext-p-{t}", "username": "u", "password": "Pw-1"},
               headers=admin).json()
    d = make(c, admin, f"ext-{t}-a", credential_profile_id=p["id"], username=None, password=None)
    no_cred = HEADER + f"\next-{t}-a,,,,,,(なし),,,,,,,,,\n"
    row = post(c, admin, no_cred, on_duplicate="update").json()["rows"][0]
    assert row["status"] == "error" and "ユーザー名とパスワード" in row["errors"][0]
    ok = HEADER + f"\next-{t}-a,,,,,,(なし),,own-user,Own-Pass-9,,,,,,\n"
    pre = post(c, admin, ok, on_duplicate="update").json()
    assert pre["rows"][0]["status"] == "update" and pre["rows"][0]["clears"] == ["認証情報プロファイル"]
    r = post(c, admin, ok, on_duplicate="update", dry_run=False, expected_plan=pre["plan_digest"])
    assert r.status_code == 200, r.text
    after = get(c, admin, d["id"])
    assert after["credential_profile_id"] is None and after["username"] == "own-user" and after["has_password"]
    assert "Own-Pass-9" not in r.text


def test_外せない列に印を書いたらエラー_新規の行では空と同じ(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    make(c, admin, f"ext-{t}-a")
    for col_row in (f"ext-{t}-a,(なし),,,,,,,,,,,,,,",      # ホスト
                    f"ext-{t}-a,,,,(なし),,,,,,,,,,,",      # 機種
                    f"ext-{t}-a,,,,,,,,(なし),,,,,,,",      # ユーザー名
                    f"ext-{t}-a,,,,,,,,,(なし),,,,,,",      # パスワード
                    f"ext-{t}-a,,(なし),,,,,,,,,,,,,",      # ポート
                    "(なし),192.0.2.9,,,cisco_ios,,,,u,p,,,,,,"):  # 名前（新規）
        r = post(c, admin, HEADER + "\n" + col_row, on_duplicate="update").json()["rows"][0]
        assert r["status"] == "error" and r["errors"], (col_row, r)
    # 新規の行は、外せる列の印は空と同じ（グループ・説明が付かない）
    new = HEADER + f"\next-{t}-n,192.0.2.9,,(なし),cisco_ios,(なし),(なし),,u,p,,,(なし),(なし),(なし),(なし)\n"
    pre = post(c, admin, new).json()
    assert pre["rows"][0]["status"] == "ok" and pre["rows"][0]["warnings"] == []
    assert post(c, admin, new, dry_run=False).status_code == 200
    dev = next(d for d in c.get("/api/devices/", headers=admin).json() if d["name"] == f"ext-{t}-n")
    assert (dev["group_id"], dev["description"], dev["tags"], dev["credential_profile_id"]) == (None, None, [], None)


def test_外す印は確認のあとに状況が変わると照合で409(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    d = make(c, admin, f"ext-{t}-a", description="説明")
    text = HEADER + f"\next-{t}-a,,,,,,,,,,,,(なし),,,\n"
    pre = post(c, admin, text, on_duplicate="update").json()
    assert pre["rows"][0]["clears"] == ["説明"]
    assert c.put(f"/api/devices/{d['id']}", json={"description": ""}, headers=admin).status_code == 200  # 先に別の人が外した
    r = post(c, admin, text, on_duplicate="update", dry_run=False, expected_plan=pre["plan_digest"])
    assert r.status_code == 409


# ---------------------------------------------------------------- 3(b). TSV


def test_TSVを読める_自動判定(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    tsv = HEADER.replace(",", "\t") + f"\next-{t}-a\t192.0.2.31\t\t\tcisco_ios\t\t\t\tu\tp,w\t\t\t説明, あり\t\t\tA;B\n"
    r = post(c, admin, tsv.encode("utf-8-sig"), filename="d.tsv").json()
    assert r["format"] == "tsv" and r["ok"] == 1, r
    assert post(c, admin, tsv, dry_run=False).json()["created"] == 1
    dev = next(d for d in c.get("/api/devices/", headers=admin).json() if d["name"] == f"ext-{t}-a")
    assert dev["description"] == "説明, あり" and sorted(dev["tags"]) == ["A", "B"]
    # Shift_JIS の TSV も読める
    sj = (HEADER.replace(",", "\t") + f"\next-{t}-b\t192.0.2.32\t\t\tcisco_ios\t\t\t\tu\tp\t\t\t日本語\t\t\t\n").encode("cp932")
    assert post(c, admin, sj).json()["encoding"] == "shift_jis"


def test_区切りの判定はあいまいならCSV():
    assert di.detect_delimiter("a\tb\tc\n1\t2\t3") == "\t"
    assert di.detect_delimiter("\n\na,b\tc\n") == ","  # 両方ある
    assert di.detect_delimiter("名前,ホスト / IP\n") == ","
    assert di.detect_delimiter("名前\n") == ","  # どちらも無い
    assert di.detect_delimiter("") == ","
    parsed = di.parse(HEADER + "\nx,192.0.2.1,,,cisco_ios,,,,u,p,,,,,,\n")
    assert parsed.delimiter == "," and len(parsed.rows) == 1


# ---------------------------------------------------------------- 3(c). 台帳 CSV の先頭の '


def test_台帳CSVの先頭のアポストロフィだけ外れる(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    # 台帳 CSV が ' を付ける名前（= + - @ で始まる）と、' で始まる本物の名前
    g_eq = c.post("/api/device-groups/", json={"name": f"=ext-g-{t}"}, headers=admin).json()
    g_real = c.post("/api/device-groups/", json={"name": f"'ext-q-{t}"}, headers=admin).json()
    jh = c.post("/api/jump-hosts/", json={"name": f"-ext-jh-{t}", "hostname": "192.0.2.200", "username": "j",
                                         "password": "pw"}, headers=admin).json()
    p = c.post("/api/credential-profiles/", json={"name": f"@ext-p-{t}", "username": "u", "password": "Pw-1"},
               headers=admin).json()
    make(c, admin, f"ext-{t}-a", group_id=g_eq["id"], jump_host_id=jh["id"], credential_profile_id=p["id"],
         username=None, password=None)
    make(c, admin, f"ext-{t}-b", group_id=g_real["id"])
    export = c.get("/api/devices/export", headers=admin).content.decode("utf-8-sig")
    assert f"'=ext-g-{t}" in export and f"'-ext-jh-{t}" in export and f"'ext-q-{t}" in export
    # 台帳 CSV のとおり（付けられた ' 付き）で取り込む: 付けられた ' だけ外れて、同じ機器・グループに当たる
    rows = HEADER + (f"\next-{t}-a,,,'=ext-g-{t},,'-ext-jh-{t},'@ext-p-{t},,,,,,,,,\n"
                     f"ext-{t}-b,,,'ext-q-{t},,,,,,,,,,,,\n")
    r = post(c, admin, rows, on_duplicate="update").json()
    assert [x["status"] for x in r["rows"]] == ["skip", "skip"], r  # どちらも今と同じ（' を外して同じグループ・踏み台・プロファイルに当たる）
    assert r["rows"][1]["errors"] == [] and r["rows"][0]["errors"] == []
    # ' で始まる本物の名前は壊さない（書かれたとおりで見つかる）
    new = HEADER + f"\next-{t}-n,192.0.2.5,,'ext-q-{t},cisco_ios,,,,u,p,,,,,,\n"
    pre = post(c, admin, new).json()
    assert pre["rows"][0]["status"] == "ok"
    assert post(c, admin, new, dry_run=False).status_code == 200
    n = next(d for d in c.get("/api/devices/", headers=admin).json() if d["name"] == f"ext-{t}-n")
    assert n["group_id"] == g_real["id"]
    # 名前が無く、' を外した名前も無いときは、書かれたとおりのエラー
    bad = HEADER + f"\next-{t}-m,192.0.2.6,,'=nothing-{t},cisco_ios,,,,u,p,,,,,,\n"
    assert "登録されていません" in post(c, admin, bad).json()["rows"][0]["errors"][0]


def test_unquote_ref_の規則():
    idx = {di._norm("=g"): [("1", "=g")], di._norm("'=h"): [("2", "'=h")], di._norm("h"): [("3", "h")]}
    assert di._unquote_ref("'=g", idx) == "=g"      # 外した名前だけがある → 外す
    assert di._unquote_ref("'=h", idx) == "'=h"      # 書かれたとおりの名前がある → そのまま
    assert di._unquote_ref("'=zz", idx) == "'=zz"    # どちらも無い（作らない）→ そのまま
    assert di._unquote_ref("'=zz", idx, create=True) == "=zz"  # グループを作る指定 → 往復を保つ
    assert di._unquote_ref("'abc", idx, create=True) == "'abc"  # = + - @ 以外は外さない
    assert di._unquote_ref(None, idx) is None


# ---------------------------------------------------------------- 12/17 のレビューの指摘


def test_タグの検査は本登録と同じ順_すでに上限を超えているとき(ctx, monkeypatch):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    x = f"ext-x-{t}"
    d = make(c, admin, f"ext-{t}-d", tags=[x])  # x を持つのはこの 1 台だけ
    n = attached_n()
    monkeypatch.setattr(device_tags, "MAX_TAGS_TOTAL", n - 1)  # すでに上限を超えている
    text = HEADER + (f"\next-{t}-n,192.0.2.41,,,cisco_ios,,,,u,p,,,,,,{x}\n"   # 新規: x を付ける
                     f"ext-{t}-d,,,,,,,,,,,,,,,(なし)\n")                     # 更新: x を外す
    pre = post(c, admin, text, on_duplicate="update").json()
    # 本登録は更新が先（x が消える）→ 新規で x を足すと種類が増える → 上限。確認も同じ結果
    assert [r["status"] for r in pre["rows"]] == ["error", "update"], pre
    assert "上限" in pre["rows"][0]["errors"][0] and pre["rows"][0]["changes"] == []
    r = post(c, admin, text, on_duplicate="update", dry_run=False, skip_errors=True, expected_plan=pre["plan_digest"])
    assert r.status_code == 200 and (r.json()["created"], r.json()["updated"]) == (0, 1), r.text
    assert get(c, admin, d["id"])["tags"] == []


def test_印をほかのタグと混ぜたらエラー(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    make(c, admin, f"ext-{t}-a", tags=["甲"])
    for cell in ("(なし);x2", "x2；（なし）", "x2; (none) "):
        upd = post(c, admin, HEADER + f"\next-{t}-a,,,,,,,,,,,,,,,{cell}\n", on_duplicate="update").json()["rows"][0]
        new = post(c, admin, HEADER + f"\next-{t}-n,192.0.2.42,,,cisco_ios,,,,u,p,,,,,,{cell}\n").json()["rows"][0]
        for row in (upd, new):
            assert row["status"] == "error" and "ほかのタグと一緒" in row["errors"][0], row
    names = {tg["name"] for tg in c.get("/api/devices/tags", headers=admin).json()}
    assert "(なし)" not in names


def test_失敗の記録はmake_logにdetailを渡して作る(ctx, monkeypatch):
    """make_log が付ける via_token（API トークン経由）を上書きして消さない。利用者の値は rollback の前に取る"""
    from app.api import devices as devices_api

    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    seen = []
    real = devices_api.make_log

    def spy(action, **kw):
        seen.append((action, kw))
        return real(action, **kw)
    monkeypatch.setattr(devices_api, "make_log", spy)
    text = HEADER + f"\next-{t}-a,192.0.2.43,,,cisco_ios,,,,u,p,,,,,,\n"
    assert post(c, admin, text, dry_run=False, expected_plan="0" * 64).status_code == 409
    action, kw = seen[-1]
    assert action == "device.import" and kw["success"] is False and kw["detail"]["cause"] == "plan_changed"
    assert kw["user"].username == "admin" and kw["user"].api_token is None
    item = audit_import(c, admin)[0]
    assert item["success"] is False and "via_token" not in item["detail"]


# ---------------------------------------------------------------- 照合に解決後の ID が入る


def test_確認のあとに名前の解決が変わったら本登録は409(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    g = c.post("/api/device-groups/", json={"name": f"=ext-r-{t}"}, headers=admin).json()
    text = HEADER + f"\next-{t}-n,192.0.2.45,,'=ext-r-{t},cisco_ios,,,,u,p,,,,,,\n"
    pre = post(c, admin, text).json()
    assert pre["rows"][0]["status"] == "ok"  # ' を外した =ext-r-… に解決
    c.post("/api/device-groups/", json={"name": f"'=ext-r-{t}"}, headers=admin)  # 確認のあとで ' 付きの名前ができた
    r = post(c, admin, text, dry_run=False, expected_plan=pre["plan_digest"])
    assert r.status_code == 409, r.text
    assert not any(d["name"] == f"ext-{t}-n" for d in c.get("/api/devices/", headers=admin).json())
    assert g["id"]
