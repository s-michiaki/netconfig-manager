"""機器の CSV 取り込み: 既存の機器の更新・グループの自動作成・事前確認のテスト"""
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.exc import StaleDataError

from app.api import devices as devices_api
from app.main import app

HEADER = ("名前,ホスト / IP,ポート,グループ,機種,踏み台,認証情報プロファイル,有効,ユーザー名,パスワード,"
          "Enable パスワード,応答待ち時間（秒）,説明,設置場所,担当,タグ")
PW = "password-1234"


def login(c, u, p):
    return {"Authorization": f"Bearer {c.post('/api/auth/token', data={'username': u, 'password': p}).json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        t = uuid.uuid4().hex[:6]
        c.post("/api/users/", json={"username": f"upd-other-{t}", "password": PW, "role": "admin",
                                    "confirm_password": "initial-pass-123"}, headers=admin)
        c.post("/api/users/", json={"username": f"upd-op-{t}", "password": PW, "role": "operator"}, headers=admin)
        other_h = login(c, f"upd-other-{t}", PW)
        yield {"c": c, "admin": admin, "other": other_h, "op": login(c, f"upd-op-{t}", PW)}
        # 後片付け: 共有の DB に作った機器・グループを消す（他のテストの件数・台帳 CSV に影響させない）
        for d in c.get("/api/devices/", headers=admin).json():
            if d["name"].startswith("upd-"):
                c.delete(f"/api/devices/{d['id']}", headers=admin)
        for g in c.get("/api/device-groups/", headers=admin).json():
            if g["name"].lstrip("-").startswith("upd-"):
                c.delete(f"/api/device-groups/{g['id']}", headers=admin)
        for jh in c.get("/api/jump-hosts/", headers=admin).json():
            if jh["name"].startswith("upd-"):
                c.delete(f"/api/jump-hosts/{jh['id']}", headers=admin)
        for h in (admin, other_h):  # 作った認証情報プロファイル（所有者が消す）とユーザー
            for p in c.get("/api/credential-profiles/", headers=h).json():
                if p["name"].startswith("upd-") and p["can_manage"]:
                    c.delete(f"/api/credential-profiles/{p['id']}", headers=h)
        for u in c.get("/api/users/", headers=admin).json():
            if u["username"] in (f"upd-other-{t}", f"upd-op-{t}"):
                c.delete(f"/api/users/{u['id']}", headers=admin)


def post(c, h, data, **form):
    fields = {k: str(v).lower() if isinstance(v, bool) else v for k, v in form.items()}
    return c.post("/api/devices/import", files={"file": ("d.csv", data.encode("utf-8"), "text/csv")},
                  data=fields, headers=h)


def make(c, h, name, **kw):
    body = dict(name=name, hostname="192.0.2.10", platform="cisco_ios", username="old-user", password="Old-Pass-1")
    body.update(kw)
    r = c.post("/api/devices/", json=body, headers=h)
    assert r.status_code == 201, r.text
    return r.json()


def get(c, h, device_id):
    return c.get(f"/api/devices/{device_id}", headers=h).json()


def groups(c, h, prefix):
    return {g["name"]: g for g in c.get("/api/device-groups/", headers=h).json() if g["name"].startswith(prefix)}


def audit_items(c, h, action, q):
    return c.get("/api/audit/logs", params={"action": action, "q": q}, headers=h).json()["items"]


def test_既定は今までどおり_同じ名前はスキップで更新しない(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    d = make(c, admin, f"upd-{t}-a")
    text = HEADER + f"\nupd-{t}-a,192.0.2.99,,,cisco_ios,,,,u,p,,,,,,\n"
    r = post(c, admin, text, dry_run=False).json()
    assert (r["skip"], r["update"], r["created"], r["updated"]) == (1, 0, 0, 0)
    assert get(c, admin, d["id"])["hostname"] == "192.0.2.10"
    r = post(c, admin, text, on_duplicate="error").json()
    assert r["error"] == 1 and r["update"] == 0


def test_更新_空の欄は変えず_パスワードも残る(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    g = c.post("/api/device-groups/", json={"name": f"upd-g-{t}"}, headers=admin).json()
    d = make(c, admin, f"upd-{t}-a", port=2222, location="旧設置場所", owner="旧担当", tags=["旧タグ"],
             group_id=g["id"], description="旧説明")
    # ホスト・設置場所・有効だけ書く。パスワード・グループ・タグ・担当などは空 → 変えない
    text = HEADER + f"\nupd-{t}-a,192.0.2.55,,,,,,いいえ,,,,,,新設置場所,,\n"
    r = post(c, admin, text, on_duplicate="update").json()
    assert (r["update"], r["ok"], r["skip"], r["error"]) == (1, 0, 0, 0), r
    assert r["rows"][0]["status"] == "update" and "ホスト / IP" in r["rows"][0]["changes"]
    assert "パスワード" not in r["rows"][0]["changes"]
    assert get(c, admin, d["id"])["hostname"] == "192.0.2.10"  # 事前確認では何も書かない
    r = post(c, admin, text, on_duplicate="update", dry_run=False).json()
    assert (r["updated"], r["created"], r["registered"]) == (1, 0, True)
    after = get(c, admin, d["id"])
    assert (after["hostname"], after["location"], after["is_active"]) == ("192.0.2.55", "新設置場所", False)
    assert (after["port"], after["owner"], after["tags"], after["group_id"], after["description"], after["name"]) == (
        2222, "旧担当", ["旧タグ"], g["id"], "旧説明", f"upd-{t}-a")
    assert after["has_password"] and after["username"] == "old-user"  # 認証情報はそのまま


def test_更新_値があればパスワードタググループを置き換える(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    g = c.post("/api/device-groups/", json={"name": f"upd-g-{t}"}, headers=admin).json()
    d = make(c, admin, f"upd-{t}-a", tags=["旧"])
    secret = f"New-Secret-{t}!"
    text = HEADER + f"\nupd-{t}-a,,,{g['name']},,,,,new-user,{secret},,,,,,本番;コア\n"
    r = post(c, admin, text, on_duplicate="update", dry_run=False)
    assert r.status_code == 200 and secret not in r.text, r.text
    after = get(c, admin, d["id"])
    assert (after["username"], after["group_id"], sorted(after["tags"])) == ("new-user", g["id"], ["コア", "本番"])
    # 監査: 1 台ずつの編集と同じ device.update（via=csv）。パスワードの値は残さない
    ups = audit_items(c, admin, "device.update", f"upd-{t}-a")
    assert ups and json.loads(ups[0]["detail"])["via"] == "csv"
    logs = c.get("/api/audit/logs", params={"action": "device.import"}, headers=admin).json()["items"]
    summary = next(json.loads(x["detail"]) for x in logs if f"upd-{t}-a" in x["detail"])
    assert summary["updated"] == 1 and summary["on_duplicate"] == "update"
    assert secret not in json.dumps(ups + logs, ensure_ascii=False)


def test_更新_プロファイルを使う機器の認証情報は触らない(ctx):
    c, admin, other = ctx["c"], ctx["admin"], ctx["other"]
    t = uuid.uuid4().hex[:6]
    mine = c.post("/api/credential-profiles/", json={"name": f"upd-p-{t}", "username": "u", "password": "Pw-1"},
                  headers=admin).json()
    d = make(c, admin, f"upd-{t}-a", credential_profile_id=mine["id"], username=None, password=None)
    text = HEADER + f"\nupd-{t}-a,,,,,,,,csv-user,csv-pass,,,,,,\n"
    r = post(c, admin, text, on_duplicate="update").json()
    assert r["skip"] == 1 and any("使いません" in w for w in r["rows"][0]["warnings"])
    post(c, admin, text, on_duplicate="update", dry_run=False)
    after = get(c, admin, d["id"])
    assert after["credential_profile_id"] == mine["id"] and after["username"] != "csv-user"
    # 他人のプロファイル（使用を許可されていない）は割り当てられない（更新の行がエラー）
    theirs = c.post("/api/credential-profiles/", json={"name": f"upd-q-{t}", "username": "u", "password": "Pw-2"},
                    headers=other).json()
    text = HEADER + f"\nupd-{t}-a,,,,,,{theirs['name']},,,,,,,,,\n"
    r = post(c, admin, text, on_duplicate="update", dry_run=False).json()
    assert r["error"] == 1 and "使用できません" in r["rows"][0]["errors"][0] and not r["registered"]
    assert get(c, admin, d["id"])["credential_profile_id"] == mine["id"]


def test_更新_使用できないプロファイルの機器は接続先を変えられない(ctx):
    c, admin, other = ctx["c"], ctx["admin"], ctx["other"]
    t = uuid.uuid4().hex[:6]
    theirs = c.post("/api/credential-profiles/", json={"name": f"upd-q-{t}", "username": "u", "password": "Pw-2"},
                    headers=other).json()
    d = make(c, other, f"upd-{t}-a", credential_profile_id=theirs["id"], username=None, password=None)
    text = HEADER + f"\nupd-{t}-a,198.51.100.7,,,,,,,,,,,,,,\n"
    r = post(c, admin, text, on_duplicate="update", dry_run=False).json()
    assert r["error"] == 1 and "接続先" in r["rows"][0]["errors"][0]
    assert get(c, other, d["id"])["hostname"] == "192.0.2.10"


def test_更新_検証は1台ずつの編集と同じで_エラーの行は更新しない(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    a, b = make(c, admin, f"upd-{t}-a"), make(c, admin, f"upd-{t}-b")
    text = (HEADER + f"\nupd-{t}-a,192.0.2.21,,,,,,,,,,,,,,\n"
            f"upd-{t}-b,a b;rm,70000,,なにか,,,たぶん,,,,5,,,,\n")
    r = post(c, admin, text, on_duplicate="update", dry_run=False).json()
    assert (r["update"], r["error"], r["registered"]) == (1, 1, False)  # 既定ではエラーがあれば何も更新しない
    assert get(c, admin, a["id"])["hostname"] == "192.0.2.10"
    msg = " / ".join(r["rows"][1]["errors"])
    assert "ホスト / IP: 使えない文字" in msg and "ポート" in msg and "機種" in msg and "有効" in msg
    r = post(c, admin, text, on_duplicate="update", dry_run=False, skip_errors=True).json()
    assert (r["updated"], r["registered"]) == (1, True)
    assert get(c, admin, a["id"])["hostname"] == "192.0.2.21" and get(c, admin, b["id"])["hostname"] == "192.0.2.10"


def test_更新_変える項目が無い行は飛ばす_新規と混在できる(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    make(c, admin, f"upd-{t}-a")
    text = (HEADER + f"\nupd-{t}-a,,,,,,,,,,,,,,,\nupd-{t}-new,192.0.2.30,,,cisco_ios,,,,u,pw,,,,,,\n"
            f"upd-{t}-b,192.0.2.31,,,,,,,u,pw,,,,,,\n")
    r = post(c, admin, text, on_duplicate="update").json()
    assert (r["ok"], r["update"], r["skip"], r["error"]) == (1, 0, 1, 1), r  # 3 行目は新規なのに機種が空 → エラー
    assert "変える項目がありません" in r["rows"][0]["warnings"][0]


def test_グループの自動作成(ctx):
    c, admin, op = ctx["c"], ctx["admin"], ctx["op"]
    t = uuid.uuid4().hex[:6]
    exists = c.post("/api/device-groups/", json={"name": f"upd-ex-{t}"}, headers=admin).json()
    text = (HEADER + f"\nupd-{t}-a,192.0.2.41,,upd-new-{t},cisco_ios,,,,u,pw,,,,,,\n"
            f"upd-{t}-b,192.0.2.42,,UPD-NEW-{t},cisco_ios,,,,u,pw,,,,,,\n"
            f"upd-{t}-c,192.0.2.43,,{exists['name']},cisco_ios,,,,u,pw,,,,,,\n")
    # 既定（create_groups なし）は今までどおりエラー
    r = post(c, admin, text).json()
    assert r["error"] == 2 and r["groups_to_create"] == []
    # 事前確認: 作られるグループ名を返すが、何も作らない
    r = post(c, admin, text, create_groups=True).json()
    assert (r["ok"], r["error"]) == (3, 0) and r["groups_to_create"] == [f"upd-new-{t}"]
    assert groups(c, admin, f"upd-new-{t}") == {}
    r = post(c, admin, text, create_groups=True, dry_run=False).json()
    assert (r["created"], r["groups_created"]) == (3, 1)
    gs = groups(c, admin, f"upd-new-{t}")
    assert list(gs) == [f"upd-new-{t}"]
    devs = {d["name"]: d for d in c.get("/api/devices/", headers=admin).json() if d["name"].startswith(f"upd-{t}")}
    assert devs[f"upd-{t}-a"]["group_id"] == devs[f"upd-{t}-b"]["group_id"] == gs[f"upd-new-{t}"]["id"]
    assert devs[f"upd-{t}-c"]["group_id"] == exists["id"]
    assert audit_items(c, admin, "device_group.create", f"upd-new-{t}")
    # 権限が無い人は取り込み自体が 403（グループの作成だけを黙って落とさない）
    assert post(c, op, text, create_groups=True).status_code == 403


def test_グループの自動作成_更新の行でも使える_名前の規則に合わない名前はエラー(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    d = make(c, admin, f"upd-{t}-a")
    text = HEADER + f"\nupd-{t}-a,,,upd-gu-{t},,,,,,,,,,,,\nupd-{t}-b,192.0.2.51,,{'x' * 200},cisco_ios,,,,u,pw,,,,,,\n"
    r = post(c, admin, text, on_duplicate="update", create_groups=True).json()
    assert (r["update"], r["error"]) == (1, 1) and "グループ名が正しくありません" in r["rows"][1]["errors"][0]
    post(c, admin, text, on_duplicate="update", create_groups=True, dry_run=False, skip_errors=True)
    assert get(c, admin, d["id"])["group_id"] == groups(c, admin, f"upd-gu-{t}")[f"upd-gu-{t}"]["id"]


def test_事前確認は何も書かない(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    d = make(c, admin, f"upd-{t}-a")
    n_audit = c.get("/api/audit/logs", params={"limit": 200}, headers=admin).json()["total"]
    text = (HEADER + f"\nupd-{t}-a,192.0.2.61,,upd-dg-{t},,,,,,,,,,,,タグ甲\n"
            f"upd-{t}-b,192.0.2.62,,upd-dg-{t},cisco_ios,,,,u,pw,,,,,,\n")
    r = post(c, admin, text, on_duplicate="update", create_groups=True, dry_run=True).json()
    assert (r["ok"], r["update"], r["skip"], r["error"], r["created"], r["updated"]) == (1, 1, 0, 0, 0, 0)
    assert r["groups_to_create"] == [f"upd-dg-{t}"] and r["registered"] is False
    after = get(c, admin, d["id"])
    assert after["hostname"] == "192.0.2.10" and after["tags"] == [] and after["group_id"] is None
    assert groups(c, admin, f"upd-dg-{t}") == {}
    assert all(f"upd-{t}-b" != x["name"] for x in c.get("/api/devices/", headers=admin).json())
    assert c.get("/api/audit/logs", params={"limit": 200}, headers=admin).json()["total"] == n_audit


def test_今の値と同じ項目は変更に数えず_全部同じ行はスキップ(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    g = c.post("/api/device-groups/", json={"name": f"upd-g-{t}"}, headers=admin).json()
    d = make(c, admin, f"upd-{t}-a", port=22, group_id=g["id"], owner="担当甲", tags=["Prod", "コア"], description="説明")
    n_before = len(audit_items(c, admin, "device.update", f"upd-{t}-a"))
    # 台帳 CSV を取り込み直した形: 値は同じ（ポートは数で、タグは大文字小文字・並びを変えても同じ）
    same = HEADER + f"\nupd-{t}-a,192.0.2.10,22.0,{g['name']},Cisco IOS,,,はい,old-user,,,,説明,,担当甲,コア;prod\n"
    r = post(c, admin, same, on_duplicate="update", dry_run=False).json()
    assert (r["update"], r["skip"], r["updated"], r["registered"]) == (0, 1, 0, False), r
    assert len(audit_items(c, admin, "device.update", f"upd-{t}-a")) == n_before
    # パスワードは比べられないので、値があれば変更。ほかが同じなら変える項目はパスワードだけ
    r = post(c, admin, same.replace("old-user,,", "old-user,Old-Pass-1,"), on_duplicate="update").json()
    assert r["update"] == 1 and r["rows"][0]["changes"] == ["パスワード"], r
    # 同じプロファイルを書いても、使用の権限は確かめない（他人のプロファイルを使う機器でもエラーにならない）
    other = ctx["other"]
    theirs = c.post("/api/credential-profiles/", json={"name": f"upd-q-{t}", "username": "u", "password": "Pw-2"},
                    headers=other).json()
    make(c, other, f"upd-{t}-b", credential_profile_id=theirs["id"], username=None, password=None)
    r = post(c, admin, HEADER + f"\nupd-{t}-b,192.0.2.10,,,,,{theirs['name']},,,,,,,,,\n", on_duplicate="update").json()
    assert (r["error"], r["skip"]) == (0, 1), r
    assert get(c, admin, d["id"])["hostname"] == "192.0.2.10"  # 事前確認では何も変わらない


def test_接続先の変更_ポートと踏み台_は使用できないプロファイルの機器でエラー(ctx):
    c, admin, other = ctx["c"], ctx["admin"], ctx["other"]
    t = uuid.uuid4().hex[:6]
    theirs = c.post("/api/credential-profiles/", json={"name": f"upd-q-{t}", "username": "u", "password": "Pw-2"},
                    headers=other).json()
    d = make(c, other, f"upd-{t}-a", credential_profile_id=theirs["id"], username=None, password=None)
    jh = c.post("/api/jump-hosts/", json={"name": f"upd-jh-{t}", "hostname": "192.0.2.200", "username": "j",
                                          "password": "jp"}, headers=admin)
    assert jh.status_code == 201, jh.text
    for line in (f"upd-{t}-a,,2200,,,,,,,,,,,,,\n", f"upd-{t}-a,,,,,upd-jh-{t},,,,,,,,,,\n"):
        r = post(c, admin, HEADER + "\n" + line, on_duplicate="update", dry_run=False).json()
        assert r["error"] == 1 and "接続先" in r["rows"][0]["errors"][0], r
    got = get(c, other, d["id"])
    assert got["port"] == 22 and got["jump_host_id"] is None


def test_同じ名前が2回出る更新は2行目がエラー(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    d = make(c, admin, f"upd-{t}-a")
    text = HEADER + f"\nupd-{t}-a,192.0.2.81,,,,,,,,,,,,,,\nupd-{t}-a,192.0.2.82,,,,,,,,,,,,,,\n"
    r = post(c, admin, text, on_duplicate="update").json()
    assert (r["update"], r["error"]) == (1, 1) and "2 行目と名前が同じです" in " ".join(r["rows"][1]["errors"])
    post(c, admin, text, on_duplicate="update", dry_run=False, skip_errors=True)
    assert get(c, admin, d["id"])["hostname"] == "192.0.2.81"


def test_閲覧だけのAPIトークンは403(ctx):
    c, admin = ctx["c"], ctx["admin"]
    r = c.post("/api/auth/tokens", json={"name": "upd-read", "scope": "read", "days": 1,
                                         "password": "initial-pass-123"}, headers=admin)
    assert r.status_code == 201, r.text
    try:
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        t = uuid.uuid4().hex[:6]
        text = HEADER + f"\nupd-{t}-a,192.0.2.91,,,cisco_ios,,,,u,pw,,,,,,\n"
        assert post(c, h, text, on_duplicate="update", create_groups=True, dry_run=False).status_code == 403
        assert post(c, h, text, dry_run=True).status_code == 403
    finally:
        c.delete(f"/api/auth/tokens/{r.json()['id']}", headers=admin)


def test_プロファイルを指定すると機器だけの認証情報が消える警告(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    p = c.post("/api/credential-profiles/", json={"name": f"upd-p-{t}", "username": "u", "password": "Pw-1"},
               headers=admin).json()
    d = make(c, admin, f"upd-{t}-a")
    r = post(c, admin, HEADER + f"\nupd-{t}-a,,,,,,{p['name']},,,,,,,,,\n", on_duplicate="update").json()
    assert r["update"] == 1 and any("消えます" in w for w in r["rows"][0]["warnings"]), r
    post(c, admin, HEADER + f"\nupd-{t}-a,,,,,,{p['name']},,,,,,,,,\n", on_duplicate="update", dry_run=False)
    assert get(c, admin, d["id"])["credential_profile_id"] == p["id"]


def _snapshot(c, admin, t):
    devs = {d["name"]: (d["hostname"], d["group_id"]) for d in c.get("/api/devices/", headers=admin).json()
            if d["name"].startswith(f"upd-{t}")}
    grps = sorted(groups(c, admin, f"upd-{t}"))
    logs = [x["id"] for a in ("device.create", "device.update", "device.import", "device_group.create")
            for x in audit_items(c, admin, a, f"upd-{t}")]
    return devs, grps, sorted(logs)


def _mixed_csv(t):
    return (HEADER + f"\nupd-{t}-new,192.0.2.101,,upd-{t}-ng,cisco_ios,,,,u,pw,,,,,,\n"
            f"upd-{t}-a,192.0.2.102,,,,,,,,,,,,,,\nupd-{t}-b,192.0.2.103,,,,,,,,,,,,,,\n")


def _fullwidth(text):
    return "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch for ch in text)


def test_今と同じで使用できないプロファイルの名前を書いてホストを変えるとエラー(ctx):
    c, admin, other = ctx["c"], ctx["admin"], ctx["other"]
    t = uuid.uuid4().hex[:6]
    theirs = c.post("/api/credential-profiles/", json={"name": f"upd-q-{t}", "username": "u", "password": "Pw-2"},
                    headers=other).json()
    d = make(c, other, f"upd-{t}-a", credential_profile_id=theirs["id"], username=None, password=None)
    for name in (theirs["name"], theirs["name"].upper(), _fullwidth(theirs["name"])):
        r = post(c, admin, HEADER + f"\nupd-{t}-a,198.51.100.9,,,,,{name},,,,,,,,,\n",
                 on_duplicate="update", dry_run=False).json()
        assert r["error"] == 1 and "接続先" in r["rows"][0]["errors"][0] and not r["registered"], r
        assert get(c, other, d["id"])["hostname"] == "192.0.2.10"


def test_検証をすり抜けても適用の側の確認で403_何も変更しない(ctx, monkeypatch):
    c, admin, other = ctx["c"], ctx["admin"], ctx["other"]
    t = uuid.uuid4().hex[:6]
    theirs = c.post("/api/credential-profiles/", json={"name": f"upd-q-{t}", "username": "u", "password": "Pw-2"},
                    headers=other).json()
    d = make(c, admin, f"upd-{t}-a")
    real = devices_api.device_import.validate

    async def lax(db, parsed, on_duplicate="skip", usable_profiles=None, create_groups=False):
        return await real(db, parsed, on_duplicate, None, create_groups)  # 使用の権限を確かめない

    monkeypatch.setattr(devices_api.device_import, "validate", lax)
    text = HEADER + f"\nupd-{t}-a,198.51.100.10,,upd-{t}-ng,,,{theirs['name']},,,,,,,,,\n"
    r = post(c, admin, text, on_duplicate="update", create_groups=True, dry_run=False)
    assert r.status_code == 403 and "何も変更していません" in r.json()["detail"], r.text
    assert get(c, admin, d["id"])["credential_profile_id"] is None
    assert groups(c, admin, f"upd-{t}-ng") == {}


class _Spy:
    """rollback の呼び出しを数える（取り込みが自分で rollback することを確かめる）"""

    def __init__(self, monkeypatch):
        self.n = 0
        real = AsyncSession.rollback
        spy = self

        async def rollback(self_, *a, **kw):
            spy.n += 1
            return await real(self_, *a, **kw)

        monkeypatch.setattr(AsyncSession, "rollback", rollback)


def _setup(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    make(c, admin, f"upd-{t}-a")
    make(c, admin, f"upd-{t}-b")
    return c, admin, t, _snapshot(c, admin, t)


def _fail_second_apply(monkeypatch, exc):
    """2 台目の更新を、実物を呼んで実際に書いたあとで失敗させる"""
    real, calls = devices_api._apply_device_update, []

    async def failing(*a, **kw):
        calls.append(1)
        out = await real(*a, **kw)
        if len(calls) == 2:
            await a[0].flush()  # 実際に DB へ書いてから失敗させる
            raise exc
        return out

    monkeypatch.setattr(devices_api, "_apply_device_update", failing)
    return calls


def test_本登録の途中で失敗したら何も残らない_HTTPException(ctx, monkeypatch):
    c, admin, t, before = _setup(ctx)
    spy = _Spy(monkeypatch)
    calls = _fail_second_apply(monkeypatch, devices_api.HTTPException(status_code=422, detail="テスト用の失敗"))
    r = post(c, admin, _mixed_csv(t), on_duplicate="update", create_groups=True, dry_run=False)
    assert r.status_code == 422 and "何も変更していません" in r.json()["detail"] and len(calls) == 2
    assert spy.n >= 1
    assert _snapshot(c, admin, t) == before


def test_本登録の途中で失敗したら何も残らない_更新の途中の衝突とStale(ctx, monkeypatch):
    for exc, word in ((IntegrityError("x", None, Exception("dup")), "同じ名前"),
                      (StaleDataError("gone"), "変更・削除")):
        c, admin, t, before = _setup(ctx)
        with monkeypatch.context() as m:
            spy = _Spy(m)
            _fail_second_apply(m, exc)
            r = post(c, admin, _mixed_csv(t), on_duplicate="update", create_groups=True, dry_run=False)
        assert r.status_code == 409 and word in r.json()["detail"] and "行目" not in r.json()["detail"], r.text
        assert spy.n >= 1 and _snapshot(c, admin, t) == before


def test_本登録の途中で失敗したら何も残らない_新規とグループを書いた直後の衝突(ctx, monkeypatch):
    c, admin, t, before = _setup(ctx)
    spy = _Spy(monkeypatch)
    real_flush = AsyncSession.flush

    async def flush(self, *a, **kw):
        pending = any(getattr(o, "name", "") == f"upd-{t}-new" for o in self.new)
        await real_flush(self, *a, **kw)  # 実際に書いてから失敗させる
        if pending:
            raise IntegrityError("x", None, Exception("dup"))

    monkeypatch.setattr(AsyncSession, "flush", flush)
    r = post(c, admin, _mixed_csv(t), on_duplicate="update", create_groups=True, dry_run=False)
    assert r.status_code == 409 and "同じ名前" in r.json()["detail"] and spy.n >= 1
    monkeypatch.setattr(AsyncSession, "flush", real_flush)
    assert _snapshot(c, admin, t) == before


def test_最後のcommitでStaleDataErrorなら409_何も残らない(ctx, monkeypatch):
    c, admin, t, before = _setup(ctx)
    spy = _Spy(monkeypatch)
    real_commit = AsyncSession.commit

    async def commit(self, *a, **kw):
        await self.flush()
        raise StaleDataError("gone")

    monkeypatch.setattr(AsyncSession, "commit", commit)
    r = post(c, admin, _mixed_csv(t), on_duplicate="update", create_groups=True, dry_run=False)
    monkeypatch.setattr(AsyncSession, "commit", real_commit)
    assert r.status_code == 409 and "変更・削除" in r.json()["detail"] and spy.n >= 1
    assert _snapshot(c, admin, t) == before


def test_更新する機器が確認のあとで削除されたら日本語の409(ctx, monkeypatch):
    c, admin, t, before = _setup(ctx)
    gone = next(d for d in c.get("/api/devices/", headers=admin).json() if d["name"] == f"upd-{t}-b")
    real = devices_api.device_import.validate

    async def validate_then_delete(*a, **kw):
        out = await real(*a, **kw)
        for r in out:  # 確認のあとで、別の操作が機器を消した（検証済みの行はそのまま）
            if r.name == f"upd-{t}-b":
                r.device_id = str(uuid.uuid4())
        return out

    monkeypatch.setattr(devices_api.device_import, "validate", validate_then_delete)
    r = post(c, admin, _mixed_csv(t), on_duplicate="update", create_groups=True, dry_run=False)
    assert r.status_code == 409 and "変更・削除" in r.json()["detail"] and "Device not found" not in r.text
    assert gone["id"] and _snapshot(c, admin, t) == before


def test_確認のあとに同名の機器が増えたら本登録は409で何も登録しない(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    text = (HEADER + f"\nupd-{t}-a,192.0.2.71,,,cisco_ios,,,,u,p,,,,,,\n"
            + f"upd-{t}-b,192.0.2.72,,,cisco_ios,,,,u,p,,,,,,\n")
    pre = post(c, admin, text, on_duplicate="update").json()
    assert pre["ok"] == 2 and pre["plan_digest"]
    assert pre["rows"][0]["device_id"] is None
    make(c, admin, f"upd-{t}-a")  # 確認のあとで別の人が同名の機器を登録した
    r = post(c, admin, text, on_duplicate="update", dry_run=False, expected_plan=pre["plan_digest"])
    assert r.status_code == 409 and "もう一度" in r.json()["detail"], r.text
    names = [d["name"] for d in c.get("/api/devices/", headers=admin).json()]
    assert f"upd-{t}-b" not in names  # 1 行目が変わっただけでも、ほかの行も登録しない
    dev = next(d for d in c.get("/api/devices/", headers=admin).json() if d["name"] == f"upd-{t}-a")
    assert dev["hostname"] == "192.0.2.10"  # 上書きされていない


def test_確認から変わっていなければ通り_省略すると照合しない(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    d = make(c, admin, f"upd-{t}-a")
    text = (HEADER + f"\nupd-{t}-a,192.0.2.81,,,,,,,,,,,,,,\n"
            + f"upd-{t}-new,192.0.2.82,,,cisco_ios,,,,u,p,,,,,,\n")
    pre = post(c, admin, text, on_duplicate="update").json()
    assert pre["rows"][0]["device_id"] == d["id"] and pre["rows"][0]["status"] == "update"
    r = post(c, admin, text, on_duplicate="update", dry_run=False, expected_plan=pre["plan_digest"])
    assert r.status_code == 200 and (r.json()["created"], r.json()["updated"]) == (1, 1), r.text
    # 省略（API を直接使う人）は照合しない。送ったのに違う値なら 409
    text2 = HEADER + f"\nupd-{t}-n2,192.0.2.83,,,cisco_ios,,,,u,p,,,,,,\n"
    r = post(c, admin, text2, dry_run=False)
    assert r.status_code == 200 and r.json()["created"] == 1
    r = post(c, admin, HEADER + f"\nupd-{t}-n3,192.0.2.84,,,cisco_ios,,,,u,p,,,,,,\n", dry_run=False,
             expected_plan="0" * 64)
    assert r.status_code == 409


def test_更新の行のホストもホスト重複の警告に数える(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    make(c, admin, f"upd-{t}-a")
    host = "192.0.2.91"
    text = (HEADER + f"\nupd-{t}-a,{host},,,,,,,,,,,,,,\n"
            + f"upd-{t}-new,{host},,,cisco_ios,,,,u,p,,,,,,\n")
    r = post(c, admin, text, on_duplicate="update").json()
    assert r["rows"][0]["status"] == "update"
    assert any(f"upd-{t}-a" in w and "同じホスト" in w for w in r["rows"][1]["warnings"]), r["rows"][1]


def test_確認したのと別のCSVや選択が違う本登録は409(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    a = HEADER + f"\nupd-{t}-a,192.0.2.61,,,cisco_ios,,,,u,p,,,,,,\n"
    b = HEADER + f"\nupd-{t}-b,192.0.2.62,,,cisco_ios,,,,u,p,,,,,,\n"
    digest = post(c, admin, a).json()["plan_digest"]
    assert post(c, admin, b, dry_run=False, expected_plan=digest).status_code == 409
    # 「同じ名前の扱い」「グループを作る」の選択が違っても 409
    assert post(c, admin, a, dry_run=False, expected_plan=digest, on_duplicate="error").status_code == 409
    assert post(c, admin, a, dry_run=False, expected_plan=digest, create_groups=True).status_code == 409
    assert post(c, admin, a, dry_run=False, expected_plan="xyz").status_code == 422  # 形式が違う
    names = [d["name"] for d in c.get("/api/devices/", headers=admin).json()]
    assert f"upd-{t}-a" not in names and f"upd-{t}-b" not in names
    assert post(c, admin, a, dry_run=False, expected_plan=digest).status_code == 200


def test_確認のあとに別の経路で更新対象が編集されたら409(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    d = make(c, admin, f"upd-{t}-a")
    text = HEADER + f"\nupd-{t}-a,192.0.2.66,,,,,,,,,,,,,,\n"
    pre = post(c, admin, text, on_duplicate="update").json()
    assert pre["rows"][0]["changes"] == ["ホスト / IP"]
    # 確認のあとで PUT がホストを CSV と同じ値にした → 変える項目が無くなり、扱いが変わる
    assert c.put(f"/api/devices/{d['id']}", json={"hostname": "192.0.2.66"}, headers=admin).status_code == 200
    r = post(c, admin, text, on_duplicate="update", dry_run=False, expected_plan=pre["plan_digest"])
    assert r.status_code == 409, r.text
    # 別の項目（説明）を編集されても、変える項目が変わらなければ通る（値の比較は変更に数える項目だけ）
    text2 = HEADER + f"\nupd-{t}-a,192.0.2.67,,,,,,,,,,,新説明,,,\n"
    pre2 = post(c, admin, text2, on_duplicate="update").json()
    assert pre2["rows"][0]["changes"] == ["ホスト / IP", "説明"]
    c.put(f"/api/devices/{d['id']}", json={"description": "新説明"}, headers=admin)
    assert post(c, admin, text2, on_duplicate="update", dry_run=False,
                expected_plan=pre2["plan_digest"]).status_code == 409


def test_同じホストの既存の2台を説明だけ更新しても警告は出ない(ctx):
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    make(c, admin, f"upd-{t}-a")
    make(c, admin, f"upd-{t}-b")  # 既定のホストが同じ
    text = (HEADER + f"\nupd-{t}-a,,,,,,,,,,,,説明A,,,\n" + f"upd-{t}-b,,,,,,,,,,,,説明B,,,\n")
    r = post(c, admin, text, on_duplicate="update").json()
    assert [x["status"] for x in r["rows"]] == ["update", "update"]
    assert all(not any("同じホスト" in w for w in x["warnings"]) for x in r["rows"]), r["rows"]


def test_ホストを変える更新があっても取り込みのあとの状態で重複を警告する(ctx):
    """ある機器のホストを別の値に変えても、同じホストのままの別の機器との重複の警告は消えない。
    ホストを変えて重複でなくなった機器とは、前の行でも比べない（取り込みのあとの状態で判定する）"""
    c, admin = ctx["c"], ctx["admin"]
    t = uuid.uuid4().hex[:6]
    shared, moved = f"sw-{t}.example.test", f"sw-{t}-new.example.test"
    make(c, admin, f"upd-{t}-a", hostname=shared)
    make(c, admin, f"upd-{t}-b", hostname=shared)
    # a を別のホストへ移しても、b は shared のまま → 新規の c は b と重複
    text = (HEADER + f"\nupd-{t}-a,{moved},,,,,,,,,,,,,,\n"
            + f"upd-{t}-c,{shared},,,cisco_ios,,,,u,p,,,,,,\n")
    rows = post(c, admin, text, on_duplicate="update").json()["rows"]
    assert [x["status"] for x in rows] == ["update", "ok"], rows
    assert not any("同じホスト" in w for w in rows[0]["warnings"]), rows[0]
    assert any(f"upd-{t}-b" in w and "同じホスト" in w for w in rows[1]["warnings"]), rows[1]

    # 新規の行が先でも、あとの行で既存の機器がそのホストから外れれば、もう重複ではない
    solo, other = f"rt-{t}.example.test", f"rt-{t}-new.example.test"
    make(c, admin, f"upd-{t}-d", hostname=solo)
    text = (HEADER + f"\nupd-{t}-e,{solo},,,cisco_ios,,,,u,p,,,,,,\n"
            + f"upd-{t}-d,{other},,,,,,,,,,,,,,\n")
    rows = post(c, admin, text, on_duplicate="update").json()["rows"]
    assert [x["status"] for x in rows] == ["ok", "update"], rows
    assert all(not any("同じホスト" in w for w in x["warnings"]) for x in rows), rows

    # 新規の 2 行が同じホスト: 取り込めば重複するので、どちらの行にも警告を出す
    dup = f"fw-{t}.example.test"
    text = (HEADER + f"\nupd-{t}-f,{dup},,,cisco_ios,,,,u,p,,,,,,\n"
            + f"upd-{t}-g,{dup},,,cisco_ios,,,,u,p,,,,,,\n")
    rows = post(c, admin, text).json()["rows"]
    assert any(f"upd-{t}-g" in w for w in rows[0]["warnings"]) and any(f"upd-{t}-f" in w for w in rows[1]["warnings"])
