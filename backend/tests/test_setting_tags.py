"""設定の対象のタグ（メンテナンス時間帯・スケジュール・通知設定。v1.75.0 のタグを、保存する対象に使う）

- 対象はタグの ID で持ち、使うとき（時間帯の判定・スケジュールの実行・通知の送信）に、その時点でタグが付いている機器
  （複数なら OR）を対象にする。あとで付けた機器は入り、外した機器は外れる
- 参照されているタグは、どの機器にも付いていなくなっても消えない。名前の変更はそのまま、統合では参照を付け替える
- 既存の設定（すべて・グループ・機器）の意味は変わらない

テスト用の DB はファイル間で共有されるので、作った時間帯・スケジュール・機器・利用者は必ず消す
"""
import asyncio
import sqlite3
import uuid
from datetime import datetime, timedelta
from unittest import mock
from zoneinfo import ZoneInfo

import fakeredis
import pytest
from conftest import TMP
from fastapi.testclient import TestClient

from app import worker
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.main import app
from app.services import maintenance as svc
from app.services import notify

HOOK = "https://discord.com/api/webhooks/{}/{}"


def login(c, u, p):
    return {"Authorization": "Bearer " + c.post("/api/auth/token", data={"username": u, "password": p}).json()["access_token"]}


def uid():
    return uuid.uuid4().hex[:6]


def run(coro_fn):
    async def go():
        async with AsyncSessionLocal() as db:
            return await coro_fn(db)
    return asyncio.run(go())


def local_str(dt_utc: datetime) -> str:
    return svc.to_local(dt_utc).isoformat(timespec="minutes")


def window(start_min: int, end_min: int) -> dict:
    n = utcnow().replace(second=0, microsecond=0)
    return {"starts_at": local_str(n + timedelta(minutes=start_min)), "ends_at": local_str(n + timedelta(minutes=end_min))}


def tag_ids_in_db() -> set[str]:
    con = sqlite3.connect(f"{TMP}/t.db")
    try:
        return {r[0] for r in con.execute("select id from tags")}
    finally:
        con.close()


@pytest.fixture
def env(monkeypatch):
    """機器 3 台（グループ a に 1 台・b に 1 台・未分類 1 台）。1 台目と 2 台目にタグ「本番」、3 台目に「検証」"""
    sent = []
    monkeypatch.setattr(notify, "send_webhook", lambda kind, url, payload: sent.append((kind, url, payload)))
    monkeypatch.setattr(settings, "TIMEZONE", "Asia/Tokyo")
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        t = uid()
        e = {"c": c, "admin": admin, "t": t, "sent": sent, "wins": [], "schedules": [], "users": [], "devs": [],
             "prod": f"st-{t}-本番", "stg": f"st-{t}-検証"}
        e["ga"] = c.post("/api/device-groups/", json={"name": f"st-a-{t}"}, headers=admin).json()
        e["gb"] = c.post("/api/device-groups/", json={"name": f"st-b-{t}"}, headers=admin).json()
        for i, (gid, tags) in enumerate([(e["ga"]["id"], [e["prod"]]), (e["gb"]["id"], [e["prod"]]),
                                         (None, [e["stg"]])]):
            r = c.post("/api/devices/", json=dict(name=f"Edge-RT{i + 1:02d}-{t}", hostname=f"192.0.2.{40 + i}",
                                                  platform="cisco_ios", username="u", password="p", group_id=gid,
                                                  tags=tags), headers=admin)
            assert r.status_code == 201, r.text
            e["devs"].append(r.json())

        def tag_id(name):
            return next((x["id"] for x in c.get("/api/devices/tags", headers=admin).json() if x["name"] == name), None)

        def set_tags(dev, tags):
            r = c.put(f"/api/devices/{dev['id']}", json={"tags": tags}, headers=admin)
            assert r.status_code == 200, r.text

        def mk_window(**kw):
            body = {"name": f"st-{uid()}", "scope": "all", "kind": "once", **window(-60, 60), **kw}
            r = c.post("/api/maintenance-windows/", json=body, headers=admin)
            assert r.status_code == 201, r.text
            e["wins"].append(r.json()["id"])
            return r.json()

        def mk_schedule(**kw):
            r = c.post("/api/schedules/", json={"name": f"st-{uid()}", "cron_expression": "13 3 * * *", **kw},
                       headers=admin)
            assert r.status_code == 201, r.text
            e["schedules"].append(r.json()["id"])
            return r.json()

        def mk_user(role="viewer"):
            name = f"st-{role}-{uid()}"
            u = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": role},
                       headers=admin).json()
            e["users"].append(u)
            return u, login(c, name, "password-1234")

        e.update(tag_id=tag_id, set_tags=set_tags, mk_window=mk_window, mk_schedule=mk_schedule, mk_user=mk_user)
        e["prod_id"], e["stg_id"] = tag_id(e["prod"]), tag_id(e["stg"])
        assert e["prod_id"] and e["stg_id"]
        try:
            yield e
        finally:
            for wid in e["wins"]:
                c.delete(f"/api/maintenance-windows/{wid}", headers=admin)
            for sid in e["schedules"]:
                c.delete(f"/api/schedules/{sid}", headers=admin)
            for u in e["users"]:
                c.delete(f"/api/users/{u['id']}", headers=admin)
            for d in e["devs"]:
                c.delete(f"/api/devices/{d['id']}", headers=admin)
            for g in (e["ga"], e["gb"]):
                c.delete(f"/api/device-groups/{g['id']}", headers=admin)


def device_pairs(e):
    got = {d["id"]: d for d in e["c"].get("/api/devices/", headers=e["admin"]).json()}
    return [(d["id"], got[d["id"]].get("group_id")) for d in e["devs"] if d["id"] in got]


def muted_by(e, wid):
    """その時間帯で通知が止まる機器（ほかの時間帯と重なっても、この時間帯だけで判定する）"""
    async def go(db):
        from app.models.maintenance import MaintenanceWindow
        w = await db.get(MaintenanceWindow, wid)
        assert svc.is_active(w, utcnow())
        t = await svc.resolve_targets(db, w)
        return {i for i, g in device_pairs(e) if t.matches(i, g)}
    return run(go)


def muted_now(e):
    """muted_map（通知の抑止で使う判定）で、いま止まる機器（このテストの機器だけ）"""
    async def go(db):
        return set(await svc.muted_map(db, device_pairs(e), utcnow()))
    return run(go)


# ---------------------------------------------------------------- メンテナンス時間帯


def test_maintenance_tags_are_resolved_when_judged(env):
    """タグの時間帯: 判定のときに付いている機器が対象。あとで付けた機器が入り、外した機器は外れる。複数のタグは OR"""
    c, admin, (d1, d2, d3) = env["c"], env["admin"], env["devs"]
    w = env["mk_window"](scope="tags", tag_ids=[env["prod_id"]])
    assert w["scope"] == "tags" and w["tag_ids"] == [env["prod_id"]] and w["tag_names"] == [env["prod"]]
    assert w["target_count"] == 2 and not w["target_empty"]
    assert muted_by(env, w["id"]) == {d1["id"], d2["id"]} == muted_now(env)
    # あとで 3 台目に「本番」を付ける → 入る。1 台目から外す → 外れる
    env["set_tags"](d3, [env["stg"], env["prod"]])
    env["set_tags"](d1, [])
    assert muted_by(env, w["id"]) == {d2["id"], d3["id"]} == muted_now(env)
    # 複数のタグはどれかが付いている機器（OR）
    r = c.put(f"/api/maintenance-windows/{w['id']}", json={
        "name": w["name"], "scope": "tags", "tag_ids": [env["prod_id"], env["stg_id"]], "kind": "once", **window(-60, 60)},
        headers=admin)
    assert r.status_code == 200, r.text
    assert sorted(r.json()["tag_names"]) == sorted([env["prod"], env["stg"]]) and r.json()["target_count"] == 2
    # 「メンテナンス中」の印（/active）にも、いまタグが付いている機器が出る
    act = next(x for x in c.get("/api/maintenance-windows/active", headers=admin).json()["windows"] if x["id"] == w["id"])
    assert set(act["device_ids"]) == {d2["id"], d3["id"]}
    # 監査ログにタグの名前が残る
    logs = c.get("/api/audit/logs", params={"action": "maintenance.update", "q": w["name"]}, headers=admin).json()["items"]
    assert logs and env["prod"] in logs[0]["detail"]


def test_maintenance_existing_scopes_unchanged_and_validation(env):
    """既存の対象（グループ・機器・すべて）の意味は変わらない（タグを送っても使わない）。タグの検査"""
    c, admin, (d1, d2, _) = env["c"], env["admin"], env["devs"]
    wg = env["mk_window"](scope="groups", group_ids=[env["ga"]["id"]], tag_ids=[env["stg_id"]])
    assert wg["tag_ids"] == [] and muted_by(env, wg["id"]) == {d1["id"]}
    wd = env["mk_window"](scope="devices", device_ids=[d2["id"]], tag_ids=[env["prod_id"]])
    assert wd["tag_ids"] == [] and muted_by(env, wd["id"]) == {d2["id"]}
    # タグを選ばない・存在しないタグ・多すぎる
    body = {"name": "st-x", "scope": "tags", "kind": "once", **window(-60, 60)}
    assert c.post("/api/maintenance-windows/", json=body, headers=admin).status_code == 422
    r = c.post("/api/maintenance-windows/", json={**body, "tag_ids": [str(uuid.uuid4())]}, headers=admin)
    assert r.status_code == 422 and "タグ" in r.json()["detail"]
    r = c.post("/api/maintenance-windows/", json={**body, "tag_ids": [str(uuid.uuid4()) for _ in range(51)]},
               headers=admin)
    assert r.status_code == 422
    # 閲覧者は登録できない（今までどおり）
    _, vh = env["mk_user"]("viewer")
    assert c.post("/api/maintenance-windows/", json={**body, "tag_ids": [env["prod_id"]]}, headers=vh).status_code == 403


def test_maintenance_scope_change_releases_tags(env):
    """タグの時間帯を機器の指定に変えると、タグの参照が外れる（どの機器にも付いていないタグなら消える）"""
    c, admin, (d1, _, d3) = env["c"], env["admin"], env["devs"]
    w = env["mk_window"](scope="tags", tag_ids=[env["stg_id"]])
    env["set_tags"](d3, [])  # 検証はどの機器にも付いていない。時間帯が参照しているので残る
    assert env["stg_id"] in tag_ids_in_db()
    w2 = c.get("/api/maintenance-windows/", headers=admin).json()
    assert next(x for x in w2 if x["id"] == w["id"])["tag_names"] == [env["stg"]]
    r = c.put(f"/api/maintenance-windows/{w['id']}", json={
        "name": w["name"], "scope": "devices", "device_ids": [d1["id"]], "kind": "once", **window(-60, 60)}, headers=admin)
    assert r.status_code == 200 and r.json()["tag_ids"] == []
    assert env["stg_id"] not in tag_ids_in_db()


# ---------------------------------------------------------------- スケジュール


@pytest.fixture
def r():
    fr = fakeredis.FakeRedis()
    with mock.patch.object(worker, "_redis", return_value=fr):
        yield fr


async def _only(sid):
    from app.models import Schedule
    async with worker._sessionmaker()() as db:
        s = await db.get(Schedule, sid)
        return [(s.id, s.cron_expression, s.target, s.name, s.kind or "collect")]


def test_schedule_tags_collect_devices_tagged_at_run_time(env, r):
    """タグのスケジュール: 実行のときにタグが付いている有効な機器を収集する（OR。無効な機器は収集しない）"""
    c, admin, (d1, d2, d3) = env["c"], env["admin"], env["devs"]
    s = env["mk_schedule"](target="tags", tag_ids=[env["prod_id"]])
    assert s["target"] == "tags" and s["tag_ids"] == [env["prod_id"]] and s["tag_names"] == [env["prod"]]
    listed = next(x for x in c.get("/api/schedules/", headers=admin).json() if x["id"] == s["id"])
    assert listed["tag_names"] == [env["prod"]]
    # ダッシュボードの「次に実行されるスケジュール」（上位 5 件に入ったときだけ表示される）
    dash = c.get("/api/dashboard", headers=admin)
    assert dash.status_code == 200
    for up in dash.json()["schedules"]["upcoming"]:
        if up["id"] == s["id"]:
            assert up["target"] == f"タグ「{env['prod']}」"

    def dispatch(day):
        """振り分けは機器を展開せず collect_all_devices にタグを渡す。そのタスクの中で、動いた時点の機器を投入する"""
        now = datetime(2026, 11, day, 3, 13, 10, tzinfo=ZoneInfo("Asia/Tokyo"))
        with mock.patch.object(worker, "enqueue_collect") as enq, \
                mock.patch.object(worker, "_active_schedules", new=lambda: _only(s["id"])), \
                mock.patch.object(worker.collect_all_devices, "delay") as batch:
            assert worker.dispatch_schedules_at(now)["dispatched"] == [s["id"]]
            enq.assert_not_called()  # 毎分の振り分けの中では 1 台ずつ投入しない
            assert batch.call_args.args[0] == "schedule" and batch.call_args.args[3] is None
            assert batch.call_args.args[4] == [env["prod_id"]]
            res = worker.collect_all_devices.apply(args=batch.call_args.args).get()
        assert res["dispatched"] == len(enq.call_args_list)
        return {call.args[0] for call in enq.call_args_list}

    assert dispatch(1) == {d1["id"], d2["id"]}
    # あとで付けた機器が入り、外した機器は外れる。無効な機器は収集しない
    env["set_tags"](d3, [env["prod"]])
    env["set_tags"](d2, [])
    assert dispatch(2) == {d1["id"], d3["id"]}
    assert c.put(f"/api/devices/{d1['id']}", json={"is_active": False}, headers=admin).status_code == 200
    assert dispatch(3) == {d3["id"]}
    con = sqlite3.connect(f"{TMP}/t.db")
    msg = con.execute("select message from activity_logs where event='schedule.run' and actor=? order by at desc",
                      (f"スケジュール「{s['name']}」",)).fetchone()[0]
    con.close()
    assert f"タグ「{env['prod']}」" in msg

    # 収集のタスクは、展開した台数をアクティビティに 1 件残す（スケジュールからの実行でも）。0 台なら警告
    def batch_logs():
        con = sqlite3.connect(f"{TMP}/t.db")
        try:
            return con.execute("select message, level, detail from activity_logs where event='collect.batch' and actor=?"
                               " order by at", (f"スケジュール「{s['name']}」",)).fetchall()
        finally:
            con.close()
    logs = batch_logs()
    assert len(logs) == 3
    assert f"タグ「{env['prod']}」の有効な機器 1 台の収集を開始しました" == logs[-1][0] and logs[-1][1] == "info"
    assert '"devices": 1' in logs[-1][2]
    env["set_tags"](d3, [])
    assert dispatch(4) == set()
    msg, level, _ = batch_logs()[-1]
    assert msg == f"タグ「{env['prod']}」が付いた有効な機器がありません（収集しませんでした）" and level == "warning"
    # 全機器・グループのスケジュールの収集は、今までどおり記録を増やさない（schedule.run だけ）
    ref = str(uuid.uuid4())
    with mock.patch.object(worker, "enqueue_collect"):
        worker.collect_all_devices.apply(args=("schedule", "スケジュール「例」", ref, env["ga"]["id"])).get()
        worker.collect_all_devices.apply(args=("schedule", "スケジュール「例」", ref)).get()
    con = sqlite3.connect(f"{TMP}/t.db")
    try:
        assert con.execute("select count(*) from activity_logs where ref=?", (ref,)).fetchone()[0] == 0
    finally:
        con.close()


def test_schedule_tags_compliance_and_validation(env, r):
    """コンプライアンスチェックのスケジュールも、実行の時点の機器を渡す。タグの検査。既存の対象は今までどおり"""
    c, admin, (d1, d2, d3) = env["c"], env["admin"], env["devs"]
    s = env["mk_schedule"](target="tags", tag_ids=[env["prod_id"], env["stg_id"]], kind="compliance")
    now = datetime(2026, 11, 5, 3, 13, 10, tzinfo=ZoneInfo("Asia/Tokyo"))
    with mock.patch.object(worker.run_compliance_checks, "delay") as chk, \
            mock.patch.object(worker, "_active_schedules", new=lambda: _only(s["id"])):
        assert worker.dispatch_schedules_at(now)["dispatched"] == [s["id"]]
    args = chk.call_args.args
    assert args[2] == "tags" and set(args[3]) == {env["prod_id"], env["stg_id"]} and "タグ「" in args[4]
    # 検査のタスクの中で、動いた時点のタグの機器を求める（無効な機器は含めない）
    assert c.put(f"/api/devices/{d1['id']}", json={"is_active": False}, headers=admin).status_code == 200
    with mock.patch.object(worker, "_scheduled_compliance", new=mock.AsyncMock(return_value={})) as sc:
        worker.run_compliance_checks.apply(args=args).get()
    assert set(sc.call_args.args[0]) == {d2["id"], d3["id"]}
    # タグを選ばない・存在しないタグは 422
    assert c.post("/api/schedules/", json={"name": "st-x", "cron_expression": "0 1 * * *", "target": "tags"},
                  headers=admin).status_code == 422
    assert c.post("/api/schedules/", json={"name": "st-x", "cron_expression": "0 1 * * *", "target": "tags",
                                           "tag_ids": [str(uuid.uuid4())]}, headers=admin).status_code == 422
    # 既存の対象（グループ）は今までどおり（タグを送っても使わない）
    g = env["mk_schedule"](target=f"group:{env['ga']['id']}", tag_ids=[env["prod_id"]])
    assert g["target"] == f"group:{env['ga']['id']}" and g["tag_ids"] == []
    # 閲覧者は作れない（今までどおり）
    _, vh = env["mk_user"]("viewer")
    assert c.post("/api/schedules/", json={"name": "st-x", "cron_expression": "0 1 * * *", "target": "tags",
                                           "tag_ids": [env["prod_id"]]}, headers=vh).status_code == 403
    # 削除すると参照が外れ、どの機器にも付いていないタグは消える
    env["set_tags"](d3, [])
    assert env["stg_id"] in tag_ids_in_db()
    assert c.delete(f"/api/schedules/{s['id']}", headers=admin).status_code == 204
    env["schedules"].remove(s["id"])
    assert env["stg_id"] not in tag_ids_in_db()


# ---------------------------------------------------------------- 通知設定


def dests_for(e, device):
    async def go(db):
        from app.models.device import Device
        d = await db.get(Device, device["id"])
        return {v for x in await notify.resolve_destinations(db, d.group_id, "change", device_id=d.id) for v in x.via}
    return run(go)


def test_notification_tags_union_with_groups(env):
    """通知の対象: グループとタグの和集合。送る時点で付いている機器。tag_ids を省略した保存ではタグは変わらない"""
    c, (d1, d2, d3) = env["c"], env["devs"]
    u, vh = env["mk_user"]("viewer")  # 閲覧者も自分の通知の対象にタグを使える（機器の閲覧は全ロールがすべて見られる）
    label = f"ユーザー: {u['username']}"
    base = {"mode": "custom", "discord_webhook": HOOK.format(970, env["t"]), "all_devices": False,
            "device_group_ids": [env["ga"]["id"]], "on_change": True}
    r = c.put("/api/notifications/me", json={**base, "tag_ids": [env["stg_id"]]}, headers=vh)
    assert r.status_code == 200, r.text
    assert r.json()["tag_ids"] == [env["stg_id"]] and r.json()["tag_names"] == [env["stg"]]
    assert c.get("/api/notifications/me", headers=vh).json()["tag_names"] == [env["stg"]]
    assert label in dests_for(env, d1)  # グループ a
    assert label not in dests_for(env, d2)  # グループ b・本番
    assert label in dests_for(env, d3)  # 未分類・検証
    # あとで 2 台目に「検証」を付ける → 入る。3 台目から外す → 外れる
    env["set_tags"](d2, [env["prod"], env["stg"]])
    env["set_tags"](d3, [])
    assert label in dests_for(env, d2) and label not in dests_for(env, d3)
    # tag_ids を省略して保存 → タグは変わらない（古いクライアント・スクリプトで消さない）
    r = c.put("/api/notifications/me", json=base, headers=vh)
    assert r.status_code == 200 and r.json()["tag_ids"] == [env["stg_id"]]
    # タグだけを対象にできる。[] で外せる（対象が無ければ 422）
    r = c.put("/api/notifications/me", json={**base, "device_group_ids": [], "tag_ids": [env["prod_id"]]}, headers=vh)
    assert r.status_code == 200 and r.json()["tag_names"] == [env["prod"]]
    assert label in dests_for(env, d1) and label in dests_for(env, d2)
    r = c.put("/api/notifications/me", json={**base, "device_group_ids": [], "tag_ids": []}, headers=vh)
    assert r.status_code == 422 and "タグ" in r.json()["detail"]
    # 存在しないタグ
    r = c.put("/api/notifications/me", json={**base, "tag_ids": [str(uuid.uuid4())]}, headers=vh)
    assert r.status_code == 422
    # 実際の通知（コンフィグの変更）も、タグの機器に届く
    env["sent"].clear()
    run(lambda db: notify.notify_change(db, d2["id"], "a" * 40, 1, 0, "manual"))
    assert any(url == base["discord_webhook"] for _, url, _ in env["sent"])
    # 通知先の確認（管理者）: 機器を指定すると、その機器のタグでも求める
    pv = c.get("/api/notifications/preview", params={"device_id": d2["id"]}, headers=env["admin"]).json()
    assert any(label in x["via"] for x in pv)


def test_notification_existing_settings_unchanged(env):
    """タグを使わない設定は今までどおり（すべての機器・グループだけ）。ユーザーグループの通知設定でもタグを使える"""
    c, admin, (d1, d2, d3) = env["c"], env["admin"], env["devs"]
    u, vh = env["mk_user"]("viewer")
    label = f"ユーザー: {u['username']}"
    base = {"mode": "custom", "discord_webhook": HOOK.format(971, env["t"]), "on_change": True}
    assert c.put("/api/notifications/me", json={**base, "all_devices": False, "device_group_ids": [env["ga"]["id"]]},
                 headers=vh).json()["tag_ids"] == []
    assert label in dests_for(env, d1) and label not in dests_for(env, d2) and label not in dests_for(env, d3)
    # ユーザーグループ（管理者）
    g = c.post("/api/notifications/groups", json={
        "name": f"st-g-{env['t']}", "member_ids": [u["id"]], "notification": {
            "mode": "custom", "discord_webhook": HOOK.format(972, env["t"]), "all_devices": False,
            "tag_ids": [env["prod_id"]], "on_change": True}}, headers=admin)
    assert g.status_code == 201, g.text
    assert g.json()["notification"]["tag_names"] == [env["prod"]]
    try:
        assert c.put("/api/notifications/me", json={"mode": "inherit"}, headers=vh).status_code == 200
        glabel = f"グループ: st-g-{env['t']}"
        assert glabel in dests_for(env, d1) and glabel in dests_for(env, d2) and glabel not in dests_for(env, d3)
        # グループの通知設定は管理者だけ（今までどおり）
        assert c.put(f"/api/notifications/groups/{g.json()['id']}", json={
            "name": f"st-g-{env['t']}", "notification": {"mode": "off"}}, headers=vh).status_code == 403
    finally:
        assert c.delete(f"/api/notifications/groups/{g.json()['id']}", headers=admin).status_code == 204


# ---------------------------------------------------------------- タグの名前の変更・統合・消える動き


def test_referenced_tag_survives_rename_and_merge(env):
    """参照されているタグは機器から外れても残り、同じ名前を付け直すとまた対象になる。名前の変更はそのまま、統合は付け替える"""
    c, admin, (d1, d2, d3) = env["c"], env["admin"], env["devs"]
    w = env["mk_window"](scope="tags", tag_ids=[env["stg_id"]])
    s = env["mk_schedule"](target="tags", tag_ids=[env["stg_id"]])
    # どの機器にも付いていなくなっても消えない（設定が黙って「対象なし」にならない）
    env["set_tags"](d3, [])
    assert env["stg_id"] in tag_ids_in_db()
    out = next(x for x in c.get("/api/maintenance-windows/", headers=admin).json() if x["id"] == w["id"])
    assert out["tag_names"] == [env["stg"]] and out["target_count"] == 0 and not out["target_empty"]
    # 同じ名前（大文字小文字・全角半角の違いも同じ）を付け直すと、同じタグとして再び対象になる
    env["set_tags"](d1, [env["prod"], env["stg"].upper()])
    assert env["tag_id"](env["stg"]) == env["stg_id"]
    assert muted_by(env, w["id"]) == {d1["id"]}
    # 名前の変更: ID は変わらない。設定の表示は新しい名前
    new = f"st-{env['t']}-ステージング"
    assert c.patch(f"/api/devices/tags/{env['stg_id']}", json={"name": new}, headers=admin).json()["id"] == env["stg_id"]
    assert next(x for x in c.get("/api/schedules/", headers=admin).json() if x["id"] == s["id"])["tag_names"] == [new]
    # 統合: 消えるタグ（ステージング）を参照している設定は、残るタグ（本番）へ付け替わる
    w_both = env["mk_window"](scope="tags", tag_ids=[env["stg_id"], env["prod_id"]])
    r = c.patch(f"/api/devices/tags/{env['stg_id']}", json={"name": env["prod"]}, headers=admin)
    assert r.status_code == 200, r.text
    assert r.json()["merged"] and r.json()["id"] == env["prod_id"] and r.json()["settings_moved"] == 3
    assert env["stg_id"] not in tag_ids_in_db()
    wins = {x["id"]: x for x in c.get("/api/maintenance-windows/", headers=admin).json()}
    assert wins[w["id"]]["tag_ids"] == [env["prod_id"]] and wins[w_both["id"]]["tag_ids"] == [env["prod_id"]]
    assert next(x for x in c.get("/api/schedules/", headers=admin).json() if x["id"] == s["id"])["tag_ids"] == [env["prod_id"]]
    assert muted_by(env, w["id"]) == {d1["id"], d2["id"]}


def test_tag_only_referenced_by_notification_is_removed_with_user(env):
    """機器に付いていない（設定だけが参照している）タグも、通知設定ごと消すと消える。利用者の削除でも参照が外れる"""
    c, admin, (_, _, d3) = env["c"], env["admin"], env["devs"]
    u, vh = env["mk_user"]("operator")
    assert c.put("/api/notifications/me", json={
        "mode": "custom", "discord_webhook": HOOK.format(973, env["t"]), "all_devices": False,
        "tag_ids": [env["stg_id"]], "on_change": True}, headers=vh).status_code == 200
    env["set_tags"](d3, [])
    assert env["stg_id"] in tag_ids_in_db()
    assert c.delete(f"/api/users/{u['id']}", headers=admin).status_code == 204
    env["users"].remove(u)
    assert env["stg_id"] not in tag_ids_in_db()
    con = sqlite3.connect(f"{TMP}/t.db")
    try:
        assert con.execute("select count(*) from notification_setting_tags where tag_id=?", (env["stg_id"],)).fetchone()[0] == 0
    finally:
        con.close()


# ---------------------------------------------------------------- 通知の宛先の計算（問い合わせの回数）


def count_selects(coro_fn) -> int:
    """coro_fn の中で発行された SELECT の数（SQLAlchemy の before_cursor_execute で数える）"""
    from sqlalchemy import event

    from app.core.database import engine
    n = [0]

    def cb(conn, cursor, statement, *args):
        if statement.lstrip().upper().startswith("SELECT"):
            n[0] += 1
    event.listen(engine.sync_engine, "before_cursor_execute", cb)
    try:
        run(coro_fn)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", cb)
    return n[0]


def mk_devices(e, n: int, prefix: str, tags_of) -> list[dict]:
    """n 台の機器（すべてグループ a）。tags_of(i) がその機器のタグ"""
    out = []
    for i in range(n):
        r = e["c"].post("/api/devices/", json=dict(name=f"{prefix}{i:02d}-{e['t']}", hostname=f"192.0.2.{100 + i}",
                                                   platform="cisco_ios", username="u", password="p",
                                                   group_id=e["ga"]["id"], tags=tags_of(i)), headers=e["admin"])
        assert r.status_code == 201, r.text
        e["devs"].append(r.json())
        out.append(r.json())
    return out


def _batch_selects(devs: list[dict], monkeypatch) -> dict[str, int]:
    """まとめ通知（収集の失敗）・Ping・止めた通知の記録（mute_filter → record_muted）の SELECT の数。送信は止める"""
    monkeypatch.setattr(notify, "_deliver", mock.AsyncMock(return_value={"sent": 0, "failed": 0}))
    at = utcnow().timestamp()
    items = [{"device_id": d["id"], "error": "認証に失敗しました", "triggered_by": "schedule", "ref": None, "at": at}
             for d in devs]
    pings = [{"key": f"d:{d['id']}", "name": d["name"], "address": d["hostname"], "group_id": d["group_id"],
              "device_id": d["id"], "since": None} for d in devs]

    async def mute(db):
        from sqlalchemy import select

        from app.models.device import Device
        rows = list((await db.execute(select(Device).where(Device.id.in_([d["id"] for d in devs])))).scalars())
        return await notify.mute_filter(db, "failure", rows)
    return {"failures": count_selects(lambda db: notify.notify_failures(db, items)),
            "ping": count_selects(lambda db: notify.notify_ping(db, pings, [])),
            "muted": count_selects(mute)}


def test_destination_queries_do_not_grow_with_devices(env, monkeypatch):
    """タグの違う機器が増えても、通知先を求める問い合わせは台数に比例しない（タグを使う通知設定が 0 件のときも、
    あるときも。あるときに比例するのは「グループ × 参照されているタグの組み合わせ」まで）"""
    c, admin = env["c"], env["admin"]
    con = sqlite3.connect(f"{TMP}/t.db")
    try:
        assert con.execute("select count(*) from notification_setting_tags").fetchone()[0] == 0
    finally:
        con.close()
    small = mk_devices(env, 3, "Q-SW", lambda i: [f"st-{env['t']}-q{i}"])
    large = mk_devices(env, 24, "Q-RT", lambda i: [f"st-{env['t']}-r{i}"])
    # 「すべての機器」の時間帯で全部止める（止めた通知の記録の経路も通す。受け取る人がいるよう、利用者の設定も作る）
    _, vh = env["mk_user"]("viewer")
    assert c.put("/api/notifications/me", json={"mode": "custom", "discord_webhook": HOOK.format(980, env["t"]),
                                                "on_failure": True, "on_ping": True}, headers=vh).status_code == 200
    env["mk_window"](scope="all")
    a, b = _batch_selects(small, monkeypatch), _batch_selects(large, monkeypatch)
    assert a == b, (a, b)
    # タグを使う設定があっても、通知先の求め方は「グループ × (機器のタグ ∩ 参照されているタグ)」の組み合わせごとに 1 回
    for w in list(env["wins"]):
        c.delete(f"/api/maintenance-windows/{w}", headers=admin)
        env["wins"].remove(w)
    assert c.put("/api/notifications/me", json={
        "mode": "custom", "all_devices": False, "tag_ids": [env["prod_id"]], "on_failure": True, "on_ping": True},
        headers=vh).status_code == 200
    a, b = _batch_selects(small, monkeypatch), _batch_selects(large, monkeypatch)
    assert a == b, (a, b)
    # 機器の一部に参照されているタグを付ける。組み合わせは 2 つ（タグあり・なし）なので、3 台でも 24 台でも同じ回数
    for d in [small[0], *large[::2]]:
        env["set_tags"](d, [f"st-{env['t']}-x", env["prod"]])
    a, b = _batch_selects(small, monkeypatch), _batch_selects(large, monkeypatch)
    assert a == b, (a, b)


# ---------------------------------------------------------------- バッチの経路・定期レポートでタグの設定に届く


def test_batch_paths_and_report_reach_tag_settings(env, monkeypatch):
    """収集の失敗のまとめ・脆弱性・Ping・定期レポートの範囲で、タグの設定に届く。グループとタグの両方に当たる機器にも 1 回だけ"""
    c, (d1, d2, d3) = env["c"], env["devs"]
    hook = HOOK.format(981, env["t"])
    u, vh = env["mk_user"]("viewer")
    # 対象: グループ a（d1）とタグ「本番」（d1・d2）。d1 は両方に当たる。d3 は対象外
    assert c.put("/api/notifications/me", json={
        "mode": "custom", "discord_webhook": hook, "all_devices": False, "device_group_ids": [env["ga"]["id"]],
        "tag_ids": [env["prod_id"]], "on_change": True, "on_failure": True, "on_ping": True, "on_vuln": True},
        headers=vh).status_code == 200

    def mine():
        return [p for _, url, p in env["sent"] if url == hook]

    # 1 台ずつ: d1 には 1 回だけ、d3 には送らない
    env["sent"].clear()
    run(lambda db: notify.notify_change(db, d1["id"], "b" * 40, 1, 0, "manual"))
    assert len(mine()) == 1
    env["sent"].clear()
    run(lambda db: notify.notify_change(db, d3["id"], "c" * 40, 1, 0, "manual"))
    assert mine() == []
    # 収集の失敗のまとめ: d1・d2 の 2 台（d3 は外れる）を 1 通に
    env["sent"].clear()
    at = utcnow().timestamp()
    run(lambda db: notify.notify_failures(db, [
        {"device_id": d["id"], "error": "応答がありません", "triggered_by": "schedule", "ref": None, "at": at}
        for d in (d1, d2, d3)]))
    assert len(mine()) == 1
    text = str(mine()[0])
    assert d1["name"] in text and d2["name"] in text and d3["name"] not in text
    # 脆弱性
    monkeypatch.setattr(settings, "VULN_ENABLED", True)
    env["sent"].clear()
    run(lambda db: notify.notify_vulns(db, [[d2["id"], [["CVE-2026-00001", "例示の勧告", "high", 8.1, False]]],
                                           [d3["id"], [["CVE-2026-00002", "例示の勧告", "high", 8.1, False]]]]))
    assert len(mine()) == 1 and "CVE-2026-00001" in str(mine()[0]) and "CVE-2026-00002" not in str(mine()[0])
    # Ping（機器の Ping はタグでも照らす）
    env["sent"].clear()
    run(lambda db: notify.notify_ping(db, [
        {"key": f"d:{d['id']}", "name": d["name"], "address": d["hostname"], "group_id": d["group_id"],
         "device_id": d["id"], "since": None} for d in (d2, d3)], []))
    assert len(mine()) == 1 and d2["name"] in str(mine()[0]) and d3["name"] not in str(mine()[0])

    # 定期レポートの範囲（集計の時点のタグ）
    from app.models.notification import NotificationSetting
    from app.services import report

    async def scope(db):
        from sqlalchemy import select
        s = (await db.execute(select(NotificationSetting).where(NotificationSetting.owner_id == u["id"]))).scalar_one()
        return set(await report._scope_devices(db, s))
    got = run(scope)
    assert {d1["id"], d2["id"]} <= got and d3["id"] not in got
    env["set_tags"](d3, [env["prod"]])
    assert d3["id"] in run(scope)


# ---------------------------------------------------------------- 削除で中間の表の行と参照だけのタグが消える


def ref_rows(table: str, tag_id: str) -> int:
    con = sqlite3.connect(f"{TMP}/t.db")
    try:
        return con.execute(f"select count(*) from {table} where tag_id=?", (tag_id,)).fetchone()[0]
    finally:
        con.close()


def test_deleting_settings_removes_rows_and_orphan_tags(env):
    """ユーザーグループ・スケジュール・時間帯を消すと、中間の表の行が消え、参照だけのタグも消える"""
    c, admin, (_, _, d3) = env["c"], env["admin"], env["devs"]
    stg = env["stg_id"]
    w = env["mk_window"](scope="tags", tag_ids=[stg])
    s = env["mk_schedule"](target="tags", tag_ids=[stg])
    env["set_tags"](d3, [])  # 検証はどの機器にも付いていない（設定が参照しているので残る）
    g = c.post("/api/notifications/groups", json={
        "name": f"st-del-{env['t']}", "notification": {
            "mode": "custom", "discord_webhook": HOOK.format(982, env["t"]), "all_devices": False,
            "tag_ids": [stg], "on_change": True}}, headers=admin)
    assert g.status_code == 201, g.text
    assert (ref_rows("maintenance_window_tags", stg), ref_rows("schedule_tags", stg),
            ref_rows("notification_setting_tags", stg)) == (1, 1, 1)
    assert c.delete(f"/api/notifications/groups/{g.json()['id']}", headers=admin).status_code == 204
    assert ref_rows("notification_setting_tags", stg) == 0 and stg in tag_ids_in_db()
    assert c.delete(f"/api/schedules/{s['id']}", headers=admin).status_code == 204
    env["schedules"].remove(s["id"])
    assert ref_rows("schedule_tags", stg) == 0 and stg in tag_ids_in_db()
    assert c.delete(f"/api/maintenance-windows/{w['id']}", headers=admin).status_code == 204
    env["wins"].remove(w["id"])
    assert ref_rows("maintenance_window_tags", stg) == 0 and stg not in tag_ids_in_db()


# ---------------------------------------------------------------- 参照だけのタグの一覧・上限・統合、すべての機器


def test_referenced_only_tag_is_listed_counted_and_mergeable(env):
    """機器 0 台で設定だけが参照しているタグも一覧に出る（設定の参照の数つき）。上限には数えない。統合できる"""
    c, admin, (_, _, d3) = env["c"], env["admin"], env["devs"]
    env["mk_window"](scope="tags", tag_ids=[env["stg_id"]])
    env["mk_schedule"](target="tags", tag_ids=[env["stg_id"]])
    env["set_tags"](d3, [])
    rows = {t["id"]: t for t in c.get("/api/devices/tags", headers=admin).json()}
    assert rows[env["stg_id"]]["device_count"] == 0 and rows[env["stg_id"]]["setting_count"] == 2
    assert rows[env["prod_id"]]["device_count"] == 2 and rows[env["prod_id"]]["setting_count"] == 0
    # 機器の編集の権限が無い人（閲覧者・オペレーター・管理者の「閲覧」のトークン）には、行は返すが参照の数は 0
    # （ほかの利用者の通知設定があることを、件数からも出さない）
    for role in ("viewer", "operator"):
        _, h = env["mk_user"](role)
        row = next(t for t in c.get("/api/devices/tags", headers=h).json() if t["id"] == env["stg_id"])
        assert row == {"id": env["stg_id"], "name": env["stg"], "device_count": 0, "setting_count": 0}
    tok = c.post("/api/auth/tokens", json={"name": f"st-{env['t']}", "scope": "read", "days": 1,
                                           "password": "initial-pass-123"}, headers=admin)
    assert tok.status_code == 201, tok.text
    try:
        th = {"Authorization": f"Bearer {tok.json()['token']}"}
        row = next(t for t in c.get("/api/devices/tags", headers=th).json() if t["id"] == env["stg_id"])
        assert row["setting_count"] == 0
    finally:
        assert c.delete(f"/api/auth/tokens/{tok.json()['id']}", headers=admin).status_code == 204

    # 上限には数えない（12/14 のレビュー。機器に付いているタグの種類だけを数える）。いま付いている種類の数を上限にすると、
    # 新しいタグは断られ、文言は機器に付いているタグを数えることを示す
    from app.services import device_tags

    async def over(db):
        total = await device_tags.attached_count(db)
        try:
            await device_tags.set_device_tags(db, d3["id"], [f"st-{env['t']}-新しいタグ"], max_total=total)
        except device_tags.TagLimitError as e:
            return str(e)
        finally:
            await db.rollback()
    msg = run(over)
    assert msg and "機器に付いているタグの種類を数えます" in msg

    # 機器 0 台のタグを、別のタグへ統合できる（参照は付け替わる）
    r = c.patch(f"/api/devices/tags/{env['stg_id']}", json={"name": env["prod"]}, headers=admin)
    assert r.status_code == 200 and r.json()["merged"] and r.json()["settings_moved"] == 2
    rows = {t["id"]: t for t in c.get("/api/devices/tags", headers=admin).json()}
    assert env["stg_id"] not in rows and rows[env["prod_id"]]["setting_count"] == 2


def test_notification_all_devices_drops_tags(env):
    """通知設定を「すべての機器」にすると、tag_ids を省いてもタグの参照を外す（使われない参照を残さない）"""
    c, (_, _, d3) = env["c"], env["devs"]
    _, vh = env["mk_user"]("viewer")
    base = {"mode": "custom", "discord_webhook": HOOK.format(983, env["t"]), "on_change": True}
    assert c.put("/api/notifications/me", json={**base, "all_devices": False, "tag_ids": [env["stg_id"]]},
                 headers=vh).json()["tag_ids"] == [env["stg_id"]]
    env["set_tags"](d3, [])
    r = c.put("/api/notifications/me", json={**base, "all_devices": True}, headers=vh)
    assert r.status_code == 200 and r.json()["tag_ids"] == []
    assert ref_rows("notification_setting_tags", env["stg_id"]) == 0 and env["stg_id"] not in tag_ids_in_db()
    # all_devices のときに送ったタグも使わない（存在しない ID でも 422 にしない）
    r = c.put("/api/notifications/me", json={**base, "all_devices": True, "tag_ids": [str(uuid.uuid4())]}, headers=vh)
    assert r.status_code == 200 and r.json()["tag_ids"] == []


# ---------------------------------------------------------------- 12/14 のレビュー: 上限の数え方・参照だけのタグの削除


def test_limit_counts_only_tags_attached_to_devices(env):
    """全体の上限は機器に付いているタグだけを数える。参照だけのタグを付け直すのは「増える」側に数える"""
    from app.services import device_tags
    c, (d1, _, d3) = env["c"], env["devs"]
    _, vh = env["mk_user"]("viewer")
    # 閲覧者の通知設定が「検証」を参照したまま、機器から外す → 参照だけのタグ
    assert c.put("/api/notifications/me", json={
        "mode": "custom", "discord_webhook": HOOK.format(974, env["t"]), "all_devices": False,
        "tag_ids": [env["stg_id"]], "on_change": True}, headers=vh).status_code == 200
    env["set_tags"](d3, [])
    assert env["stg_id"] in tag_ids_in_db()

    async def attached(db):
        return await device_tags.attached_count(db)
    n = run(attached)

    # 上限ちょうど（いま付いている種類 = n）でも、参照だけのタグは数えないので 1 つ足せる（以前は数えて弾いていた）
    assert run_set(d3["id"], [f"st-{env['t']}-新規"], n + 1)
    assert not run_set(d3["id"], [f"st-{env['t']}-新規1", f"st-{env['t']}-新規2"], n + 1)
    # 参照だけのタグを機器に付け直すのは、種類が増える（上限に当たる）
    assert not run_set(d3["id"], [env["stg"]], n)
    assert run_set(d3["id"], [env["stg"]], n + 1)
    # 既に付いているタグを付けるだけなら増えない
    assert run_set(d3["id"], [env["prod"]], n)
    # まとめての付け外しも同じ数え方
    assert run_bulk([d1["id"]], [env["stg"]], n) is False
    assert run_bulk([d1["id"]], [env["stg"]], n + 1) is True


def run_set(device_id, names, limit) -> bool:
    from app.services import device_tags

    async def go(db):
        await device_tags.lock_tag_writes(db)
        try:
            await device_tags.set_device_tags(db, device_id, names, max_total=limit)
            return True
        except device_tags.TagLimitError:
            return False
        finally:
            await db.rollback()  # 試すだけ（保存しない）
    return run(go)


def run_bulk(device_ids, add, limit) -> bool:
    from app.services import device_tags

    async def go(db):
        await device_tags.lock_tag_writes(db)
        try:
            await device_tags.bulk_change_tags(db, device_ids, add, [], max_total=limit)
            return True
        except device_tags.TagLimitError:
            return False
        finally:
            await db.rollback()
    return run(go)


def test_settings_cannot_reference_missing_tags(env):
    """通知設定（閲覧者も作れる）・時間帯・スケジュールは、存在するタグだけを指定できる（タグを新しく作らない）"""
    c, admin = env["c"], env["admin"]
    _, vh = env["mk_user"]("viewer")
    before = tag_ids_in_db()
    bogus = str(uuid.uuid4())
    r = c.put("/api/notifications/me", json={"mode": "custom", "discord_webhook": HOOK.format(975, env["t"]),
                                             "all_devices": False, "tag_ids": [bogus], "on_change": True}, headers=vh)
    assert r.status_code == 422
    r = c.post("/api/maintenance-windows/", json={"name": f"st-{uid()}", "scope": "tags", "kind": "once",
                                                  "tag_ids": [bogus], **window(-60, 60)}, headers=admin)
    assert r.status_code == 422
    r = c.post("/api/schedules/", json={"name": f"st-{uid()}", "cron_expression": "13 3 * * *", "target": "tags",
                                        "tag_ids": [bogus]}, headers=admin)
    assert r.status_code == 422
    assert tag_ids_in_db() == before


def test_admin_deletes_tag_only_referenced_by_settings(env):
    """どの機器にも付いていないが設定が参照しているタグを、管理者が参照元を見て消せる（設定からは外れる。監査ログに残る）"""
    c, admin, (d1, _, d3) = env["c"], env["admin"], env["devs"]
    _, oph = env["mk_user"]("operator")
    w = env["mk_window"](scope="tags", tag_ids=[env["stg_id"], env["prod_id"]])
    s = env["mk_schedule"](target="tags", tag_ids=[env["stg_id"]])
    assert c.put("/api/notifications/me", json={
        "mode": "custom", "discord_webhook": HOOK.format(976, env["t"]), "all_devices": False,
        "tag_ids": [env["stg_id"]], "on_change": True}, headers=oph).status_code == 200
    # 機器に付いている間は一覧に出ず、消せない（409）
    assert env["stg_id"] not in [x["id"] for x in c.get("/api/tags/unattached", headers=admin).json()]
    assert c.delete(f"/api/tags/{env['stg_id']}", headers=admin).status_code == 409
    env["set_tags"](d3, [])
    rows = {x["id"]: x for x in c.get("/api/tags/unattached", headers=admin).json()}
    assert rows[env["stg_id"]] == {"id": env["stg_id"], "name": env["stg"],
                                   "refs": {"maintenance": 1, "schedule": 1, "notification": 1}}
    # 管理者以外は見られない・消せない（タグの名前の変更ができるオペレーターも）
    for h in (oph,):
        assert c.get("/api/tags/unattached", headers=h).status_code == 403
        assert c.delete(f"/api/tags/{env['stg_id']}", headers=h).status_code == 403
    r = c.delete(f"/api/tags/{env['stg_id']}", headers=admin)
    assert r.status_code == 200 and r.json()["refs"] == {"maintenance": 1, "schedule": 1, "notification": 1}
    assert env["stg_id"] not in tag_ids_in_db()
    assert c.delete(f"/api/tags/{env['stg_id']}", headers=admin).status_code == 404
    # 参照していた設定からは外れる（ほかの対象はそのまま）
    wins = {x["id"]: x for x in c.get("/api/maintenance-windows/", headers=admin).json()}
    assert wins[w["id"]]["tag_ids"] == [env["prod_id"]]
    assert next(x for x in c.get("/api/schedules/", headers=admin).json() if x["id"] == s["id"])["tag_ids"] == []
    assert c.get("/api/notifications/me", headers=oph).json()["tag_ids"] == []
    logs = c.get("/api/audit/logs", params={"action": "device.tag_delete"}, headers=admin).json()["items"]
    assert any(x["target_id"] == env["stg_id"] and x["target_name"] == env["stg"] for x in logs)
    assert d1  # 機器のタグは変わらない
    assert env["prod"] in next(x for x in c.get("/api/devices/", headers=admin).json() if x["id"] == d1["id"])["tags"]
