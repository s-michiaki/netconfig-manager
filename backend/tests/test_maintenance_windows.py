"""メンテナンス時間帯（計画作業中の通知の抑止）: 期間・対象の判定、通知の抑止、Ping の扱い、API

時刻は関数の引数・時間帯の日時で進める（sleep で待たない）。テスト用の DB はファイル間で共有されるので、
作った時間帯（特に「すべての機器」）は必ず消す（残すと、ほかのテストの通知が止まる）
"""
import asyncio
import time
import uuid
from datetime import datetime, timedelta

import fakeredis
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.main import app
from app.models.maintenance import MaintenanceWindow
from app.services import maintenance as svc
from app.services import notify
from app.services import ping_monitor as pm


def login(c, u, p):
    return {"Authorization": "Bearer " + c.post("/api/auth/token", data={"username": u, "password": p}).json()["access_token"]}


def uid():
    return uuid.uuid4().hex[:6]


def run(coro_fn):
    async def go():
        async with AsyncSessionLocal() as db:
            return await coro_fn(db)
    return asyncio.run(go())


def once(starts: datetime, ends: datetime, enabled=True) -> MaintenanceWindow:
    """DB に入れない判定用（starts・ends は UTC）"""
    return MaintenanceWindow(name="w", scope="all", kind="once", starts_at=starts, ends_at=ends, is_enabled=enabled)


def weekly(days, start="22:00", minutes=120, until=None, enabled=True) -> MaintenanceWindow:
    import json
    return MaintenanceWindow(name="w", scope="all", kind="weekly", weekdays_json=json.dumps(days), start_time=start,
                             duration_min=minutes, until_date=until, is_enabled=enabled)


# ---------------------------------------------------------------- 期間の判定（DB を使わない）


def test_once_boundaries():
    s = datetime(2030, 1, 7, 1, 0, 0)
    w = once(s, s + timedelta(hours=1))
    assert not svc.is_active(w, s - timedelta(seconds=1))
    assert svc.is_active(w, s)  # 開始の瞬間は中
    assert svc.is_active(w, s + timedelta(hours=1) - timedelta(microseconds=1))
    assert not svc.is_active(w, s + timedelta(hours=1))  # 終了の瞬間は外
    assert svc.window_status(w, s - timedelta(days=1)) == "scheduled" and svc.next_start(w, s - timedelta(days=1)) == s
    assert svc.window_status(w, s) == "active" and svc.next_start(w, s) is None
    assert svc.window_status(w, s + timedelta(hours=2)) == "ended"  # 過ぎたものは残る（終了と表示）
    off = once(s, s + timedelta(hours=1), enabled=False)
    assert not svc.is_active(off, s) and svc.window_status(off, s) == "disabled" and svc.next_start(off, s) is None


def test_weekly_weekday_midnight_and_until(monkeypatch):
    monkeypatch.setattr(settings, "TIMEZONE", "Asia/Tokyo")
    # 金曜（4）22:00 から 6 時間。2026-12-04 は金曜
    assert datetime(2026, 12, 4).weekday() == 4
    w = weekly([4], "22:00", 360)
    loc = svc.from_local
    assert not svc.is_active(w, loc(datetime(2026, 12, 4, 21, 59)))
    assert svc.is_active(w, loc(datetime(2026, 12, 4, 22, 0)))
    assert svc.is_active(w, loc(datetime(2026, 12, 5, 3, 59)))  # 日をまたぐ（土曜の朝）
    assert not svc.is_active(w, loc(datetime(2026, 12, 5, 4, 0)))
    assert not svc.is_active(w, loc(datetime(2026, 12, 3, 23, 0)))  # 別の曜日
    assert svc.is_active(w, loc(datetime(2026, 12, 11, 23, 0)))  # 翌週も
    assert svc.next_start(w, loc(datetime(2026, 12, 5, 4, 0))) == loc(datetime(2026, 12, 11, 22, 0))
    # 有効期限（この日の開始まで。含む）。期限の日に始まった分は日をまたいで続く
    wu = weekly([4], "22:00", 360, until=datetime(2026, 12, 4).date())
    assert svc.is_active(wu, loc(datetime(2026, 12, 5, 1, 0)))
    assert not svc.is_active(wu, loc(datetime(2026, 12, 11, 23, 0)))
    assert svc.next_start(wu, loc(datetime(2026, 12, 5, 4, 0))) is None
    assert svc.window_status(wu, loc(datetime(2026, 12, 5, 4, 0))) == "ended"
    assert svc.window_status(wu, loc(datetime(2026, 12, 1, 4, 0))) == "scheduled"
    # 複数の曜日。無効なら止まらない
    w2 = weekly([0, 6], "09:00", 60)
    assert svc.is_active(w2, loc(datetime(2026, 12, 6, 9, 30))) and svc.is_active(w2, loc(datetime(2026, 12, 7, 9, 30)))
    assert not svc.is_active(weekly([4], enabled=False), loc(datetime(2026, 12, 4, 22, 30)))


def test_weekly_wall_clock_across_dst(monkeypatch):
    monkeypatch.setattr(settings, "TIMEZONE", "America/New_York")
    w = weekly([6], "01:00", 120)  # 日曜 1:00 から 2 時間（壁時計）
    utc = datetime
    # 3/1 は標準時（UTC-5）: 1:00 = 06:00 UTC。3/8 に夏時間へ。3/15 は夏時間（UTC-4）: 1:00 = 05:00 UTC
    assert utc(2026, 3, 1).weekday() == 6 and utc(2026, 3, 15).weekday() == 6
    assert not svc.is_active(w, utc(2026, 3, 1, 5, 30)) and svc.is_active(w, utc(2026, 3, 1, 6, 30))
    assert not svc.is_active(w, utc(2026, 3, 15, 4, 30)) and svc.is_active(w, utc(2026, 3, 15, 5, 30))
    assert svc.next_start(w, utc(2026, 3, 9, 0, 0)) == utc(2026, 3, 15, 5, 0)
    # 秋（11/1 に標準時へ）: 11/1 の 1:00 は重なる時刻。10/25 は夏時間 = 05:00 UTC、11/8 は標準時 = 06:00 UTC
    assert svc.next_start(w, utc(2026, 11, 2, 0, 0)) == utc(2026, 11, 8, 6, 0)
    assert svc.is_active(w, utc(2026, 10, 25, 5, 30)) and not svc.is_active(w, utc(2026, 10, 25, 4, 30))


# ---------------------------------------------------------------- 環境


HOOK = "https://discord.com/api/webhooks/{}/{}"


@pytest.fixture
def env(monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "send_webhook", lambda kind, url, payload: sent.append((kind, url, payload)))
    monkeypatch.setattr(settings, "TIMEZONE", "Asia/Tokyo")
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        t = uid()
        users = []
        for name, role in [("viewer", "viewer"), ("op", "operator")]:
            u = c.post("/api/users/", json={"username": f"mw-{name}-{t}", "password": "password-1234", "role": role},
                       headers=admin).json()
            users.append(u)
        vh = login(c, f"mw-viewer-{t}", "password-1234")
        oh = login(c, f"mw-op-{t}", "password-1234")
        hook = HOOK.format(960, t)
        assert c.put("/api/notifications/me", json={
            "mode": "custom", "discord_webhook": hook, "on_change": True, "on_violation": True, "on_failure": True,
            "on_system": True, "on_inventory": True, "on_ping": True, "on_drift": True, "on_unsaved": True,
            "on_vuln": True}, headers=vh).status_code == 200
        ga = c.post("/api/device-groups/", json={"name": f"mw-a-{t}"}, headers=admin).json()
        gb = c.post("/api/device-groups/", json={"name": f"mw-b-{t}"}, headers=admin).json()
        devs = []
        for i, gid in enumerate([ga["id"], gb["id"], None]):
            devs.append(c.post("/api/devices/", json=dict(name=f"Core-SW{i + 1:02d}-{t}", hostname=f"192.0.2.{10 + i}",
                                                          platform="cisco_ios", username="u", password="p",
                                                          group_id=gid), headers=admin).json())
        env = {"c": c, "admin": admin, "viewer": vh, "op": oh, "ga": ga, "gb": gb, "devs": devs, "sent": sent,
               "hook": hook, "t": t, "wins": []}

        def mk(headers=None, **kw):
            body = {"name": f"mw-{uid()}", "scope": "all", "kind": "once", **kw}
            if body["kind"] == "once" and "starts_at" not in body:
                body.update(window(-60, 60))
            r = c.post("/api/maintenance-windows/", json=body, headers=headers or admin)
            assert r.status_code == 201, r.text
            env["wins"].append(r.json()["id"])
            return r.json()

        env["mk"] = mk
        yield env
        # テスト用の DB は共有。このファイルが作った時間帯（名前が mw- で始まる）は、控え漏れがあっても残らず消す
        left = {w["id"] for w in c.get("/api/maintenance-windows/", headers=admin).json() if w["name"].startswith("mw-")}
        for wid in left | set(env["wins"]):
            c.delete(f"/api/maintenance-windows/{wid}", headers=admin)
        for d in devs:
            c.delete(f"/api/devices/{d['id']}", headers=admin)
        for g in (ga, gb):
            c.delete(f"/api/device-groups/{g['id']}", headers=admin)
        for u in users:
            c.delete(f"/api/users/{u['id']}", headers=admin)  # 通知設定も消える


def local_str(dt_utc: datetime) -> str:
    return svc.to_local(dt_utc).isoformat(timespec="minutes")


def window(start_min: int, end_min: int) -> dict:
    """いまから start_min 分後〜end_min 分後（分は負でもよい）の 1 回だけの時間帯"""
    n = utcnow().replace(second=0, microsecond=0)
    return {"starts_at": local_str(n + timedelta(minutes=start_min)), "ends_at": local_str(n + timedelta(minutes=end_min))}


def mine(env):
    return [p for _, u, p in env["sent"] if u == env["hook"]]


def muted_logs(env, device):
    r = env["c"].get("/api/activity/logs", params={"event": "notify.muted", "device_id": device["id"], "limit": 100},
                     headers=env["admin"])
    return r.json()["items"]


# ---------------------------------------------------------------- 対象の判定


def test_targets_all_group_device_and_membership_change(env):
    c, admin, (d1, d2, d3) = env["c"], env["admin"], env["devs"]
    ga, gb = env["ga"], env["gb"]
    now = utcnow()

    def current_pairs():
        got = {d["id"]: d for d in c.get("/api/devices/", headers=admin).json()}
        return [(d["id"], got[d["id"]].get("group_id")) for d in env["devs"] if d["id"] in got]

    async def muted_now(db):
        m = await svc.muted_map(db, current_pairs(), now)
        return {k for k, w in m.items() if w.id in env["wins"]}

    wg = env["mk"](scope="groups", group_ids=[ga["id"]])
    assert run(muted_now) == {d1["id"]}
    # グループの所属が変わったら、そのときの所属で判定する
    assert c.post("/api/device-groups/assign", json={"group_id": gb["id"], "device_ids": [d1["id"], d2["id"]]},
                  headers=admin).status_code == 200
    assert run(muted_now) == set()
    assert c.post("/api/device-groups/assign", json={"group_id": ga["id"], "device_ids": [d3["id"]]},
                  headers=admin).status_code == 200
    assert run(muted_now) == {d3["id"]}
    out = next(w for w in c.get("/api/maintenance-windows/", headers=admin).json() if w["id"] == wg["id"])
    assert out["target_count"] == 1 and out["status"] == "active" and not out["target_empty"]
    # 機器の指定（複数）
    wd = env["mk"](scope="devices", device_ids=[d1["id"], d2["id"]])
    assert run(muted_now) == {d1["id"], d2["id"], d3["id"]}
    # グループを消す → 対象から外れる。機器だけの時間帯は変わらない
    c.post("/api/device-groups/assign", json={"group_id": None, "device_ids": [d3["id"]]}, headers=admin)
    assert c.delete(f"/api/device-groups/{ga['id']}", headers=admin).status_code in (200, 204)
    items = {w["id"]: w for w in c.get("/api/maintenance-windows/", headers=admin).json()}
    assert items[wg["id"]]["target_empty"] and items[wg["id"]]["target_count"] == 0 and items[wg["id"]]["group_ids"] == []
    assert run(muted_now) == {d1["id"], d2["id"]}
    # 機器を消す → 対象から外れる。2 台とも消えたら対象が空（何も止めない）
    for d in (d1, d2):
        assert c.delete(f"/api/devices/{d['id']}", headers=admin).status_code in (200, 204)
    items = {w["id"]: w for w in c.get("/api/maintenance-windows/", headers=admin).json()}
    assert items[wd["id"]]["target_empty"] and items[wd["id"]]["device_names"] == []
    assert c.get("/api/maintenance-windows/active", headers=admin).json()["windows"] == [] or all(
        w["id"] not in (wg["id"], wd["id"]) for w in c.get("/api/maintenance-windows/active", headers=admin).json()["windows"])
    # すべての機器
    env["mk"](scope="all")
    assert run(muted_now) == {d3["id"]}
    act = c.get("/api/maintenance-windows/active", headers=env["viewer"]).json()["windows"]
    assert any(w["all_devices"] for w in act)


# ---------------------------------------------------------------- 機器に関する通知を止める


def _calls(env):
    d = env["devs"][0]["id"]

    async def change(db):
        return await notify.notify_change(db, d, "a" * 40, 2, 1, "manual", ref="r-change")

    async def violation(db):
        return await notify.notify_violations(db, [(d, [("HTTP禁止", "high")])], ref="r-v")

    async def failure(db):
        return await notify.notify_failure(db, d, "認証に失敗しました", "manual", ref="r-f")

    async def inventory(db):
        return await notify.notify_inventory(db, d, [["os_version", "15.1", "15.2"]], ref="r-i")

    async def drift(db):
        return await notify.notify_drift(db, d, 3, 2, "b" * 40, "c" * 40, ref="r-d")

    async def unsaved(db):
        return await notify.notify_unsaved(db, d, 1, 0, ref="r-u")

    return {"change": change, "violation": violation, "failure": failure, "inventory": inventory, "drift": drift,
            "unsaved": unsaved}


def test_device_events_are_muted_inside_and_sent_outside(env):
    c, admin, d1 = env["c"], env["admin"], env["devs"][0]
    calls = _calls(env)
    # 時間帯の外（これから始まる）: これまでどおり出る
    w = env["mk"](scope="all", **window(60, 120))
    for ev, fn in calls.items():
        env["sent"].clear()
        res = run(fn)
        assert res["sent"] == 1 and len(mine(env)) == 1, ev
    assert muted_logs(env, d1) == []
    # 時間帯の中: 出ない・アクティビティに残る
    assert c.put(f"/api/maintenance-windows/{w['id']}",
                 json={"name": w["name"], "scope": "all", "kind": "once", **window(-10, 30)}, headers=admin).status_code == 200
    for ev, fn in calls.items():
        env["sent"].clear()
        res = run(fn)
        assert res.get("muted") or res["sent"] == 0, ev
        assert mine(env) == [], ev
    logs = muted_logs(env, d1)
    assert len(logs) == len(calls)  # 種類ごとに 1 件（機器・種類・時間帯の名前）
    texts = " ".join(x["message"] for x in logs)
    assert w["name"] in texts and d1["name"] in texts and "変更通知" in texts and "保存し忘れの通知" in texts
    assert {__import__("json").loads(x["detail"])["event"] for x in logs} == set(calls)
    assert all(x["ref"] for x in logs)
    # 通知の送信の記録（notify.sent）は増えない
    sent_logs = c.get("/api/activity/logs", params={"event": "notify.sent", "device_id": d1["id"], "ref": "r-change"},
                      headers=admin).json()["items"]
    assert len(sent_logs) == 1  # 外のときの 1 件だけ
    # 無効にすると出る（時間帯は残る）
    assert c.put(f"/api/maintenance-windows/{w['id']}", json={"name": w["name"], "scope": "all", "kind": "once",
                                                              "enabled": False, **window(-10, 30)},
                 headers=admin).status_code == 200
    env["sent"].clear()
    assert run(calls["change"])["sent"] == 1 and len(mine(env)) == 1
    # 別の機器（対象外）は止まらない
    assert c.put(f"/api/maintenance-windows/{w['id']}", json={"name": w["name"], "scope": "devices", "kind": "once",
                                                              "device_ids": [env["devs"][1]["id"]], **window(-10, 30)},
                 headers=admin).status_code == 200
    env["sent"].clear()
    assert run(calls["change"])["sent"] == 1


def test_violations_only_drop_muted_devices(env):
    d1, d2 = env["devs"][0], env["devs"][1]
    env["mk"](scope="devices", device_ids=[d1["id"]])

    async def go(db):
        return await notify.notify_violations(db, [(d1["id"], [("A", "high")]), (d2["id"], [("B", "low")])])
    res = run(go)
    out = mine(env)
    assert res["sent"] == 1 and len(out) == 1
    assert d2["name"] in out[0]["embeds"][0]["title"] and d1["name"] not in str(out[0])  # 1 台ぶんの通知になる


def test_not_muted_events_still_sent_inside(env, monkeypatch):
    """システムの異常・脆弱性・テスト通知は、すべての機器の時間帯の中でも出る"""
    env["mk"](scope="all")
    d1 = env["devs"][0]

    async def system(db):
        return await notify.notify_system(db, "worker が止まっています", "本文")
    assert run(system)["sent"] == 1 and len(mine(env)) == 1
    monkeypatch.setattr(settings, "VULN_ENABLED", True)
    env["sent"].clear()

    async def vuln(db):
        return await notify.notify_vulns(db, [[d1["id"], [["ADV-1", "題", "high", 7.5, False]]]])
    assert run(vuln)["sent"] == 1 and len(mine(env)) == 1
    # テスト通知（自分の宛先へ）
    env["sent"].clear()
    assert env["c"].post("/api/notifications/me/test", headers=env["viewer"]).status_code == 200
    assert len(mine(env)) == 1
    assert muted_logs(env, d1) == []


def test_failure_batch_partial_all_and_event_time(env):
    d1, d2, d3 = env["devs"]
    now = time.time()
    items = [{"device_id": d["id"], "error": "接続がタイムアウトしました", "triggered_by": "schedule", "ref": "sch-m", "at": now}
             for d in (d1, d2, d3)]

    async def go(db):
        return await notify.notify_failures(db, items)
    # 一部（d1・d2）だけが時間帯の中 → それらを除いて出る（残り 1 台は機器ごとの詳しい通知）
    w = env["mk"](scope="devices", device_ids=[d1["id"], d2["id"]])
    assert run(go)["sent"] == 1
    out = mine(env)
    assert len(out) == 1 and out[0]["embeds"][0]["title"] == f"収集失敗: {d3['name']}"
    assert len(muted_logs(env, d1)) == 1 and len(muted_logs(env, d2)) == 1 and muted_logs(env, d3) == []
    # 失敗した時刻が時間帯の前なら、あとから送るときに中でも止めない
    env["sent"].clear()
    old = [{**i, "at": now - 3 * 3600} for i in items]

    async def go_old(db):
        return await notify.notify_failures(db, old)
    run(go_old)
    assert len(mine(env)) == 1 and mine(env)[0]["embeds"][0]["title"] == "収集失敗: 3 台"
    # 全部が中（すべての機器）→ まとめ通知ごと出ない
    env["c"].delete(f"/api/maintenance-windows/{w['id']}", headers=env["admin"])
    env["wins"].remove(w["id"])
    env["mk"](scope="all")
    env["sent"].clear()
    assert run(go)["sent"] == 0 and mine(env) == []
    assert len(muted_logs(env, d3)) == 1


# ---------------------------------------------------------------- Ping


@pytest.fixture
def ping(env, monkeypatch):
    r = fakeredis.FakeRedis()
    answers: dict[str, float | None] = {}

    async def fake_ping_many(addresses, timeout=None):
        return {k: answers.get(k) for k in addresses}

    async def fake_resolve(address):
        return address

    monkeypatch.setattr(pm, "ping_many", fake_ping_many)
    monkeypatch.setattr(pm, "resolve", fake_resolve)
    monkeypatch.setattr(settings, "PING_ALERT_AFTER", 3)
    c, admin = env["c"], env["admin"]
    dev = env["devs"][0]
    tgt = c.post("/api/ping/targets", json={"name": f"mw-gw-{env['t']}", "address": "192.0.2.254"}, headers=admin).json()
    dk, tk = f"d:{dev['id']}", tgt["key"]
    for k in (dk, tk):
        assert c.put(f"/api/ping/monitors/{k}", json={"monitored": True}, headers=admin).status_code == 204
    base = datetime(2030, 1, 7, 0, 0)  # UTC。時間帯は base+10h 〜 base+11h
    env.update(r=r, answers=answers, dk=dk, tk=tk, base=base, tgt=tgt)

    def tick(minutes: int, **ans):
        """base からの経過分の時刻に 1 回判定して、通知する（down / up は通知したもの）"""
        answers.clear()
        answers.update({dk: ans.get("dev"), tk: ans.get("tgt", 1.0)})
        now = base + timedelta(minutes=minutes)

        async def go(db):
            res = await pm.run_once(db, r, now)
            mine_down = [x["key"] for x in res["down"]]
            mine_up = [x["key"] for x in res["up"]]
            await notify.notify_ping(db, res["down"], res["up"])
            return mine_down, mine_up
        return run(go)

    env["tick"] = tick
    env["win"] = {"starts_at": local_str(base + timedelta(hours=10)), "ends_at": local_str(base + timedelta(hours=11))}
    yield env
    for k in (dk, tk):
        c.put(f"/api/ping/monitors/{k}", json={"monitored": False}, headers=admin)
    c.delete(f"/api/ping/targets/{tgt['id']}", headers=admin)


def ping_texts(env):
    return [str(p) for p in mine(env)]


def test_ping_down_in_window_notified_after_window_ends(ping):
    env = ping
    env["mk"](scope="all", **env["win"])
    tick, dk = env["tick"], env["dk"]
    h = 60
    # 時間帯の中（10:00〜11:00）で 3 回続けて応答なし → 通知しない（記録は残る）
    assert tick(10 * h + 0, dev=None)[0] == [] and tick(10 * h + 5, dev=None)[0] == []
    down, _ = tick(10 * h + 10, dev=None)
    assert dk not in down
    assert [x for x in ping_texts(env) if env["devs"][0]["name"] in x] == []
    acts = env["c"].get("/api/activity/logs", params={"event": "ping.down", "device_id": env["devs"][0]["id"]},
                        headers=env["admin"]).json()["items"]
    assert len(acts) == 1  # 応答なしの記録は残る
    assert len(muted_logs(env, env["devs"][0])) == 1
    # まだ時間帯の中: 通知しない。「通知済み」の印は付かない
    assert dk not in tick(10 * h + 40, dev=None)[0]
    assert env["r"].hget(pm.STATE_KEY, dk) and b'"notified": false' in env["r"].hget(pm.STATE_KEY, dk)
    # 終わった次の判定で、まだ応答なしなら通知する（1 回だけ）
    down, _ = tick(11 * h + 5, dev=None)
    assert dk in down and any(env["devs"][0]["name"] in x and "応答なし" in x for x in ping_texts(env))
    assert dk not in tick(11 * h + 10, dev=None)[0]
    # 復旧は通知される
    _, up = tick(11 * h + 15, dev=1.0)
    assert dk in up


def test_ping_down_and_up_inside_window_notifies_nothing(ping):
    env = ping
    env["mk"](scope="all", **env["win"])
    tick, _dk = env["tick"], env["dk"]
    h = 60
    for m in (0, 5, 10):
        tick(10 * h + m, dev=None)
    assert tick(10 * h + 20, dev=1.0) == ([], [])  # 中で復旧
    assert [x for x in ping_texts(env) if env["devs"][0]["name"] in x] == []
    ups = env["c"].get("/api/activity/logs", params={"event": "ping.up", "device_id": env["devs"][0]["id"]},
                       headers=env["admin"]).json()["items"]
    assert len(ups) == 1  # 復旧の記録は残る
    # 時間帯のあとも、通知は出ない
    assert tick(11 * h + 10, dev=1.0) == ([], [])
    assert [x for x in ping_texts(env) if env["devs"][0]["name"] in x] == []


def test_ping_notified_before_window_recovery_muted_then_down_again_after(ping):
    env = ping
    env["mk"](scope="all", **env["win"])
    tick, dk = env["tick"], env["dk"]
    h = 60
    for m in (0, 10):
        tick(9 * h + m, dev=None)
    assert dk in tick(9 * h + 20, dev=None)[0]  # 時間帯の前に応答なしを通知済み
    assert dk not in tick(9 * h + 40, dev=None)[0]
    _, up = tick(10 * h + 30, dev=1.0)  # 中で復旧 → 復旧の通知は止める
    assert dk not in up
    assert not any("復旧" in x and env["devs"][0]["name"] in x for x in ping_texts(env))
    assert len(muted_logs(env, env["devs"][0])) == 1
    # そのあと時間帯のあとに再び落ちたら通知する
    for m in (10, 15):
        assert dk not in tick(11 * h + m, dev=None)[0]
    assert dk in tick(11 * h + 20, dev=None)[0]


def test_ping_targets_without_device_are_not_muted(ping):
    env = ping
    env["mk"](scope="all", **env["win"])
    tick, tk = env["tick"], env["tk"]
    h = 60
    for m in (0, 5):
        tick(10 * h + m, dev=1.0, tgt=None)
    down, _ = tick(10 * h + 10, dev=1.0, tgt=None)  # 追加した IP は機器にひもづかないので、すべての機器の時間帯でも止めない
    assert tk in down
    _, up = tick(10 * h + 20, dev=1.0, tgt=1.0)
    assert tk in up


def test_ping_old_state_without_notified_mark_is_treated_as_notified(ping):
    env = ping
    import json
    env["mk"](scope="all", **env["win"])
    dk = env["dk"]
    env["r"].hset(pm.STATE_KEY, dk, json.dumps({"fails": 5, "first_fail": "2030-01-06T00:00:00", "down": True,
                                               "since": "2030-01-06T00:00:00", "last_ok": None}))
    # 印の無い古い状態（応答なしを通知済み）は、時間帯の外へ出ても再通知しない。中で復旧すれば復旧の通知は止める
    h = 60
    assert dk not in env["tick"](12 * h, dev=None)[0]
    env["r"].hset(pm.STATE_KEY, dk, json.dumps({"fails": 5, "first_fail": "2030-01-06T00:00:00", "down": True,
                                               "since": "2030-01-06T00:00:00", "last_ok": None}))
    assert env["tick"](10 * h + 5, dev=1.0)[1] == []


# ---------------------------------------------------------------- API


def test_api_validation_permissions_audit(env):
    c, admin, viewer, op = env["c"], env["admin"], env["viewer"], env["op"]
    base = {"name": f"mw-{uid()}", "scope": "all", "kind": "once", **window(10, 70)}
    # 閲覧者は見るだけ・オペレーターは登録できる
    assert c.get("/api/maintenance-windows/", headers=viewer).status_code == 200
    assert c.get("/api/maintenance-windows/active", headers=viewer).status_code == 200
    assert c.post("/api/maintenance-windows/", json=base, headers=viewer).status_code == 403
    r = c.post("/api/maintenance-windows/", json=base, headers=op)
    assert r.status_code == 201
    wid = r.json()["id"]
    env["wins"].append(wid)
    body = r.json()
    assert body["status"] == "scheduled" and body["next_start"] == base["starts_at"] and body["timezone"] == "Asia/Tokyo"
    assert body["created_by"].startswith("mw-op-") and body["target_count"] >= 3
    assert c.put(f"/api/maintenance-windows/{wid}", json={**base, "enabled": False}, headers=viewer).status_code == 403
    assert c.delete(f"/api/maintenance-windows/{wid}", headers=viewer).status_code == 403
    r = c.put(f"/api/maintenance-windows/{wid}", json={**base, "enabled": False}, headers=op)
    assert r.status_code == 200 and r.json()["status"] == "disabled" and r.json()["next_start"] is None
    assert c.put("/api/maintenance-windows/nope", json=base, headers=op).status_code == 404
    assert c.delete("/api/maintenance-windows/nope", headers=op).status_code == 404

    # 検査
    def bad(**kw):
        r = c.post("/api/maintenance-windows/", json={**base, **kw}, headers=op)
        assert r.status_code in (409, 422), (kw, r.text)
        return r

    bad(name="")
    bad(name="あ" * 101)
    bad(note="x" * 501)
    bad(starts_at=base["ends_at"], ends_at=base["starts_at"])  # 終了 <= 開始
    bad(starts_at=base["starts_at"], ends_at=base["starts_at"])
    bad(starts_at="2030-01-01", ends_at="2030-01-02")  # 形式
    bad(starts_at="2030-01-01T00:00", ends_at="2030-01-08T00:01")  # 7 日を超える
    r7 = c.post("/api/maintenance-windows/", json={**base, "starts_at": "2030-01-01T00:00", "ends_at": "2030-01-08T00:00"},
                headers=op)
    assert r7.status_code == 201  # ちょうど 7 日は可
    env["wins"].append(r7.json()["id"])
    bad(scope="groups", group_ids=[])
    bad(scope="devices", device_ids=[])
    bad(scope="devices", device_ids=["no-such-device"])
    bad(scope="groups", group_ids=["no-such-group"])
    bad(scope="everything")
    wk = {"name": f"mw-{uid()}", "scope": "all", "kind": "weekly", "weekdays": [4], "start_time": "22:00", "duration_min": 120}
    for k, v in [("weekdays", []), ("weekdays", [7]), ("start_time", "25:00"), ("start_time", "9:00"), ("duration_min", 0),
                 ("duration_min", 1441)]:
        r = c.post("/api/maintenance-windows/", json={**wk, k: v}, headers=op)
        assert r.status_code == 422, (k, v)
    r = c.post("/api/maintenance-windows/", json={**wk, "weekdays": [4, 4, 5], "duration_min": 1440, "until_date": "2031-01-01"},
               headers=op)
    assert r.status_code == 201 and r.json()["weekdays"] == [4, 5] and r.json()["next_start"].endswith("T22:00")
    assert r.json()["until_date"] == "2031-01-01"
    env["wins"].append(r.json()["id"])
    # 件数の上限
    n = len(c.get("/api/maintenance-windows/", headers=admin).json())
    from app.services import maintenance as m
    m.MAX_WINDOWS, old = n, m.MAX_WINDOWS
    try:
        assert c.post("/api/maintenance-windows/", json={**base, "name": "mw-上限"}, headers=op).status_code == 409
    finally:
        m.MAX_WINDOWS = old
    # 監査ログ
    logs = c.get("/api/audit/logs", params={"action": "maintenance.", "limit": 200}, headers=admin).json()["items"]
    acts = [x["action"] for x in logs if x["target_id"] == wid]
    assert {"maintenance.create", "maintenance.update"} <= set(acts)
    assert c.delete(f"/api/maintenance-windows/{wid}", headers=op).status_code == 204
    env["wins"].remove(wid)
    logs = c.get("/api/audit/logs", params={"action": "maintenance.delete", "limit": 50}, headers=admin).json()["items"]
    assert any(x["target_id"] == wid for x in logs)
    # 終わった 1 回だけの時間帯は残り、「終了」と表示される
    ended = env["mk"](**window(-120, -60))
    assert ended["status"] == "ended" and ended["next_start"] is None
    assert next(w for w in c.get("/api/maintenance-windows/", headers=viewer).json() if w["id"] == ended["id"])["status"] == "ended"


# ---------------------------------------------------------------- 性能・有効／無効・入力の範囲


class _Rows:
    def __init__(self, rows):
        self.rows = rows

    def scalars(self):
        return self

    def all(self):
        return self.rows

    def __iter__(self):
        return iter(self.rows)


class _StubDB:
    def __init__(self, rows):
        self.rows = rows

    async def execute(self, *a, **k):
        return _Rows(self.rows)


def test_muted_map_computes_periods_once_per_window_and_minute(monkeypatch):
    import json
    rows = [MaintenanceWindow(id=str(i), name=f"mw-{i}", scope="all", kind="weekly", weekdays_json=json.dumps(list(range(7))),
                              start_time="22:00", duration_min=60, is_enabled=True) for i in range(20)]
    calls = []
    real = svc.is_active
    monkeypatch.setattr(svc, "is_active", lambda w, at: calls.append(1) or real(w, at))
    base = datetime(2030, 1, 7, 13, 0)  # 22:00 JST
    when = {f"d{i}": base + timedelta(minutes=i % 3, seconds=i % 50) for i in range(300)}  # 3 種類の分・秒はばらばら
    m = asyncio.run(svc.muted_map(_StubDB(rows), [(d, None) for d in when], when))
    assert len(m) == 300
    assert len(calls) == 20 * 3  # 時間帯の数 × 時刻（分）の種類。機器の数には比例しない


def test_enabled_patch_and_empty_target(env):
    c, admin, viewer, op = env["c"], env["admin"], env["viewer"], env["op"]
    dev = c.post("/api/devices/", json=dict(name=f"Edge-{uid()}", hostname="192.0.2.99", platform="cisco_ios",
                                            username="u", password="p"), headers=admin).json()
    w = env["mk"](scope="devices", device_ids=[dev["id"]])
    assert c.patch(f"/api/maintenance-windows/{w['id']}", json={"enabled": False}, headers=viewer).status_code == 403
    assert c.patch("/api/maintenance-windows/nope", json={"enabled": False}, headers=op).status_code == 404
    c.delete(f"/api/devices/{dev['id']}", headers=admin)
    # 対象が全部削除された時間帯は、PUT では送り直せないが、PATCH で切り替えられる
    got = next(x for x in c.get("/api/maintenance-windows/", headers=admin).json() if x["id"] == w["id"])
    assert got["target_empty"] and got["device_ids"] == []
    r = c.put(f"/api/maintenance-windows/{w['id']}", json={"name": w["name"], "scope": "devices", "device_ids": [],
                                                           "kind": "once", **window(-10, 30)}, headers=op)
    assert r.status_code == 422
    r = c.patch(f"/api/maintenance-windows/{w['id']}", json={"enabled": False}, headers=op)
    assert r.status_code == 200 and r.json()["status"] == "disabled" and r.json()["target_empty"]
    assert c.patch(f"/api/maintenance-windows/{w['id']}", json={"enabled": True}, headers=op).json()["status"] == "active"
    logs = c.get("/api/audit/logs", params={"action": "maintenance.update", "limit": 50}, headers=admin).json()["items"]
    assert sum(1 for x in logs if x["target_id"] == w["id"]) == 2
    # 実施中が 0 件でも /active は空を返す
    c.patch(f"/api/maintenance-windows/{w['id']}", json={"enabled": False}, headers=op)
    assert all(x["id"] != w["id"] for x in c.get("/api/maintenance-windows/active", headers=viewer).json()["windows"])


def test_year_range_and_dst_validation(env, monkeypatch):
    c, op = env["c"], env["op"]

    def post(**kw):
        r = c.post("/api/maintenance-windows/", json={"name": f"mw-{uid()}", "scope": "all", "kind": "once", **kw}, headers=op)
        if r.status_code == 201:
            env["wins"].append(r.json()["id"])
        return r

    assert post(starts_at="0001-01-01T00:00", ends_at="0001-01-02T00:00").status_code == 422
    assert post(starts_at="9999-12-30T00:00", ends_at="9999-12-31T00:00").status_code == 422
    assert post(starts_at="2101-01-01T00:00", ends_at="2101-01-02T00:00").status_code == 422
    assert post(starts_at="2030-02-30T00:00", ends_at="2030-03-01T00:00").status_code == 422
    wk = {"kind": "weekly", "weekdays": [1], "start_time": "22:00", "duration_min": 60}
    assert post(**wk, until_date="0001-01-01").status_code == 422
    assert post(**wk, until_date="9999-12-31").status_code == 422
    assert post(**wk, until_date="2031-01-01").status_code == 201
    # 夏時間のある TIMEZONE: 存在しない時刻は 422、2 回ある時刻は 1 回目（夏時間の側）
    monkeypatch.setattr(settings, "TIMEZONE", "America/New_York")
    r = post(starts_at="2026-03-08T02:30", ends_at="2026-03-08T04:00")
    assert r.status_code == 422 and "夏時間の切り替えのため存在しません" in r.text
    assert post(starts_at="2026-03-08T01:30", ends_at="2026-03-08T02:30").status_code == 422
    r = post(starts_at="2026-11-01T01:30", ends_at="2026-11-01T03:00")
    assert r.status_code == 201
    w = next(x for x in run_list(env) if x["id"] == r.json()["id"])
    assert w["starts_at"] == "2026-11-01T01:30" and w["timezone"] == "America/New_York"

    async def go(db):
        from sqlalchemy import select
        return (await db.execute(select(MaintenanceWindow).where(MaintenanceWindow.id == r.json()["id"]))).scalar_one().starts_at
    assert run(go) == datetime(2026, 11, 1, 5, 30)  # 1 回目（夏時間 UTC-4）


def run_list(env):
    return env["c"].get("/api/maintenance-windows/", headers=env["admin"]).json()
