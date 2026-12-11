"""メンテナンス時間帯の「毎月」: 判定（境界・無い日・うるう年・第 N 曜日・最終・月またぎ・夏時間）、API の検証、通知の抑止

判定は純粋な関数に「いま」を引数で渡して行う（実行日に依存しない）。通知の抑止は、実行時刻から時間帯を作る
"""
import json
import uuid
from datetime import date, datetime, timedelta

import pytest
from test_maintenance_windows import _calls, env, mine, muted_logs, run, uid  # noqa: F401

from app.core.config import settings
from app.core.timeutil import utcnow
from app.models.maintenance import MaintenanceWindow
from app.services import maintenance as svc

loc = svc.from_local


def monthly(rule, start="02:00", minutes=120, until=None, enabled=True) -> MaintenanceWindow:
    return MaintenanceWindow(name="w", scope="all", kind="monthly", month_rule_json=json.dumps(rule), start_time=start,
                             duration_min=minutes, until_date=until, is_enabled=enabled)


DAY15 = {"mode": "day", "day": 15}
LAST = {"mode": "last_day"}


def nth(n, wd):
    return {"mode": "nth_weekday", "nth": n, "weekday": wd}


@pytest.fixture(autouse=True)
def tokyo(monkeypatch):
    monkeypatch.setattr(settings, "TIMEZONE", "Asia/Tokyo")


# ---------------------------------------------------------------- 日付の規則（純粋な関数）


def test_月の日数と無い日はその月は実施しない():
    # 31 日: 31 日がある月だけ。30 日の月・2 月は実施しない（月末に寄せない）
    assert svc.month_rule_matches({"mode": "day", "day": 31}, date(2026, 1, 31))
    assert not any(svc.month_rule_matches({"mode": "day", "day": 31}, date(2026, 4, d)) for d in range(1, 31))
    assert not any(svc.month_rule_matches({"mode": "day", "day": 31}, date(2026, 2, d)) for d in range(1, 29))
    # 30 日: 2 月は実施しない
    assert not any(svc.month_rule_matches({"mode": "day", "day": 30}, date(2026, 2, d)) for d in range(1, 29))
    assert svc.month_rule_matches({"mode": "day", "day": 30}, date(2026, 4, 30))
    # 29 日: うるう年の 2/29 は実施する・平年の 2 月は実施しない
    assert svc.month_rule_matches({"mode": "day", "day": 29}, date(2028, 2, 29))
    assert not any(svc.month_rule_matches({"mode": "day", "day": 29}, date(2027, 2, d)) for d in range(1, 29))
    assert svc.month_rule_matches(DAY15, date(2026, 12, 15)) and not svc.month_rule_matches(DAY15, date(2026, 12, 14))


def test_月末は月ごとの最終日():
    for d, ok in [(date(2026, 1, 31), True), (date(2026, 1, 30), False), (date(2026, 4, 30), True), (date(2026, 2, 28), True),
                  (date(2026, 2, 27), False), (date(2028, 2, 29), True), (date(2028, 2, 28), False), (date(2026, 12, 31), True)]:
        assert svc.month_rule_matches(LAST, d) is ok, d


def test_第N曜日と最終の曜日と第5週が無い月():
    # 2026-12: 1 日は火曜。第 1 火曜 = 1 日、第 2 火曜 = 8 日、第 4 火曜 = 22 日、最終火曜 = 29 日（第 5 火曜）
    assert date(2026, 12, 1).weekday() == 1
    assert svc.month_rule_matches(nth(1, 1), date(2026, 12, 1)) and svc.month_rule_matches(nth(2, 1), date(2026, 12, 8))
    assert svc.month_rule_matches(nth(4, 1), date(2026, 12, 22)) and not svc.month_rule_matches(nth(4, 1), date(2026, 12, 29))
    assert svc.month_rule_matches(nth(-1, 1), date(2026, 12, 29)) and not svc.month_rule_matches(nth(-1, 1), date(2026, 12, 22))
    # 2026-02: 28 日間でどの曜日もちょうど 4 回。最終 = 第 4（2/24 が火曜）
    assert svc.month_rule_matches(nth(-1, 1), date(2026, 2, 24)) and svc.month_rule_matches(nth(4, 1), date(2026, 2, 24))
    # 2026-11（30 日）の最終金曜は 11/27（第 4）。第 5 は無いので、第 1〜4 のどれかと最終で必ず 1 回ずつ
    fri = [d for d in (date(2026, 11, x) for x in range(1, 31)) if svc.month_rule_matches(nth(-1, 4), d)]
    assert fri == [date(2026, 11, 27)]
    # 曜日が違えば外れる
    assert not svc.month_rule_matches(nth(2, 1), date(2026, 12, 9))
    # どの月でも、第 1〜4 はそれぞれ 1 日だけ・最終も 1 日だけ
    for m in range(1, 13):
        days = [date(2027, m, x) for x in range(1, 29)]
        for n in (1, 2, 3, 4):
            assert sum(svc.month_rule_matches(nth(n, 2), d) for d in days) == 1


def test_不正な規則は一致しない():
    for rule in (None, {}, {"mode": "day"}, {"mode": "day", "day": 0}, {"mode": "day", "day": 32}, {"mode": "nth_weekday", "nth": 5, "weekday": 1},
                 {"mode": "nth_weekday", "nth": 1, "weekday": 7}, {"mode": "nth_weekday", "nth": 0, "weekday": 1}, {"mode": "x"}):
        assert not any(svc.month_rule_matches(rule, date(2026, 12, x)) for x in range(1, 32)), rule


# ---------------------------------------------------------------- 期間の判定


def test_毎月15日の境界():
    w = monthly(DAY15, "02:00", 120)
    assert not svc.is_active(w, loc(datetime(2026, 12, 15, 1, 59)))
    assert svc.is_active(w, loc(datetime(2026, 12, 15, 2, 0)))  # 開始の瞬間は中
    assert svc.is_active(w, loc(datetime(2026, 12, 15, 3, 59, 59)))
    assert not svc.is_active(w, loc(datetime(2026, 12, 15, 4, 0)))  # 終了の瞬間は外
    assert not svc.is_active(w, loc(datetime(2026, 12, 14, 3, 0))) and not svc.is_active(w, loc(datetime(2026, 12, 16, 3, 0)))
    assert svc.current_span(w, loc(datetime(2026, 12, 15, 3, 0))) == (loc(datetime(2026, 12, 15, 2, 0)), loc(datetime(2026, 12, 15, 4, 0)))
    assert svc.window_status(w, loc(datetime(2026, 12, 15, 3, 0))) == "active"


def test_日をまたぐ時間帯と月またぎ():
    # 月末の 23:00 から 3 時間 = 翌月 1 日 02:00 まで
    w = monthly(LAST, "23:00", 180)
    assert svc.is_active(w, loc(datetime(2026, 12, 31, 23, 0)))
    assert svc.is_active(w, loc(datetime(2027, 1, 1, 1, 59)))  # 月・年をまたいで中
    assert not svc.is_active(w, loc(datetime(2027, 1, 1, 2, 0)))
    assert not svc.is_active(w, loc(datetime(2026, 12, 30, 23, 30)))
    # 2 月末（平年）→ 3/1
    assert svc.is_active(w, loc(datetime(2027, 3, 1, 0, 30))) and not svc.is_active(w, loc(datetime(2027, 3, 1, 2, 0)))
    assert svc.is_active(w, loc(datetime(2027, 2, 28, 23, 30))) and not svc.is_active(w, loc(datetime(2027, 2, 27, 23, 30)))
    # うるう年の 2/29
    assert svc.is_active(w, loc(datetime(2028, 2, 29, 23, 30))) and svc.is_active(w, loc(datetime(2028, 3, 1, 1, 0)))
    assert not svc.is_active(w, loc(datetime(2028, 2, 28, 23, 30)))
    # 毎月 15 日 23:00 から 24 時間 = 翌日 23:00 まで（長さの上限）
    w2 = monthly(DAY15, "23:00", 1440)
    assert svc.is_active(w2, loc(datetime(2026, 12, 16, 22, 59))) and not svc.is_active(w2, loc(datetime(2026, 12, 16, 23, 0)))


def test_無い日は実施しない_次回は飛ばす():
    w = monthly({"mode": "day", "day": 31}, "02:00", 60)
    assert not svc.is_active(w, loc(datetime(2026, 4, 30, 2, 30)))  # 4 月に 31 日は無い。月末（30 日）に寄せない
    assert not svc.is_active(w, loc(datetime(2026, 5, 1, 2, 30)))
    assert svc.is_active(w, loc(datetime(2026, 5, 31, 2, 30)))
    # 1/31 の実施後、次回は 2・4・6… を飛ばして 3/31
    assert svc.next_start(w, loc(datetime(2026, 1, 31, 4, 0))) == loc(datetime(2026, 3, 31, 2, 0))
    assert svc.next_start(w, loc(datetime(2026, 3, 31, 4, 0))) == loc(datetime(2026, 5, 31, 2, 0))
    # 8/31 の実施後、次回は 9 月を飛ばして 10/31（最大の 61 日あく）
    assert svc.next_start(w, loc(datetime(2026, 8, 31, 4, 0))) == loc(datetime(2026, 10, 31, 2, 0))
    w29 = monthly({"mode": "day", "day": 29}, "02:00", 60)
    assert svc.next_start(w29, loc(datetime(2027, 1, 29, 4, 0))) == loc(datetime(2027, 3, 29, 2, 0))  # 平年の 2 月は飛ばす
    assert svc.next_start(w29, loc(datetime(2028, 1, 29, 4, 0))) == loc(datetime(2028, 2, 29, 2, 0))  # うるう年は 2/29


def test_第N曜日の期間と次回():
    w = monthly(nth(2, 1), "22:00", 120)  # 第 2 火曜 22:00
    assert svc.is_active(w, loc(datetime(2026, 12, 8, 22, 0))) and not svc.is_active(w, loc(datetime(2026, 12, 15, 22, 30)))
    assert not svc.is_active(w, loc(datetime(2026, 12, 8, 21, 59)))
    assert svc.next_start(w, loc(datetime(2026, 12, 8, 23, 0))) == loc(datetime(2027, 1, 12, 22, 0))
    last_fri = monthly(nth(-1, 4), "23:00", 180)  # 最終金曜 23:00 から 3 時間（土曜の 02:00 まで）
    assert svc.is_active(last_fri, loc(datetime(2026, 12, 26, 1, 0)))  # 12/25 は最終金曜（12/1 が火曜 → 金曜は 4・11・18・25）
    assert svc.is_active(last_fri, loc(datetime(2026, 12, 25, 23, 30)))
    assert svc.next_start(last_fri, loc(datetime(2026, 12, 26, 3, 0))) == loc(datetime(2027, 1, 29, 23, 0))


def test_期限_無効_規則なし():
    w = monthly(DAY15, "02:00", 60, until=date(2026, 12, 15))
    assert svc.is_active(w, loc(datetime(2026, 12, 15, 2, 30)))  # 期限の日に始まる分は含む
    assert not svc.is_active(w, loc(datetime(2027, 1, 15, 2, 30))) and svc.next_start(w, loc(datetime(2026, 12, 16, 0, 0))) is None
    assert svc.window_status(w, loc(datetime(2027, 1, 15, 2, 30))) == "ended"
    off = monthly(DAY15, enabled=False)
    assert not svc.is_active(off, loc(datetime(2026, 12, 15, 3, 0))) and svc.window_status(off, utcnow()) == "disabled"
    empty = MaintenanceWindow(name="w", scope="all", kind="monthly", start_time="02:00", duration_min=60, is_enabled=True)
    assert not svc.is_active(empty, loc(datetime(2026, 12, 15, 3, 0))) and svc.next_start(empty, utcnow()) is None


def test_夏時間は毎週と同じ壁時計(monkeypatch):
    monkeypatch.setattr(settings, "TIMEZONE", "America/New_York")
    w = monthly(DAY15, "01:00", 120)
    # 2026-03-15 は夏時間（UTC-4）: 1:00 = 05:00 UTC。2026-02-15 は標準時（UTC-5）: 06:00 UTC
    assert svc.is_active(w, datetime(2026, 3, 15, 5, 30)) and not svc.is_active(w, datetime(2026, 3, 15, 4, 30))
    assert svc.is_active(w, datetime(2026, 2, 15, 6, 30)) and not svc.is_active(w, datetime(2026, 2, 15, 5, 30))
    assert svc.next_start(w, datetime(2026, 3, 16, 0, 0)) == datetime(2026, 4, 15, 5, 0)


def test_既存の毎週と1回だけは変わらない():
    wk = MaintenanceWindow(name="w", scope="all", kind="weekly", weekdays_json="[4]", start_time="22:00", duration_min=360,
                           is_enabled=True)
    assert wk.month_rule is None
    assert svc.is_active(wk, loc(datetime(2026, 12, 4, 22, 0))) and svc.is_active(wk, loc(datetime(2026, 12, 5, 3, 59)))
    assert not svc.is_active(wk, loc(datetime(2026, 12, 5, 4, 0)))
    assert svc.next_start(wk, loc(datetime(2026, 12, 5, 4, 0))) == loc(datetime(2026, 12, 11, 22, 0))
    # 古い版（毎月を知らない）が monthly の行を毎週として読んでも、曜日が空なので何も止めない
    assert svc._weekly_spans(monthly(DAY15), loc(datetime(2026, 12, 15, 3, 0))) == []


# ---------------------------------------------------------------- API


def test_APIの検証と往復(env):  # noqa: F811
    c, op, viewer = env["c"], env["op"], env["viewer"]
    # 実行日に依存しないよう、10 日先の日付の規則にする（いまは中にならない）。無い月に当たっても「予定」のまま
    far = (svc.to_local(utcnow()) + timedelta(days=10)).day
    until = date.today().replace(year=date.today().year + 3, month=1, day=1).isoformat()
    base = {"name": f"mw-{uid()}", "scope": "all", "kind": "monthly", "start_time": "02:00", "duration_min": 120,
            "month_mode": "day", "month_day": far}

    def post(**kw):
        return c.post("/api/maintenance-windows/", json={**base, **kw}, headers=op)

    for kw in [{"month_mode": None}, {"month_day": 0}, {"month_day": 32}, {"month_day": None},
               {"month_mode": "nth_weekday", "month_nth": 5, "month_weekday": 1},
               {"month_mode": "nth_weekday", "month_nth": 0, "month_weekday": 1},
               {"month_mode": "nth_weekday", "month_nth": 2, "month_weekday": 7},
               {"month_mode": "nth_weekday", "month_nth": 2, "month_weekday": None},
               {"month_mode": "nth_weekday", "month_nth": None, "month_weekday": 1},
               {"month_mode": "every"}, {"weekdays": [1]}, {"month_day": True}, {"month_day": "15"}, {"month_day": 15.5},
               {"month_mode": "nth_weekday", "month_nth": True, "month_weekday": 1},
               {"month_mode": "nth_weekday", "month_nth": 1, "month_weekday": False}, {"start_time": "25:00"}, {"duration_min": 0}, {"duration_min": 1441}]:
        assert post(**kw).status_code == 422, kw
    assert c.post("/api/maintenance-windows/", json={**base}, headers=viewer).status_code == 403
    r = post()
    assert r.status_code == 201, r.text
    env["wins"].append(r.json()["id"])
    b = r.json()
    assert (b["kind"], b["month_mode"], b["month_day"], b["month_nth"], b["month_weekday"]) == ("monthly", "day", far, None, None)
    assert b["weekdays"] == [] and b["status"] == "scheduled" and b["next_start"].endswith(f"-{far:02d}T02:00")
    # 要らない項目は捨てる（日付のとき nth・曜日は無視）
    r = post(name=f"mw-{uid()}", month_nth=2, month_weekday=3, scope="all")
    assert r.status_code == 201 and r.json()["month_nth"] is None and r.json()["month_weekday"] is None
    env["wins"].append(r.json()["id"])
    # 月末
    r = post(name=f"mw-{uid()}", month_mode="last_day", month_day=10)
    assert r.status_code == 201 and r.json()["month_mode"] == "last_day" and r.json()["month_day"] is None
    env["wins"].append(r.json()["id"])
    # 第 N 曜日 → 更新で 1 回だけに変えると規則が消える
    r = post(name=f"mw-{uid()}", month_mode="nth_weekday", month_nth=-1, month_weekday=4, until_date=until)
    assert r.status_code == 201, r.text
    nid = r.json()["id"]
    env["wins"].append(nid)
    j = r.json()
    assert (j["month_mode"], j["month_nth"], j["month_weekday"], j["until_date"]) == ("nth_weekday", -1, 4, until)
    got = next(w for w in c.get("/api/maintenance-windows/", headers=viewer).json() if w["id"] == nid)
    assert got["month_nth"] == -1 and got["next_start"].endswith("T02:00")
    r = c.put(f"/api/maintenance-windows/{nid}", json={"name": j["name"], "scope": "all", "kind": "once",
                                                       "starts_at": "2030-01-01T00:00", "ends_at": "2030-01-01T01:00"}, headers=op)
    assert r.status_code == 200 and r.json()["month_mode"] is None and r.json()["start_time"] is None
    # 対象（グループ・機器・タグ）との組み合わせ
    r = post(name=f"mw-{uid()}", scope="devices", device_ids=[env["devs"][0]["id"]])
    assert r.status_code == 201 and r.json()["target_count"] == 1
    env["wins"].append(r.json()["id"])
    assert post(name=f"mw-{uid()}", scope="devices", device_ids=[]).status_code == 422
    # 監査ログに規則が残る
    logs = c.get("/api/audit/logs", params={"action": "maintenance.create", "limit": 50}, headers=env["admin"]).json()["items"]
    assert any(x["target_id"] == b["id"] and "month_rule" in (x["detail"] or "") for x in logs)


def test_毎週と1回だけのAPIは今までどおり(env):  # noqa: F811
    c, op = env["c"], env["op"]
    r = c.post("/api/maintenance-windows/", json={"name": f"mw-{uid()}", "scope": "all", "kind": "weekly", "weekdays": [4],
                                                    "start_time": "22:00", "duration_min": 120,
                                                    "month_mode": "day", "month_day": 3}, headers=op)
    assert r.status_code == 201 and r.json()["month_mode"] is None and r.json()["weekdays"] == [4]
    env["wins"].append(r.json()["id"])
    assert c.post("/api/maintenance-windows/", json={"name": f"mw-{uid()}", "scope": "all", "kind": "weekly", "weekdays": [],
                                                       "start_time": "22:00", "duration_min": 120}, headers=op).status_code == 422


# ---------------------------------------------------------------- 通知の抑止（実行時刻から時間帯を作る）


def _now_monthly(rule_of, offset_min=-10, minutes=60):
    """いま（TIMEZONE の壁時計）を含む毎月の時間帯の本文。開始 = いまから offset_min 分後（日をまたいでも、その日付で規則を作る）"""
    start = svc.to_local(utcnow()) + timedelta(minutes=offset_min)
    return {"kind": "monthly", "start_time": start.strftime("%H:%M"), "duration_min": minutes, **rule_of(start.date())}


def test_毎月の時間帯の中では通知が止まり外では出る(env):  # noqa: F811
    c, admin = env["c"], env["admin"]
    d1 = env["devs"][0]
    calls = _calls(env)
    day = lambda d: {"month_mode": "day", "month_day": d.day}  # noqa: E731
    w = env["mk"](scope="all", **_now_monthly(day, offset_min=-10))
    env["sent"].clear()
    res = run(calls["change"])
    assert res.get("muted") or res["sent"] == 0
    assert mine(env) == [] and muted_logs(env, d1)
    # 第 N 曜日（始まった日の第 N 曜日）でも同じ
    def nth_rule(d):
        return {"month_mode": "nth_weekday", "month_nth": (d.day - 1) // 7 + 1 if (d.day - 1) // 7 + 1 <= 4 else -1,
                "month_weekday": d.weekday()}
    body = {"name": w["name"], "scope": "all", **_now_monthly(nth_rule, -10)}
    assert c.put(f"/api/maintenance-windows/{w['id']}", json=body, headers=admin).status_code == 200
    env["sent"].clear()
    res = run(calls["change"])
    assert res.get("muted") or res["sent"] == 0
    assert mine(env) == []
    # これから始まる（60 分後）なら出る
    body = {"name": w["name"], "scope": "all", **_now_monthly(day, offset_min=60)}
    assert c.put(f"/api/maintenance-windows/{w['id']}", json=body, headers=admin).status_code == 200
    env["sent"].clear()
    assert run(calls["change"])["sent"] == 1 and len(mine(env)) == 1


def test_壊れた規則は何も止めず_一覧も出る(env):  # noqa: F811
    from app.models.maintenance import MaintenanceWindow as MW
    c, viewer = env["c"], env["viewer"]
    start = svc.to_local(utcnow()) - timedelta(minutes=10)
    broken = [None, "[1]", "not json", '{"mode": 5}', '{"mode": "day"}', '{"mode": "day", "day": true}',
              '{"mode": "day", "day": "x"}', '{"mode": "nth_weekday", "nth": 5, "weekday": 1}', '{"mode": "last_day", "x": 1}']
    ids = []

    async def add(db):
        for raw in broken:
            w = MW(id=str(uuid.uuid4()), name=f"mw-{uid()}", scope="all", kind="monthly", start_time=start.strftime("%H:%M"),
                   duration_min=60, month_rule_json=raw, is_enabled=True)
            db.add(w)
            ids.append(w.id)
        await db.commit()
    run(add)
    env["wins"].extend(ids)
    r = c.get("/api/maintenance-windows/", headers=viewer)
    assert r.status_code == 200
    got = {w["id"]: w for w in r.json()}
    for wid, raw in zip(ids, broken, strict=True):
        w = got[wid]
        if raw == '{"mode": "last_day", "x": 1}':  # 余計な項目があっても、働く規則（月末）
            assert w["month_mode"] == "last_day"
            continue
        assert w["month_mode"] is None and w["month_day"] is None and w["status"] == "ended", raw
    # 壊れた規則は、いまが開始の 10 分後でも何も止めない
    for raw in broken[:-1]:
        assert not svc.is_active(MW(kind="monthly", scope="all", month_rule_json=raw, start_time=start.strftime("%H:%M"),
                                    duration_min=60, is_enabled=True), utcnow()), raw
