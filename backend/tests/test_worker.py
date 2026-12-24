import asyncio
import os
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock
from zoneinfo import ZoneInfo

import fake_sshd
import fakeredis
import git
import pytest
from compliance_wait import wait_checks
from conftest import TMP
from fastapi.testclient import TestClient

from app import worker
from app.main import app


@pytest.fixture(scope="module", autouse=True)
def _tables():
    """アプリを 1 度起動して表を作る（1 つのテストだけを選んで実行しても通るように）"""
    with TestClient(app):
        pass


@pytest.fixture
def r():
    fr = fakeredis.FakeRedis()
    with mock.patch.object(worker, "_redis", return_value=fr): yield fr

def _client_device(port):
    c = TestClient(app); c.__enter__()
    tok = c.post("/api/auth/token", data={"username": "admin", "password": "initial-pass-123"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    d = c.post("/api/devices/", json=dict(name=f"w-{uuid.uuid4().hex[:6]}", hostname="127.0.0.1", port=port, platform="cisco_ios", username="admin", password="pw"), headers=h).json()
    return c, d["id"]

def test_collect_task(r):
    port, _, _ = fake_sshd.start()
    c, did = _client_device(port)
    res = worker.collect_device_config.apply(args=(did, "schedule")).get()
    assert res["success"] and res["commit_hash"], res
    db = sqlite3.connect(f"{TMP}/t.db")
    assert db.execute("select triggered_by from config_snapshots where device_id=?", (did,)).fetchone()[0] == "schedule"
    assert db.execute("select status from collect_logs where device_id=?", (did,)).fetchone()[0] == "success"
    # ロック取得中は二重実行しない
    lock = r.lock(f"netconfig:collect:{did}", timeout=60); lock.acquire()
    assert worker.collect_device_config.apply(args=(did,)).get()["skipped"]
    lock.release()
    # 2回目の実行（別イベントループ）でもDBアクセスできる
    assert worker.collect_device_config.apply(args=(did,)).get()["success"]
    # 同じ機器への別の SSH 処理（FW ヒット数の取得など）が終わらなければ、収集は待ったうえで再試行に回す
    ssh = r.lock(f"netconfig:ssh:{did}", timeout=60); ssh.acquire()
    with mock.patch.object(worker, "SSH_LOCK_WAIT", 0.3), \
            mock.patch.object(worker.collect_device_config, "max_retries", 0):
        res = worker.collect_device_config.apply(args=(did,)).get()
    assert not res["success"] and "SSH" in res["error"]
    # FW ヒット数の取得は、収集中（SSH ロック中）なら取らずに次回へ
    assert worker.collect_fw_hits_device.apply(args=(did,)).get() == {"skipped": True}
    ssh.release()
    c.__exit__(None, None, None)


def test_snmp_poll_runs_one_at_a_time(r):
    with mock.patch.object(worker.settings, "MONITORING_ENABLED", True):
        lock = r.lock("netconfig:snmp-poll", timeout=60); lock.acquire()
        assert worker.poll_snmp.apply().get() == {"skipped": True}
        lock.release()
        assert "skipped" not in worker.poll_snmp.apply().get()

def test_dispatch(r):
    asyncio.run(_add_schedule("17 3 * * *"))  # 他のテストと重ならない時刻
    now = datetime(2026, 10, 28, 3, 17, 30, tzinfo=ZoneInfo("Asia/Tokyo"))
    with mock.patch.object(worker, "collect_all_devices") as all_:
        assert len(worker.dispatch_schedules_at(now)["dispatched"]) == 1
        assert worker.dispatch_schedules_at(now)["dispatched"] == []  # 同じ時刻は二重投入しない
        all_.delay.assert_called_once()
        args = all_.delay.call_args.args
        assert args[0] == "schedule" and args[1] == "スケジュール「s」" and args[2]  # きっかけと、記録をまとめる ID
    # スケジュールの実行はアクティビティログに残る
    db = sqlite3.connect(f"{TMP}/t.db")
    row = db.execute("select message, actor, ref from activity_logs where event='schedule.run' order by at desc").fetchone()
    assert "スケジュール「s」" in row[0] and row[1] == "スケジュール「s」" and row[2] == args[2]

async def _add_schedule(expr):
    from app.models import Schedule
    async with worker._sessionmaker()() as db:
        db.add(Schedule(name="s", cron_expression=expr, target="all")); await db.commit()

def test_legacy_migration():
    from app.core.config import settings
    did = str(uuid.uuid4())
    db = sqlite3.connect(f"{TMP}/t.db")
    db.execute("insert into devices(id,name,hostname,platform,port,username,password,enable_secret,is_active,created_at,updated_at) values(?,?,?,?,?,?,?,?,1,'2025-01-01','2025-01-01')",
               (did, "legacy-sw", "1.2.3.4", "cisco_ios", 22, "u", "plainpw", "plainen")); db.commit()
    legacy = os.path.join(settings.GIT_REPO_PATH, "legacy-sw"); os.makedirs(legacy)
    repo = git.Repo.init(legacy)
    Path(f"{legacy}/running-config.txt").write_text("x\n")
    repo.index.add(["running-config.txt"]); repo.index.commit("old")
    with TestClient(app):  # 起動時の移行処理を実行させる
        pass
    pw, en = db.execute("select password, enable_secret from devices where id=?", (did,)).fetchone()
    assert pw.startswith("enc:") and en.startswith("enc:")
    from app.core.crypto import decrypt
    assert decrypt(pw) == "plainpw"
    assert os.path.isdir(os.path.join(settings.GIT_REPO_PATH, did, ".git")) and not os.path.exists(legacy)

def test_compliance_schedule(r):
    """種類「コンプライアンスチェック」のスケジュールは収集せずに再検査する"""
    from app.services import config_service as cs
    c = TestClient(app); c.__enter__()
    tok = c.post("/api/auth/token", data={"username": "admin", "password": "initial-pass-123"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    d = c.post("/api/devices/", json=dict(name=f"cs-{uuid.uuid4().hex[:6]}", hostname="10.7.0.1", platform="cisco_ios",
                                          username="u", password="p"), headers=h).json()
    cs.save_config(d["id"], "hostname X\nip http server\n", "test")
    rule = c.post("/api/compliance/rules", json={"name": f"cs-rule-{uuid.uuid4().hex[:4]}", "match_type": "contains",
                                                 "expect": "absent", "pattern": "ip http server",
                                                 "platforms": ["cisco_ios"]}, headers=h).json()
    wait_checks(c, h, [rule["id"]])  # ルールの作成の検査（応答のあとに走る）で違反にしておく
    # 種類の指定（不正な値は 422）と一覧への表示
    assert c.post("/api/schedules/", json={"name": "x", "cron_expression": "0 1 * * *", "kind": "bad"},
                  headers=h).status_code == 422
    sch = c.post("/api/schedules/", json={"name": "夜間検査", "cron_expression": "23 4 * * *", "target": d["id"],
                                          "kind": "compliance"}, headers=h)
    assert sch.status_code == 201, sch.text
    assert sch.json()["kind"] == "compliance"
    other = c.post("/api/schedules/", json={"name": "y", "cron_expression": "0 1 * * *"}, headers=h).json()
    assert other["kind"] == "collect"

    # 収集し直さずにコンフィグを差し替えておく → スケジュールの再検査で違反が解消する
    cs.save_config(d["id"], "hostname X\n", "test")
    now = datetime(2026, 10, 28, 4, 23, 10, tzinfo=ZoneInfo("Asia/Tokyo"))
    with mock.patch.object(worker, "collect_device_config") as one, \
            mock.patch.object(worker, "collect_all_devices") as all_, \
            mock.patch.object(worker.run_compliance_checks, "delay",
                              side_effect=lambda *a: worker.run_compliance_checks.apply(args=a).get()) as chk:
        dispatched = worker.dispatch_schedules_at(now)["dispatched"]
        assert sch.json()["id"] in dispatched
        one.delay.assert_not_called()
        all_.delay.assert_not_called()
        assert chk.call_args.args[0] == "スケジュール「夜間検査」" and chk.call_args.args[2] == d["id"]
    res = c.get("/api/compliance/results", params={"device_id": d["id"], "rule_id": rule["id"]}, headers=h).json()
    assert [x["status"] for x in res] == ["pass"]
    db = sqlite3.connect(f"{TMP}/t.db")
    ref = chk.call_args.args[1]
    events = [e for (e,) in db.execute("select event from activity_logs where ref=? order by at", (ref,))]
    assert events[0] == "schedule.run" and "compliance.resolved" in events and "compliance.run" in events
    msg = db.execute("select message from activity_logs where ref=? and event='compliance.run'", (ref,)).fetchone()[0]
    assert "1 台" in msg and "解消 1 件" in msg
    c.delete(f"/api/compliance/rules/{rule['id']}", headers=h)
    # 作ったスケジュール・機器は消す（残すと、同じ時刻（4:23）にスケジュールを判定するほかのテストで、差し替えていない
    # run_compliance_checks.delay が本物の broker へ投げられる）
    for sid in (sch.json()["id"], other["id"]):
        assert c.delete(f"/api/schedules/{sid}", headers=h).status_code == 204
    c.delete(f"/api/devices/{d['id']}", headers=h)
    c.__exit__(None, None, None)


def test_inactive_device_is_not_collected_manually_or_by_single_device_schedule(r):
    """一括・グループの収集と同じく、無効にした機器は収集しない。
    手動の 1 台の収集は理由の分かるエラー（409）で断り、対象が機器 1 台のスケジュールは飛ばしてアクティビティに残す"""
    from app.models import Schedule
    c, did = _client_device(22)
    tok = c.post("/api/auth/token", data={"username": "admin", "password": "initial-pass-123"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    sid = None
    try:
        assert c.put(f"/api/devices/{did}", json={"is_active": False}, headers=h).status_code == 200
        with mock.patch.object(worker.collect_device_config, "delay") as delay:
            res = c.post(f"/api/devices/{did}/collect", headers=h)
        assert res.status_code == 409 and "無効な機器" in res.json()["detail"] and not delay.called
        assert not r.exists(f"netconfig:collect:state:{did}")  # 「収集待ち」にもしない

        async def add():
            async with worker._sessionmaker()() as db:
                s = Schedule(name="無効機器", cron_expression="41 2 * * *", target=did)
                db.add(s)
                await db.commit()
                return s.id
        sid = asyncio.run(add())
        now = datetime(2026, 10, 29, 2, 41, 10, tzinfo=ZoneInfo("Asia/Tokyo"))
        with mock.patch.object(worker, "enqueue_collect") as enq, mock.patch.object(worker, "_active_schedules",
                                                                                     new=lambda: _only(sid)):
            assert worker.dispatch_schedules_at(now)["dispatched"] == []
        assert not enq.called
        db = sqlite3.connect(f"{TMP}/t.db")
        row = db.execute("select message, actor from activity_logs where event='collect.skipped' and device_id=?",
                         (did,)).fetchone()
        assert "無効" in row[0] and row[1] == "スケジュール「無効機器」"
        # 有効に戻せば、手動でもスケジュールでも収集する
        assert c.put(f"/api/devices/{did}", json={"is_active": True}, headers=h).status_code == 200
        with mock.patch.object(worker.collect_device_config, "delay") as delay:
            assert c.post(f"/api/devices/{did}/collect", headers=h).status_code == 200 and delay.called
        later = datetime(2026, 10, 30, 2, 41, 10, tzinfo=ZoneInfo("Asia/Tokyo"))
        with mock.patch.object(worker, "enqueue_collect") as enq, mock.patch.object(worker, "_active_schedules",
                                                                                     new=lambda: _only(sid)):
            assert worker.dispatch_schedules_at(later)["dispatched"] == [sid]
        assert enq.called
    finally:
        if sid:
            sqlite3.connect(f"{TMP}/t.db").execute("delete from schedules where id=?", (sid,)).connection.commit()
        c.delete(f"/api/devices/{did}", headers=h)
        c.__exit__(None, None, None)


async def _only(sid):
    async with worker._sessionmaker()() as db:
        from app.models import Schedule
        s = await db.get(Schedule, sid)
        return [(s.id, s.cron_expression, s.target, s.name, s.kind or "collect")]


def test_broker_connection_retry_on_startup_is_set():
    """起動時の再接続を明示している（Celery 6 で既定が変わる。指定しないと起動のたびに CPendingDeprecationWarning が出る）"""
    assert worker.celery_app.conf.broker_connection_retry_on_startup is True


# ---------------------------------------------------------------- 判定が遅れたスケジュール（最後に判定した時刻からさかのぼる）


JST = ZoneInfo("Asia/Tokyo")


class _Dispatch:
    """1 つだけのスケジュールを、時刻を指定して判定する（投入はせず、記録を集める）"""

    def __init__(self, mp):
        self.rows, self.records = [], []
        self.collect, self.check = mock.MagicMock(), mock.MagicMock()

        async def active():
            return self.rows

        async def rec(event, message, **kw):
            self.records.append((event, message, kw))
        mp.setattr(worker, "_active_schedules", active)
        mp.setattr(worker, "_record", rec)
        mp.setattr(worker, "collect_all_devices", self.collect)
        mp.setattr(worker, "run_compliance_checks", self.check)

    def at(self, *hms, day=28, tz=JST):
        return worker.dispatch_schedules_at(datetime(2026, 10, day, *hms, tzinfo=tz))["dispatched"]


@pytest.fixture
def disp(r, monkeypatch):
    return _Dispatch(monkeypatch)


def test_dispatch_catches_up_fires_missed_while_worker_was_busy(disp):
    """worker が埋まっていて判定が 90 秒を超えて遅れても、前回の判定からの予定を 1 回だけ実行する"""
    disp.rows = [("s1", "16 8 * * *", "all", "検査", "compliance")]
    assert disp.at(8, 14, 44) == []
    assert disp.at(8, 17, 45) == ["s1"]
    assert disp.at(8, 17, 45) == [] and disp.at(8, 18, 45) == []  # 溜まっていた判定・次の判定では繰り返さない
    assert disp.check.delay.call_count == 1
    event, message, kw = disp.records[0]
    assert len(disp.records) == 1 and event == "schedule.run" and "08:16 の予定を遅れて実行" in message
    assert kw["detail"]["scheduled_at"].startswith("2026-10-28T08:16")


def test_dispatch_merges_several_missed_fires_into_one_run(disp):
    disp.rows = [("s1", "*/5 * * * *", "all", "s", "collect")]
    assert disp.at(8, 1, 0) == ["s1"]
    assert disp.at(8, 42, 0) == ["s1"]  # 8:05〜8:40 の 8 回分を 1 回に
    assert disp.at(8, 42, 1) == []
    assert disp.collect.delay.call_count == 2
    assert [e for e, _, _ in disp.records] == ["schedule.run"] * 2  # 1 時間以内なので「実行できなかった」は残さない


def test_dispatch_mark_outlives_catch_up_range(disp, r):
    """二重投入を防ぐ印は、さかのぼる範囲より長く残る（判定の時刻が古いまま残っていても、同じ予定を繰り返さない）"""
    disp.rows = [("s1", "16 8 * * *", "all", "s", "collect")]
    assert disp.at(8, 16, 30) == ["s1"]
    key = next(iter(r.scan_iter("netconfig:schedule-fired:s1:*")))
    assert r.ttl(key) > worker.SCHEDULE_CATCHUP.total_seconds()
    r.hset(worker.SCHEDULE_CHECKED_KEY, "s1", datetime(2026, 10, 28, 8, 10, tzinfo=JST).timestamp())
    assert disp.at(9, 10, 0) == []


@pytest.mark.parametrize("kind,what", [("collect", "収集"), ("compliance", "コンプライアンスチェック")])
def test_dispatch_records_fires_older_than_limit(disp, kind, what):
    """1 時間より前の予定は実行せず、アクティビティに「実行できなかった」と 1 件だけ残す"""
    disp.rows = [("s1", "0 1,2,3 * * *", "all", "夜間", kind)]
    assert disp.at(0, 30, 0) == []
    assert disp.at(7, 0, 0) == [] and disp.at(7, 0, 1) == []
    assert len(disp.records) == 1
    ev, message, kw = disp.records[0]
    assert ev == "schedule.missed" and f"予定の{what}を実行できませんでした" in message
    assert "2026/10/28 01:00 〜 2026/10/28 03:00" in message and kw["detail"]["schedule_kind"] == kind
    assert disp.at(1, 0, 5, day=29) == ["s1"]  # 途中（7:00〜1:00）に予定は無いので、記録は増えない
    assert [e for e, _, _ in disp.records] == ["schedule.missed", "schedule.run"]


def test_dispatch_runs_recent_and_records_older(disp):
    """止まっていた間に何回も予定があれば、1 時間以内の最後の 1 回を実行し、それより前は記録する"""
    disp.rows = [("s1", "0 * * * *", "all", "毎時", "collect")]
    assert disp.at(1, 0, 10) == ["s1"]
    assert disp.at(5, 20, 0) == ["s1"]
    assert disp.collect.delay.call_count == 2
    assert [e for e, _, _ in disp.records] == ["schedule.run", "schedule.missed", "schedule.run"]
    assert "02:00 〜 2026/10/28 04:00" in disp.records[1][1] and "05:00 の予定" in disp.records[2][1]


def test_dispatch_without_record_uses_the_short_window(disp, r):
    """記録が無い（初回・Redis の消去）・読めないときは、直近 90 秒の予定だけ"""
    disp.rows = [("s1", "16 8 * * *", "all", "s", "collect")]
    assert disp.at(8, 17, 45) == [] and disp.records == []
    r.flushall()
    r.hset(worker.SCHEDULE_CHECKED_KEY, "s1", "壊れた値")
    assert disp.at(8, 17, 45) == [] and disp.records == []
    r.flushall()
    assert disp.at(8, 17, 20) == ["s1"]


def test_dispatch_does_not_run_fires_while_schedule_was_off(disp):
    """無効にしていた間の予定は、有効に戻してもさかのぼらない（「実行できなかった」とも残さない）"""
    row = ("s1", "16 8 * * *", "all", "s", "collect")
    disp.rows = [row]
    disp.at(8, 10, 0)
    disp.rows = []
    disp.at(8, 11, 0)
    disp.rows = [row]
    assert disp.at(8, 30, 0) == [] and disp.records == []


def test_is_due_measures_delay_in_utc_across_dst():
    """夏時間の開始（1:59 の次が 3:00）をまたいでも、経過した時間で数える"""
    now = datetime(2027, 3, 14, 3, 0, 10, tzinfo=ZoneInfo("America/New_York"))
    assert worker.is_due("59 1 * * *", now).hour == 1  # 70 秒前（壁時計の引き算では 1 時間 1 分 10 秒前になる）


def _runs(disp, expr: str, start: datetime, hours: int, tz=ZoneInfo("America/New_York")) -> list[str]:
    """start（UTC）から 1 分ごとに判定し、投入した時刻（現地）を返す"""
    disp.rows = [("s1", expr, "all", "s", "collect")]
    out = []
    for m in range(hours * 60):
        now = (start + timedelta(minutes=m, seconds=10)).astimezone(tz)
        if worker.dispatch_schedules_at(now)["dispatched"]:
            out.append(f"{now:%H:%M%z}")
    return out


@pytest.mark.parametrize("expr,count", [("*/5 * * * *", 60), ("* * * * *", 300), ("0 * * * *", 5), ("30 1 * * *", 2),
                                        ("30 2 * * *", 1)])
def test_dispatch_on_the_day_dst_ends(disp, expr, count):
    """夏時間の終了日（1 時台が 2 回）でも、短い間隔のスケジュールが止まらない（回数は以前の版と同じ）"""
    assert len(_runs(disp, expr, datetime(2026, 11, 1, 4, 0, tzinfo=UTC), 5)) == count


@pytest.mark.parametrize("expr,count", [("*/5 * * * *", 60), ("* * * * *", 300), ("0 * * * *", 5), ("30 1 * * *", 1)])
def test_dispatch_on_the_day_dst_starts(disp, expr, count):
    assert len(_runs(disp, expr, datetime(2027, 3, 14, 5, 0, tzinfo=UTC), 5)) == count


def test_dispatch_nonexistent_time_runs_once(disp):
    """夏時間の開始日に存在しない 2:30 は、3:30 に 1 回だけ（以前の版は 3:00〜3:30 に 11 回投入していた）"""
    assert _runs(disp, "30 2 * * *", datetime(2027, 3, 14, 5, 0, tzinfo=UTC), 5) == ["03:30-0400"]


def test_last_fire_late_in_the_first_hour(disp):
    """2 回目の 1:00 の直後の判定でも、直前（1 回目の 1:59）の予定を拾う"""
    ny = ZoneInfo("America/New_York")
    now = datetime(2026, 11, 1, 1, 0, 10, tzinfo=ny, fold=1)
    assert worker.is_due("59 1 * * *", now).astimezone(UTC) == datetime(2026, 11, 1, 5, 59, tzinfo=UTC)


def test_dispatch_is_retried_after_a_failure_before_submitting(disp, r, monkeypatch):
    """投入の前に失敗した（DB の一時的な失敗など）回は、次の判定でやり直す。ほかのスケジュールは止めない"""
    disp.rows = [("s1", "16 8 * * *", "all", "検査", "compliance"), ("s2", "16 8 * * *", "all", "収集", "collect")]
    disp.at(8, 14, 0)
    ok = worker._record

    async def fail(event, message, **kw):
        if "検査" in message:
            raise OSError("DB に接続できません")
        await ok(event, message, **kw)
    monkeypatch.setattr(worker, "_record", fail)
    for minute in (16, 17, 18, 19):  # 90 秒を超えて続いても失わない
        with pytest.raises(OSError):
            disp.at(8, minute, 10)
    assert disp.collect.delay.call_count == 1 and not disp.check.delay.called
    monkeypatch.setattr(worker, "_record", ok)
    assert disp.at(8, 20, 10) == ["s1"] and disp.at(8, 21, 10) == []
    assert disp.check.delay.call_count == 1


def test_dispatch_is_not_retried_after_submitting(disp):
    """投入そのものの失敗では戻さない（届いていたときに二重に実行しない）"""
    disp.rows = [("s1", "16 8 * * *", "all", "s", "collect")]
    disp.collect.delay.side_effect = OSError("broker")
    with pytest.raises(OSError):
        disp.at(8, 16, 10)
    disp.collect.delay.side_effect = None
    assert disp.at(8, 16, 50) == [] and disp.collect.delay.call_count == 1


def test_missed_record_is_retried_when_it_could_not_be_saved(disp, monkeypatch):
    disp.rows = [("s1", "0 1 * * *", "all", "s", "collect")]
    disp.at(0, 30, 0)
    ok = worker._record

    async def fail(*a, **kw):
        raise OSError("DB に接続できません")
    monkeypatch.setattr(worker, "_record", fail)
    with pytest.raises(OSError):
        disp.at(7, 0, 0)
    monkeypatch.setattr(worker, "_record", ok)
    disp.at(7, 1, 0)
    assert [e for e, _, _ in disp.records] == ["schedule.missed"]


def test_missed_event_label_and_level():
    from app.services.activity import EVENTS, make_activity
    assert EVENTS["schedule.missed"] == ("スケジュールの未実行", "warning")
    a = make_activity("schedule.missed", "x")
    assert (a.category, a.level) == ("schedule", "warning")


def test_toggle_api_forgets_last_checked_time(monkeypatch):
    """有効・無効の切り替えと作成で、判定の時刻の記録を消す。Redis に届かなくても API は成功する"""
    from redis.exceptions import ConnectionError as RedisConnectionError

    from app.services import login_limit

    class Client:
        """同じ Redis のうち、ハッシュの行を消す操作だけ"""
        def __init__(self):
            self.gone, self.down = [], False

        async def hdel(self, key, field):
            if self.down:
                raise RedisConnectionError("届かない")
            self.gone.append((key, field))
    with TestClient(app) as c:
        tok = c.post("/api/auth/token", data={"username": "admin", "password": "initial-pass-123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}
        from app.api import schedules as api
        cl = Client()
        monkeypatch.setattr(api, "login_limit", mock.Mock(client=lambda: cl))
        assert login_limit.client() is not cl  # 差し替えるのはこの API の中だけ
        sid = c.post("/api/schedules/", json={"name": "t", "cron_expression": "7 5 * * *"}, headers=h).json()["id"]
        try:
            assert cl.gone == [(worker.SCHEDULE_CHECKED_KEY, sid)]
            for active in (False, True):
                assert c.patch(f"/api/schedules/{sid}/toggle", headers=h).json()["is_active"] is active
            assert cl.gone == [(worker.SCHEDULE_CHECKED_KEY, sid)] * 3
            cl.down = True
            assert c.patch(f"/api/schedules/{sid}/toggle", headers=h).status_code == 200
        finally:
            c.delete(f"/api/schedules/{sid}", headers=h)


def test_missed_record_does_not_repeat_while_submitting_keeps_failing(disp, monkeypatch):
    """投入の前の失敗が続いても、同じ予定を「未実行」として重ねて記録しない"""
    disp.rows = [("s1", "0 * * * *", "all", "s", "collect")]
    disp.at(1, 0, 10)
    ok = worker._record

    async def fail(event, message, **kw):
        if event == "schedule.run":
            raise OSError("DB に接続できません")
        await ok(event, message, **kw)
    monkeypatch.setattr(worker, "_record", fail)
    for hour, minute in [(5, 20), (5, 21), (5, 59), (6, 1), (6, 2), (6, 30)]:
        with pytest.raises(OSError):
            disp.at(hour, minute, 0)
    missed = [(kw["detail"]["first"][11:16], kw["detail"]["last"][11:16]) for e, _, kw in disp.records
              if e == "schedule.missed"]
    assert missed == [("02:00", "04:00"), ("05:00", "05:00")]
    monkeypatch.setattr(worker, "_record", ok)
    assert disp.at(6, 31, 0) == ["s1"]


# ---------------------------------------------------------------- 「次回の実行」の表示・未実行の記録のまとめ・世代の行の補い


@pytest.mark.parametrize("expr,at,want", [
    ("30 1 * * *", datetime(2027, 3, 14, 1, 54), "2027-03-15T01:30:00-04:00"),  # 夏時間の開始の直前
    ("30 2 * * *", datetime(2027, 3, 14, 1, 54), "2027-03-14T03:30:00-04:00"),  # 存在しない時刻は 1 時間後
    ("30 2 * * *", datetime(2027, 3, 14, 3, 10), "2027-03-14T03:30:00-04:00"),
    ("30 1 * * *", datetime(2026, 11, 1, 1, 45), "2026-11-01T01:30:00-05:00"),  # 2 回ある時刻の 2 回目
    ("30 1 * * *", datetime(2026, 11, 1, 1, 45, fold=1), "2026-11-02T01:30:00-05:00"),
])
def test_next_fire_across_dst(expr, at, want):
    assert worker.next_fire(expr, at.replace(tzinfo=ZoneInfo("America/New_York"))).isoformat() == want


@pytest.mark.parametrize("zone,start", [("America/New_York", (2027, 3, 14, 4)), ("America/New_York", (2026, 11, 1, 3)),
                                        ("Australia/Lord_Howe", (2027, 4, 3, 12)), ("Asia/Tokyo", (2026, 11, 1, 3))])
@pytest.mark.parametrize("expr", ["30 1 * * *", "30 2 * * *", "*/20 * * * *", "10,50 1-3 * * *"])
def test_next_fire_matches_dispatch(zone, start, expr):
    """表示する「次回の実行」と、worker の判定が実際に発火とみなす時刻が一致する"""
    tz, begin = ZoneInfo(zone), datetime(*start, tzinfo=UTC)
    minutes = [(begin + timedelta(minutes=m)).astimezone(tz) for m in range(1, 7 * 60)]
    fires = [t for t in minutes if worker._last_fire(expr, t).timestamp() == t.timestamp()]
    at, got = begin.astimezone(tz), []
    while (at := worker.next_fire(expr, at)).timestamp() <= minutes[-1].timestamp():
        got.append(at)
    assert [t.timestamp() for t in got] == [t.timestamp() for t in fires]


@pytest.mark.parametrize("zone,at,want", [
    ("America/New_York", datetime(2027, 3, 14, 1, 54), "2027-03-15T01:30:00-04:00"),
    ("Asia/Tokyo", datetime(2027, 3, 14, 1, 54), "2027-03-15T01:30:00+09:00"),
    ("UTC", datetime(2027, 3, 14, 1, 54), "2027-03-15T01:30:00+00:00")])
def test_schedule_and_dashboard_show_the_real_next_run(r, monkeypatch, zone, at, want):
    from app.api import dashboard, schedules
    from app.core.config import settings

    class Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            return at.replace(tzinfo=tz)
    with TestClient(app) as c:
        tok = c.post("/api/auth/token", data={"username": "admin", "password": "initial-pass-123"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}
        sid = c.post("/api/schedules/", json={"name": "dst", "cron_expression": "30 1 * * *"}, headers=h).json()["id"]
        try:
            monkeypatch.setattr(settings, "TIMEZONE", zone)
            monkeypatch.setattr(schedules, "datetime", Fixed)
            monkeypatch.setattr(dashboard, "datetime", Fixed)
            assert next(s for s in c.get("/api/schedules/", headers=h).json() if s["id"] == sid)["next_run"] == want
            up = c.get("/api/dashboard", headers=h).json()["schedules"]["upcoming"]
            assert next(s for s in up if s["id"] == sid)["next_run"] == want
        finally:
            c.delete(f"/api/schedules/{sid}", headers=h)


def _missed(disp):
    return [(kw["detail"]["first"][11:16], kw["detail"]["last"][11:16], kw["detail"]["count"], m)
            for e, m, kw in disp.records if e == "schedule.missed"]


def test_missed_records_are_merged_to_one_per_hour(disp, monkeypatch):
    """投入の前の失敗が 1 時間を超えて続く間、毎分のスケジュールの「未実行」の記録は 1 時間に 1 件（回数つき）にまとめる"""
    disp.rows = [("s1", "* * * * *", "all", "毎分", "collect")]
    assert disp.at(1, 0, 10) == ["s1"]
    ok = worker._record

    async def fail(event, message, **kw):
        if event == "schedule.run":
            raise OSError("DB に接続できません")
        await ok(event, message, **kw)
    monkeypatch.setattr(worker, "_record", fail)
    for m in range(1, 4 * 60):  # 1:01〜4:59 の間、毎分の判定が失敗し続ける
        with pytest.raises(OSError):
            disp.at(1 + m // 60, m % 60, 10)
    got = _missed(disp)
    assert [g[:3] for g in got] == [("01:01", "01:01", 1), ("01:02", "02:01", 60), ("02:02", "03:01", 60)]
    assert "（60 回分。" in got[1][3]
    # 直ったあとも、まとめている分は次の 1 時間の区切りで記録する（失わない・早めない）
    monkeypatch.setattr(worker, "_record", ok)
    assert disp.at(5, 0, 10) == ["s1"] and disp.at(5, 1, 10) == ["s1"]
    disp.at(5, 2, 10)
    got = _missed(disp)
    assert len(got) == 4 and got[3][:3] == ("03:02", "04:00", 59)
    disp.at(5, 59, 10), disp.at(6, 5, 10)
    assert len(_missed(disp)) == 4


def test_missed_count_is_not_doubled_when_the_record_failed(disp, monkeypatch):
    """記録に失敗してやり直しても、回数を二重に数えない。長く止まっていたときは数えるのを途中でやめる"""
    disp.rows = [("s1", "0 * * * *", "all", "毎時", "collect")]
    disp.at(0, 30, 0)
    ok = worker._record

    async def fail(*a, **kw):
        raise OSError("DB に接続できません")
    monkeypatch.setattr(worker, "_record", fail)
    for minute in (0, 1, 2):
        with pytest.raises(OSError):
            disp.at(7, minute, 0)
    monkeypatch.setattr(worker, "_record", ok)
    disp.at(7, 3, 0)
    assert [g[:3] for g in _missed(disp)] == [("01:00", "06:00", 6)]
    disp.rows = [("s2", "* * * * *", "all", "毎分", "collect")]
    disp.at(0, 0, 0)
    disp.at(0, 0, 0, day=30)
    assert f"（{worker.MISSED_COUNT_MAX} 回以上分。" in _missed(disp)[-1][3]


def test_unchanged_collect_restores_a_lost_snapshot_row(r):
    """コミットのあと DB への保存に失敗した世代は、次の「変更なし」の収集で世代の行を補う（1 回だけ。通知はしない）"""
    port, _state, _ = fake_sshd.start()
    c, did = _client_device(port)
    try:
        def rows():
            with sqlite3.connect(f"{TMP}/t.db") as db:
                return db.execute("select commit_hash, triggered_by, lines_added, collected_at from config_snapshots"
                                  " where device_id=?", (did,)).fetchall()

        async def broken(*a, **kw):
            raise OSError("DB に接続できません")
        with mock.patch.object(worker, "_save_result", broken), pytest.raises(OSError):
            worker.collect_device_config.apply(args=(did, "schedule"), throw=True).get()
        assert rows() == []
        with mock.patch.object(worker.send_change_notification, "delay") as notify:
            for _ in range(2):
                res = worker.collect_device_config.apply(args=(did, "manual")).get()
                assert res["success"] and res["commit_hash"] is None
        assert not notify.called
        got = rows()
        commit = git.Repo(f"{TMP}/configs/{did}").head.commit
        assert len(got) == 1 and got[0][:2] == (commit.hexsha, "schedule") and got[0][2] > 0
        assert got[0][3][:19] == f"{commit.committed_datetime.astimezone(UTC):%Y-%m-%d %H:%M:%S}"
        with sqlite3.connect(f"{TMP}/t.db") as db:
            ev = [e for (e,) in db.execute("select event from activity_logs where device_id=? and category='collect' order by at", (did,))]
        assert ev == ["collect.first", "collect.unchanged"]
    finally:
        c.__exit__(None, None, None)


def test_missed_fires_are_kept_while_the_record_lock_is_held(disp, r):
    """未実行を数えるロックが取れない回は、判定の時刻を進めず、次の回で記録する（その回の投入は行い、繰り返さない）"""
    disp.rows = [("s1", "0 * * * *", "all", "毎時", "collect")]
    disp.at(0, 30, 0)
    lock = r.lock(worker.SCHEDULE_MISSED_PREFIX + "s1:lock", timeout=600)
    assert lock.acquire(blocking=False)
    assert disp.at(5, 20, 0) == ["s1"] and disp.at(5, 21, 0) == [] and _missed(disp) == []
    lock.release()
    assert disp.at(5, 22, 0) == []
    assert [g[:3] for g in _missed(disp)] == [("01:00", "04:00", 4)]
