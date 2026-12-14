"""コンフィグ履歴の容量の管理（services/config_history.py）: 大きさ・世代の数の測定、しきい値、git gc（収集とのロック・時間切れ・失敗）"""
import asyncio
import json
import os
import stat
import subprocess
import time
import uuid
from pathlib import Path

import fakeredis
import pytest
from celery.exceptions import SoftTimeLimitExceeded

from app import worker
from app.core.config import settings
from app.services import config_history, config_service, login_limit, system


@pytest.fixture
def repos(tmp_path, monkeypatch):
    """一時ディレクトリを保存先にして、機器 2 台（3 世代・1 世代）と、機器でないディレクトリを用意する"""
    base = tmp_path / "configs"
    base.mkdir()
    monkeypatch.setattr(settings, "GIT_REPO_PATH", str(base))
    monkeypatch.setattr(settings, "GIT_EXPORT_PATH", "")
    big, small = str(uuid.uuid4()), str(uuid.uuid4())
    hashes = {}
    for did, n in ((big, 3), (small, 1)):
        for i in range(n):
            res = config_service.save_config(did, "hostname sw\n" + "".join(f"interface Gi0/{k}\n" for k in range(30 * (i + 1))), "manual")
            hashes.setdefault(did, []).append(res.commit_hash)
    (base / "_export" / ".git").mkdir(parents=True)  # 外部 Git への書き出し用（機器ではない）
    (base / "_export" / "README.md").write_text("x" * 5000)
    (base / "not-a-device").mkdir()
    return {"base": base, "big": big, "small": small, "hashes": hashes}


class FakeLock:
    """取れる／取れないを選べる収集のロック（呼ばれた機器 ID を残す）"""
    def __init__(self, busy=()):
        self.busy, self.taken, self.released = set(busy), [], []

    def __call__(self, device_id):
        outer = self

        class L:
            name = f"fake:{device_id}"

            def acquire(self, blocking=True):
                if device_id in outer.busy:
                    return False
                outer.taken.append(device_id)
                return True

            def reacquire(self):
                return True

            def release(self):
                outer.released.append(device_id)
        return L()


def test_measure_counts_size_commits_and_top(repos):
    names = {repos["big"]: "sw-big", repos["small"]: "sw-small"}
    st = config_history.measure(names)
    assert st["devices"] == 2 and st["commits"] == 4  # _export・機器でないディレクトリは数えない
    assert st["export_bytes"] > 0
    assert st["total_bytes"] >= st["repos_bytes"] + st["export_bytes"] > 0
    assert [r["id"] for r in st["top_commits"]] == [repos["big"], repos["small"]]
    assert st["top_commits"][0] == {"id": repos["big"], "name": "sw-big", "bytes": st["top_commits"][0]["bytes"], "commits": 3}
    assert st["top_bytes"][0]["id"] == repos["big"] and st["top_bytes"][0]["bytes"] > st["top_bytes"][1]["bytes"]
    json.dumps(st)  # Redis に入る形


def test_measure_handles_empty_and_missing_storage(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GIT_REPO_PATH", str(tmp_path / "none"))
    st = config_history.measure()
    assert st["total_bytes"] == 0 and st["devices"] == 0 and st["commits"] == 0 and st["top_bytes"] == []


def test_dir_size_does_not_follow_symlinks(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "f").write_bytes(b"x" * 10000)
    (tmp_path / "link").symlink_to(tmp_path / "a")
    only = config_history.dir_size(tmp_path / "a")
    assert only >= 10000 and config_history.dir_size(tmp_path) < 2 * only + 8192  # link の先を二重に数えない


def test_threshold(monkeypatch):
    monkeypatch.setattr(settings, "CONFIG_HISTORY_WARN_MB", 0)
    assert not config_history.over_threshold(10 ** 12)  # 0 は無効
    monkeypatch.setattr(settings, "CONFIG_HISTORY_WARN_MB", 10)
    assert not config_history.over_threshold(10 * 1024 * 1024) and config_history.over_threshold(10 * 1024 * 1024 + 1)


def loose_count(path: Path) -> int:
    return sum(len(files) for d, _, files in os.walk(path / ".git" / "objects") if "pack" not in d and "info" not in d)


def test_gc_runs_and_history_stays_readable(repos):
    big = repos["big"]
    before_hist = config_service.get_config_history(big)
    before_text = {h: config_service.get_config_content(big, h) for h in repos["hashes"][big]}
    assert loose_count(repos["base"] / big) > 0
    lock = FakeLock()
    res = config_history.run_gc(lock)
    assert res["status"] == "ok" and res["done"] == 2 and res["busy"] == 0 and res["failed"] == 0 and not res["timed_out"]
    assert sorted(lock.taken) == sorted(lock.released) == sorted([big, repos["small"]])  # 取ったロックはすべて放した
    assert loose_count(repos["base"] / big) == 0  # まとめられた（pack 化）
    assert list((repos["base"] / big / ".git" / "objects" / "pack").glob("*.pack"))
    # 世代の数も中身も変わらない・リポジトリは壊れていない
    assert config_service.get_config_history(big) == before_hist
    assert {h: config_service.get_config_content(big, h) for h in repos["hashes"][big]} == before_text
    assert subprocess.run(["git", "-C", str(repos["base"] / big), "fsck", "--strict"], capture_output=True).returncode == 0
    # 外部 Git への書き出し用のリポジトリには触らない
    assert not (repos["base"] / "_export" / ".git" / "objects" / "pack").exists()
    # 収集（書き込み）も、整理のあとに続けてできる
    again = config_service.save_config(big, "hostname changed\n", "manual")
    assert again.commit_hash and len(config_service.get_config_history(big)) == 4


def test_gc_skips_device_whose_collect_lock_is_held(repos):
    lock = FakeLock(busy={repos["big"]})
    res = config_history.run_gc(lock)
    assert res["status"] == "partial" and res["busy"] == 1 and res["done"] == 1
    assert lock.taken == [repos["small"]]  # 収集中の機器には触らない
    assert loose_count(repos["base"] / repos["big"]) > 0


def test_gc_takes_the_same_lock_as_collect_and_holds_it_while_running(repos, monkeypatch):
    """実際の Redis のロック（収集と同じ名前）を取り、gc の間は持ち続け、終わったら放す。収集中は取れない"""
    r = fakeredis.FakeRedis()
    seen = []
    real = config_history._run_gc

    def spy(path, timeout, should_stop=None):
        did = path.name
        seen.append(r.exists(f"netconfig:collect:{did}"))
        return real(path, timeout, should_stop)
    monkeypatch.setattr(config_history, "_run_gc", spy)
    from app.services import device_lock
    res = config_history.run_gc(lambda d: device_lock.make_lock(r, f"netconfig:collect:{d}"))
    assert res["status"] == "ok" and seen == [1, 1]
    assert not r.exists(f"netconfig:collect:{repos['big']}")
    # 収集が先に持っていれば飛ばす
    held = device_lock.make_lock(r, f"netconfig:collect:{repos['small']}")
    assert held.acquire(blocking=False)
    res = config_history.run_gc(lambda d: device_lock.make_lock(r, f"netconfig:collect:{d}"))
    assert res["status"] == "partial" and res["busy"] == 1
    assert r.exists(f"netconfig:collect:{repos['small']}")  # 収集のロックを壊さない


def test_gc_failure_is_recorded(repos):
    (repos["base"] / repos["small"] / ".git" / "HEAD").unlink()  # 壊れたリポジトリ
    res = config_history.run_gc(FakeLock())
    assert res["status"] == "partial" and res["failed"] == 1 and res["done"] == 1
    assert res["errors"][0]["id"] == repos["small"] and res["errors"][0]["error"]
    # 全部失敗なら failed
    (repos["base"] / repos["big"] / ".git" / "HEAD").unlink()
    assert config_history.run_gc(FakeLock())["status"] == "failed"


def test_gc_timeout_kills_the_process_and_leaves_the_rest(repos, monkeypatch, tmp_path):
    """git が終わらないとき: 上限で止め（子のプロセスごと）、timeout として残りを次の回に回す"""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    marker = tmp_path / "started"
    fake = bindir / "git"
    fake.write_text(f"#!/bin/sh\necho $$ >> {marker}\nsleep 30 &\nwait\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    t0 = time.monotonic()
    res = config_history.run_gc(FakeLock(), timeout_sec=2)
    assert res["status"] == "timeout" and res["timed_out"] and res["done"] == 0
    assert time.monotonic() - t0 < 15  # 30 秒待たない
    pid = int(marker.read_text().split()[0])
    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)  # 止まっている


def test_gc_timeout_between_devices(repos, monkeypatch):
    calls = []

    def slow(path, timeout, should_stop=None):
        calls.append(path.name)
        time.sleep(1.2)
        return "ok", ""
    monkeypatch.setattr(config_history, "_run_gc", slow)
    res = config_history.run_gc(FakeLock(), timeout_sec=2)
    assert res["status"] == "timeout" and res["timed_out"] and res["done"] == 1 and len(calls) == 1  # 残りは次の回に回す


# ---------------------------------------------------------------- worker のタスク


@pytest.fixture
def wk(repos, monkeypatch):
    r = fakeredis.FakeRedis()
    monkeypatch.setattr(worker, "_redis", lambda: r)
    monkeypatch.setattr(worker, "_measure_history_quietly", lambda: None)
    queued = []
    monkeypatch.setattr(worker.measure_config_history, "apply_async", lambda *a, **k: queued.append(k))
    return {"r": r, "queued": queued}


def test_gc_task_saves_result_and_activity(wk, repos):
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app):  # テーブルを作る
        out = worker.gc_config_history()
    assert out["status"] == "ok" and out["done"] == 2
    saved = json.loads(wk["r"].get(config_history.GC_KEY))
    assert saved["status"] == "ok" and saved["repos"] == 2
    assert wk["queued"]  # 整理のあとの大きさを測り直す
    assert not wk["r"].exists(config_history.GC_LOCK_KEY)  # 全体のロックを放した
    from sqlalchemy import select

    from app.models.activity import ActivityLog

    async def events():
        async with worker._sessionmaker()() as db:
            return [(x.event, x.level) for x in (await db.execute(select(ActivityLog).where(
                ActivityLog.event == "system.config_history_gc"))).scalars()]
    with TestClient(app):
        assert ("system.config_history_gc", "info") in asyncio.run(events())


def test_gc_task_disabled_does_nothing(wk, repos, monkeypatch):
    monkeypatch.setattr(settings, "CONFIG_HISTORY_GC_ENABLED", False)
    assert worker.gc_config_history() == {"enabled": False}
    assert not wk["r"].exists(config_history.GC_KEY) and loose_count(repos["base"] / repos["big"]) > 0


def test_gc_task_does_not_overlap(wk, repos):
    wk["r"].set(config_history.GC_LOCK_KEY, "other")
    assert worker.gc_config_history() == {"skipped": True}
    assert not wk["r"].exists(config_history.GC_KEY)


def test_gc_task_unexpected_error_is_recorded_as_failed(wk, repos, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk")
    monkeypatch.setattr(config_history, "run_gc", boom)
    out = worker.gc_config_history()
    assert out["status"] == "failed"
    assert json.loads(wk["r"].get(config_history.GC_KEY))["status"] == "failed"


def test_gc_task_error_path_is_recorded_in_activity(wk, repos, monkeypatch):
    """例外の経路でも、結果の形がそろい、アクティビティに failed が残る（以前は KeyError で記録に失敗していた）"""
    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from app.main import app
    from app.models.activity import ActivityLog

    def boom(*a, **k):
        raise OSError("disk")
    monkeypatch.setattr(config_history, "run_gc", boom)
    with TestClient(app):
        assert worker.gc_config_history()["status"] == "failed"

        async def events():
            async with worker._sessionmaker()() as db:
                return [(x.event, x.level) for x in (await db.execute(select(ActivityLog).where(
                    ActivityLog.event == "system.config_history_gc"))).scalars()]
        assert ("system.config_history_gc", "warning") in asyncio.run(events())
    saved = json.loads(wk["r"].get(config_history.GC_KEY))
    assert set(saved) == set(config_history.gc_result("failed"))


def test_gc_measure_failure_after_gc_keeps_status_ok(repos, monkeypatch):
    """整理のあとの測定が時間切れでも、整理の成否（ok）は変えない"""
    calls = {"n": 0}
    orig = config_history.dir_size

    def flaky(path):
        calls["n"] += 1
        if calls["n"] > 2:  # 整理の前の測定（2 台）は通し、あとの測定で時間切れ
            raise SoftTimeLimitExceeded()
        return orig(path)
    monkeypatch.setattr(config_history, "dir_size", flaky)
    res = config_history.run_gc(FakeLock())
    assert res["status"] == "ok" and res["done"] == 2 and res["after_measured"] is False
    assert res["after_bytes"] == res["before_bytes"] > 0


def test_measure_task_saves_stats_with_names(wk, repos):
    assert worker.measure_config_history()["devices"] == 2
    saved = json.loads(wk["r"].get(config_history.STATS_KEY))
    assert saved["commits"] == 4 and wk["r"].ttl(config_history.STATS_KEY) > 0


def test_beat_schedule_registers_both_tasks():
    sch = worker.celery_app.conf.beat_schedule
    assert sch["measure-config-history"]["task"] == "app.worker.measure_config_history"
    gc = sch["gc-config-history"]
    assert gc["task"] == "app.worker.gc_config_history"
    assert gc["schedule"].day_of_week == {0} and gc["schedule"].hour == {4} and gc["schedule"].minute == {30}  # 日曜 3:30


# ---------------------------------------------------------------- システム状態


def put(key, value):
    asyncio.run(login_limit.client().set(key, json.dumps(value)))


def comp():
    return asyncio.run(system.check_config_history(True))


STATS = {"at": "2026-12-01T00:00:00+00:00", "total_bytes": 50 * 1024 * 1024, "devices": 3, "commits": 1234,
         "top_bytes": [], "top_commits": []}


def test_component_without_records_is_unknown():
    c = comp()
    assert c.status == "unknown" and "まだ測っていません" in c.summary
    assert asyncio.run(system.check_config_history(False)).status == "unknown"


def test_component_shows_size_commits_and_gc(monkeypatch):
    monkeypatch.setattr(settings, "CONFIG_HISTORY_WARN_MB", 0)
    put(config_history.STATS_KEY, STATS)
    c = comp()
    assert c.status == "ok" and "50.0 MB" in c.summary and "1,234" in c.summary and "まだ整理" in c.summary
    put(config_history.GC_KEY, {"at": "2026-12-06T18:30:00+00:00", "status": "ok", "repos": 3, "done": 3})
    c = comp()
    assert c.status == "ok" and "最後の整理 2026-12-07 03:30（成功）" in c.summary  # TIMEZONE（Asia/Tokyo）の表記
    assert c.detail["stats"]["total_bytes"] == STATS["total_bytes"] and c.detail["gc"]["status"] == "ok"
    monkeypatch.setattr(settings, "CONFIG_HISTORY_GC_ENABLED", False)
    assert "止めています" in comp().summary


def test_component_warns_over_threshold(monkeypatch):
    put(config_history.STATS_KEY, STATS)
    monkeypatch.setattr(settings, "CONFIG_HISTORY_WARN_MB", 100)
    assert comp().status == "ok"
    monkeypatch.setattr(settings, "CONFIG_HISTORY_WARN_MB", 40)
    c = comp()
    assert c.status == "warn" and c.items == ["size"] and "CONFIG_HISTORY_WARN_MB=40" in c.summary


@pytest.mark.parametrize("st", ["failed", "timeout"])
def test_component_warns_when_last_gc_failed(monkeypatch, st):
    monkeypatch.setattr(settings, "CONFIG_HISTORY_WARN_MB", 0)
    put(config_history.STATS_KEY, STATS)
    put(config_history.GC_KEY, {"at": "2026-12-06T18:30:00+00:00", "status": st})
    c = comp()
    assert c.status == "warn" and c.items == ["gc"]
    monkeypatch.setattr(settings, "CONFIG_HISTORY_GC_ENABLED", False)  # 止めているなら、昔の失敗では注意にしない
    assert comp().status == "ok"


def test_component_is_alerted_through_watchdog_and_in_status_api(monkeypatch):
    """既存の「システムの異常」の仕組み（ALERT_KEYS）に乗る。状態が変わったときだけ通知する"""
    assert "config_history" in system.ALERT_KEYS
    from app.services import notify
    sent = []

    async def fake_notify(db, title, body, facts, ok=False):
        sent.append((title, body, ok))
    monkeypatch.setattr(notify, "notify_system", fake_notify)
    monkeypatch.setattr(settings, "CONFIG_HISTORY_WARN_MB", 40)
    put(config_history.STATS_KEY, STATS)

    async def only(db, now=None):
        return [await system.check_config_history(True)]
    monkeypatch.setattr(system, "collect_status", only)
    from app.core.database import AsyncSessionLocal

    async def tick(wd):
        async with AsyncSessionLocal() as db:
            return await wd.tick(db)
    wd = system.Watchdog()
    assert asyncio.run(tick(wd)) == [("config_history", "alert")]
    assert asyncio.run(tick(wd)) == [] and len(sent) == 1 and "コンフィグ履歴の容量" in sent[0][0]
    monkeypatch.setattr(settings, "CONFIG_HISTORY_WARN_MB", 0)
    assert asyncio.run(tick(wd)) == [("config_history", "recovered")]


# ---------------------------------------------------------------- 止め方・残りのロックファイル・残り時間


def put_lock(repo: Path, rel: str, age_sec: int = 0) -> Path:
    f = repo / ".git" / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("")
    if age_sec:
        t = time.time() - age_sec
        os.utime(f, (t, t))
    return f


def test_clean_locks_removes_only_stale_ones(repos):
    repo = repos["base"] / repos["big"]
    old = [put_lock(repo, n, 3600) for n in ("index.lock", "HEAD.lock", "refs/heads/master.lock", "logs/refs/heads/master.lock",
                                           "packed-refs.lock", "gc.pid.lock", "objects/info/commit-graph.lock", "gc.pid")]
    fresh = put_lock(repo, "refs/heads/other.lock", 5)
    gone = config_history.clean_locks(repo)
    assert len(gone) == len(old) and not any(f.exists() for f in old) and fresh.exists()  # 新しいロックは消さない
    assert config_history.clean_locks(repo, force=True) == ["refs/heads/other.lock"] and not fresh.exists()


def test_save_config_works_after_stale_lock_is_cleaned_by_gc(repos):
    repo = repos["base"] / repos["big"]
    put_lock(repo, "refs/heads/master.lock", 3600)
    put_lock(repo, "index.lock", 3600)
    res = config_history.run_gc(FakeLock())
    assert res["status"] == "ok" and any("master.lock" in x for x in res["removed_locks"])
    assert config_service.save_config(repos["big"], "hostname ok\n", "manual").commit_hash


def test_save_config_works_after_gc_is_killed_with_leftover_locks(repos, monkeypatch, tmp_path):
    """止めた gc が残したロック（新しいもの）も、止めた直後に消す。そのあと収集の保存ができる"""
    repo = repos["base"] / repos["big"]
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "git"
    # SIGTERM を無視して（SIGKILL まで待たせて）、ロックを残したまま居座る偽の git
    fake.write_text(f"#!/bin/sh\ntrap '' TERM\ntouch {repo}/.git/refs/heads/master.lock {repo}/.git/index.lock {repo}/.git/gc.pid\n"
                    "sleep 30 &\nwait\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    monkeypatch.setattr(config_history, "TERM_WAIT_SEC", 1)
    monkeypatch.setattr(config_history, "MIN_START_SEC", 1)
    res = config_history.run_gc(FakeLock(busy={repos["small"]}), timeout_sec=2)
    assert res["status"] == "timeout"
    assert {x.split(":", 1)[1] for x in res["removed_locks"]} >= {"refs/heads/master.lock", "index.lock", "gc.pid"}
    monkeypatch.setenv("PATH", os.environ["PATH"].split(":", 1)[1])
    assert config_service.save_config(repos["big"], "hostname after kill\n", "manual").commit_hash


def test_sigterm_is_tried_before_sigkill(tmp_path, monkeypatch):
    """SIGTERM で終わる gc は SIGKILL されない（git が自分のロックを片付けられる）"""
    marker = tmp_path / "term"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "git"
    fake.write_text(f"#!/bin/sh\ntrap 'touch {marker}; exit 143' TERM\nsleep 30 &\nwait\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    repo = tmp_path / "r"
    repo.mkdir()
    assert config_history._run_gc(repo, 1)[0] == "timeout"
    time.sleep(0.2)
    assert marker.exists()


def test_gc_does_not_start_when_little_time_is_left(repos, monkeypatch):
    calls = []
    t = {"v": 0.0}
    real = time.monotonic
    monkeypatch.setattr(config_history.time, "monotonic", lambda: real() + t["v"])

    def slow(path, timeout, should_stop=None):
        t["v"] += 50  # 1 台目で 50 秒進む → 残り 50 秒（MIN_START_SEC の 60 未満）
        calls.append(path.name)
        return "ok", ""
    monkeypatch.setattr(config_history, "_run_gc", slow)
    res = config_history.run_gc(FakeLock(), timeout_sec=100)
    assert res["status"] == "timeout" and res["timed_out"] and res["done"] == 1 and len(calls) == 1  # 2 台目は始めない
    calls.clear()
    t["v"] = 0.0
    monkeypatch.setattr(config_history, "_run_gc", lambda *a, **k: calls.append(1) or ("ok", ""))
    assert config_history.run_gc(FakeLock(), timeout_sec=100)["status"] == "ok" and len(calls) == 2


def test_lock_lost_during_gc_stops_that_device(repos, monkeypatch):
    def lose(path, timeout, should_stop=None):
        # gc の途中でロックが外れた（keeper.lost に入る）→ 止める判定が True になり、止めて返る
        from app.services import device_lock
        assert should_stop is not None and should_stop() is False
        monkeypatch.setattr(device_lock.LockKeeper, "release", lambda self, lock: self.lost.append("collect"))
        assert should_stop() is False  # keeper は run_gc の中のもの。release のあとに lost が入る
        return "stopped", ""
    monkeypatch.setattr(config_history, "_run_gc", lose)
    res = config_history.run_gc(FakeLock())
    assert res["failed"] == 2 and res["status"] == "failed" and "ロックが外れた" in res["errors"][0]["error"]


def test_running_mark_is_set_during_gc_and_collect_skip_message(repos, monkeypatch):
    r = fakeredis.FakeRedis()
    seen = []
    real = config_history._run_gc
    monkeypatch.setattr(config_history, "_run_gc", lambda path, t, should_stop=None: (
        seen.append(bool(r.exists(config_history.running_key(path.name)))), real(path, t, should_stop))[1])
    config_history.run_gc(FakeLock(), r=r)
    assert seen == [True, True] and not r.keys(config_history.GC_RUNNING_PREFIX + "*")


def test_collect_skip_message_says_gc(repos, monkeypatch):
    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from app.main import app
    from app.models.activity import ActivityLog
    r = fakeredis.FakeRedis()
    monkeypatch.setattr(worker, "_redis", lambda: r)
    did = repos["big"]
    from app.services import device_lock
    held = device_lock.make_lock(r, f"netconfig:collect:{did}")
    assert held.acquire(blocking=False)
    r.set(config_history.running_key(did), "1")
    with TestClient(app):
        out = worker.collect_device_config.run(did, "schedule")
        assert out["skipped"]

        async def msgs():
            async with worker._sessionmaker()() as db:
                return [x.message for x in (await db.execute(select(ActivityLog).where(ActivityLog.event == "collect.skipped"))).scalars()]
        assert "コンフィグ履歴の整理中のため、スキップしました" in asyncio.run(msgs())


def test_measure_single_walk_total_and_export_outside(repos, monkeypatch, tmp_path):
    st = config_history.measure()
    assert st["export_in_total"] is True
    assert st["total_bytes"] == st["repos_bytes"] + st["export_bytes"] + config_history.dir_size(repos["base"] / "not-a-device")
    outside = tmp_path / "outside-export"
    outside.mkdir()
    (outside / "f").write_bytes(b"x" * 20000)
    monkeypatch.setattr(settings, "GIT_EXPORT_PATH", str(outside))
    st2 = config_history.measure()
    assert st2["export_in_total"] is False and st2["export_bytes"] >= 20000
    assert st2["total_bytes"] == st["repos_bytes"] + config_history.dir_size(repos["base"] / "_export") + \
        config_history.dir_size(repos["base"] / "not-a-device")  # 保存先の外の分は合計に入れない


# ---------------------------------------------------------------- シンボリックリンク・止まらない gc・収集の側の掃除


def test_clean_locks_ignores_symlinked_git_dir_and_repo_dirs_skips_symlinked_repo(repos, tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "index.lock").write_text("")
    t = time.time() - 3600
    os.utime(real / "index.lock", (t, t))
    link_repo = tmp_path / "linkrepo"
    link_repo.mkdir()
    (link_repo / ".git").symlink_to(real)
    assert config_history.clean_locks(link_repo, force=True) == [] and (real / "index.lock").exists()  # リンクの先は消さない
    # 機器のディレクトリ自体がリンクなら、対象から外す
    did = str(uuid.uuid4())
    (repos["base"] / did).symlink_to(repos["base"] / repos["small"], target_is_directory=True)
    assert did not in [d for d, _ in config_history.repo_dirs()]
    assert {d for d, _ in config_history.repo_dirs()} == {repos["big"], repos["small"]}


def test_unkillable_gc_is_reported_and_its_locks_are_kept(repos, monkeypatch):
    repo = repos["base"] / repos["big"]
    lock = put_lock(repo, "refs/heads/master.lock")  # 新しいロック（生きている gc のもの）
    monkeypatch.setattr(config_history, "_run_gc", lambda *a, **k: ("timeout", config_history.UNKILLABLE))
    res = config_history.run_gc(FakeLock(busy={repos["small"]}))
    assert res["status"] == "timeout" and lock.exists()  # force の掃除をしない
    assert any("止められません" in e["error"] for e in res["errors"])


def test_terminate_returns_false_when_process_does_not_die(monkeypatch):
    class Stuck:
        pid = 2 ** 22 + 7  # 存在しない（killpg は握りつぶす）

        def communicate(self, timeout=None):
            raise subprocess.TimeoutExpired("git", timeout)

        def poll(self):
            return None
    monkeypatch.setattr(config_history, "TERM_WAIT_SEC", 0.01)
    monkeypatch.setattr(config_history, "KILL_WAIT_SEC", 0.01)
    assert config_history._terminate(Stuck()) is False


def test_save_config_removes_stale_index_lock_but_not_a_fresh_one(repos, caplog):
    did = repos["big"]
    repo = repos["base"] / did
    old = put_lock(repo, "index.lock", 3600)
    with caplog.at_level("WARNING"):
        assert config_service.save_config(did, "hostname stale ok\n", "manual").commit_hash
    assert not old.exists() and "古いロックファイルを消しました" in caplog.text
    fresh = put_lock(repo, "index.lock", 5)  # 書いている最中かもしれない新しいもの
    with pytest.raises(Exception):
        config_service.save_config(did, "hostname fresh fail\n", "manual")
    assert fresh.exists()


def test_save_config_is_only_called_from_collect_with_lock():
    """save_config は collect_config_sync（収集のロックを持つ worker のタスクから）だけが呼ぶ"""
    app = Path(config_service.__file__).parent.parent
    callers = [str(f.relative_to(app)) for f in app.rglob("*.py")
               if "save_config(" in f.read_text(encoding="utf-8") and f.name != "config_service.py"]
    assert callers == []
    assert [str(f.relative_to(app)) for f in app.rglob("*.py")
            if "collect_config_sync(" in f.read_text(encoding="utf-8") and f.name != "config_service.py"] == ["worker.py"]


# ---------------------------------------------------------------- config.lock・生きている gc・止められなかった gc


def test_save_config_works_with_stale_config_lock_and_skips_config_write_when_set(repos, monkeypatch):
    import git
    did = str(uuid.uuid4())
    path = repos["base"] / did
    git.Repo.init(path)  # user の設定がまだ無い（書くときに config.lock を作る）
    put_lock(path, "config.lock", 3600)
    assert config_service.save_config(did, "hostname a\n", "manual").commit_hash
    # 設定済みなら config を書かない（書こうとすれば失敗する）
    monkeypatch.setattr(git.Repo, "config_writer", lambda *a, **k: (_ for _ in ()).throw(AssertionError("書いてはいけない")))
    assert config_service.save_config(did, "hostname b\n", "manual").commit_hash


def test_clean_locks_keeps_locks_of_a_live_gc_even_when_forced(repos):
    import socket
    repo = repos["base"] / repos["big"]
    lock = put_lock(repo, "packed-refs.lock", 3600)
    # 生きている git のプロセス（標準入力を待ち続ける）
    live = subprocess.Popen(["git", "cat-file", "--batch"], cwd=repo, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    try:
        # fork 直後から exec が終わるまでは、プロセスの名前（comm）がまだ親（python）のまま。負荷が高いと、その間に確かめて
        # 「git 以外」と判定され、このテストが不安定になっていた。comm が git になるのを待ってから確かめる
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if Path("/proc", str(live.pid), "comm").read_text().startswith("git"):
                    break
            except OSError:
                pass
            time.sleep(0.02)
        (repo / ".git" / "gc.pid").write_text(f"{live.pid} {socket.gethostname()}\n")
        assert config_history.clean_locks(repo, force=True) == [] and lock.exists()
    finally:
        live.kill()
        live.wait()
    # PID が git 以外のプロセスに使い回されているとき（ここではこのテスト自身）は、生きている gc とみなさない
    (repo / ".git" / "gc.pid").write_text(f"{os.getpid()} {socket.gethostname()}\n")
    assert "packed-refs.lock" in config_history.clean_locks(repo, force=True) and not lock.exists()
    lock = put_lock(repo, "packed-refs.lock", 3600)
    (repo / ".git" / "gc.pid").write_text(f"{2 ** 22 + 5} {socket.gethostname()}\n")  # 居ないプロセス
    assert "packed-refs.lock" in config_history.clean_locks(repo, force=True) and not lock.exists()
    (repo / ".git" / "gc.pid").write_text(f"{os.getpid()} other-host\n")  # 別のホストの印は信用しない
    lock = put_lock(repo, "packed-refs.lock", 3600)
    assert "packed-refs.lock" in config_history.clean_locks(repo, force=True)


def test_unkillable_gc_sets_stuck_mark_and_collect_and_next_gc_skip(repos, monkeypatch):
    r = fakeredis.FakeRedis()
    monkeypatch.setattr(config_history, "_run_gc", lambda *a, **k: ("timeout", config_history.UNKILLABLE))
    res = config_history.run_gc(FakeLock(busy={repos["small"]}), r=r)
    key = config_history.stuck_key(repos["big"])
    assert r.exists(key) and 0 < r.ttl(key) <= config_history.STUCK_TTL_SEC
    assert res["failed"] == 1 and res["errors"][0]["error"].startswith("git gc を止められませんでした")
    # 次の整理は、印のある機器を飛ばす（gc を呼ばない）
    calls = []
    monkeypatch.setattr(config_history, "_run_gc", lambda *a, **k: calls.append(1) or ("ok", ""))
    res2 = config_history.run_gc(FakeLock(), r=r)
    assert len(calls) == 1 and res2["busy"] == 1  # small だけ
    # 収集は飛ばす（文言は整理が終わっていないため）
    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from app.main import app
    from app.models.activity import ActivityLog
    monkeypatch.setattr(worker, "_redis", lambda: r)
    with TestClient(app):
        out = worker.collect_device_config.run(repos["big"], "schedule")
        assert out["skipped"]

        async def msgs():
            async with worker._sessionmaker()() as db:
                return [x.message for x in (await db.execute(select(ActivityLog).where(ActivityLog.event == "collect.skipped"))).scalars()]
        assert "コンフィグ履歴の整理が終わっていないため、スキップしました" in asyncio.run(msgs())


def test_stuck_is_per_device_and_failed_counted_beyond_error_limit(repos, monkeypatch):
    seq = iter([("timeout", config_history.UNKILLABLE)])
    # 1 台目は止まらず（そこで打ち切り）。2 台目以降の結果に引きずらないことは、止まらなかった機器だけが印を持つことで確かめる
    r = fakeredis.FakeRedis()
    monkeypatch.setattr(config_history, "_run_gc", lambda *a, **k: next(seq))
    config_history.run_gc(FakeLock(), r=r)
    assert [bool(r.exists(config_history.stuck_key(d))) for d in sorted([repos["big"], repos["small"]])].count(True) == 1
    # errors が 5 件を超えても、failed は数える
    ids = [str(uuid.uuid4()) for _ in range(7)]
    monkeypatch.setattr(config_history, "repo_dirs", lambda: [(i, repos["base"] / repos["big"]) for i in ids])
    monkeypatch.setattr(config_history, "_run_gc", lambda *a, **k: ("failed", "x"))
    res = config_history.run_gc(FakeLock())
    assert res["failed"] == 7 and len(res["errors"]) == 5


def test_lost_lock_with_unkillable_gc_mentions_it(repos, monkeypatch):
    from app.services import device_lock
    monkeypatch.setattr(config_history, "_run_gc", lambda *a, **k: ("stopped", config_history.UNKILLABLE))
    monkeypatch.setattr(device_lock.LockKeeper, "release", lambda self, lock: self.lost.append("collect"))
    res = config_history.run_gc(FakeLock(), r=fakeredis.FakeRedis())
    assert "止められませんでした" in res["errors"][0]["error"] and "ロックが外れた" in res["errors"][0]["error"]


def test_save_config_survives_clean_locks_failure(repos, monkeypatch, caplog):
    def boom(*a, **k):
        raise OSError("glob failed")
    monkeypatch.setattr(config_service, "clean_locks", boom)
    with caplog.at_level("WARNING"):
        assert config_service.save_config(repos["big"], "hostname boom\n", "manual").commit_hash
    assert "確かめられませんでした" in caplog.text


def test_symlinked_device_dirs_are_counted_in_measure_and_gc(repos):
    did = str(uuid.uuid4())
    (repos["base"] / did).symlink_to(repos["base"] / repos["small"], target_is_directory=True)
    assert config_history.measure()["symlinked"] == 1
    assert config_history.run_gc(FakeLock())["symlinked"] == 1


def test_gc_symlinked_count_failure_after_gc_keeps_status_ok(repos, monkeypatch):
    """整理のあとの symlinked_count の時間切れでも、整理の成否（ok）は変えない"""
    def boom():
        raise SoftTimeLimitExceeded()
    monkeypatch.setattr(config_history, "symlinked_count", boom)
    res = config_history.run_gc(FakeLock())
    assert res["status"] == "ok" and res["after_measured"] is False and res["symlinked"] == 0
