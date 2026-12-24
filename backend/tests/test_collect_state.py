"""収集の進み具合（待ち・収集中・再試行待ち）をデバイス管理で見られるようにする"""
import time
import uuid
from unittest import mock

import fake_sshd
import fakeredis
import pytest
import redis
from celery.exceptions import Retry
from fastapi.testclient import TestClient

from app import worker
from app.main import app
from app.services import collect_state, login_limit


def login(c, u="admin", p="initial-pass-123"):
    return {"Authorization": "Bearer " + c.post("/api/auth/token", data={"username": u, "password": p}).json()["access_token"]}


@pytest.fixture
def shared_redis(monkeypatch):
    """worker（同期）と API（非同期）が同じ Redis を見るようにする。

    テストでは API 側の Redis が偽物に差し替えられているので、worker 側も同じ偽のサーバーにつなぐ
    """
    server = fakeredis.FakeServer()
    monkeypatch.setattr(login_limit, "_client", fakeredis.FakeAsyncRedis(server=server))
    sync = fakeredis.FakeRedis(server=server)
    monkeypatch.setattr(worker, "_redis", lambda: sync)
    return sync


def test_state_helpers():
    r = fakeredis.FakeRedis()
    collect_state.mark(r, "d1", "queued", "manual", only_if_idle=True)
    v = collect_state.parse(r.get(collect_state.key("d1")))
    assert v["state"] == "queued" and v["triggered_by"] == "manual" and abs(v["since"] - time.time()) < 5
    assert 0 < r.ttl(collect_state.key("d1")) <= collect_state.TTL["queued"]  # 期限つき（worker が落ちても残り続けない）
    # 収集中の機器にもう一度依頼しても「待ち」に戻さない
    collect_state.mark(r, "d1", "running", "manual")
    collect_state.mark(r, "d1", "queued", "schedule", only_if_idle=True)
    assert collect_state.parse(r.get(collect_state.key("d1")))["state"] == "running"
    collect_state.clear(r, "d1")
    assert r.get(collect_state.key("d1")) is None
    assert collect_state.parse(b"broken") is None and collect_state.parse(b'{"state":"x"}') is None
    # Redis が使えなくても例外にしない（表示用の情報なので収集を止めない）
    broken = mock.Mock()
    broken.set.side_effect = redis.ConnectionError()
    broken.delete.side_effect = redis.ConnectionError()
    collect_state.mark(broken, "d1", "running")
    collect_state.clear(broken, "d1")


def test_collect_status_api_and_worker(shared_redis):
    port, _state, _ = fake_sshd.start()
    with TestClient(app) as c:
        admin = login(c)
        name = f"cst-{uuid.uuid4().hex[:6]}"
        d = c.post("/api/devices/", json=dict(name=name, hostname="127.0.0.1", port=port, platform="cisco_ios",
                                              username="admin", password="pw"), headers=admin).json()
        did = d["id"]
        try:
            def status():
                return c.get("/api/devices/collect-status", headers=admin).json()

            s = status()
            assert s["available"] is True and did not in s["active"] and did not in s["last"]
            # 依頼した時点で「待ち」になる（worker はまだ動いていない）
            with mock.patch.object(worker.collect_device_config, "delay") as delay:
                delay.return_value.id = "t-1"
                assert c.post(f"/api/devices/{did}/collect", headers=admin).status_code == 200
            a = status()["active"][did]
            assert a["state"] == "queued" and a["triggered_by"] == "manual" and a["seconds"] < 5
            # worker が動いている間は「収集中」。終わると消えて、最後の結果が成功になる
            seen = []
            orig = worker.collect_config_sync

            def spy(device, triggered_by):
                seen.append(collect_state.parse(shared_redis.get(collect_state.key(did)))["state"])
                return orig(device, triggered_by)

            with mock.patch.object(worker, "collect_config_sync", side_effect=spy):
                assert worker.collect_device_config.apply(args=(did, "manual", "admin", "cst-1")).get()["success"]
            assert seen == ["running"]
            s = status()
            assert did not in s["active"] and s["last"][did]["status"] == "success" and s["last"][did]["message"] is None
            # 失敗（認証エラー。やり直さない）→ 状態は消え、最後の結果が失敗とその理由になる
            assert c.put(f"/api/devices/{did}", json={"password": "wrong"}, headers=admin).status_code == 200
            r = worker.collect_device_config.apply(args=(did, "manual", "admin", "cst-2")).get()
            assert r["success"] is False
            s = status()
            assert did not in s["active"] and s["last"][did]["status"] == "failed" and s["last"][did]["message"]
            # 閲覧者も見られる。未ログインは不可
            c.post("/api/users/", json={"username": f"{name}-v", "password": "password-1234", "role": "viewer"}, headers=admin)
            assert c.get("/api/devices/collect-status", headers=login(c, f"{name}-v", "password-1234")).status_code == 200
            assert c.get("/api/devices/collect-status").status_code == 401
        finally:
            c.delete(f"/api/devices/{did}", headers=admin)


def test_retry_shows_waiting_state(shared_redis):
    # 一時的な失敗でやり直すときは「再試行待ち」を残す
    with TestClient(app) as c:
        admin = login(c)
        d = c.post("/api/devices/", json=dict(name=f"cst-r-{uuid.uuid4().hex[:6]}", hostname="127.0.0.1", port=1,
                                              platform="cisco_ios", username="admin", password="pw"), headers=admin).json()
        did = d["id"]
        try:
            fail = worker.CollectResult(False, error="接続がタイムアウトしました", retryable=True)
            with mock.patch.object(worker, "collect_config_sync", return_value=fail), \
                    mock.patch.object(worker.collect_device_config, "retry", side_effect=Retry("retry")):
                try:
                    worker.collect_device_config.apply(args=(did, "manual", "admin", "cst-3"), throw=True).get()
                except Retry:
                    pass
            a = c.get("/api/devices/collect-status", headers=admin).json()["active"][did]
            assert a["state"] == "retry"
        finally:
            c.delete(f"/api/devices/{did}", headers=admin)


# ---------------------------------------------------------------- スキップのあとに「待ち」を残さない


def _new_device(c, admin, prefix):
    d = c.post("/api/devices/", json=dict(name=f"{prefix}-{uuid.uuid4().hex[:6]}", hostname="127.0.0.1", port=1,
                                          platform="cisco_ios", username="admin", password="pw"), headers=admin).json()
    return d["id"]


def _request_collect(c, admin, did):
    """収集を依頼する（worker へは投げない）。タスクに渡る queued_token を返す"""
    with mock.patch.object(worker.collect_device_config, "delay") as delay:
        delay.return_value.id = "t-req"
        assert c.post(f"/api/devices/{did}/collect", headers=admin).status_code == 200
    assert delay.call_args.args == (did, "manual", "admin")  # 位置引数は従来のまま
    return delay.call_args.kwargs["queued_token"]


def _active(c, admin):
    return c.get("/api/devices/collect-status", headers=admin).json()["active"]


@pytest.mark.parametrize("stuck", [False, True])
def test_skip_during_gc_clears_own_queued_mark(shared_redis, stuck):
    """コンフィグ履歴の整理中（または整理が終わっていない）でスキップしたら、自分の「待ち」を消し、理由に合った文を返す"""
    from app.services import config_history, device_lock
    with TestClient(app) as c:
        admin = login(c)
        did = _new_device(c, admin, "cst-gc")
        held = device_lock.make_lock(shared_redis, f"netconfig:collect:{did}")
        try:
            tok = _request_collect(c, admin, did)
            assert _active(c, admin)[did]["state"] == "queued"
            if stuck:
                shared_redis.set(config_history.stuck_key(did), "1", ex=60)
            else:
                assert held.acquire(blocking=False)  # 整理（git gc）は収集と同じロックを持つ
                shared_redis.set(config_history.running_key(did), "1", ex=60)
            res = worker.collect_device_config.apply(args=(did, "manual", "admin"), kwargs={"queued_token": tok}).get()
            assert res["skipped"] is True and res["success"] is False
            assert "コンフィグ履歴の整理" in res["error"] and "実行中です" not in res["error"]
            assert did not in _active(c, admin)
        finally:
            shared_redis.delete(config_history.stuck_key(did), config_history.running_key(did))
            if not stuck:
                held.release()
            c.delete(f"/api/devices/{did}", headers=admin)


def test_skip_while_another_collect_runs_keeps_its_mark(shared_redis):
    """同じ機器の収集が実行中・SSH 待ちでスキップしたときは、その収集の印（収集中・待ち）を消さない"""
    from app.services import device_lock
    with TestClient(app) as c:
        admin = login(c)
        did = _new_device(c, admin, "cst-run")
        held = device_lock.make_lock(shared_redis, f"netconfig:collect:{did}")
        try:
            # 実行中（スケジュールの収集が印とロックを持っている）
            collect_state.mark(shared_redis, did, "running", "schedule", owner="other-task")
            assert held.acquire(blocking=False)
            tok = _request_collect(c, admin, did)
            a = _active(c, admin)[did]
            assert a["state"] == "running" and a["triggered_by"] == "schedule"  # 依頼しても「待ち」に戻さない
            res = worker.collect_device_config.apply(args=(did, "manual", "admin"), kwargs={"queued_token": tok}).get()
            assert res["skipped"] is True and res["error"] == "同じデバイスの収集が実行中です"
            a = _active(c, admin)[did]
            assert a["state"] == "running" and a["triggered_by"] == "schedule"
            held.release()
            # ほかの SSH 処理を待っている収集（ロックは放して「待ち」の印を持つ）がある間の依頼も同じ
            collect_state.mark(shared_redis, did, "queued", "schedule", owner="waiting-task")
            shared_redis.set(worker._collect_wait_key(did), "waiting-task", ex=60)
            tok = _request_collect(c, admin, did)
            res = worker.collect_device_config.apply(args=(did, "manual", "admin"), kwargs={"queued_token": tok}).get()
            assert res["skipped"] is True
            v = collect_state.parse(shared_redis.get(collect_state.key(did)))
            assert v["state"] == "queued" and v["owner"] == "waiting-task"
        finally:
            shared_redis.delete(worker._collect_wait_key(did), collect_state.key(did))
            if held.owned():
                held.release()
            c.delete(f"/api/devices/{did}", headers=admin)


def test_deleted_device_does_not_leave_queued_mark(shared_redis):
    """依頼のあとで機器が削除されたら、収集はせず、「待ち」も残さない"""
    with TestClient(app) as c:
        admin = login(c)
        did = _new_device(c, admin, "cst-del")
        tok = _request_collect(c, admin, did)
        assert shared_redis.exists(collect_state.key(did))
        assert c.delete(f"/api/devices/{did}", headers=admin).status_code in (200, 204)
        res = worker.collect_device_config.apply(args=(did, "manual", "admin"), kwargs={"queued_token": tok}).get()
        assert res["success"] is False and "not found" in res["error"]
        assert not shared_redis.exists(collect_state.key(did))


def test_clear_if_owner_and_old_values():
    r = fakeredis.FakeRedis()
    k = collect_state.key("d1")
    # 更新前の形（owner なし）の値も読めて、owner では消さない（期限で消える）
    r.set(k, '{"state": "queued", "since": 1, "triggered_by": "manual"}', ex=60)
    assert collect_state.parse(r.get(k))["state"] == "queued"
    assert collect_state.clear_if_owner(r, "d1", "tok") is False and r.exists(k)
    assert collect_state.clear_if_owner(r, "d1", None) is False and r.exists(k)
    # 自分の印だけ消す
    assert collect_state.mark(r, "d2", "queued", "manual", only_if_idle=True, owner="a") is True
    assert collect_state.mark(r, "d2", "queued", "manual", only_if_idle=True, owner="b") is False  # 上書きしない
    assert collect_state.clear_if_owner(r, "d2", "b") is False and r.exists(collect_state.key("d2"))
    assert collect_state.clear_if_owner(r, "d2", "a") is True and not r.exists(collect_state.key("d2"))
    assert collect_state.clear_if_owner(r, "none", "a") is False
    broken = mock.Mock()
    broken.pipeline.side_effect = redis.ConnectionError()
    assert collect_state.clear_if_owner(broken, "d1", "a") is False


def test_retried_task_skip_clears_its_own_retry_mark(shared_redis):
    """再試行の回がスキップされたら、自分の「再試行待ち」も消す（queued_token を引き継ぐ）"""
    from app.services import config_history
    did = "cst-retry-" + uuid.uuid4().hex[:6]
    collect_state.mark(shared_redis, did, "retry", "manual", owner="tok-1")
    shared_redis.set(config_history.stuck_key(did), "1", ex=60)
    try:
        res = worker.collect_device_config.apply(args=(did, "manual", "admin"), kwargs={"queued_token": "tok-1"}).get()
        assert res["skipped"] is True and not shared_redis.exists(collect_state.key(did))
    finally:
        shared_redis.delete(config_history.stuck_key(did))


def test_collect_task_ignores_unknown_kwargs(shared_redis):
    """後の版で足した引数つきのタスクを受けても TypeError にしない（知らない引数は読み捨てる）"""
    from app.services import config_history
    did = "cst-kw-" + uuid.uuid4().hex[:6]
    shared_redis.set(config_history.stuck_key(did), "1", ex=60)
    try:
        res = worker.collect_device_config.apply(args=(did, "manual", "admin"),
                                                 kwargs={"queued_token": "t", "future_option": 1}).get()
        assert res["skipped"] is True
    finally:
        shared_redis.delete(config_history.stuck_key(did))


# ---------------------------------------------------------------- 最後の収集の結果・保持期間


def _add_logs(rows):
    """(device_id, status, 何日前か) の収集ログを足し、id を返す"""
    import asyncio
    from datetime import timedelta

    from app.core.database import AsyncSessionLocal
    from app.core.timeutil import utcnow
    from app.models import CollectLog

    async def go():
        async with AsyncSessionLocal() as db:
            logs = [CollectLog(id=str(uuid.uuid4()), device_id=d, status=s, message=None if s == "success" else "x",
                               started_at=utcnow() - timedelta(days=n), finished_at=utcnow() - timedelta(days=n))
                    for d, s, n in rows]
            db.add_all(logs)
            await db.commit()
            return [x.id for x in logs]
    return asyncio.run(go())


def _log_ids(*device_ids):
    import asyncio

    from sqlalchemy import select

    from app.core.database import AsyncSessionLocal
    from app.models import CollectLog

    async def go():
        async with AsyncSessionLocal() as db:
            return set((await db.execute(select(CollectLog.id).where(CollectLog.device_id.in_(device_ids)))).scalars())
    return asyncio.run(go())


def test_collect_status_reads_the_latest_log_with_the_index(shared_redis):
    """機器ごとの最新の 1 件を返す。問い合わせは全行を読まず、索引で引く"""
    import sqlite3

    from conftest import TMP
    from sqlalchemy import event

    from app.core.database import engine
    seen = []

    def watch(conn, cursor, statement, params, *a):
        if "collect_logs" in statement and statement.startswith("SELECT"):
            seen.append((statement, params))
    with TestClient(app) as c:
        admin = login(c)
        a, b, never = (_new_device(c, admin, "cst-last") for _ in range(3))
        try:
            _add_logs([(a, "success", 1), (a, "failed", 3), (b, "success", 9), (b, "failed", 2)])
            event.listen(engine.sync_engine, "before_cursor_execute", watch)
            try:
                last = c.get("/api/devices/collect-status", headers=admin).json()["last"]
            finally:
                event.remove(engine.sync_engine, "before_cursor_execute", watch)
            assert (last[a]["status"], last[b]["status"]) == ("success", "failed") and never not in last
            assert len(seen) == 1
            plan = [r[3] for r in sqlite3.connect(f"{TMP}/t.db").execute("explain query plan " + seen[0][0], seen[0][1])]
            assert any("ix_collect_logs_device_id_started_at" in p for p in plan)
            assert not [p for p in plan if p.startswith("SCAN") and "collect_logs" in p], plan
        finally:
            for d in (a, b, never):
                c.delete(f"/api/devices/{d}", headers=admin)


def test_purge_keeps_last_success_and_failure_of_each_device(shared_redis, monkeypatch):
    """毎日の掃除で期間を過ぎた収集ログを消す。機器ごとの最後の成功・最後の失敗は残す。0 なら消さない"""
    from app.core.config import settings
    with TestClient(app) as c:
        admin = login(c)
        a, b = _new_device(c, admin, "cst-pa"), _new_device(c, admin, "cst-pb")
        try:
            ids = _add_logs([(a, "success", 1), (a, "success", 400), (a, "failed", 401), (a, "failed", 500),
                             (b, "success", 600), (b, "success", 700), (b, "success", 800)])
            monkeypatch.setattr(settings, "COLLECT_LOG_RETENTION_DAYS", 0)
            assert worker.purge_audit_logs.apply().get()["collect_logs"] == 0 and _log_ids(a, b) == set(ids)
            monkeypatch.setattr(settings, "COLLECT_LOG_RETENTION_DAYS", 365)
            assert worker.purge_audit_logs.apply().get()["collect_logs"] == 4
            assert _log_ids(a, b) == {ids[0], ids[2], ids[4]}
            last = c.get("/api/devices/collect-status", headers=admin).json()["last"]
            assert last[a]["status"] == last[b]["status"] == "success"
        finally:
            for d in (a, b):
                c.delete(f"/api/devices/{d}", headers=admin)


def test_collect_logs_are_kept_by_default():
    """更新しただけで古い収集ログが消えないよう、保持期間の既定は 0（消さない）"""
    from app.core.config import Settings
    assert Settings.model_fields["COLLECT_LOG_RETENTION_DAYS"].default == 0


def test_latest_log_is_decided_for_the_same_start_time_and_shared_with_overview(shared_redis):
    """開始が同じ時刻なら終了の新しい行を最新とする（終了が無い行は後回し）。ダッシュボード・監視の出力も同じ問い合わせを使い、
    開始が重ならない機器では、以前の集計（機器ごとの MAX）と同じ結果になる"""
    import asyncio
    from datetime import datetime, timedelta

    from sqlalchemy import event, func, select

    from app.core.database import AsyncSessionLocal, engine
    from app.models import CollectLog
    from app.services import overview
    seen = []

    def watch(conn, cursor, statement, *a):
        seen.append(statement)
    with TestClient(app) as c:
        admin = login(c)
        a, b = _new_device(c, admin, "cst-ta"), _new_device(c, admin, "cst-tb")
        at = datetime(2026, 1, 1)
        try:
            async def go():
                async with AsyncSessionLocal() as db:
                    for i, sec in (("1", 5), ("2", 9), ("3", None), ("4", 7)):
                        db.add(CollectLog(id=a[:30] + i, device_id=a, status="success", started_at=at,
                                          finished_at=at + timedelta(seconds=sec) if sec else None))
                    await db.commit()
                    old = select(CollectLog.device_id, func.max(CollectLog.started_at).label("at")).group_by(
                        CollectLog.device_id).subquery()
                    rows = (await db.execute(select(CollectLog.device_id, CollectLog.id).join(
                        old, (CollectLog.device_id == old.c.device_id) & (CollectLog.started_at == old.c.at)))).all()
                    event.listen(engine.sync_engine, "before_cursor_execute", watch)
                    try:
                        new = await overview.latest_collect_logs(db)
                    finally:
                        event.remove(engine.sync_engine, "before_cursor_execute", watch)
                    return rows, {d: x.id for d, x in new.items()}
            _add_logs([(b, "success", 3), (b, "failed", 1)])
            rows, new = asyncio.run(go())
            assert new[a] == a[:30] + "2"
            assert {d: i for d, i in rows if d != a} == {d: i for d, i in new.items() if d != a} and b in new
            assert len(seen) == 1 and "max(" not in seen[0].lower()  # 全行の集計をしない
        finally:
            for d in (a, b):
                c.delete(f"/api/devices/{d}", headers=admin)
