"""外部の監視システム向けの出力（GET /api/metrics。Prometheus 形式）のテスト

テスト用の DB はファイルをまたいで共有なので、ほかのテストの機器の数には左右されないように、
「自分が足した分だけ増える」で確かめる
"""
import asyncio
import json
import logging
import re
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, settings
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.main import app
from app.models.compliance import ComplianceResult, ComplianceRule
from app.models.device import CollectLog
from app.models.maintenance import MaintenanceWindow
from app.models.ping import PingMonitor
from app.services import login_limit, metrics, system

TOKEN = "m" * 8 + "Tok3n-" + "x" * 20  # 34 文字
PW = "password-1234"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: ["celery@test"])
    monkeypatch.setattr(settings, "METRICS_ENABLED", True)
    monkeypatch.setattr(settings, "METRICS_TOKEN", TOKEN)
    metrics.reset_cache()
    with TestClient(app) as c:
        yield c
    metrics.reset_cache()


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


def login(c, user="admin", pw="initial-pass-123"):
    r = c.post("/api/auth/token", data={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def scrape(c, token=TOKEN):
    metrics.reset_cache()
    r = c.get("/api/metrics", headers=bearer(token))
    assert r.status_code == 200, r.text
    return r


def values(text: str) -> dict[str, float]:
    """「名前{ラベル}」→ 値"""
    out = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            k, _, v = line.rpartition(" ")
            out[k] = float(v)
    return out


def run(coro_fn):
    async def go():
        async with AsyncSessionLocal() as db:
            out = await coro_fn(db)
            await db.commit()
            return out
    return asyncio.run(go())


def new_device(c, admin, **kw):
    r = c.post("/api/devices/", json=dict(name=f"met-{uuid.uuid4().hex[:8]}", hostname="192.0.2.10", platform="cisco_ios",
                                           username="u", password="p", **kw), headers=bearer(admin))
    assert r.status_code == 201, r.text
    return r.json()["id"]


# ---------------------------------------------------------------- 有効・無効と認証


def test_disabled_is_404(monkeypatch):
    monkeypatch.setattr(settings, "METRICS_ENABLED", False)
    monkeypatch.setattr(settings, "METRICS_TOKEN", TOKEN)
    assert Settings().METRICS_ENABLED is False  # 既定は無効
    with TestClient(app) as c:
        assert c.get("/api/metrics").status_code == 404
        assert c.get("/api/metrics", headers=bearer(TOKEN)).status_code == 404  # 正しいトークンでも


def test_enabled_without_token_is_503(client, monkeypatch):
    monkeypatch.setattr(settings, "METRICS_TOKEN", "")
    for h in ({}, bearer("anything")):
        r = client.get("/api/metrics", headers=h)
        assert r.status_code == 503 and "METRICS_TOKEN を設定してください" in r.json()["detail"]


def test_startup_warning(monkeypatch, caplog):
    monkeypatch.setattr(settings, "METRICS_ENABLED", True)
    monkeypatch.setattr(settings, "METRICS_TOKEN", "")
    with caplog.at_level(logging.INFO):
        metrics.startup_log(logging.getLogger("t"))
    assert any(r.levelno == logging.WARNING and "METRICS_TOKEN" in r.getMessage() for r in caplog.records)
    caplog.clear()
    monkeypatch.setattr(settings, "METRICS_TOKEN", TOKEN)
    with caplog.at_level(logging.INFO):
        metrics.startup_log(logging.getLogger("t"))
    assert not any(r.levelno >= logging.WARNING for r in caplog.records) and TOKEN not in caplog.text
    monkeypatch.setattr(settings, "METRICS_ENABLED", False)
    caplog.clear()
    metrics.startup_log(logging.getLogger("t"))
    assert not caplog.records


def test_wrong_credentials_are_401(client):
    jwt = login(client)
    admin_token = client.post("/api/auth/tokens", json={"name": "met", "scope": "read", "days": 1,
                                                          "password": "initial-pass-123"},
                              headers=bearer(jwt)).json()["token"]
    for h in ({}, bearer(""), bearer("wrong-token-" + "x" * 30), bearer(TOKEN[:-1]), bearer(TOKEN + "x"),
              bearer(jwt), bearer(admin_token), {"Authorization": TOKEN}, {"Authorization": f"Basic {TOKEN}"}):
        r = client.get("/api/metrics", headers=h)
        assert r.status_code == 401, h
        assert r.headers["www-authenticate"] == "Bearer" and TOKEN not in r.text


def test_token_comparison_is_constant_time(monkeypatch):
    import hmac
    calls = []
    real = hmac.compare_digest
    monkeypatch.setattr(metrics.hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    monkeypatch.setattr(settings, "METRICS_TOKEN", TOKEN)
    assert metrics.token_matches(f"Bearer {TOKEN}") and not metrics.token_matches("Bearer nope")
    assert calls
    assert not metrics.token_matches(None) and not metrics.token_matches("")


def test_short_token_does_not_stop_startup_but_is_503(client, monkeypatch, caplog):
    for bad in ("Zq7Lm2Xv9Kd4Wp8Rt3Hn6Y", "a" * 23):
        # 設定の検査では止めない（止めると worker・beat まで起動しなくなる）
        assert bad == Settings(METRICS_ENABLED=True, METRICS_TOKEN=bad).METRICS_TOKEN
        monkeypatch.setattr(settings, "METRICS_TOKEN", bad)
        for h in ({}, bearer(bad)):  # 短い値そのものを送っても通さない
            r = client.get("/api/metrics", headers=h)
            assert r.status_code == 503 and "短すぎ" in r.json()["detail"] and bad not in r.text
        caplog.clear()
        with caplog.at_level(logging.INFO):
            metrics.startup_log(logging.getLogger("t"))
        assert any(r.levelno == logging.WARNING and "24" in r.getMessage() for r in caplog.records)
    assert Settings(METRICS_ENABLED=True, METRICS_TOKEN="").METRICS_TOKEN == ""


def test_token_never_logged_or_shown(client, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    scrape(client)
    client.get("/api/metrics", headers=bearer("wrong" * 8))
    # システム状態にも出ない
    admin = login(client)
    assert TOKEN not in client.get("/api/system/status", headers=bearer(admin)).text
    assert TOKEN not in caplog.text and TOKEN not in scrape(client).text


# ---------------------------------------------------------------- 形式


LINE = re.compile(
    r'^(# HELP [a-z_:][a-z0-9_:]* .*'
    r'|# TYPE [a-z_:][a-z0-9_:]* (gauge|counter|untyped)'
    r'|[a-z_:][a-z0-9_:]*(\{[a-zA-Z_][a-zA-Z0-9_]*="([^"\\\n]|\\.)*"(,[a-zA-Z_][a-zA-Z0-9_]*="([^"\\\n]|\\.)*")*\})? -?[0-9]+(\.[0-9]+)?(e-?[0-9]+)?)$')


def test_format_and_content_type(client):
    r = scrape(client)
    assert r.headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"
    assert r.headers["cache-control"] == "no-store"
    assert r.text.endswith("\n")
    lines = r.text.splitlines()
    for ln in lines:
        assert LINE.match(ln), ln
    # 名前ごとに HELP・TYPE が 1 回ずつ、系列の前にある
    helps = [ln.split()[2] for ln in lines if ln.startswith("# HELP")]
    types = [ln.split()[2] for ln in lines if ln.startswith("# TYPE")]
    assert helps == types and len(set(helps)) == len(helps)
    assert all(h.startswith("netconfig_") for h in helps)
    for name in helps:
        i = lines.index(next(ln for ln in lines if ln.startswith(f"# HELP {name} ")))
        assert lines[i + 1].startswith(f"# TYPE {name} ")
        assert lines[i + 2].startswith(name)
    v = values(r.text)
    assert v["netconfig_up"] == 1 and v[f'netconfig_info{{version="{app.version}"}}'] == 1
    for state in ("all", "active", "inactive"):
        assert f'netconfig_devices{{state="{state}"}}' in v
    # 機器ごとの系列・機器名は出さない
    assert "device" not in r.text.replace("devices", "").replace("netconfig_ping_monitor_down", "")


def test_label_escaping_and_help():
    reg = metrics.Registry()
    reg.add("netconfig_x", "説明\\行\n2", 1, {"a": 'q"uote', "b": "back\\slash", "c": "new\nline"})
    reg.add("netconfig_x", "説明", 2.5, {"a": "plain"})
    text = reg.render()
    assert '# HELP netconfig_x 説明\\\\行\\n2\n' in text
    assert 'netconfig_x{a="q\\"uote",b="back\\\\slash",c="new\\nline"} 1\n' in text
    assert 'netconfig_x{a="plain"} 2.5\n' in text
    assert text.count("# TYPE netconfig_x gauge") == 1
    for ln in text.splitlines():
        assert LINE.match(ln), ln


def test_component_status_follows_system_status(client, monkeypatch):
    admin = login(client)
    comps = client.get("/api/system/status", headers=bearer(admin)).json()["components"]
    v = values(scrape(client).text)
    want = {"ok": 0, "warn": 1, "error": 2, "unknown": -1}
    for c in comps:
        assert v[f'netconfig_component_status{{component="{c["key"]}"}}'] == want[c["status"]], c["key"]
    assert v['netconfig_component_status{component="worker"}'] == 0
    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: [])
    assert values(scrape(client).text)['netconfig_component_status{component="worker"}'] == 2


# ---------------------------------------------------------------- 値が集計と合う


def test_device_and_collect_counts(client):
    admin = login(client)
    before = values(scrape(client).text)
    a = new_device(client, admin)  # 有効・未収集
    b = new_device(client, admin)  # 有効・収集に失敗
    c = new_device(client, admin)  # 有効・成功
    d = new_device(client, admin, is_active=False)  # 無効

    async def logs(db):
        now = utcnow()
        db.add(CollectLog(device_id=b, status="failed", message="x", started_at=now, finished_at=now))
        db.add(CollectLog(device_id=c, status="success", started_at=now, finished_at=now))
    run(logs)
    after = values(scrape(client).text)
    delta = {k: after[k] - before.get(k, 0) for k in after}
    assert delta['netconfig_devices{state="all"}'] == 4
    assert delta['netconfig_devices{state="active"}'] == 3 and delta['netconfig_devices{state="inactive"}'] == 1
    assert delta["netconfig_collect_failing_devices"] == 1 and delta["netconfig_collect_never_devices"] == 1
    assert 0 <= after["netconfig_collect_last_success_age_seconds"] < 120  # 成功を入れたばかり
    assert "netconfig_collect_stale_devices" in after
    for i in (a, b, c, d):
        client.delete(f"/api/devices/{i}", headers=bearer(admin))


def test_stale_devices_follow_system_status(client, monkeypatch):
    admin = login(client)
    monkeypatch.setattr(settings, "SYSTEM_STALE_DAYS", 7)
    dev = new_device(client, admin)

    async def old(db):
        at = utcnow() - timedelta(days=10)
        db.add(CollectLog(device_id=dev, status="success", started_at=at, finished_at=at))
    run(old)
    before = values(scrape(client).text)["netconfig_collect_stale_devices"]
    status = client.get("/api/system/status", headers=bearer(admin)).json()
    col = next(c for c in status["components"] if c["key"] == "collect")
    assert before == len(col["detail"]["devices"]) and before >= 1
    monkeypatch.setattr(settings, "SYSTEM_STALE_DAYS", 0)  # 確認しない設定のときは出さない
    assert "netconfig_collect_stale_devices" not in values(scrape(client).text)
    client.delete(f"/api/devices/{dev}", headers=bearer(admin))


def test_compliance_ping_and_windows(client):
    admin = login(client)
    before = values(scrape(client).text)
    dev1, dev2 = new_device(client, admin), new_device(client, admin)
    rule_id = str(uuid.uuid4())

    async def seed(db):
        db.add(ComplianceRule(id=rule_id, name=f"met-rule-{rule_id[:6]}", pattern="x", severity="high", enabled=True))
        await db.flush()
        db.add(ComplianceResult(device_id=dev1, rule_id=rule_id, status="fail"))
        db.add(ComplianceResult(device_id=dev2, rule_id=rule_id, status="pass"))
        db.add(PingMonitor(key=f"d:{dev1}", created_by="t"))
        db.add(PingMonitor(key=f"d:{dev2}", created_by="t"))
        now = utcnow()
        db.add(MaintenanceWindow(id="met-win", name="met", scope="all", kind="once", is_enabled=True,
                                 starts_at=now - timedelta(hours=1), ends_at=now + timedelta(hours=1)))
    run(seed)
    asyncio.run(login_limit.client().hset("netconfig:ping:state", f"d:{dev1}", json.dumps({"down": True})))
    try:
        after = values(scrape(client).text)
        d = {k: after[k] - before.get(k, 0) for k in after}
        assert d["netconfig_compliance_violations"] == 1 and d["netconfig_compliance_violating_devices"] == 1
        assert d["netconfig_ping_monitor_targets"] == 2 and d["netconfig_ping_monitor_down"] == 1
        assert d["netconfig_maintenance_windows_active"] == 1
        for k in ("netconfig_baseline_drift_devices", "netconfig_changes_unreviewed", "netconfig_changes_unexpected"):
            assert k in after
    finally:
        async def clean(db):
            from sqlalchemy import delete
            await db.execute(delete(ComplianceResult).where(ComplianceResult.rule_id == rule_id))
            await db.execute(delete(ComplianceRule).where(ComplianceRule.id == rule_id))
            await db.execute(delete(MaintenanceWindow).where(MaintenanceWindow.id == "met-win"))
        run(clean)
        asyncio.run(login_limit.client().hdel("netconfig:ping:state", f"d:{dev1}"))
        for i in (dev1, dev2):
            client.delete(f"/api/devices/{i}", headers=bearer(admin))


def test_disk_cert_backup(client, monkeypatch):
    now = utcnow()
    monkeypatch.setattr(system, "check_disk", lambda: system.Component(
        "disk", "ディスクの空き", "ok", "x", {"volumes": [{"free_pct": 40.0}, {"free_pct": 12.5}]}))

    async def cert(_now):
        return system.Component("cert", "証明書", "ok", "x", {"days_left": 41})

    async def backup(_now, redis_ok=True):
        return system.Component("backup", "バックアップ", "ok", "x",
                                {"last_success": {"at": (now - timedelta(hours=2)).isoformat()}})
    monkeypatch.setattr(system, "check_cert", cert)
    monkeypatch.setattr(system, "check_backup", backup)
    v = values(scrape(client).text)
    assert v["netconfig_disk_free_ratio"] == 0.125 and v["netconfig_cert_days_left"] == 41
    assert 7100 < v["netconfig_backup_last_success_age_seconds"] < 7400


def test_unknown_values_are_omitted(client, monkeypatch):
    async def cert(_now):
        return system.Component("cert", "証明書", "unknown", "確認しない設定です")
    monkeypatch.setattr(system, "check_cert", cert)
    v = values(scrape(client).text)
    assert "netconfig_cert_days_left" not in v and v['netconfig_component_status{component="cert"}'] == -1


# ---------------------------------------------------------------- DB・Redis に届かないとき


def test_db_down_still_200(client, monkeypatch):
    async def down(db):
        return system.Component("db", "データベース", "error", "接続できません")
    monkeypatch.setattr(system, "check_db", down)
    r = scrape(client)
    v = values(r.text)
    assert v["netconfig_up"] == 1 and v['netconfig_component_status{component="db"}'] == 2
    assert not any(k.startswith(("netconfig_devices", "netconfig_collect_failing", "netconfig_compliance")) for k in v)
    assert all(LINE.match(ln) for ln in r.text.splitlines())


def test_redis_down_still_200(client, monkeypatch):
    from redis.exceptions import ConnectionError as RedisConnectionError

    class Down:
        async def _fail(self, *a, **k):
            raise RedisConnectionError("down")
        ping = get = set = hgetall = hset = eval = exists = ttl = _fail

        def pipeline(self, **kw):
            raise RedisConnectionError("down")
    monkeypatch.setattr(login_limit, "_client", Down())
    v = values(scrape(client).text)
    assert v["netconfig_up"] == 1 and v['netconfig_component_status{component="redis"}'] == 2
    assert "netconfig_ping_monitor_targets" in v and "netconfig_ping_monitor_down" not in v  # 届かない項目だけ出さない


def test_total_failure_still_reports_up(client, monkeypatch):
    async def boom(db, version):
        raise RuntimeError("boom")
    monkeypatch.setattr(metrics, "build", boom)
    r = scrape(client)
    assert values(r.text) == {"netconfig_up": 1.0}


def test_one_group_failing_keeps_the_others(client, monkeypatch, caplog):
    from app.api import config_reviews

    async def boom(db, days):
        raise RuntimeError("boom")
    monkeypatch.setattr(config_reviews, "count_unreviewed", boom)
    v = values(scrape(client).text)
    assert "netconfig_changes_unreviewed" not in v and "netconfig_changes_unexpected" not in v  # 失敗した塊だけ出ない
    assert 'netconfig_devices{state="all"}' in v and "netconfig_compliance_violations" in v


# ---------------------------------------------------------------- 覚える


def test_result_is_cached_and_expires(client, monkeypatch):
    calls = []
    real = metrics.build

    async def counting(db, version):
        calls.append(1)
        return await real(db, version)
    monkeypatch.setattr(metrics, "build", counting)
    metrics.reset_cache()
    first = client.get("/api/metrics", headers=bearer(TOKEN))
    second = client.get("/api/metrics", headers=bearer(TOKEN))
    assert first.text == second.text and len(calls) == 1  # 期限内は集計し直さない
    monkeypatch.setattr(metrics, "CACHE_SEC", 0)  # 期限が切れたら集計し直す
    client.get("/api/metrics", headers=bearer(TOKEN))
    assert len(calls) == 2
    # 認証に失敗した要求は覚えた結果を返さない
    monkeypatch.setattr(metrics, "CACHE_SEC", 15)
    assert client.get("/api/metrics", headers=bearer("bad" * 10)).status_code == 401


def test_concurrent_requests_collect_once(monkeypatch):
    calls = []

    async def slow(db, version):
        calls.append(1)
        await asyncio.sleep(0.2)
        return "netconfig_up 1\n"
    monkeypatch.setattr(metrics, "build", slow)
    metrics.reset_cache()

    async def go():
        return await asyncio.gather(*(metrics.get_text(None, "v") for _ in range(5)))
    out = asyncio.run(go())
    assert out == ["netconfig_up 1\n"] * 5 and len(calls) == 1
    metrics.reset_cache()


def test_counts_match_dashboard(client):
    """ダッシュボードの API と同じ関数（services/overview.py）で数えているので、数が一致する"""
    admin = login(client)
    a, b, c = new_device(client, admin), new_device(client, admin), new_device(client, admin)

    async def logs(db):
        now = utcnow()
        db.add(CollectLog(device_id=b, status="failed", message="x", started_at=now, finished_at=now))
        db.add(CollectLog(device_id=c, status="success", started_at=now, finished_at=now))
    run(logs)
    try:
        dash = client.get("/api/dashboard", headers=bearer(admin)).json()
        v = values(scrape(client).text)
        assert v["netconfig_collect_failing_devices"] == dash["devices"]["failing"] >= 1
        assert v["netconfig_collect_never_devices"] == dash["devices"]["never"] >= 1
        assert v['netconfig_devices{state="active"}'] == dash["devices"]["active"]
        assert v['netconfig_devices{state="inactive"}'] == dash["devices"]["inactive"]
        assert v["netconfig_compliance_violations"] == dash["compliance"]["violations"]
        assert v["netconfig_compliance_violating_devices"] == dash["compliance"]["devices"]
        assert v["netconfig_startup_unsaved_devices"] == dash["startup"]["unsaved"]
    finally:
        for i in (a, b, c):
            client.delete(f"/api/devices/{i}", headers=bearer(admin))


def _pg_server():
    """一時的な PostgreSQL 16（空いているポートに起動。root のときだけ postgres ユーザーに切り替える。
    起動できない環境（PostgreSQL が無い・権限が足りない）では skip する）"""
    import os
    import shutil
    import socket
    import subprocess
    import tempfile
    bin_dir = "/usr/lib/postgresql/16/bin"
    if not shutil.which("initdb", path=bin_dir):
        pytest.skip("PostgreSQL 16 がありません")
    as_root = os.geteuid() == 0
    if as_root and not shutil.which("runuser"):
        pytest.skip("root で postgres ユーザーに切り替える runuser がありません")
    with socket.socket() as s_:
        s_.bind(("127.0.0.1", 0))
        port = s_.getsockname()[1]
    root = tempfile.mkdtemp(prefix="ncm-pg-")

    def pg(*args):
        cmd = ["runuser", "-u", "postgres", "--", *args] if as_root else list(args)
        return subprocess.run(cmd, check=True, capture_output=True)

    def stop():
        try:
            pg(f"{bin_dir}/pg_ctl", "-D", f"{root}/data", "-m", "immediate", "stop")
        except (subprocess.CalledProcessError, OSError):
            pass
        shutil.rmtree(root, ignore_errors=True)
    try:
        if as_root:
            shutil.chown(root, "postgres")
        pg(f"{bin_dir}/initdb", "-D", f"{root}/data", "-A", "trust", "-U", "pg")
        pg(f"{bin_dir}/pg_ctl", "-D", f"{root}/data", "-o", f"-p {port} -c listen_addresses=127.0.0.1 -k {root}",
           "-l", f"{root}/pg.log", "-w", "start")
    except (subprocess.CalledProcessError, OSError, LookupError) as e:
        stop()  # 起動に失敗しても一時フォルダーを残さない
        pytest.skip(f"PostgreSQL を一時的に起動できません: {type(e).__name__}")
    return port, stop


def test_failed_query_does_not_break_later_aggregates_on_postgresql(monkeypatch):
    """PostgreSQL では、失敗した SQL のあとトランザクションが失敗の状態になる。塊ごとに SAVEPOINT で包んでいるので後ろは出る"""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.api import config_reviews
    from app.models.base import Base
    port, stop = _pg_server()
    try:
        async def go():
            engine = create_async_engine(f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres")
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

            async def bad(db, days):
                await db.execute(text("SELECT * FROM table_that_does_not_exist"))
            monkeypatch.setattr(config_reviews, "count_unreviewed", bad)
            try:
                async with async_sessionmaker(engine, expire_on_commit=False)() as db:
                    reg = metrics.Registry()
                    await metrics.add_database(reg, db, utcnow())
                    return reg.render()
            finally:
                await engine.dispose()
        out = asyncio.run(go())
    finally:
        stop()
    v = values(out)
    assert "netconfig_changes_unreviewed" not in v  # 失敗した塊
    assert 'netconfig_devices{state="all"}' in v and "netconfig_compliance_violations" in v  # 前
    assert "netconfig_ping_monitor_targets" in v and "netconfig_maintenance_windows_active" in v  # 後ろ
