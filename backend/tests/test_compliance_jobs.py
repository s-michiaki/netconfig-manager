"""コンプライアンスの再検査を応答のあとに回す仕組み（app/services/compliance_jobs.py）のテスト

照合は「止め具」（gate）で止めておき、時間を決め打ちせずに順番を確かめる（遅い環境でも不安定にならないように）。
止めるのは、コンフィグに印の行（GATE）がある機器の照合だけ（収集のあとの検査など、ほかの照合は止めない）
"""
import asyncio
import threading
import time
import uuid
from datetime import timedelta
from unittest import mock

import pytest
from compliance_wait import settle, wait_checks
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app import worker
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.main import app
from app.models.compliance import ComplianceResult, ComplianceRule
from app.services import compliance as svc
from app.services import compliance_jobs as jobs
from app.services import config_service as cs

GATE = "! gate"
HTTP_ON = f"hostname X\nip http server\n{GATE}\n"
HTTP_OFF = "hostname X\n"


def uid():
    return uuid.uuid4().hex[:6]


def login(c, u, p):
    return {"Authorization": f"Bearer {c.post('/api/auth/token', data={'username': u, 'password': p}).json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        # 違反の通知を受ける利用者（通知の設定が無いと、通知を積まない）
        name = f"cj-{uid()}"
        u = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "viewer"},
                   headers=admin).json()
        uh = login(c, name, "password-1234")
        c.put("/api/notifications/me", json={"mode": "custom", "discord_webhook": f"https://discord.com/api/webhooks/9/{uid()}",
                                             "all_devices": True, "on_change": False, "on_violation": True}, headers=uh)
        try:
            yield {"c": c, "admin": admin}
        finally:
            settle(c)
            c.put("/api/notifications/me", json={"mode": "inherit", "discord_webhook": ""}, headers=uh)
            c.delete(f"/api/users/{u['id']}", headers=admin)


@pytest.fixture
def delay():
    """違反の通知の投入（Celery）を差し替える。テストの中で予約した再検査が終わるまで外さない"""
    with mock.patch.object(worker.send_violation_notification, "delay") as dl:
        yield dl


@pytest.fixture
def made(ctx, delay):
    """テストで作った機器・ルールを、終わったら消す（DB はテストのファイル間で共有されるため）。
    通知の差し替え（delay）を外す前に、予約した再検査が終わるのを待つ"""
    c, admin = ctx["c"], ctx["admin"]
    out = {"devices": [], "rules": []}

    def device(config: str | None = HTTP_ON, platform: str = "arista_eos") -> dict:
        d = c.post("/api/devices/", json=dict(name=f"cj-{uid()}", hostname="192.0.2.40", platform=platform,
                                              username="u", password="p"), headers=admin).json()
        if config:
            cs.save_config(d["id"], config, "test")
        out["devices"].append(d)
        return d

    def rule(**kw) -> dict:
        body = {"name": f"cj-rule-{uid()}", "match_type": "contains", "expect": "absent", "pattern": "ip http server",
                "severity": "high", "platforms": ["arista_eos"], **kw}
        r = c.post("/api/compliance/rules", json=body, headers=admin)
        assert r.status_code == 201, r.text
        out["rules"].append(r.json())
        return {**r.json(), "_body": body}
    try:
        yield device, rule
        wait_checks(c, admin, [r["id"] for r in out["rules"]])
    finally:
        settle(c)
        for r in out["rules"]:
            c.delete(f"/api/compliance/rules/{r['id']}", headers=admin)
        for d in out["devices"]:
            c.delete(f"/api/devices/{d['id']}", headers=admin)


@pytest.fixture
def gate(monkeypatch):
    """印の行（GATE）があるコンフィグの照合を、release まで止める"""
    st = {"started": threading.Event(), "release": threading.Event(), "calls": 0}
    orig = svc.evaluate

    def slow(spec, text, *a, **kw):
        if GATE in text and not st["release"].is_set():
            st["calls"] += 1
            st["started"].set()
            st["release"].wait(20)
        return orig(spec, text, *a, **kw)
    monkeypatch.setattr(svc, "evaluate", slow)
    yield st
    st["release"].set()


def results(c, h, rule_id):
    return {x["device_id"]: x for x in c.get("/api/compliance/results", params={"rule_id": rule_id}, headers=h).json()}


def check_of(c, h, rule_id):
    return {x["id"]: x for x in c.get("/api/compliance/rules", headers=h).json()}[rule_id]["check"]


def notified(dl, rule_name) -> list[str]:
    """投入された違反の通知のうち、このルールの分（機器の ID。1 回の投入ごと・機器ごとに 1 つ）"""
    return sorted(i[0] for call in dl.call_args_list for i in call.args[0] if any(r[0] == rule_name for r in i[1]))


def activity(c, h, device_id, event):
    return c.get("/api/activity/logs", params={"device_id": device_id, "event": event}, headers=h).json()["items"]


# ---------------------------------------------------------------- 応答を待たせない


def test_save_responds_before_checks_and_api_stays_responsive(ctx, made, gate, delay):
    """ルールの保存は、照合の完了を待たずに「予約した」状態で応答する（照合が止まっていても応答が返る＝機器の台数に比例しない）。
    その間もほかの API は応答し、終わると結果の件数がそろう"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    devs = [device() for _ in range(3)]
    t0 = time.monotonic()
    r = rule()
    assert time.monotonic() - t0 < 5  # 止まっている照合を待っていない
    assert r["check"]["state"] in ("pending", "running") and r["fail_count"] == 0
    assert gate["started"].wait(10)
    t0 = time.monotonic()
    assert c.get("/api/health").status_code == 200
    assert c.get("/api/devices/", headers=admin).status_code == 200
    assert c.get("/api/compliance/summary", headers=admin).status_code == 200
    assert time.monotonic() - t0 < 2.0
    chk = check_of(c, admin, r["id"])
    assert chk["state"] == "running" and chk["total"] >= 3 and chk["done"] < chk["total"]
    gate["release"].set()
    after = wait_checks(c, admin, [r["id"]])[r["id"]]
    assert after["fail_count"] >= 3 and after["check"]["finished_at"] and after["check"]["error"] is None
    got = results(c, admin, r["id"])
    assert all(got[d["id"]]["status"] == "fail" for d in devs)
    # 違反の通知は 1 回の投入（3 台）、アクティビティは機器ごとに 1 件（従来どおり）
    mine = {d["id"] for d in devs}
    assert delay.call_count == 1 and [i for i in notified(delay, r["name"]) if i in mine] == sorted(mine)
    assert all(len(activity(c, admin, d["id"], "compliance.violation")) == 1 for d in devs)


# ---------------------------------------------------------------- 重なり


def test_consecutive_saves_keep_newest_content(ctx, made, gate, delay):
    """検査の途中に同じルールを保存し直すと、古い内容での結果は捨て、新しい内容で検査し直す（上書きされない）"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device()
    r = rule()
    assert gate["started"].wait(10)  # 古い内容（違反になるパターン）で照合中
    new = {**r["_body"], "pattern": "no-such-line"}  # 新しい内容では合格
    out = c.put(f"/api/compliance/rules/{r['id']}", json=new, headers=admin).json()
    assert out["check"]["state"] == "pending"
    gate["release"].set()
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"])[d["id"]]["status"] == "pass"
    # 古い内容の結果（違反）は書かれていないので、違反の通知・記録も出ない
    assert notified(delay, r["name"]) == [] and activity(c, admin, d["id"], "compliance.violation") == []


def test_save_then_manual_recheck_notifies_once(ctx, made, gate, delay):
    """保存の直後に「全機器を再検査」しても、違反の通知・記録は 1 回だけ（2 回目の検査は「すでに違反」と見る）"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device()
    r = rule()
    assert gate["started"].wait(10)
    run = c.post("/api/compliance/run", headers=admin).json()
    assert run["scheduled"] is True and run["rules"] >= 1
    assert check_of(c, admin, r["id"])["state"] == "pending"  # 実行中に重ねた予約
    gate["release"].set()
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"])[d["id"]]["status"] == "fail"
    assert notified(delay, r["name"]) == [d["id"]]
    assert len(activity(c, admin, d["id"], "compliance.violation")) == 1


# ---------------------------------------------------------------- 途中の削除・無効化・機器の削除・収集


def test_rule_deleted_during_check_leaves_nothing(ctx, made, gate, delay):
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device()
    r = rule()
    other = rule(name=f"cj-other-{uid()}", pattern="hostname", expect="present")  # 後ろに並んだ予約は続けて検査される
    assert gate["started"].wait(10)
    assert c.delete(f"/api/compliance/rules/{r['id']}", headers=admin).status_code == 204
    gate["release"].set()
    rules = wait_checks(c, admin, [other["id"]])
    assert r["id"] not in rules
    async def rows():
        async with AsyncSessionLocal() as db:
            return (await db.execute(select(ComplianceResult).where(ComplianceResult.rule_id == r["id"]))).all()
    assert asyncio.run(rows()) == []
    assert notified(delay, r["name"]) == [] and activity(c, admin, d["id"], "compliance.violation") == []
    assert results(c, admin, other["id"])[d["id"]]["status"] == "pass" and rules[other["id"]]["check"]["error"] is None


def test_rule_disabled_during_check_leaves_no_results(ctx, made, gate, delay):
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device()
    r = rule()
    assert gate["started"].wait(10)
    out = c.put(f"/api/compliance/rules/{r['id']}", json={**r["_body"], "enabled": False}, headers=admin).json()
    assert out["check"]["state"] == "idle" and out["fail_count"] == 0  # 無効にした時点で結果は消え、予約も取り消す
    gate["release"].set()
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"]) == {}
    assert notified(delay, r["name"]) == [] and activity(c, admin, d["id"], "compliance.violation") == []


def test_device_deleted_during_check(ctx, made, gate, delay):
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d1, d2 = device(), device()
    r = rule()
    assert gate["started"].wait(10)
    assert c.delete(f"/api/devices/{d1['id']}", headers=admin).status_code == 204
    gate["release"].set()
    rules = wait_checks(c, admin, [r["id"]])
    assert rules[r["id"]]["check"]["error"] is None
    got = results(c, admin, r["id"])
    assert d1["id"] not in got and got[d2["id"]]["status"] == "fail"
    assert notified(delay, r["name"]) == [d2["id"]]


def test_collection_during_check_is_not_overwritten(ctx, made, gate, delay):
    """検査が古いコンフィグを読んだあと、収集で新しいコンフィグになり、収集のあとの検査が結果を書いたら、
    古いコンフィグでの結果で上書きしない（違反の通知・記録も出さない）"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device()
    r = rule()
    assert gate["started"].wait(10)  # 古いコンフィグ（違反）を読んで照合中
    cs.save_config(d["id"], HTTP_OFF, "test")  # 収集で直った
    asyncio.run(worker._check_compliance(d["id"]))  # 収集のあとの検査（印が無いので止まらない）
    assert results(c, admin, r["id"])[d["id"]]["status"] == "pass"
    gate["release"].set()
    wait_checks(c, admin, [r["id"]])
    res = results(c, admin, r["id"])[d["id"]]
    assert res["status"] == "pass" and res["commit_hash"] == cs.head_commit_hash(d["id"])
    assert notified(delay, r["name"]) == [] and activity(c, admin, d["id"], "compliance.violation") == []


# ---------------------------------------------------------------- 途中で落ちた場合


async def _set_check(rule_id, **values):
    async with AsyncSessionLocal() as db:
        await db.execute(update(ComplianceRule).where(ComplianceRule.id == rule_id)
                         .values(**values, updated_at=ComplianceRule.updated_at))
        await db.commit()


def test_stale_running_and_pending_are_resumed(ctx, made, delay):
    """backend・worker が検査の途中で落ちて running / pending のまま残っても、生存の印が古くなれば worker の定期処理が
    拾い直して検査する（印が新しいものには手を出さない）"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device(HTTP_ON.replace(GATE, ""))
    a, b, fresh = rule(), rule(), rule()
    wait_checks(c, admin, [a["id"], b["id"], fresh["id"]])
    settle(c)  # 実行役が次の予約を探し終えるまで待つ（下で印を古くした行を、先に取られないように）
    old = utcnow() - jobs.STALE_AFTER - timedelta(seconds=5)
    asyncio.run(_set_check(a["id"], check_state="running", check_token=str(uuid.uuid4()), check_heartbeat_at=old,
                           check_requested_at=old, check_done=0, check_total=1))
    asyncio.run(_set_check(b["id"], check_state="pending", check_token=str(uuid.uuid4()), check_heartbeat_at=old,
                           check_requested_at=old))
    asyncio.run(_set_check(fresh["id"], check_state="running", check_token=str(uuid.uuid4()),
                           check_heartbeat_at=utcnow(), check_requested_at=utcnow()))
    for x in (a, b):  # 止まっていた間に結果が消えていたことにする
        async def drop(rid=x["id"]):
            async with AsyncSessionLocal() as db:
                await db.execute(ComplianceResult.__table__.delete().where(ComplianceResult.rule_id == rid))
                await db.commit()
        asyncio.run(drop())
    assert asyncio.run(worker._resume_compliance_checks()) == 2
    for x in (a, b):
        assert check_of(c, admin, x["id"])["state"] == "idle"
        assert results(c, admin, x["id"])[d["id"]]["status"] == "fail"
    assert check_of(c, admin, fresh["id"])["state"] == "running"  # 動いているものは取らない
    assert asyncio.run(worker._resume_compliance_checks()) == 0
    asyncio.run(_set_check(fresh["id"], check_state="idle"))


def test_failed_check_returns_to_idle_with_reason(ctx, made, monkeypatch, delay):
    """照合が例外になっても「検査中」のまま残らず、理由を残して idle に戻る。以前の結果は消えない。次の保存で直る"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device(HTTP_ON.replace(GATE, ""))
    r = rule()
    wait_checks(c, admin, [r["id"]])

    def boom(*a, **kw):
        raise RuntimeError("照合の失敗")
    with monkeypatch.context() as m:
        m.setattr(svc, "evaluate", boom)
        c.put(f"/api/compliance/rules/{r['id']}", json={**r["_body"], "severity": "low"}, headers=admin)
        chk = wait_checks(c, admin, [r["id"]])[r["id"]]["check"]
    assert chk["state"] == "idle" and "検査に失敗しました" in chk["error"]
    assert results(c, admin, r["id"])[d["id"]]["status"] == "fail"  # 以前の結果が残る
    c.put(f"/api/compliance/rules/{r['id']}", json=r["_body"], headers=admin)
    assert wait_checks(c, admin, [r["id"]])[r["id"]]["check"]["error"] is None


# ---------------------------------------------------------------- まとめて検査・歯止め・互換


def test_manual_recheck_checks_all_rules_in_one_pass(ctx, made, delay):
    """「全機器を再検査」は全ルールを 1 回の検査でまとめる（違反の通知も、以前と同じく 1 回の投入）"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device(HTTP_OFF)
    r1, r2 = rule(), rule(pattern="ip domain lookup")
    wait_checks(c, admin, [r1["id"], r2["id"]])
    cs.save_config(d["id"], "hostname X\nip http server\nip domain lookup\n", "test")
    delay.reset_mock()
    calls = []
    orig = svc.run_checks

    async def spy(*a, **kw):
        calls.append(kw.get("rule_ids"))
        return await orig(*a, **kw)
    with mock.patch.object(svc, "run_checks", spy):
        assert c.post("/api/compliance/run", headers=admin).json()["scheduled"] is True
        wait_checks(c, admin, [r1["id"], r2["id"]])
    assert len(calls) == 1 and {r1["id"], r2["id"]} <= set(calls[0])
    mine = [i for call in delay.call_args_list for i in call.args[0] if i[0] == d["id"]]
    assert delay.call_count == 1 and len(mine) == 1 and {x[0] for x in mine[0][1]} == {r1["name"], r2["name"]}


def test_regex_timeout_still_applies_in_background(ctx, made, monkeypatch, delay):
    """応答のあとの検査でも、照合の時間切れはそのルールの「エラー」になり、検査全体は止まらない"""
    from app.core.config import settings
    monkeypatch.setattr(settings, "COMPLIANCE_REGEX_TIMEOUT", 0.3)
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d = device("hostname r1\n" + "a" * 40 + "\n")
    r = rule(match_type="regex", pattern=r"^(?:a|aa)+c")
    got = wait_checks(c, admin, [r["id"]])[r["id"]]
    assert got["check"]["error"] is None
    res = results(c, admin, r["id"])[d["id"]]
    assert res["status"] == "error" and "0.3 秒" in res["details"][0]


def test_exception_recheck_is_scoped_and_merged(ctx, made, gate, delay):
    """機器単位の例外の再検査はその機器だけ。実行中に重ねた予約は、対象の機器を合わせて検査し直す"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    d1, d2 = device(), device()
    gate["release"].set()
    r = rule()
    wait_checks(c, admin, [r["id"]])
    gate["release"].clear()
    gate["started"].clear()
    ex1 = c.post("/api/compliance/exceptions", json={"rule_id": r["id"], "device_id": d1["id"], "reason": "x"},
                 headers=admin)
    assert ex1.status_code == 201
    assert gate["started"].wait(10)
    calls_before = gate["calls"]
    ex2 = c.post("/api/compliance/exceptions", json={"rule_id": r["id"], "device_id": d2["id"], "reason": "y"},
                 headers=admin)
    assert ex2.status_code == 201 and check_of(c, admin, r["id"])["state"] == "pending"
    gate["release"].set()
    wait_checks(c, admin, [r["id"]])
    got = results(c, admin, r["id"])
    assert got[d1["id"]]["status"] == "exempt" and got[d2["id"]]["status"] == "exempt"
    assert calls_before == 1  # 1 つ目の予約は d1 だけを照合した（全機器ではない）
    for x in (ex1, ex2):
        c.delete(f"/api/compliance/exceptions/{x.json()['id']}", headers=admin)


def test_wait_true_keeps_previous_behavior(ctx, made, delay):
    """?wait=true なら、検査が終わってから結果の件数を入れて応答する（API の利用者の互換用）"""
    c, admin = ctx["c"], ctx["admin"]
    device, _rule = made
    d = device(HTTP_ON.replace(GATE, ""))
    body = {"name": f"cj-wait-{uid()}", "match_type": "contains", "expect": "absent", "pattern": "ip http server",
            "platforms": ["arista_eos"]}
    r = c.post("/api/compliance/rules", params={"wait": "true"}, json=body, headers=admin)
    try:
        assert r.status_code == 201 and r.json()["fail_count"] >= 1 and r.json()["check"]["state"] == "idle"
        assert notified(delay, body["name"]) == [d["id"]]
        run = c.post("/api/compliance/run", params={"wait": "true"}, headers=admin).json()
        assert run["finished"] is True and run["checked"] >= 1 and run["error"] is None
        assert run["new_violations"] == 0 and run["resolved"] == 0  # 2 回目は「すでに違反」
    finally:
        c.delete(f"/api/compliance/rules/{r.json()['id']}", headers=admin)


def test_wait_true_has_time_limit(ctx, made, gate, monkeypatch):
    """?wait=true でも、上限（WAIT_LIMIT）を超えたら検査は続けたまま、検査中の状態で応答する（nginx の時間切れより前に）"""
    c, admin = ctx["c"], ctx["admin"]
    device, _rule = made
    device()
    monkeypatch.setattr(jobs, "WAIT_LIMIT", 0.5)
    body = {"name": f"cj-limit-{uid()}", "match_type": "contains", "expect": "absent", "pattern": "ip http server",
            "platforms": ["arista_eos"]}
    t0 = time.monotonic()
    r = c.post("/api/compliance/rules", params={"wait": "true"}, json=body, headers=admin)
    try:
        assert r.status_code == 201 and r.json()["check"]["state"] == "running"
        run = c.post("/api/compliance/run", params={"wait": "true"}, headers=admin).json()
        assert run["finished"] is False and run["checked"] is None and run["new_violations"] is None
        assert time.monotonic() - t0 < 10
        gate["release"].set()
        assert wait_checks(c, admin, [r.json()["id"]])[r.json()["id"]]["fail_count"] >= 1  # 検査は続いて終わる
    finally:
        gate["release"].set()
        c.delete(f"/api/compliance/rules/{r.json()['id']}", headers=admin)


def test_heartbeat_is_written_during_long_evaluation(ctx, made, gate, monkeypatch):
    """1 台の照合が長くても、照合の途中で生存の印を書く（止まったとみなされて二重に検査が走らないように）"""
    device, rule = made
    monkeypatch.setattr(jobs, "BEAT_EVERY", 0.2)
    device()
    r = rule()
    assert gate["started"].wait(10)

    async def beat():
        async with AsyncSessionLocal() as db:
            return (await db.execute(select(ComplianceRule.check_heartbeat_at, ComplianceRule.check_done)
                                     .where(ComplianceRule.id == r["id"]))).one()
    first = asyncio.run(beat())
    end = time.monotonic() + 10
    while asyncio.run(beat())[0] == first[0] and time.monotonic() < end:
        time.sleep(0.1)
    second = asyncio.run(beat())
    assert second[0] > first[0] and second[1] == first[1]  # 照合は進んでいないが、印は新しくなる
    gate["release"].set()


# ---------------------------------------------------------------- 例外の変更と、長い検査の重なり


def _start_long_check(device_ids, rule_id):
    """長い検査 W（worker のスケジュールの再検査などの代わり）を別のスレッドで始める。

    W はルール・例外を読み込んだあと、コンフィグを 1 台も読まないうちに（最初の進み具合の報告で）release まで止まる。
    コンフィグはすべて、このあと割り込む検査 B より後に読む（「B が先に読み、W があとから読む」場面を必ず作る）
    """
    st = {"started": threading.Event(), "release": threading.Event(), "out": {}}

    async def progress(done, total):
        if not st["started"].is_set():
            st["started"].set()
            await asyncio.to_thread(st["release"].wait, 20)

    def run():
        async def main():
            async with AsyncSessionLocal() as db:
                r = await svc.run_checks(db, device_ids=device_ids, rule_ids=[rule_id], progress=progress,
                                         actor="long", ref="ref-long")
                await db.commit()
                return r
        st["out"]["r"] = asyncio.run(main())
    st["thread"] = threading.Thread(target=run)
    st["thread"].start()
    return st


def test_exception_added_during_long_check_is_not_overwritten(ctx, made, delay):
    """長い検査 W が例外を読み込んだあとに例外が追加され、追加した側の再検査 B が先に機器 X を書いても、
    W（古い例外の内容）の結果で上書きしない。W は違反の通知・記録も出さない"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    x = device(HTTP_ON.replace(GATE, ""))
    r = rule()
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"])[x["id"]]["status"] == "fail"
    delay.reset_mock()
    w = _start_long_check([x["id"]], r["id"])
    assert w["started"].wait(10)  # W は例外を読み込み、コンフィグを読む前で止まっている
    ex = c.post("/api/compliance/exceptions", json={"rule_id": r["id"], "device_id": x["id"], "reason": "更改予定"},
                headers=admin)
    assert ex.status_code == 201, ex.text
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"])[x["id"]]["status"] == "exempt"  # B が書いた
    w["release"].set()
    w["thread"].join(20)
    assert w["out"]["r"]["checked"] == 0  # 照合に使った例外が変わったので、W はこの組を書かない
    assert results(c, admin, r["id"])[x["id"]]["status"] == "exempt"  # W（例外なし＝違反）で上書きされない
    assert notified(delay, r["name"]) == []
    assert [a["event"] for a in activity(c, admin, x["id"], "compliance.violation") if a.get("ref") == "ref-long"] == []


def test_exception_expired_during_long_check_is_not_overwritten(ctx, made, delay):
    """長い検査 W が（まだ有効な）例外を読み込んだあとに例外の期限が切れ、期限切れの再検査 B が機器 X を違反にしたら、
    W（古い例外の内容＝除外）の結果で上書きしない。違反の通知は B の 1 回だけ"""
    from app.models.compliance import ComplianceException
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    x = device(HTTP_ON.replace(GATE, ""))
    r = rule()
    ex = c.post("/api/compliance/exceptions", json={"rule_id": r["id"], "device_id": x["id"], "reason": "期限付き",
                                                    "expires_at": "2099-01-01T00:00:00Z"}, headers=admin).json()
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"])[x["id"]]["status"] == "exempt"
    delay.reset_mock()
    w = _start_long_check([x["id"]], r["id"])
    assert w["started"].wait(10)

    async def expire_and_recheck():
        async with AsyncSessionLocal() as db:
            e = await db.get(ComplianceException, ex["id"])
            e.expires_at = utcnow() - timedelta(seconds=1)
            await db.commit()
        async with AsyncSessionLocal() as db:
            return await svc.recheck_expired_exceptions(db)
    assert asyncio.run(expire_and_recheck()) == 1
    assert results(c, admin, r["id"])[x["id"]]["status"] == "fail"
    assert notified(delay, r["name"]) == [x["id"]]
    w["release"].set()
    w["thread"].join(20)
    assert w["out"]["r"]["checked"] == 0  # 照合に使った例外が変わったので、W はこの組を書かない
    assert results(c, admin, r["id"])[x["id"]]["status"] == "fail"  # W（除外）で上書きされない
    assert notified(delay, r["name"]) == [x["id"]]  # 通知は 1 回のまま
    # W の「除外」の記録も出ない（W の記録は ref で分かる）
    assert [a for a in activity(c, admin, x["id"], "compliance.exempted") if a.get("ref") == "ref-long"] == []


# ---------------------------------------------------------------- API の停止・起動


def test_shutdown_during_check_returns_to_pending_and_next_start_finishes(ctx, made, gate):
    """検査の途中で API（TestClient）を閉じると、取っていた予約を pending に戻し（running を残さない）、
    次の起動で検査が終わる"""
    c, admin = ctx["c"], ctx["admin"]
    device, _rule = made
    d = device()
    body = {"name": f"cj-stop-{uid()}", "match_type": "contains", "expect": "absent", "pattern": "ip http server",
            "platforms": ["arista_eos"]}
    with TestClient(app) as c2:
        r = c2.post("/api/compliance/rules", json=body, headers=login(c2, "admin", "initial-pass-123")).json()
        assert gate["started"].wait(10)  # c2 のループの実行役が照合中
    try:
        async def state():
            async with AsyncSessionLocal() as db:
                return (await db.execute(select(ComplianceRule.check_state, ComplianceRule.check_heartbeat_at)
                                         .where(ComplianceRule.id == r["id"]))).one()
        st, beat = asyncio.run(state())
        assert st == "pending" and beat < utcnow() - jobs.STALE_AFTER  # 印を古くしてあるので、worker もすぐ拾える
        gate["release"].set()
        with TestClient(app) as c3:  # 次の起動（lifespan）で拾って検査する
            h3 = login(c3, "admin", "initial-pass-123")
            got = wait_checks(c3, h3, [r["id"]])[r["id"]]
            assert got["check"]["state"] == "idle" and got["fail_count"] >= 1
            assert results(c3, h3, r["id"])[d["id"]]["status"] == "fail"
            settle(c3)
    finally:
        gate["release"].set()
        c.delete(f"/api/compliance/rules/{r['id']}", headers=admin)


# ---------------------------------------------------------------- 例外の変更を、書き込みの前に読み直す


async def _add_exception(rule_id, device_id, expires_at=None):
    from app.models.compliance import ComplianceException
    async with AsyncSessionLocal() as db:
        e = ComplianceException(rule_id=rule_id, device_id=device_id, reason="途中で登録", expires_at=expires_at)
        db.add(e)
        await db.commit()
        return e.id


@pytest.mark.parametrize("before", ["none", "pass"])
def test_exception_added_before_long_check_writes_no_false_violation(ctx, made, delay, before):
    """先に始まった検査 W の途中で例外が登録され、W が（例外を登録した側の検査より）先に書く場合も、W は古い例外の内容で
    「違反」を記録・通知しない（その組は書かない）。前の結果が無い・合格のどちらでも。最後の結果は例外を反映する"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    r = rule()
    wait_checks(c, admin, [r["id"]])
    clean = HTTP_OFF
    x = device(clean if before == "pass" else None)
    if before == "pass":
        asyncio.run(worker._check_compliance(x["id"]))
        assert results(c, admin, r["id"])[x["id"]]["status"] == "pass"
    cs.save_config(x["id"], HTTP_ON.replace(GATE, ""), "test")  # 違反するコンフィグ（まだ検査していない）
    delay.reset_mock()
    w = _start_long_check([x["id"]], r["id"])
    assert w["started"].wait(10)  # W は例外を読み込んだあと
    asyncio.run(_add_exception(r["id"], x["id"]))  # 例外の登録（登録した側の検査は、まだ走らせない）
    w["release"].set()
    w["thread"].join(20)
    assert w["out"]["r"]["checked"] == 0 and w["out"]["r"]["new_violations"] == 0
    got = results(c, admin, r["id"]).get(x["id"])
    assert (got or {}).get("status") == ("pass" if before == "pass" else None)  # 以前の結果のまま
    assert notified(delay, r["name"]) == [] and activity(c, admin, x["id"], "compliance.violation") == []
    # 例外を登録した側の検査（ここでは全機器の再検査）が書く
    c.post("/api/compliance/run", headers=admin)
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"])[x["id"]]["status"] == "exempt"
    assert notified(delay, r["name"]) == [] and activity(c, admin, x["id"], "compliance.violation") == []


def test_exception_expiring_during_long_check_is_not_written(ctx, made, delay, monkeypatch):
    """照合に使った例外が、書き込みの前に期限切れになった（行は変わらない）組は書かない（期限切れの再検査が書く）。
    実時間を待たず、W が止まっている間に compliance のモジュールの時計を先へ進めて期限を過ぎさせる"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    x = device(HTTP_ON.replace(GATE, ""))
    r = rule()
    expires = utcnow() + timedelta(hours=1)
    asyncio.run(_add_exception(r["id"], x["id"], expires_at=expires))
    c.post("/api/compliance/run", headers=admin)
    wait_checks(c, admin, [r["id"]])
    settle(c)
    first = results(c, admin, r["id"])[x["id"]]
    assert first["status"] == "exempt"
    w = _start_long_check([x["id"]], r["id"])
    assert w["started"].wait(10)  # W は（まだ有効な）例外を読み込んだあと
    monkeypatch.setattr(svc, "utcnow", lambda: expires + timedelta(seconds=1))  # 書き込みの前に期限が過ぎる
    w["release"].set()
    w["thread"].join(20)
    monkeypatch.undo()
    assert w["out"]["r"]["checked"] == 0
    assert results(c, admin, r["id"])[x["id"]]["checked_at"] == first["checked_at"]  # W は書いていない


def test_exceptions_are_read_once_for_matching_and_comparison(ctx, made, delay, monkeypatch):
    """照合に使う例外と、書き込みの前に比べる例外の集合は、照合の始めの同じ 1 回の読み込みから作る
    （始めに 2 回読むと、その間の登録・削除を見落とす）。_exception_versions は書き込みの前の 1 回だけ"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    x = device(HTTP_ON.replace(GATE, ""))
    r = rule()
    wait_checks(c, admin, [r["id"]])
    settle(c)
    calls = []
    orig = svc._exception_versions

    async def spy(*a, **kw):
        calls.append(1)
        return await orig(*a, **kw)
    monkeypatch.setattr(svc, "_exception_versions", spy)
    delay.reset_mock()
    w = _start_long_check([x["id"]], r["id"])
    assert w["started"].wait(10)  # 例外を読み込んだあと・照合の前
    assert calls == []
    asyncio.run(_add_exception(r["id"], x["id"]))  # 読み込んだ直後に登録
    w["release"].set()
    w["thread"].join(20)
    assert calls == [1] and w["out"]["r"]["checked"] == 0  # 変化を見つけて書かない
    assert notified(delay, r["name"]) == []


async def _drop_exceptions(rule_id):
    from app.models.compliance import ComplianceException
    async with AsyncSessionLocal() as db:
        await db.execute(ComplianceException.__table__.delete().where(ComplianceException.rule_id == rule_id))
        await db.commit()


def test_exception_deleted_during_long_check_notifies_once(ctx, made, delay):
    """例外の削除で違反に戻るとき、先に始まった検査 W（例外あり＝除外）が先に書いても、W は書かず、
    削除した側の検査が違反にして、違反の通知は 1 回だけ出る"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    x = device(HTTP_ON.replace(GATE, ""))
    r = rule()
    wait_checks(c, admin, [r["id"]])  # ルールの作成で始まる初回の検査を待つ（待たないと、例外の登録との前後で違反の記録の数が変わる）
    settle(c)
    asyncio.run(_add_exception(r["id"], x["id"]))
    c.post("/api/compliance/run", headers=admin)
    wait_checks(c, admin, [r["id"]])
    settle(c)
    assert results(c, admin, r["id"])[x["id"]]["status"] == "exempt"
    delay.reset_mock()
    before = len(activity(c, admin, x["id"], "compliance.violation"))  # ここまでの違反の記録（初回の検査の分を含みうる）
    w = _start_long_check([x["id"]], r["id"])
    assert w["started"].wait(10)
    asyncio.run(_drop_exceptions(r["id"]))  # 削除（削除した側の検査は、まだ走らせない）
    w["release"].set()
    w["thread"].join(20)
    assert w["out"]["r"]["checked"] == 0
    assert results(c, admin, r["id"])[x["id"]]["status"] == "exempt"
    c.post("/api/compliance/run", headers=admin)  # 削除した側の検査の代わり
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"])[x["id"]]["status"] == "fail"
    assert notified(delay, r["name"]) == [x["id"]]
    assert len(activity(c, admin, x["id"], "compliance.violation")) == before + 1


def test_exception_added_on_failing_pair_during_long_check(ctx, made, delay):
    """前の結果が違反の組に例外を登録し、W が先に書く場合: W は書かず、登録した側の検査が除外にする
    （違反の通知は出ず、「除外」の記録は 1 件）"""
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    x = device(HTTP_ON.replace(GATE, ""))
    r = rule()
    wait_checks(c, admin, [r["id"]])
    settle(c)
    assert results(c, admin, r["id"])[x["id"]]["status"] == "fail"
    delay.reset_mock()
    w = _start_long_check([x["id"]], r["id"])
    assert w["started"].wait(10)
    asyncio.run(_add_exception(r["id"], x["id"]))
    w["release"].set()
    w["thread"].join(20)
    assert w["out"]["r"]["checked"] == 0
    c.post("/api/compliance/run", headers=admin)
    wait_checks(c, admin, [r["id"]])
    assert results(c, admin, r["id"])[x["id"]]["status"] == "exempt"
    assert notified(delay, r["name"]) == []
    assert len(activity(c, admin, x["id"], "compliance.exempted")) == 1


# ---------------------------------------------------------------- 横取り・停止の合図・結果の知らせ


async def _state(rule_id):
    async with AsyncSessionLocal() as db:
        return (await db.execute(select(ComplianceRule.check_state, ComplianceRule.check_started_at,
                                        ComplianceRule.check_token).where(ComplianceRule.id == rule_id))).one()


def test_stolen_claim_is_not_overwritten_by_original_runner(ctx, made, delay):
    """生存の印が古くなってほかの実行役が取り直したら、元の実行役の生存の印・停止の書き戻し・完了は状態を変えない"""
    from app.core.database import AsyncSessionLocal as factory
    c, admin = ctx["c"], ctx["admin"]
    device, rule = made
    device(HTTP_ON.replace(GATE, ""))
    r = rule()
    wait_checks(c, admin, [r["id"]])
    settle(c)

    async def scenario():
        async with factory() as db:
            await jobs.request_checks(db, [r["id"]], actor="admin")  # 予約だけ（実行役は起こさない）
            await db.commit()
        token, stamp1, claimed = await jobs._claim(factory, False)
        assert [x[0] for x in claimed] == [r["id"]]
        old = utcnow() - jobs.STALE_AFTER - timedelta(seconds=5)
        await _set_check(r["id"], check_heartbeat_at=old)  # 元の実行役が止まったように見える
        token2, stamp2, claimed2 = await jobs._claim(factory, True)  # worker が取り直す
        assert token2 == token and stamp2 != stamp1 and [x[0] for x in claimed2] == [r["id"]]
        # 元の実行役: 生存の印・停止の書き戻し・検査（完了）のどれも、状態を変えない
        assert await jobs._touch(factory, token, stamp1, [r["id"]]) == 0
        await jobs._release(factory, token, stamp1, [r["id"]])
        await jobs._execute(factory, token, stamp1, claimed)
        st = await _state(r["id"])
        assert st[0] == "running" and st[1] == stamp2
        # 取り直した側は、ふつうに終えられる
        await jobs._execute(factory, token2, stamp2, claimed2)
        assert (await _state(r["id"]))[0] == "idle"
    asyncio.run(scenario())


def test_wait_for_stops_when_shutdown_starts(ctx, made):
    """wait=true の待ちは、API の停止（lifespan の後片付け）が始まったら切り上げる"""
    c, admin = ctx["c"], ctx["admin"]
    _device, rule = made
    r = rule()
    wait_checks(c, admin, [r["id"]])
    settle(c)

    async def scenario():
        await _set_check(r["id"], check_state="pending", check_token="t-stop", check_heartbeat_at=utcnow())
        try:
            t0 = time.monotonic()
            waiter = asyncio.create_task(jobs.wait_for("t-stop", [r["id"]], 30))
            await asyncio.sleep(0.3)
            assert not waiter.done()
            await jobs.shutdown()
            assert await asyncio.wait_for(waiter, 5) is None
            assert time.monotonic() - t0 < 5
        finally:
            await _set_check(r["id"], check_state="idle", check_token=None)
    asyncio.run(scenario())


def test_wait_for_waits_briefly_for_result_after_idle(ctx, made):
    """実行役が idle を書いてから結果を知らせるまでの間に待つ側が idle を見ても、知らせを少し待って件数を返す"""
    c, admin = ctx["c"], ctx["admin"]
    _device, rule = made
    r = rule()
    wait_checks(c, admin, [r["id"]])

    async def scenario():
        loop = asyncio.get_running_loop()
        fut = jobs._waiters.setdefault("t-late", loop.create_future())
        loop.call_later(0.3, fut.set_result, {"checked": 7})
        return await jobs.wait_for("t-late", [r["id"]], 5)  # ルールは idle（終わっている）
    assert asyncio.run(scenario()) == {"checked": 7}


def test_wait_result_is_none_when_part_of_the_job_was_lost(ctx, monkeypatch):
    """?wait=true: まとまりの 1 つでも予約を見失った（_Lost）ら、件数の一部だけを返さず None（応答は finished=false・
    件数 null。続きはルールの check の状態で分かる）。全部終われば件数を返す"""
    calls = []

    async def fake_run_checks(db, device_ids=None, rule_ids=None, actor=None, progress=None):
        calls.append(actor)
        if actor == "lost":
            raise jobs._Lost
        return {"devices": 3, "rules": len(rule_ids), "checked": 3, "new_violations": 1, "resolved": 0}
    monkeypatch.setattr(svc, "run_checks", fake_run_checks)

    async def go(claimed):
        token = f"tok-{uid()}"
        loop = asyncio.get_running_loop()
        fut = jobs._waiters.setdefault(token, loop.create_future())
        try:
            await jobs._execute(AsyncSessionLocal, token, utcnow(), claimed)
            return fut.result() if fut.done() else "unset"
        finally:
            jobs._waiters.pop(token, None)

    ok = asyncio.run(go([(str(uuid.uuid4()), None, "a"), (str(uuid.uuid4()), None, "b")]))
    assert ok["checked"] == 6 and ok["new_violations"] == 2 and ok["error"] is None
    partial = asyncio.run(go([(str(uuid.uuid4()), None, "a"), (str(uuid.uuid4()), None, "lost")]))
    assert partial is None and calls[-2:] == ["a", "lost"]
