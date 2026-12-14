"""機器の一覧のページ分け（limit・offset・X-Total-Count）と、一覧の問い合わせの回数（台数に比例しないこと）

テスト用の DB はファイル間で共有されるので、作った機器・ルール・結果は必ず消す
"""
import asyncio
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, event

from app.core.database import AsyncSessionLocal, engine
from app.core.timeutil import utcnow
from app.main import app
from app.models.compliance import ComplianceResult, ComplianceRule
from app.models.device import ConfigSnapshot


def login(c, u, p):
    return {"Authorization": "Bearer " + c.post("/api/auth/token", data={"username": u, "password": p}).json()["access_token"]}


@pytest.fixture
def env():
    """admin のクライアントと、作った機器の ID の一覧（終わったら機器・ルールを消す）"""
    with TestClient(app) as c:
        admin = login(c, "admin", "initial-pass-123")
        e = {"c": c, "admin": admin, "t": uuid.uuid4().hex[:6], "ids": [], "rule": None}
        yield e
        if e["rule"]:
            async def rm():
                async with AsyncSessionLocal() as db:
                    await db.execute(delete(ComplianceResult).where(ComplianceResult.rule_id == e["rule"]))
                    await db.execute(delete(ComplianceRule).where(ComplianceRule.id == e["rule"]))
                    await db.commit()
            asyncio.run(rm())
        for i in e["ids"]:
            c.delete(f"/api/devices/{i}", headers=admin)


def make(e, n: int, tags=None) -> list[dict]:
    out = []
    start = len(e["ids"])
    for i in range(start, start + n):
        r = e["c"].post("/api/devices/", json=dict(
            name=f"pg{i:03d}-{e['t']}", hostname=f"192.0.2.{i % 250 + 1}", platform="cisco_ios", username="u",
            password="p", tags=(tags or (lambda i: []))(i)), headers=e["admin"])
        assert r.status_code == 201, r.text
        e["ids"].append(r.json()["id"])
        out.append(r.json())
    return out


def mine(e, rows):
    return [d for d in rows if d["name"].endswith(f"-{e['t']}")]


def test_省略すると全件で_ヘッダーも付かない(env):
    make(env, 6)
    r = env["c"].get("/api/devices/", headers=env["admin"])
    assert r.status_code == 200 and "x-total-count" not in r.headers
    names = [d["name"] for d in r.json()]
    assert names == sorted(names)
    assert len(mine(env, r.json())) == 6


def test_limitとoffsetで切り出し_全件数がヘッダーに入る(env):
    make(env, 6)
    full = env["c"].get("/api/devices/", headers=env["admin"]).json()
    total = len(full)
    r = env["c"].get("/api/devices/?limit=4&offset=2", headers=env["admin"])
    assert r.status_code == 200
    assert r.headers["x-total-count"] == str(total)
    assert r.json() == full[2:6]
    # limit だけ・offset だけ
    r = env["c"].get("/api/devices/?limit=3", headers=env["admin"])
    assert r.json() == full[:3] and r.headers["x-total-count"] == str(total)
    r = env["c"].get("/api/devices/?offset=5", headers=env["admin"])
    assert r.json() == full[5:] and r.headers["x-total-count"] == str(total)
    # 範囲を超える offset は空の配列
    r = env["c"].get(f"/api/devices/?limit=10&offset={total + 5}", headers=env["admin"])
    assert r.status_code == 200 and r.json() == [] and r.headers["x-total-count"] == str(total)


def test_ページをつなぐと全件になり_順番が安定している(env):
    make(env, 7)
    full = env["c"].get("/api/devices/", headers=env["admin"]).json()
    got = []
    for off in range(0, len(full), 3):
        got += env["c"].get(f"/api/devices/?limit=3&offset={off}", headers=env["admin"]).json()
    assert got == full


def test_絞り込みのあとの件数で切り出す(env):
    t = env["t"]
    make(env, 6, tags=lambda i: [f"pgtag{t}"] if i % 2 == 0 else [])
    h = env["admin"]
    r = env["c"].get(f"/api/devices/?tag=pgtag{t}&limit=2&offset=1", headers=h)
    assert r.status_code == 200 and r.headers["x-total-count"] == "3"
    all_tagged = env["c"].get(f"/api/devices/?tag=pgtag{t}", headers=h).json()
    assert len(all_tagged) == 3 and "x-total-count" not in env["c"].get(f"/api/devices/?tag=pgtag{t}", headers=h).headers
    assert r.json() == all_tagged[1:3]
    r = env["c"].get(f"/api/devices/?owner=存在しない担当{t}&limit=5", headers=h)
    assert r.json() == [] and r.headers["x-total-count"] == "0"


@pytest.mark.parametrize("q", ["limit=0", "limit=501", "limit=-1", "limit=abc", "offset=-1", "offset=100001", "offset=x"])
def test_範囲外の値は422(env, q):
    assert env["c"].get(f"/api/devices/?{q}", headers=env["admin"]).status_code == 422


def test_上限の500は通る(env):
    assert env["c"].get("/api/devices/?limit=500", headers=env["admin"]).status_code == 200


def test_台帳CSVはページ分けしない(env):
    make(env, 4)
    r = env["c"].get("/api/devices/export?limit=1&offset=1", headers=env["admin"])
    assert r.status_code == 200 and "x-total-count" not in r.headers
    assert sum(1 for line in r.text.splitlines() if env["t"] in line) == 4


def test_閲覧者もAPIトークンもページ分けできる(env):
    make(env, 3)
    c = env["c"]
    tok = c.post("/api/auth/tokens", json={"name": f"pg-{env['t']}", "scope": "read", "days": 1, "password": "initial-pass-123"}, headers=env["admin"])
    assert tok.status_code == 201, tok.text
    h = {"Authorization": "Bearer " + tok.json()["token"]}
    r = c.get("/api/devices/?limit=2", headers=h)
    assert r.status_code == 200 and len(r.json()) == 2 and int(r.headers["x-total-count"]) >= 3
    c.delete(f"/api/auth/tokens/{tok.json()['id']}", headers=env["admin"])


# ---------------------------------------------------------------- 問い合わせの回数


def count_selects(fn) -> int:
    n = [0]

    def cb(conn, cursor, statement, *args):
        if statement.lstrip().upper().startswith("SELECT"):
            n[0] += 1
    event.listen(engine.sync_engine, "before_cursor_execute", cb)
    try:
        fn()
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", cb)
    return n[0]


def seed_results(e, devs: list[dict]):
    """検査の結果と変更の世代を、機器ごとに入れる（一覧が機器ごとに引かないことを確かめる用）"""
    async def go():
        async with AsyncSessionLocal() as db:
            if not e["rule"]:
                rule = ComplianceRule(name=f"pg-rule-{e['t']}", match_type="regex", expect="absent", pattern="x",
                                      platforms='["cisco_ios"]')
                db.add(rule)
                await db.flush()
                e["rule"] = rule.id
            for d in devs:
                db.add(ComplianceResult(device_id=d["id"], rule_id=e["rule"], status="fail", detail='["1: x"]'))
                for k, ch in enumerate(("a", "b")):
                    db.add(ConfigSnapshot(device_id=d["id"], commit_hash=ch * 39 + str(k), lines_added=1, lines_removed=0,
                                          collected_at=utcnow() - timedelta(hours=k + 1)))
            await db.commit()
    asyncio.run(go())


PATHS = ["/api/devices/", "/api/devices/?limit=50&offset=0", "/api/devices/?tag=zz", "/api/devices/export",
         "/api/device-groups/", "/api/dashboard", "/api/compliance/results", "/api/configs/reviews?state=all&days=0"]


def test_一覧の問い合わせの回数は機器の台数に比例しない(env):
    c, h = env["c"], env["admin"]

    def counts():
        out = {}
        for p in PATHS:
            def call(p=p):
                r = c.get(p, headers=h)
                assert r.status_code == 200, (p, r.status_code, r.text[:200])
            out[p] = count_selects(call)
        return out
    first = make(env, 5, tags=lambda i: [f"pgq{i % 3}{env['t']}"])
    seed_results(env, first)
    few = counts()
    more = make(env, 35, tags=lambda i: [f"pgq{i % 3}{env['t']}", "共通"])
    seed_results(env, more)
    many = counts()
    assert few == many, {p: (few[p], many[p]) for p in PATHS if few[p] != many[p]}
