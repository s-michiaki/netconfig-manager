"""システムの状態の確認と、異常の通知（ウォッチドッグ）"""
import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.timeutil import utcnow
from app.main import app
from app.models.device import CollectLog
from app.services import login_limit, notify, system

SLACK = "https://hooks.slack.com/services/T000/B000/systemtest"


def token(c, user, pw):
    return {"Authorization": "Bearer " + c.post("/api/auth/token", data={"username": user, "password": pw}).json()["access_token"]}


@pytest.fixture
def ctx(monkeypatch):
    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: ["celery@test"])
    real_disk = system.check_disk
    # テストを動かす環境のディスクの空きに左右されないようにする
    monkeypatch.setattr(system, "check_disk", lambda: system.Component("disk", "ディスクの空き", "ok", "ok"))
    sent = []
    monkeypatch.setattr(notify, "send_webhook", lambda kind, url, payload: sent.append((kind, url, payload)) and None)
    with TestClient(app) as c:
        admin = token(c, "admin", "initial-pass-123")
        yield {"c": c, "admin": admin, "sent": sent, "real_disk": real_disk}


def beat(now=None):
    asyncio.run(login_limit.client().set(system.HEARTBEAT_KEY, (now or utcnow()).isoformat()))


def tick(wd, now=None):
    async def run():
        async with AsyncSessionLocal() as db:
            return await wd.tick(db, now)
    return asyncio.run(run())


def by_key(c, admin):
    r = c.get("/api/system/status", headers=admin)
    assert r.status_code == 200
    return r.json(), {x["key"]: x for x in r.json()["components"]}


def test_status_and_permission(ctx):
    c, admin = ctx["c"], ctx["admin"]
    name = f"sysv-{uuid.uuid4().hex[:6]}"
    c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "viewer"}, headers=admin)
    assert c.get("/api/system/status", headers=token(c, name, "password-1234")).status_code == 403
    # スケジューラーからの定期実行がまだ届いていない
    data, comp = by_key(c, admin)
    assert comp["db"]["status"] == comp["redis"]["status"] == comp["worker"]["status"] == "ok"
    assert comp["beat"]["status"] == "error" and data["overall"] == "error"
    assert comp["cert"]["status"] == "unknown"
    disk = ctx["real_disk"]()
    assert disk.status in ("ok", "warn", "error") and disk.detail["volumes"][0]["total_gb"] > 0
    beat()
    data, comp = by_key(c, admin)
    assert comp["beat"]["status"] == "ok"
    beat(utcnow() - timedelta(minutes=10))  # 定期実行が 10 分前で止まっている
    assert by_key(c, admin)[1]["beat"]["status"] == "error"


def test_worker_down_and_redis_down(ctx, monkeypatch):
    c, admin = ctx["c"], ctx["admin"]
    beat()
    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: [])
    comp = by_key(c, admin)[1]
    assert comp["worker"]["status"] == "error" and comp["beat"]["status"] == "unknown"

    def broken(timeout=1.5):  # 依存パッケージの不具合で Celery が Redis に接続できない（kombu 5.7.0 で実際に起きた）
        raise ModuleNotFoundError("No module named 'packaging'")
    monkeypatch.setattr(system, "ping_workers", broken)
    w = by_key(c, admin)[1]["worker"]
    assert w["status"] == "error" and "packaging" in w["summary"]

    class Down:
        async def ping(self):
            raise RedisConnectionError("down")
        hgetall = hset = ttl = ping

        async def get(self, *a, **k):  # 無操作の確認（services/idle.py）も同じ Redis を使う
            raise RedisConnectionError("down")
        set = eval = get

        async def exists(self, *keys):
            raise RedisConnectionError("down")

        def pipeline(self, **kw):
            raise RedisConnectionError("down")
    monkeypatch.setattr(login_limit, "_client", Down())
    comp = by_key(c, admin)[1]
    assert comp["redis"]["status"] == "error" and comp["worker"]["status"] == "unknown"


def test_stale_devices(ctx, monkeypatch):
    c, admin = ctx["c"], ctx["admin"]
    monkeypatch.setattr(settings, "SYSTEM_STALE_DAYS", 7)
    names = [f"stale-{uuid.uuid4().hex[:6]}" for _ in range(2)]
    ids = [c.post("/api/devices/", json=dict(name=n, hostname="10.7.0.1", platform="cisco_ios", username="u", password="p"),
                  headers=admin).json()["id"] for n in names]

    async def add_log(device_id, days_ago):
        async with AsyncSessionLocal() as db:
            at = utcnow() - timedelta(days=days_ago)
            db.add(CollectLog(device_id=device_id, status="success", started_at=at, finished_at=at))
            await db.commit()
    asyncio.run(add_log(ids[0], 10))  # 10 日前に成功したきり
    asyncio.run(add_log(ids[1], 1))
    col = by_key(c, admin)[1]["collect"]
    stale = [d["name"] for d in col["detail"]["devices"]]
    assert col["status"] == "warn" and names[0] in stale and names[1] not in stale
    # 無効にした機器は対象外
    c.put(f"/api/devices/{ids[0]}", json={"is_active": False}, headers=admin)
    assert names[0] not in [d["name"] for d in by_key(c, admin)[1]["collect"]["detail"]["devices"]]
    monkeypatch.setattr(settings, "SYSTEM_STALE_DAYS", 0)
    assert by_key(c, admin)[1]["collect"]["status"] == "ok"


def test_watchdog_alerts_once_and_recovers(ctx, monkeypatch):
    c, admin, sent = ctx["c"], ctx["admin"], ctx["sent"]
    monkeypatch.setattr(settings, "SYSTEM_STALE_DAYS", 0)
    monkeypatch.setattr(settings, "SYSTEM_ALERT_AFTER_MIN", 10)
    # 通知先: 対象の機器グループを絞っていても、システムの異常は届く
    r = c.put("/api/notifications/me", json={"mode": "custom", "slack_webhook": SLACK, "all_devices": False,
                                             "include_ungrouped": True, "on_change": False, "on_system": True}, headers=admin)
    assert r.status_code == 200, r.text
    beat()
    wd, t0 = system.Watchdog(), utcnow()
    assert tick(wd, t0) == [] and not sent
    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: [])  # worker が止まった
    assert tick(wd, t0 + timedelta(minutes=1)) == []  # 一時的な停止（再起動中など）では通知しない
    assert tick(wd, t0 + timedelta(minutes=9)) == [] and not sent
    assert tick(wd, t0 + timedelta(minutes=11)) == [("worker", "alert")]
    assert len(sent) == 1 and "worker" in sent[0][2]["text"] and "システムの異常" in sent[0][2]["text"]
    assert tick(wd, t0 + timedelta(minutes=12)) == [] and len(sent) == 1  # 同じ異常は繰り返し通知しない
    # API を再起動しても（状態は Redis にある）、同じ通知を繰り返さない
    wd2 = system.Watchdog()
    tick(wd2, t0 + timedelta(minutes=13))
    assert tick(wd2, t0 + timedelta(minutes=30)) == [] and len(sent) == 1
    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: ["celery@test"])
    beat(t0 + timedelta(minutes=31))
    assert tick(wd2, t0 + timedelta(minutes=31)) == [("worker", "recovered")]
    assert len(sent) == 2 and "復旧" in sent[1][2]["text"]
    acts = c.get("/api/activity/logs", params={"category": "system", "limit": 20}, headers=admin).json()
    events = [x["event"] for x in (acts["items"] if isinstance(acts, dict) else acts)]
    assert "system.alert" in events and "system.recovered" in events
    # on_system を外した設定には送らない
    c.put("/api/notifications/me", json={"mode": "custom", "slack_webhook": SLACK, "on_change": True, "on_system": False},
          headers=admin)
    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: [])
    wd3 = system.Watchdog()
    tick(wd3, t0 + timedelta(minutes=40))
    assert tick(wd3, t0 + timedelta(minutes=55)) == [("worker", "alert")] and len(sent) == 2
    c.put("/api/notifications/me", json={"mode": "off", "slack_webhook": ""}, headers=admin)  # ほかのテストに残さない


def test_watchdog_stale_devices_and_cert(ctx, monkeypatch):
    c, admin, sent = ctx["c"], ctx["admin"], ctx["sent"]
    monkeypatch.setattr(settings, "SYSTEM_STALE_DAYS", 7)
    c.put("/api/notifications/me", json={"mode": "custom", "slack_webhook": SLACK, "on_change": False, "on_system": True},
          headers=admin)
    beat()
    name = f"old-{uuid.uuid4().hex[:6]}"
    c.post("/api/devices/", json=dict(name=name, hostname="10.7.0.2", platform="cisco_ios", username="u", password="p"),
           headers=admin)
    wd, now = system.Watchdog(), utcnow()
    tick(wd, now)
    sent.clear()
    # 登録から 8 日たっても一度も収集できていない機器 → すぐに通知（猶予なし）。翌日以降は増えたときだけ
    assert ("collect", "alert") in tick(wd, now + timedelta(days=8))
    # （ほかのテストが登録した機器も対象になるため、機器名は一覧の上限に入らないことがある）
    assert len(sent) == 1 and "収集できていません" in sent[0][2]["text"] and "機器:" in sent[0][2]["text"]
    beat(now + timedelta(days=9))
    assert ("collect", "alert") not in tick(wd, now + timedelta(days=9))
    # 証明書: 期限が近づいたら1回、さらに近づいたらもう1回
    monkeypatch.setattr(settings, "SYSTEM_CERT_ENDPOINT", "frontend:443")
    base = now + timedelta(days=9)
    monkeypatch.setattr(system, "fetch_cert_expiry", lambda h, p: base + timedelta(days=20))
    beat(base)
    assert ("cert", "alert") in tick(wd, base)
    assert ("cert", "alert") not in tick(wd, base)
    monkeypatch.setattr(system, "fetch_cert_expiry", lambda h, p: base + timedelta(days=5))
    assert ("cert", "alert") in tick(wd, base)
    monkeypatch.setattr(system, "fetch_cert_expiry", lambda h, p: base + timedelta(days=300))
    assert ("cert", "recovered") in tick(wd, base)
    c.put("/api/notifications/me", json={"mode": "off", "slack_webhook": ""}, headers=admin)  # ほかのテストに残さない


def report(*argv):
    from app.tools import backup_report
    assert asyncio.run(backup_report.main(list(argv))) == 0


def ok_args(**kw):
    args = {"--status": "ok", "--file": "netconfig-backup-20261115-031500.tar.gz", "--size": "2097152",
            "--seconds": "8", "--dir": "/var/backups/netconfig-manager"}
    args.update(kw)
    return ["result", *[x for kv in args.items() for x in kv]]


def set_backup_at(when):
    """最後の結果・最後の成功の時刻をずらす（時間がたったことにする）"""
    async def run():
        state = await system.load_backup_state()
        for k in ("last", "last_success"):
            if state.get(k):
                state[k]["at"] = when.isoformat()
        await system.save_backup_state(state)
    asyncio.run(run())


def test_backup_status(ctx, monkeypatch):
    c, admin = ctx["c"], ctx["admin"]
    monkeypatch.setattr(settings, "BACKUP_STALE_HOURS", 36)
    beat()
    # 記録が無い（バックアップを使っていない・開発環境）→ 確認できない扱いで、全体の状態に影響しない
    data, comp = by_key(c, admin)
    assert comp["backup"]["status"] == "unknown" and data["overall"] == "ok"
    assert data["settings"]["backup_stale_hours"] == 36

    report(*ok_args(**{"--copy": "ok", "--copy-dir": "/mnt/nas/netconfig"}))
    b = by_key(c, admin)[1]["backup"]
    assert b["status"] == "ok" and "2.0 MB" in b["summary"] and "外部へのコピーも成功" in b["summary"]
    assert b["detail"]["last"]["copy_dir"] == "/mnt/nas/netconfig" and b["detail"]["last_success"]["size"] == 2097152
    acts = c.get("/api/activity/logs", params={"category": "backup"}, headers=admin).json()["items"]
    assert acts[0]["event"] == "backup.completed" and "/mnt/nas/netconfig" in acts[0]["message"]

    # 外部へコピーしたのに暗号化していない → 注意（#15）。暗号化していれば成功、ローカルだけなら注意しない
    report(*ok_args(**{"--copy": "ok", "--copy-dir": "/mnt/nas", "--encrypted": "no"}))
    b = by_key(c, admin)[1]["backup"]
    assert b["status"] == "warn" and "暗号化していません" in b["summary"] and b["detail"]["last"]["encrypted"] is False
    report(*ok_args(**{"--post": "ok", "--encrypted": "no"}))
    assert by_key(c, admin)[1]["backup"]["status"] == "warn"
    report(*ok_args(**{"--copy": "ok", "--copy-dir": "/mnt/nas", "--encrypted": "yes"}))
    assert by_key(c, admin)[1]["backup"]["status"] == "ok"
    report(*ok_args(**{"--encrypted": "no"}))
    assert by_key(c, admin)[1]["backup"]["status"] == "ok"

    # 外部へのコピーだけ失敗 → 注意
    report(*ok_args(**{"--copy": "failed", "--copy-dir": "/mnt/nas", "--message": "コピー先がありません"}))
    b = by_key(c, admin)[1]["backup"]
    assert b["status"] == "warn" and "外部へのコピーに失敗" in b["summary"] and "コピー先がありません" in b["summary"]
    report(*ok_args(**{"--post": "failed", "--message": "BACKUP_POST_COMMAND が失敗しました"}))
    assert "後処理のコマンドに失敗" in by_key(c, admin)[1]["backup"]["summary"]

    # 失敗 → 異常。最後の成功は残る
    report("result", "--status", "failed", "--message", "「DB のダンプ」で失敗しました")
    data, comp = by_key(c, admin)
    assert comp["backup"]["status"] == "error" and "DB のダンプ" in comp["backup"]["summary"]
    assert comp["backup"]["detail"]["last_success"]["file"].startswith("netconfig-backup-")
    assert data["overall"] == "error"
    events = [x["event"] for x in c.get("/api/activity/logs", params={"category": "backup"}, headers=admin).json()["items"]]
    assert events[:3] == ["backup.failed", "backup.offsite_failed", "backup.offsite_failed"]

    # 長い間成功していない → 注意（0 で確認しない。タイマーを無効にしたときも確認しない）
    report(*ok_args())
    set_backup_at(utcnow() - timedelta(hours=40))
    b = by_key(c, admin)[1]["backup"]
    assert b["status"] == "warn" and "40 時間バックアップが成功していません" in b["summary"]
    monkeypatch.setattr(settings, "BACKUP_STALE_HOURS", 0)
    assert by_key(c, admin)[1]["backup"]["status"] == "ok"
    monkeypatch.setattr(settings, "BACKUP_STALE_HOURS", 36)
    report("schedule", "off")
    assert by_key(c, admin)[1]["backup"]["status"] == "ok"


def test_backup_schedule_without_records(ctx, monkeypatch):
    c, admin = ctx["c"], ctx["admin"]
    monkeypatch.setattr(settings, "BACKUP_STALE_HOURS", 36)
    report("schedule", "off")
    b = by_key(c, admin)[1]["backup"]
    assert b["status"] == "unknown" and "無効" in b["summary"]
    # タイマーを登録したのに、一度も結果が届かない → 36 時間たったら注意
    report("schedule", "on", "--calendar", "*-*-* 03:15:00")
    assert by_key(c, admin)[1]["backup"]["status"] == "unknown"
    report("schedule", "on")  # setup.sh を再実行しても、登録した時刻は変わらない
    since = asyncio.run(system.load_backup_state())["schedule"]["since"]

    async def comp(now):
        return await system.check_backup(now)
    b = asyncio.run(comp(utcnow() + timedelta(hours=37)))
    assert b.status == "warn" and "実行の記録が届いていません" in b.summary
    assert asyncio.run(system.load_backup_state())["schedule"]["since"] == since


def test_watchdog_backup_alerts(ctx, monkeypatch):
    c, admin, sent = ctx["c"], ctx["admin"], ctx["sent"]
    monkeypatch.setattr(settings, "SYSTEM_STALE_DAYS", 0)
    monkeypatch.setattr(settings, "BACKUP_STALE_HOURS", 36)
    c.put("/api/notifications/me", json={"mode": "custom", "slack_webhook": SLACK, "on_change": False, "on_system": True},
          headers=admin)
    beat()
    wd, now = system.Watchdog(), utcnow()
    assert tick(wd, now) == []  # 記録なしは通知しない
    report(*ok_args())
    assert tick(wd, now) == [] and not sent
    report("result", "--status", "failed", "--message", "「DB のダンプ」で失敗しました")
    assert tick(wd, now) == [("backup", "alert")]  # 猶予なしですぐに通知
    assert "バックアップ" in sent[-1][2]["text"] and "DB のダンプ" in sent[-1][2]["text"]
    assert tick(wd, now) == []  # 同じ失敗は繰り返さない
    report("result", "--status", "failed", "--message", "もう一度失敗")
    assert tick(wd, now) == [("backup", "alert")]  # 次の回の失敗は、続けて失敗していても知らせる
    report(*ok_args())
    assert tick(wd, now) == [("backup", "recovered")] and "復旧" in sent[-1][2]["text"]
    c.put("/api/notifications/me", json={"mode": "off", "slack_webhook": ""}, headers=admin)  # ほかのテストに残さない


def test_image_status(ctx, monkeypatch):
    """#18: setup.sh が伝えたイメージの作成日時が古い・取り直せなかったら注意"""
    from app.tools import image_report

    c, admin = ctx["c"], ctx["admin"]
    monkeypatch.setattr(settings, "IMAGE_STALE_DAYS", 60)
    asyncio.run(login_limit.client().delete(system.IMAGES_KEY))
    assert by_key(c, admin)[1]["images"]["status"] == "unknown"

    assert system.parse_image_created("2026-11-19 03:12:45.123456789 +0000 UTC") == datetime(2026, 11, 19, 3, 12, 45,
                                                                                               tzinfo=UTC)
    assert system.parse_image_created("2026-11-19T12:12:45+09:00") == datetime(2026, 11, 19, 3, 12, 45, tzinfo=UTC)
    assert system.parse_image_created("不明") is None

    fresh = (utcnow() - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S.000000000 +0000 UTC")
    old = (utcnow() - timedelta(days=200)).strftime("%Y-%m-%d %H:%M:%S +0000 UTC")
    assert asyncio.run(image_report.main(["--image", f"docker.io/library/postgres:16-alpine={fresh}",
                                          "--image", f"docker.io/library/redis:7-alpine={fresh}"])) == 0
    b = by_key(c, admin)[1]["images"]
    assert b["status"] == "ok" and "2 個" in b["summary"] and b["detail"]["images"][0]["age_days"] == 3

    asyncio.run(image_report.main(["--image", f"docker.io/library/nginx:1.27-alpine={old}",
                                   "--image", f"docker.io/library/redis:7-alpine={fresh}"]))
    b = by_key(c, admin)[1]["images"]
    assert b["status"] == "warn" and "nginx:1.27-alpine（200 日前）" in b["summary"] and "redis" not in b["summary"]
    monkeypatch.setattr(settings, "IMAGE_STALE_DAYS", 0)  # 0 で確認しない
    assert by_key(c, admin)[1]["images"]["status"] == "ok"

    asyncio.run(image_report.main(["--image", f"docker.io/library/redis:7-alpine={fresh}",
                                   "--pull-failed", "docker.io/library/postgres:16-alpine"]))
    b = by_key(c, admin)[1]["images"]
    assert b["status"] == "warn" and "取り直せませんでした" in b["summary"] and "postgres:16-alpine" in b["summary"]
    asyncio.run(login_limit.client().delete(system.IMAGES_KEY))


# ---------------------------------------------------------------- 外部への接続（core/outbound.py）


def test_outbound_status_shows_host_port_only_and_ca_expiry(ctx, monkeypatch, tmp_path):
    from fake_proxy import TestCA

    c, admin = ctx["c"], ctx["admin"]
    for k in ("OUTBOUND_PROXY", "OUTBOUND_NO_PROXY", "OUTBOUND_CA_FILE"):
        monkeypatch.setattr(settings, k, "")
    comp = by_key(c, admin)[1]["outbound"]
    assert comp["status"] == "unknown" and "直接接続します" in comp["summary"] and comp["detail"]["proxy"] is None
    monkeypatch.setattr(settings, "OUTBOUND_PROXY", "http://sys-user-MARK:sys%40pass-MARK@proxy.example.test:3128")
    monkeypatch.setattr(settings, "OUTBOUND_NO_PROXY", "intranet.example.test,10.0.0.0/8")
    ca = TestCA("Example Corp CA", days=400)
    monkeypatch.setattr(settings, "OUTBOUND_CA_FILE", str(ca.write_pem(tmp_path / "ca.pem")))
    r = c.get("/api/system/status", headers=admin)
    comp = {x["key"]: x for x in r.json()["components"]}["outbound"]
    assert "MARK" not in r.text and "sys%40pass" not in r.text
    assert comp["status"] == "ok" and comp["detail"]["proxy"] == "proxy.example.test:3128" and comp["detail"]["proxy_auth"]
    assert "プロキシ proxy.example.test:3128（認証あり）" in comp["summary"] and "追加の CA 1 件" in comp["summary"]
    assert comp["detail"]["no_proxy"] == ["intranet.example.test", "10.0.0.0/8"]
    assert comp["detail"]["ca"]["count"] == 1 and comp["detail"]["ca"]["days_left"] >= 398
    # 期限まで 30 日以内・期限切れは注意
    soon = TestCA("Example Corp CA 2", days=10)
    monkeypatch.setattr(settings, "OUTBOUND_CA_FILE", str(soon.write_pem(tmp_path / "soon.pem")))
    comp = by_key(c, admin)[1]["outbound"]
    assert comp["status"] == "warn" and "期限まであと" in comp["summary"]
    later = utcnow() + timedelta(days=20)
    comp = asyncio.run(system.check_outbound(later))
    assert comp.status == "warn" and "期限が切れています" in comp.summary
    assert "outbound" not in system.ALERT_KEYS  # 画面に出すだけ（通知はしない）


def test_outbound_check_api(ctx, monkeypatch, tmp_path):
    import json as _json

    from fake_proxy import FakeProxy, TestCA
    from sqlalchemy import delete, select

    from app.core import outbound
    from app.models.audit import AuditLog

    c, admin = ctx["c"], ctx["admin"]
    user, pw = "chk-user-MARKU", "chk:pw@MARKP"
    enc = "chk%3Apw%40MARKP"
    monkeypatch.setattr(settings, "OUTBOUND_NO_PROXY", "")
    ca = TestCA("Example Corp CA")
    monkeypatch.setattr(settings, "OUTBOUND_CA_FILE", str(ca.write_pem(tmp_path / "ca.pem")))
    # 閲覧者は使えない
    name = f"sysc-{uuid.uuid4().hex[:6]}"
    c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "viewer"}, headers=admin)
    assert c.post("/api/system/outbound-check", headers=token(c, name, "password-1234")).status_code == 403

    def audits():
        async def q():
            async with AsyncSessionLocal() as db:
                return (await db.execute(select(AuditLog).where(AuditLog.action == "system.outbound_check"))).scalars().all()
        return asyncio.run(q())

    try:
        with FakeProxy(ca, mode="407") as px:
            monkeypatch.setattr(settings, "OUTBOUND_PROXY", px.url(user, enc))
            r = c.post("/api/system/outbound-check", headers=admin)
            assert r.status_code == 200 and r.json()["result"] == "proxy_auth" and r.json()["via"] == "proxy"
            assert "プロキシの認証に失敗しました" in r.json()["message"]
            assert px.connects[0].startswith("CONNECT endoflife.date:443")  # 固定の宛先だけ
            # 続けては確かめられない（外部へ続けて送らない）
            r2 = c.post("/api/system/outbound-check", headers=admin)
            assert r2.status_code == 429 and "Retry-After" in r2.headers
            st = c.get("/api/system/status", headers=admin)
        comp = {x["key"]: x for x in st.json()["components"]}["outbound"]
        assert comp["status"] == "warn" and "最後の接続の確認に失敗しました" in comp["summary"]
        assert comp["detail"]["last_check"]["result"] == "proxy_auth"
        logs = audits()
        assert logs and logs[-1].success is False and _json.loads(logs[-1].detail)["result"] == "proxy_auth"
        for text in (r.text, r2.text, st.text, " ".join(x.detail or "" for x in logs)):
            assert "MARKU" not in text and "MARKP" not in text and enc not in text
        # 成功（HTTPS を検査するプロキシ＋組織の CA）。宛先の HTTP の応答が返れば成功
        asyncio.run(login_limit.client().delete("netconfig:report:outbound-check:all"))
        with FakeProxy(ca, auth=(user, pw)) as px2:
            monkeypatch.setattr(settings, "OUTBOUND_PROXY", px2.url(user, enc))
            r = c.post("/api/system/outbound-check", headers=admin)
        assert r.json()["result"] == "ok" and r.json()["label"] == "成功" and px2.inner[0]["method"] == "HEAD"
        assert px2.inner[0]["host"] == urllib_host(outbound.CHECK_URL)
        comp = by_key(c, admin)[1]["outbound"]
        assert comp["status"] == "ok"
    finally:
        async def cleanup():
            async with AsyncSessionLocal() as db:
                await db.execute(delete(AuditLog).where(AuditLog.action == "system.outbound_check"))
                await db.commit()
        asyncio.run(cleanup())
        asyncio.run(login_limit.client().delete(system.OUTBOUND_CHECK_KEY))


def urllib_host(url: str) -> str:
    from urllib.parse import urlsplit

    return urlsplit(url).hostname or ""


def test_backup_weak_passphrase_file_is_flagged():
    """#39 の 8: backup.sh が「パスフレーズのファイルの権限が緩い」と伝えたら、成功のまま注意（warn）にする"""
    from app.tools import backup_report

    report(*ok_args(**{"--encrypted": "yes"}), "--passphrase-weak")
    state = asyncio.run(system.load_backup_state())
    assert state["last"]["passphrase_weak"] is True
    c = asyncio.run(system.check_backup(utcnow()))
    assert c.status == "warn" and "パスフレーズのファイル" in c.summary and c.items == ["passphrase"]
    report(*ok_args(**{"--encrypted": "yes"}))  # 付けなければ今までどおり（古い backup.sh の呼び出しも同じ）
    assert "passphrase_weak" not in asyncio.run(system.load_backup_state())["last"]
    assert asyncio.run(system.check_backup(utcnow())).status == "ok"
    assert backup_report.parse_args(["result", "--status", "ok"]).passphrase_weak is False


def test_https_down_is_shown_but_not_notified(ctx, monkeypatch):
    """#39 の 6: PUBLIC_URL が https:// なのに HTTPS に届かない（https_down）は画面に出すだけで通知しない
    （外部の装置で HTTPS を終端している構成・frontend の再起動と重なったときに誤って通知しないように）。期限の通知は今までどおり"""
    c, admin, sent = ctx["c"], ctx["admin"], ctx["sent"]
    c.put("/api/notifications/me", json={"mode": "custom", "slack_webhook": SLACK, "on_change": False, "on_system": True},
          headers=admin)
    monkeypatch.setattr(settings, "SYSTEM_CERT_ENDPOINT", "frontend:443")
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://netconfig.example.test")
    now = utcnow()
    beat(now)

    def down(h, p):
        raise OSError("connection refused")
    monkeypatch.setattr(system, "fetch_cert_expiry", down)
    wd = system.Watchdog()
    tick(wd, now)
    sent.clear()
    assert not [x for x in tick(wd, now) if x[0] == "cert"]
    cert = by_key(c, admin)[1]["cert"]
    assert cert["status"] == "warn" and "SYSTEM_CERT_ENDPOINT を空にするとこの確認を止められます" in cert["summary"]
    # 届くようになっても「復旧」の通知は出ない（異常として覚えていないので）
    monkeypatch.setattr(system, "fetch_cert_expiry", lambda h, p: now + timedelta(days=300))
    assert not [x for x in tick(wd, now) if x[0] == "cert"]
    # 期限が近い → 今までどおり通知する
    monkeypatch.setattr(system, "fetch_cert_expiry", lambda h, p: now + timedelta(days=5))
    assert ("cert", "alert") in tick(wd, now)
    assert not [x for x in sent if "cert" in str(x) and "HTTPS で応答がありません" in str(x)]
    c.put("/api/notifications/me", json={"mode": "off", "slack_webhook": ""}, headers=admin)  # ほかのテストに残さない


# ---------------------------------------------------------------- #38 コンテナが root で動いている


def test_root_in_container_is_flagged_but_not_notified(ctx, monkeypatch, tmp_path):
    """backend がコンテナの中で root（uid 0）なら「通信の設定の注意」に注意を出す（通知はしない）。root 以外・コンテナの外なら出さない"""
    c, admin = ctx["c"], ctx["admin"]
    marker = tmp_path / ".containerenv"
    marker.write_text("")
    monkeypatch.setattr(system, "CONTAINER_MARKERS", (str(marker),))
    monkeypatch.setattr(system.os, "geteuid", lambda: 0)
    notes = by_key(c, admin)[1]["notes"]
    assert notes["status"] == "warn" and "root（uid 0）で動いています" in notes["summary"]
    assert "setup.sh" in notes["summary"] and "notes" not in system.ALERT_KEYS
    # root 以外（本番の uid 10001）なら出さない
    monkeypatch.setattr(system.os, "geteuid", lambda: 10001)
    assert "root（uid 0）" not in by_key(c, admin)[1]["notes"]["summary"]
    # コンテナの外（開発機で直接起動・テスト）では、root でも出さない
    monkeypatch.setattr(system.os, "geteuid", lambda: 0)
    monkeypatch.setattr(system, "CONTAINER_MARKERS", (str(tmp_path / "none"),))
    assert "root（uid 0）" not in by_key(c, admin)[1]["notes"]["summary"]


def test_watchdog_unknown_in_between_keeps_notified_state(ctx, monkeypatch):
    """注意（通知済み）→ unknown（調べられない）→ 正常 / 注意 / 異常 と移っても、通知が実際の経過と食い違わない。
    unknown の間は通知せず前回の通知済みの状態を保つ。ok に戻ったら「回復」を 1 回、同じ重さの注意に戻っても二重には通知しない"""
    notified = []

    async def fake_notify(db, c, recovered):
        notified.append((c.status, recovered))
    statuses = ["warn"]

    async def fake_collect(db, now):
        return [system.Component("git_export", "Git への保存", statuses[0], f"状態: {statuses[0]}")]
    monkeypatch.setattr(system, "collect_status", fake_collect)
    wd = system.Watchdog()
    monkeypatch.setattr(wd, "_notify", fake_notify)
    t0 = utcnow()

    def step(status, minutes):
        statuses[0] = status
        return tick(wd, t0 + timedelta(minutes=minutes))

    assert step("warn", 0) == [("git_export", "alert")]
    assert step("unknown", 1) == []  # 調べられない間は通知しない
    assert step("warn", 2) == []  # 同じ注意に戻っても二重に通知しない
    assert step("unknown", 3) == []
    assert step("error", 4) == [("git_export", "alert")]  # 悪化は通知する
    assert step("unknown", 5) == []
    assert step("ok", 6) == [("git_export", "recovered")]  # 回復は 1 回だけ
    assert step("ok", 7) == []
    assert step("unknown", 8) == []
    assert step("ok", 9) == []  # 通知済みの異常が無ければ、unknown を挟んでも回復は出ない
    assert notified == [("warn", False), ("error", False), ("ok", True)]  # 通知の中身も経過のとおり


def test_backup_without_env_file_is_flagged():
    """.env が無いまま作ったバックアップは、成功でも注意にする"""
    from app.tools import backup_report

    report(*ok_args(**{"--encrypted": "yes"}), "--env-missing")
    state = asyncio.run(system.load_backup_state())
    assert state["last"]["env_missing"] is True
    c = asyncio.run(system.check_backup(utcnow()))
    assert c.status == "warn" and ".env が無い" in c.summary and c.items == ["env_missing"]
    assert "暗号鍵が入っていません" in backup_report.describe(state["last"])[1]


def test_backup_problems_are_shown_together():
    """外部への保管の失敗・.env が無い・取り出し中の変化が重なったら、全部を出す"""
    from app.tools import backup_report

    report(*ok_args(**{"--encrypted": "yes", "--copy": "failed"}), "--env-missing", "--files-changed")
    state = asyncio.run(system.load_backup_state())
    assert state["last"]["files_changed"] is True
    c = asyncio.run(system.check_backup(utcnow()))
    assert c.status == "warn" and "外部へのコピー" in c.summary and ".env が無い" in c.summary and "欠けている可能性" in c.summary
    assert c.items[0].startswith("offsite:") and c.items[1:] == ["env_missing", "files_changed"]
    assert "欠けている可能性" in backup_report.describe(state["last"])[1]
