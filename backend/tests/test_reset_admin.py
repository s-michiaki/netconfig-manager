"""管理者の復旧の道具（python -m app.tools.reset_admin）

共有のテスト用 DB に、テストごとに専用の管理者（netops-…）を作って確かめる（共有の初期管理者 admin には触れない）。
道具はアプリと同じ DATABASE_URL に、自分の接続でつなぐ（本番の podman exec と同じ）
"""
import asyncio
import io
import json
import logging
import uuid

import fakeredis
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from app.core import totp
from app.core.database import AsyncSessionLocal
from app.main import app
from app.models.audit import AuditLog
from app.models.user import User
from app.services import login_limit
from app.services.audit import ACTIONS, make_log
from app.tools import reset_admin

ADMIN_PW = "initial-pass-123"
PW = "password-1234"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(c, username, password=PW):
    return c.post("/api/auth/token", data={"username": username, "password": password})


def bearer(c, username, password=PW) -> dict:
    r = login(c, username, password)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def db_run(fn):
    async def run():
        async with AsyncSessionLocal() as db:
            out = await fn(db)
            await db.commit()
            return out
    return asyncio.run(run())


def get_user(name: str) -> User:
    return db_run(lambda db: _scalar(db, select(User).where(User.username == name)))


async def _scalar(db, q):
    return (await db.execute(q)).scalars().first()


def set_user(name: str, **values) -> None:
    async def go(db):
        await db.execute(update(User).where(User.username == name).values(**values))
    db_run(go)


def audits(name: str) -> list[AuditLog]:
    async def go(db):
        return (await db.execute(select(AuditLog).where(AuditLog.target_name == name)
                                 .where(AuditLog.action.like("user.%_cli")))).scalars().all()
    return db_run(go)


def all_users() -> list[tuple]:
    async def go(db):
        rows = (await db.execute(select(User).order_by(User.id))).scalars().all()
        return [(u.id, u.username, u.hashed_password, u.is_active, u.role, u.token_version, u.must_change_password,
                 u.mfa_enabled) for u in rows]
    return db_run(go)


def audit_count() -> int:
    return db_run(lambda db: _count(db))


async def _count(db):
    return (await db.execute(select(func.count()).select_from(AuditLog))).scalar_one()


@pytest.fixture
def netops(client):
    """専用の管理者（テストの終わりに消す）"""
    admin = bearer(client, "admin", ADMIN_PW)
    name = f"netops-{uuid.uuid4().hex[:6]}"
    r = client.post("/api/users/", json={"username": name, "password": PW, "role": "admin",
                                          "confirm_password": ADMIN_PW}, headers=admin)
    assert r.status_code == 201, r.text
    yield name
    client.delete(f"/api/users/{r.json()['id']}", headers=admin)


@pytest.fixture
def viewer(client):
    admin = bearer(client, "admin", ADMIN_PW)
    name = f"viewer-{uuid.uuid4().hex[:6]}"
    r = client.post("/api/users/", json={"username": name, "password": PW, "role": "viewer"}, headers=admin)
    assert r.status_code == 201, r.text
    yield name
    client.delete(f"/api/users/{r.json()['id']}", headers=admin)


@pytest.fixture
def notices(monkeypatch):
    """「システムの通知」への送信を記録する（実際には送らない）"""
    from app.services import notify
    sent = []

    async def fake(db, title, body, facts=None, ok=False):
        sent.append({"title": title, "body": body, "facts": facts})
        return {"sent": 1, "failed": 0}
    monkeypatch.setattr(notify, "notify_system", fake)
    return sent


class Tty(io.StringIO):
    def isatty(self):
        return True


def tool(monkeypatch, *args, stdin: io.StringIO | None = None) -> int:
    monkeypatch.setattr("sys.stdin", stdin if stdin is not None else io.StringIO(""))
    return asyncio.run(reset_admin.main(list(args)))


def shown_password(out: str) -> str:
    lines = out.splitlines()
    i = next(n for n, line in enumerate(lines) if line.startswith("新しいパスワード"))
    return lines[i + 1].strip()


def lock_keys(name: str, ips=("198.51.100.7", "203.0.113.9")) -> list[str]:
    h = reset_admin._user_hash(name)
    keys = []
    for ip in ips:
        keys += [f"{login_limit.PREFIX}:lock:user:{h}:{ip}", f"{login_limit.PREFIX}:fail:user:{h}:{ip}"]

    async def go():
        r = login_limit.client()
        for k in keys:
            await r.set(k, "9", ex=600)
        await r.set(f"{login_limit.PREFIX}:lock:ip:192.0.2.1", "1", ex=600)
    asyncio.run(go())
    return keys


def existing(keys) -> list:
    async def go():
        return [k for k in keys if await login_limit.client().exists(k)]
    return asyncio.run(go())


def redis_down(monkeypatch):
    """Redis に届かない（ConnectionError）"""
    server = fakeredis.FakeServer()
    server.connected = False
    monkeypatch.setattr(login_limit, "_client", fakeredis.FakeAsyncRedis(server=server))


# ---------------------------------------------------------------- 一覧


def test_list_changes_nothing(client, netops, monkeypatch, capsys):
    set_user(netops, mfa_enabled=True)
    lock_keys(netops)
    before, n = all_users(), audit_count()
    assert tool(monkeypatch) == 0
    assert tool(monkeypatch, "--list") == 0
    assert all_users() == before and audit_count() == n
    out = capsys.readouterr().out
    assert netops in out and "admin" in out and "何も変えていません" in out
    line = next(x for x in out.splitlines() if netops in x)
    assert "2 段階認証あり" in line and "ログインの制限中（接続元 2 か所）" in line
    assert "192.0.2.1" in out  # 接続元ごとの制限は表示だけ
    assert existing([f"{login_limit.PREFIX}:lock:ip:192.0.2.1"])


# ---------------------------------------------------------------- 設定し直し


def test_reset_password(client, netops, monkeypatch, capsys, caplog, notices):
    caplog.set_level(logging.DEBUG)
    old = bearer(client, netops)
    r = client.post("/api/auth/tokens", json={"name": "script", "scope": "read", "days": 30, "password": PW},
                    headers=old)
    assert r.status_code == 201, r.text
    api_token = {"Authorization": f"Bearer {r.json()['token']}"}
    assert client.get("/api/devices/", headers=api_token).status_code == 200
    keys = lock_keys(netops)
    tv = get_user(netops).token_version

    assert tool(monkeypatch, "--user", netops, "--yes") == 0
    out = capsys.readouterr().out
    new_pw = shown_password(out)
    assert len(new_pw) >= 20 and out.count(new_pw) == 1  # 1 回だけ表示

    # 古いパスワードでは入れず、新しいパスワードで入れる。次のログインで変更を求める
    assert login(client, netops).status_code == 401
    u = get_user(netops)
    assert u.must_change_password is True and u.token_version == tv + 1 and u.is_active
    h = bearer(client, netops, new_pw)
    assert client.get("/api/auth/me", headers=h).json()["must_change_password"] is True
    # 既存のログイン・API トークンは使えない
    assert client.get("/api/auth/me", headers=old).status_code == 401
    assert client.get("/api/devices/", headers=api_token).status_code == 401
    # ログインの制限（この利用者の分）も外れる。接続元ごとの制限は残す
    assert existing(keys) == [] and existing([f"{login_limit.PREFIX}:lock:ip:192.0.2.1"])

    # 監査ログが 1 件（だれ＝サーバー上のコマンド・OS の利用者・ホスト）。パスワードは残らない
    logs = audits(netops)
    assert len(logs) == 1
    a = logs[0]
    assert a.action == "user.password_reset_cli" and a.action in ACTIONS
    assert a.username == reset_admin.ACTOR and a.user_id is None and a.target_id == u.id
    d = json.loads(a.detail)
    assert d["changes"] == ["password reset"] and d["must_change_password"] is True and d["revoked_tokens"] == 1
    assert d["os_user"] and d["host"]
    for text in (a.detail, caplog.text, json.dumps(notices, ensure_ascii=False)):
        assert new_pw not in text
    # 通知（システムの通知）
    assert len(notices) == 1 and "サーバー上のコマンド" in notices[0]["title"]
    assert ("利用者", netops) in notices[0]["facts"]
    # 新しいパスワードで変更すれば、普通に使える
    r = client.post("/api/auth/change-password", json={"current_password": new_pw, "new_password": "after-reset-9876"},
                    headers=h)
    assert r.status_code == 200, r.text
    assert get_user(netops).must_change_password is False


def test_password_is_not_an_argument(monkeypatch):
    with pytest.raises(SystemExit):
        reset_admin.parser().parse_args(["--user", "admin", "--password", "x" * 12])
    assert not any(a.dest in ("password", "new_password") for a in reset_admin.parser()._actions)


def test_reset_from_stdin(client, netops, monkeypatch, capsys, notices):
    assert tool(monkeypatch, "--user", netops, "--stdin", "--yes", stdin=io.StringIO("stdin-pass-4321\n")) == 0
    out = capsys.readouterr().out
    assert "stdin-pass-4321" not in out and "新しいパスワード（" not in out
    assert bearer(client, netops, "stdin-pass-4321")
    assert "stdin-pass-4321" not in audits(netops)[0].detail

    # 決まり（10 文字以上）に合わないものは弾き、何も変えない
    before = all_users()
    assert tool(monkeypatch, "--user", netops, "--stdin", "--yes", stdin=io.StringIO("short\n")) == 2
    out = capsys.readouterr().out
    assert "short" not in out.replace("--stdin", "") and "決まりに合いません" in out
    assert all_users() == before

    # 端末なら 2 回入力。一致しなければ止める
    answers = iter(["tty-pass-55555", "tty-pass-66666"])
    monkeypatch.setattr(reset_admin.getpass, "getpass", lambda prompt="": next(answers))
    assert tool(monkeypatch, "--user", netops, "--stdin", "--yes", stdin=Tty("")) == 2
    assert all_users() == before


def test_mfa_and_enable_only_when_asked(client, netops, monkeypatch, capsys, notices):
    set_user(netops, mfa_enabled=True, mfa_secret="JBSWY3DPEHPK3PXP", mfa_recovery='["x"]', is_active=False)
    assert tool(monkeypatch, "--user", netops, "--yes") == 0
    pw = shown_password(capsys.readouterr().out)
    u = get_user(netops)
    assert u.mfa_enabled and u.mfa_secret and u.is_active is False  # 付けなければそのまま
    assert login(client, netops, pw).status_code == 401  # 無効のまま

    assert tool(monkeypatch, "--user", netops, "--enable", "--yes") == 0
    pw = shown_password(capsys.readouterr().out)
    assert get_user(netops).is_active is True
    assert login(client, netops, pw).json()["mfa_required"] is True  # 2 段階認証はそのまま

    assert tool(monkeypatch, "--user", netops, "--reset-mfa", "--yes") == 0
    pw = shown_password(capsys.readouterr().out)
    u = get_user(netops)
    assert not u.mfa_enabled and u.mfa_secret is None and u.mfa_recovery is None and u.mfa_enabled_at is None
    assert login(client, netops, pw).json()["access_token"]
    changes = [json.loads(a.detail)["changes"] for a in audits(netops)]
    assert ["password reset", "is_active->True"] in changes and ["password reset", "mfa reset"] in changes

    # 必要の無い指定は弾く
    assert tool(monkeypatch, "--user", netops, "--reset-mfa", "--yes") == 2
    assert tool(monkeypatch, "--user", netops, "--enable", "--yes") == 2


def test_unlock_only(client, netops, monkeypatch, capsys, notices):
    keys = lock_keys(netops)
    before = all_users()
    assert login(client, netops).status_code == 200  # 接続元 testclient はロックしていない
    assert tool(monkeypatch, "--user", netops, "--unlock", "--yes") == 0
    assert existing(keys) == [] and existing([f"{login_limit.PREFIX}:lock:ip:192.0.2.1"])
    assert all_users() == before  # パスワードなどは変えない
    assert "新しいパスワード" not in capsys.readouterr().out
    logs = audits(netops)
    assert [a.action for a in logs] == ["user.login_unlock_cli"] and "user.login_unlock_cli" in ACTIONS
    assert notices == []  # 制限を外すだけなら通知しない

    # 監査ログを先にコミットしてから外す。Redis に届かなければ、外せなかったことをもう 1 行（失敗）残す
    redis_down(monkeypatch)
    assert tool(monkeypatch, "--user", netops, "--unlock", "--yes") == 3
    logs = sorted(audits(netops), key=lambda a: a.id)
    assert len(logs) == 3 and [a.action for a in logs] == ["user.login_unlock_cli"] * 3
    failed = [a for a in logs if not a.success]
    assert len(failed) == 1 and json.loads(failed[0].detail)["error"] == "ConnectionError"
    assert "外せません" in capsys.readouterr().out


def test_unlock_commits_audit_before_unlocking(client, netops, monkeypatch, capsys):
    """--unlock: 監査ログのコミットに失敗したら、Redis の制限は外さない（監査ログの無い解除を残さない）"""
    from sqlalchemy.exc import OperationalError
    keys = lock_keys(netops)
    n = len(audits(netops))

    def broken(*a, **kw):
        raise OperationalError("INSERT", {}, Exception("disk full"))
    monkeypatch.setattr(reset_admin, "make_log", broken)
    assert tool(monkeypatch, "--user", netops, "--unlock", "--yes") == 3
    assert existing(keys) == keys  # 外していない
    assert len(audits(netops)) == n


def test_reset_continues_without_redis(client, netops, monkeypatch, capsys, notices):
    redis_down(monkeypatch)
    assert tool(monkeypatch, "--user", netops, "--yes") == 0
    out = capsys.readouterr().out
    assert "ログインの制限を外せませんでした" in out
    assert bearer(client, netops, shown_password(out))


def test_rejects_unknown_and_non_admin(client, viewer, monkeypatch, capsys):
    before, n = all_users(), audit_count()
    assert tool(monkeypatch, "--user", "no-such-user", "--yes") == 2
    assert tool(monkeypatch, "--user", viewer, "--yes") == 2
    # 有効な管理者（admin）がいるので --promote も使えない
    assert tool(monkeypatch, "--user", viewer, "--promote", "--yes") == 2
    assert tool(monkeypatch, "--user", "admin", "--promote", "--yes") == 2
    assert tool(monkeypatch, "--enable") == 2  # --user なし
    assert all_users() == before and audit_count() == n
    out = capsys.readouterr().out
    assert "いません" in out and "管理者ではありません" in out and "有効な管理者がいるため" in out


@pytest.fixture
def no_active_admin():
    """有効な管理者を一時的にすべて無効にする（終わったら、無効にした人だけを戻す）"""
    async def off(db):
        ids = (await db.execute(select(User.id).where(User.role == "admin", User.is_active.is_(True)))).scalars().all()
        await db.execute(update(User).where(User.id.in_(ids)).values(is_active=False))
        return ids
    ids = db_run(off)
    yield

    async def on(db):
        await db.execute(update(User).where(User.id.in_(ids)).values(is_active=True))
    db_run(on)


def test_promote_counts_active_admins(client, viewer, netops, monkeypatch, capsys, notices):
    """本物の数え方: 有効な管理者がいれば弾く（ほかの判定と同じ）"""
    assert tool(monkeypatch, "--user", viewer, "--promote", "--yes") == 2
    assert "有効な管理者がいるため" in capsys.readouterr().out
    assert get_user(viewer).role == "viewer"


def test_promote_when_only_disabled_admins(client, viewer, netops, monkeypatch, capsys, notices, no_active_admin):
    assert get_user(netops).is_active is False  # 無効な管理者だけがいる
    assert tool(monkeypatch, "--user", viewer, "--promote", "--yes") == 0
    pw = shown_password(capsys.readouterr().out)
    u = get_user(viewer)
    assert u.role == "admin" and u.must_change_password
    assert json.loads(audits(viewer)[0].detail)["changes"] == ["password reset", "role viewer->admin"]
    assert bearer(client, viewer, pw)
    # 1 人できたので、もう --promote は使えない
    assert tool(monkeypatch, "--user", netops, "--promote", "--yes") == 2


def test_notify_failure_keeps_changes(client, netops, monkeypatch, capsys):
    from app.services import notify

    async def broken(*a, **kw):
        raise RuntimeError("webhook down")
    monkeypatch.setattr(notify, "notify_system", broken)
    assert tool(monkeypatch, "--user", netops, "--yes") == 0
    out = capsys.readouterr().out
    assert "通知を送れませんでした" in out
    assert bearer(client, netops, shown_password(out)) and len(audits(netops)) == 1


def test_old_recovery_code_after_mfa_reset(client, netops, monkeypatch, capsys, notices):
    code = totp.new_recovery_codes()[0]
    set_user(netops, mfa_enabled=True, mfa_secret=totp.new_secret(),
             mfa_recovery=json.dumps([totp.hash_recovery(code)]))
    r = login(client, netops)
    assert r.json()["mfa_required"] is True
    old_mfa_token = r.json()["mfa_token"]
    assert tool(monkeypatch, "--user", netops, "--reset-mfa", "--yes") == 0
    pw = shown_password(capsys.readouterr().out)
    # 古い途中の印＋古い予備コードでは入れない
    r = client.post("/api/auth/mfa/verify", json={"mfa_token": old_mfa_token, "code": code})
    assert r.status_code == 401, r.text
    # 新しいパスワードでは、2 段階認証なしで入れる。予備コードは残っていない
    assert login(client, netops, pw).json()["access_token"]
    assert get_user(netops).mfa_recovery is None


def _sync_set(name: str, **values) -> None:
    """非同期の処理の途中（確認の入力の中）から DB を書き換える（別の管理者の操作の代わり）"""
    import sqlite3

    from app.core.config import settings
    path = settings.DATABASE_URL.split(":///", 1)[1]
    with sqlite3.connect(path) as conn:
        cols = ", ".join(f"{k} = ?" for k in values)
        conn.execute(f"UPDATE users SET {cols} WHERE username = ?", (*values.values(), name))


def test_changed_during_confirmation(client, netops, monkeypatch, capsys, notices):
    before_audits = len(audits(netops))

    def demote(prompt=""):
        _sync_set(netops, role="viewer")
        return "y"
    monkeypatch.setattr("builtins.input", demote)
    assert tool(monkeypatch, "--user", netops, stdin=Tty("")) == 2
    out = capsys.readouterr().out
    assert "確認の間に利用者の状態が変わりました" in out and "新しいパスワード" not in out
    assert login(client, netops).status_code == 200  # パスワードは元のまま
    assert len(audits(netops)) == before_audits and notices == []


def test_ctrl_d_and_ctrl_c(client, netops, monkeypatch, capsys):
    before, n = all_users(), audit_count()

    def eof(prompt=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert tool(monkeypatch, "--user", netops, stdin=Tty("")) == 1

    def intr(prompt=""):
        raise KeyboardInterrupt
    monkeypatch.setattr(reset_admin.getpass, "getpass", intr)
    assert tool(monkeypatch, "--user", netops, "--stdin", stdin=Tty("")) == 1
    out = capsys.readouterr().out
    assert out.count("中止しました（何も変えていません）") == 2 and "Traceback" not in out
    assert all_users() == before and audit_count() == n


def test_empty_user_name(monkeypatch, capsys):
    assert tool(monkeypatch, "--user", "") == 2
    assert tool(monkeypatch, "--user", "  ", "--yes") == 2
    assert "空の名前" in capsys.readouterr().out


def test_needs_confirmation(client, netops, monkeypatch, capsys):
    before, n = all_users(), audit_count()
    # 端末でなく --yes も無い: 止める
    assert tool(monkeypatch, "--user", netops) == 1
    assert "確認ができないため止めました" in capsys.readouterr().out
    # 端末で「いいえ」
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert tool(monkeypatch, "--user", netops, stdin=Tty("")) == 1
    assert all_users() == before and audit_count() == n
    assert login(client, netops).status_code == 200
    # 端末で「はい」
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    monkeypatch.setattr(reset_admin, "send_notice", lambda *a: asyncio.sleep(0))
    assert tool(monkeypatch, "--user", netops, stdin=Tty("")) == 0
    assert login(client, netops).status_code == 401


def test_audit_failure_rolls_back(client, netops, monkeypatch, capsys, notices):
    keys = lock_keys(netops)
    before = all_users()

    def broken(action, **kw):
        log = make_log(action, **kw)
        log.action = None  # NOT NULL の違反で書けない
        return log
    monkeypatch.setattr(reset_admin, "make_log", broken)
    assert tool(monkeypatch, "--user", netops, "--yes") == 3
    out = capsys.readouterr().out
    assert "何も変えていません" in out and "新しいパスワード" not in out
    assert all_users() == before and audits(netops) == []
    assert login(client, netops).status_code == 200  # 古いパスワードのまま
    assert len(existing(keys)) == len(keys)  # 制限も外していない
    assert notices == []


def test_db_unreachable(monkeypatch, capsys):
    from sqlalchemy.ext.asyncio import create_async_engine
    engine = create_async_engine("sqlite+aiosqlite:////nonexistent-dir/x.db")
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert asyncio.run(reset_admin.main([], engine=engine)) == 3
    assert "DB に届かない" in capsys.readouterr().out
