"""コマンドライン用の道具（reset_admin・rotate_key）が、終わりに「Exception ignored … Event loop is closed」を出さないこと

redis.asyncio の接続を閉じないまま asyncio.run() が終わると出る表示。別プロセスで、本物の redis-server（短い間だけ起動）と
SQLite に対して実行し、標準エラーを見る。redis-server が無い環境では、閉じる関数が呼ばれることだけを確かめる
"""
import asyncio
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from app.services import login_limit
from app.tools import reset_admin, rotate_key

BACKEND = Path(__file__).resolve().parents[1]
REDIS = shutil.which("redis-server")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def real_redis(tmp_path):
    port = _free_port()
    p = subprocess.Popen([REDIS, "--port", str(port), "--save", "", "--appendonly", "no", "--dir", str(tmp_path)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):  # 5 秒まで待つ
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.skip("redis-server が 5 秒で起動しなかった")
        yield port
    finally:
        p.terminate()
        p.wait(timeout=10)


def _run_tool(module: str, args: list[str], port: int, tmp_path: Path, seed_lock: bool = False):
    db = tmp_path / "t.db"
    env = {**os.environ, "DATABASE_URL": f"sqlite+aiosqlite:///{db}", "REDIS_URL": f"redis://127.0.0.1:{port}/0",
           "REDIS_PASSWORD": "", "PYTHONWARNINGS": "ignore"}
    # テーブルを作ってから道具を実行する
    init = ("import asyncio\nfrom app.core.database import engine\nfrom app.models import Base\n"
            "async def m():\n    async with engine.begin() as c:\n        await c.run_sync(Base.metadata.create_all)\n"
            "    await engine.dispose()\nasyncio.run(m())\n")
    if seed_lock:  # 管理者 admin01 を作り、その利用者のログインのロックのキーを Redis に置く（--unlock が実際に Redis を使う）
        init += ("import redis\nfrom sqlalchemy import create_engine\nfrom sqlalchemy.orm import Session\n"
                 "from app.models.user import User\nfrom app.services import login_limit\nfrom app.tools.reset_admin import _user_hash\n"
                 "from app.core.config import settings\n"
                 "with Session(create_engine(settings.DATABASE_URL.replace('+aiosqlite', ''))) as db:\n"
                 "    db.add(User(username='admin01', hashed_password='x', role='admin')); db.commit()\n"
                 "redis.Redis.from_url(settings.REDIS_URL).set(f'{login_limit.PREFIX}:lock:user:{_user_hash(\"admin01\")}:192.0.2.1', '1')\n")
    subprocess.run([sys.executable, "-c", init], cwd=BACKEND, env=env, check=True, capture_output=True, timeout=120)
    return subprocess.run([sys.executable, "-m", module, *args], cwd=BACKEND, env=env, capture_output=True, text=True, timeout=120)


@pytest.mark.skipif(REDIS is None, reason="redis-server が必要")
@pytest.mark.parametrize("module, args", [
    ("app.tools.reset_admin", []),              # 一覧（Redis を使うのは --unlock のときだけなので、ここは DB のエンジンの確認）
    ("app.tools.reset_admin", ["--user", "admin01", "--unlock", "--yes"]),   # 実際に Redis のキーを探して消す
    ("app.tools.rotate_key", []),
])
def test_no_exception_ignored_at_exit(real_redis, tmp_path, module, args):
    r = _run_tool(module, args, real_redis, tmp_path, seed_lock="--unlock" in args)
    if "--unlock" in args:
        assert r.returncode == 0 and "ログインの制限を外しました（1 か所" in r.stdout, r.stdout + r.stderr
    assert "Exception ignored" not in r.stderr and "Event loop is closed" not in r.stderr, r.stderr
    assert "Traceback" not in r.stderr, r.stderr


def test_close_client_is_called_by_tools(monkeypatch):
    """閉じる関数が、正常に終わるときも例外で抜けるときも呼ばれる"""
    calls = []

    async def fake_close():
        calls.append(1)

    monkeypatch.setattr(login_limit, "close_client", fake_close)

    async def boom(**kw):
        raise RuntimeError("x")

    monkeypatch.setattr(rotate_key.key_rotation, "run", boom)
    assert asyncio.run(rotate_key.main([])) == 1
    assert calls == [1]
    assert asyncio.run(reset_admin.main(["--user", "  "])) == reset_admin.INVALID  # 引数の検査で戻るときは何も作っていない


def test_cleanup_failures_do_not_hide_result_or_skip_engine(monkeypatch):
    """後始末を 2 つに分けている: Redis を閉じるのに失敗しても DB のエンジンは閉じ、戻り値（終了コード）は変えない"""
    from app.core import database

    disposed = []

    async def bad_close():
        raise RuntimeError("close failed")

    class FakeEngine:
        async def dispose(self):
            disposed.append(1)

    monkeypatch.setattr(login_limit, "close_client", bad_close)
    monkeypatch.setattr(database, "engine", FakeEngine())

    async def fake_run(**kw):
        raise RuntimeError("x")

    monkeypatch.setattr(rotate_key.key_rotation, "run", fake_run)
    assert asyncio.run(rotate_key.main([])) == 1 and disposed == [1]
    # reset_admin: エンジンを閉じるのに失敗しても、元の戻り値を隠さない
    class E:
        async def dispose(self):
            raise RuntimeError("dispose failed")

    async def fake_list(engine):
        return None

    monkeypatch.setattr(reset_admin, "print_list", fake_list)
    monkeypatch.setattr(reset_admin, "make_engine", lambda: E())
    assert asyncio.run(reset_admin.main([])) == reset_admin.OK
