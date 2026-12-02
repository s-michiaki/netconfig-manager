"""worker・beat の起動の前に、DB のマイグレーションの完了を待つ（app/tools/wait_for_db.py）

時計と sleep は差し替える（実際には待たない）
"""
import logging

import pytest

from app.core import migrate
from app.core.config import settings
from app.tools import wait_for_db as w

HEAD = {"0099_new"}
KNOWN = {"0098_old", "0099_new"}


class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def now(self) -> float:
        return self.t

    MAX_SLEEPS = 1000  # 「上限で止まらない」に壊れたとき、固まらずに失敗させる

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        if len(self.sleeps) > self.MAX_SLEEPS:
            raise AssertionError("待ちが終わりません（上限で止まっていない）")
        self.t += s


def run(reads, timeout=180, **kw):
    """reads: 呼ばれるたびに返す版（例外なら投げる）。最後のものを繰り返す"""
    clock = Clock()
    seq = list(reads)

    def read_db():
        v = seq.pop(0) if len(seq) > 1 else seq[0]
        if isinstance(v, Exception):
            raise v
        return v
    r = w.wait_for_migrations(timeout, read_db=read_db, heads=lambda: HEAD, known=lambda: KNOWN,
                              sleep=clock.sleep, clock=clock.now, **kw)
    return r, clock


def test_returns_at_once_when_up_to_date():
    r, clock = run([HEAD])
    assert r == w.OK and clock.sleeps == []


def test_waits_until_migrated(caplog):
    caplog.set_level(logging.INFO, logger=w.__name__)
    r, clock = run([{"0098_old"}, {"0098_old"}, set(), HEAD])
    assert r == w.OK and clock.sleeps == [2.0, 2.0, 2.0]
    assert "待っています" in caplog.text and "完了を確かめました" in caplog.text


def test_gives_up_after_limit_and_starts(caplog):
    r, clock = run([{"0098_old"}], timeout=10)
    assert r == w.TIMEOUT and clock.t == pytest.approx(10)
    assert "このまま起動します" in caplog.text


def test_unreachable_db_is_same(caplog):
    r, clock = run([OSError("redis://:secret@x")], timeout=6)
    assert r == w.UNREACHABLE and clock.t == pytest.approx(6)
    assert "DB に接続できません" in caplog.text and "secret" not in caplog.text  # 例外の文は出さない


def test_recovers_after_db_comes_up():
    r, _ = run([OSError("down"), OSError("down"), HEAD])
    assert r == w.OK


def test_unknown_revision_does_not_wait(caplog):
    r, clock = run([{"0100_future"}])
    assert r == w.UNKNOWN and clock.sleeps == []


def test_disabled(monkeypatch):
    monkeypatch.setattr(settings, "STARTUP_DB_WAIT_SEC", 0)
    assert w.wait_for_migrations(read_db=lambda: pytest.fail("読まない")) == w.DISABLED


def test_real_db_and_heads(tmp_path, monkeypatch):
    """実際の head の求め方（migrate と同じ設定）と、SQLite の DB での判定"""
    heads = w.code_heads()
    assert len(heads) == 1 and heads <= w.known_revisions()
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/wait.db")
    assert w.db_revisions() == set()  # まだ何も無い
    clock = Clock()
    assert w.wait_for_migrations(4, sleep=clock.sleep, clock=clock.now) == w.TIMEOUT
    migrate.run_migrations()
    assert w.db_revisions() == heads
    assert w.wait_for_migrations(1) == w.OK


def test_celery_signals_call_wait(monkeypatch):
    from app import worker
    calls = []
    monkeypatch.setattr(w, "wait_for_migrations", lambda **kw: calls.append(kw["who"]))
    worker._wait_db_for_worker()
    worker._wait_db_for_beat()
    assert calls == ["worker", "beat"]


def test_logs_are_visible_before_celery_sets_up_logging(monkeypatch, capfd):
    """Celery は worker_init をログの設定より前に送る。設定が無ければ、待つ間だけ標準エラーへ出し、終わったら外す"""
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    r, _ = run([{"0098_old"}, HEAD])
    assert r == w.OK
    err = capfd.readouterr().err
    assert "待っています" in err and "完了を確かめました" in err and "wait_for_db" in err
    assert w.logger.handlers == [] and w.logger.propagate is True  # 元に戻す（Celery の設定と二重に出さない）
