"""監査ログのハッシュの連鎖（改ざん検知）と syslog への転送（services/audit_chain.py）

テストごとに新しい SQLite の DB をマイグレーションで作る（ほかのテストと共有の DB の監査ログ・状態を動かさない）。
syslog は 127.0.0.1 の偽の受け口（UDP・TCP のソケット）で受ける。外へは通信しない。
"""
import asyncio
import json
import re
import socket
import threading
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from conftest import TMP
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core import migrate
from app.core.config import Settings, settings
from app.core.timeutil import utcnow
from app.models.audit import AuditChainState, AuditLog
from app.services import audit_chain, notify, system
from app.services.audit import make_log

SYSLOG_LINE = re.compile(r"^<(\d+)>1 (\S+) (\S+) netconfig-manager - audit - (\{.*\})$", re.S)


# ---------------------------------------------------------------- 準備


class Db:
    """テスト用の DB（新しい SQLite のファイル）と、そこへの読み書きの手伝い"""

    def __init__(self, url: str):
        self.url = url
        self.engine = create_async_engine(url, poolclass=NullPool)
        self.maker = async_sessionmaker(self.engine, class_=AsyncSession, expire_on_commit=False)

    def run(self, fn):
        """fn(db) を新しいセッションで実行する"""
        async def go():
            async with self.maker() as db:
                return await fn(db)
        return asyncio.run(go())

    def add(self, n: int = 1, at: datetime | None = None, **kw) -> list[str]:
        ids = []

        async def go(db):
            for i in range(n):
                log = make_log(kw.get("action", "device.update"), username=kw.get("username", "user-a"), ip="192.0.2.10",
                               target_type="device", target_id=f"d-{i}", target_name=f"sw-{i:02d}",
                               detail=kw.get("detail", {"description": f"変更 {i}"}), success=kw.get("success", True))
                log.id = str(uuid.uuid4())
                if at is not None:
                    log.at = at + timedelta(microseconds=i)
                db.add(log)
                ids.append(log.id)
            await db.commit()
        self.run(go)
        return ids

    def sql(self, q: str, **params):
        async def go(db):
            r = await db.execute(text(q), params)
            await db.commit()
            return r
        return self.run(go)

    def rows(self) -> list:
        async def go(db):
            return (await db.execute(select(AuditLog.id, AuditLog.chain_seq, AuditLog.chain_hash, AuditLog.at)
                                     .order_by(AuditLog.chain_seq, AuditLog.at))).all()
        return self.run(go)

    def state(self) -> AuditChainState:
        return self.run(lambda db: audit_chain.load_state(db))

    def fill(self) -> int:
        return self.run(lambda db: audit_chain.fill_all(db))

    def verify(self, recent=None) -> dict:
        return self.run(lambda db: audit_chain.verify(db, recent=recent))

    def tick(self) -> dict:
        return self.run(lambda db: audit_chain.tick(db))


@pytest.fixture
def chain_db(monkeypatch):
    path = f"{TMP}/chain-{uuid.uuid4().hex[:8]}.db"
    url = f"sqlite+aiosqlite:///{path}"
    with monkeypatch.context() as m:
        m.setattr(settings, "DATABASE_URL", url)
        migrate.run_migrations()
    monkeypatch.setattr(settings, "AUDIT_HASH_CHAIN", True)
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "")
    d = Db(url)
    yield d
    asyncio.run(d.engine.dispose())


class UdpReceiver:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]

    def messages(self) -> list[str]:
        out = []
        while True:
            try:
                out.append(self.sock.recv(65535).decode("utf-8"))
            except TimeoutError:
                return out

    def close(self):
        self.sock.close()


class TcpReceiver:
    """RFC 6587 の octet-counting（「長さ 空白 本文」）で受ける"""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self.data = b""
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            with conn:
                while chunk := conn.recv(65535):
                    with self.lock:
                        self.data += chunk

    def messages(self, expect: int, timeout: float = 5.0) -> list[str]:
        import time
        deadline = time.monotonic() + timeout
        while True:
            with self.lock:
                buf = self.data
            out = []
            while buf:
                length, _, rest = buf.partition(b" ")
                n = int(length)
                if len(rest) < n:
                    break
                out.append(rest[:n].decode("utf-8"))
                buf = rest[n:]
            if len(out) >= expect or time.monotonic() > deadline:
                return out
            time.sleep(0.05)

    def close(self):
        self.srv.close()


def parse(line: str) -> tuple[int, dict]:
    m = SYSLOG_LINE.match(line)
    assert m, line
    return int(m.group(1)), json.loads(m.group(4))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------- 設定


def test_設定の値を確かめる():
    base = {"SECRET_KEY": "s" * 40, "DEVICE_ENCRYPTION_KEY": settings.DEVICE_ENCRYPTION_KEY}
    s = Settings(**base, AUDIT_SYSLOG_HOST=" 192.0.2.50 ", AUDIT_SYSLOG_FACILITY="LOCAL3", AUDIT_SYSLOG_PROTOCOL="tcp")
    assert s.AUDIT_SYSLOG_HOST == "192.0.2.50" and s.AUDIT_SYSLOG_FACILITY == "local3"
    d = Settings(**base)
    assert (d.AUDIT_SYSLOG_HOST, d.AUDIT_SYSLOG_PORT, d.AUDIT_SYSLOG_PROTOCOL, d.AUDIT_SYSLOG_FACILITY, d.AUDIT_HASH_CHAIN) \
        == ("", 514, "udp", "local6", False)
    for bad in ({"AUDIT_SYSLOG_HOST": "192.0.2.50:514"[:0] + "a b"}, {"AUDIT_SYSLOG_HOST": "host/514"},
                {"AUDIT_SYSLOG_FACILITY": "local9"}, {"AUDIT_SYSLOG_PROTOCOL": "tls"}, {"AUDIT_SYSLOG_PORT": 0}):
        with pytest.raises(ValueError):
            Settings(**base, **bad)


# ---------------------------------------------------------------- ハッシュの計算（正規化の固定）


def test_正規化とハッシュの値を固定する():
    """項目の順番・時刻の表記・区切りを変えると、既存の連鎖がすべて「書き換え」になる。値をここで固定する"""
    row = SimpleNamespace(
        id="00000000-0000-4000-8000-000000000001", at=datetime(2026, 12, 1, 9, 30, 15, 123456), user_id="u-1",
        username="user-a", action="device.update", target_type="device", target_id="d-1", target_name="sw-01",
        detail='{"description":"更新"}', ip="192.0.2.10", success=True)
    assert audit_chain.canonical(1, row) == (
        '{"action":"device.update","at":"2026-12-01T09:30:15.123456","detail":"{\\"description\\":\\"更新\\"}",'
        '"id":"00000000-0000-4000-8000-000000000001","ip":"192.0.2.10","seq":1,"success":true,"target_id":"d-1",'
        '"target_name":"sw-01","target_type":"device","user_id":"u-1","username":"user-a","v":1}')
    h = audit_chain.compute_hash(audit_chain.GENESIS, 1, row)
    assert h == "06eb4f691d05b5accd30f2937ff33f9c0968bd8415027e2735f111d430092f86"
    # 時刻の表記: タイムゾーン付き・マイクロ秒なしでも同じ形にそろえる
    assert audit_chain.format_at(datetime(2026, 12, 1, 18, 30, tzinfo=UTC)) == "2026-12-01T18:30:00.000000"
    assert audit_chain.format_at("2026-12-01 09:30:15.123456") == "2026-12-01T09:30:15.123456"
    # 前のハッシュ・順番・どの項目が変わっても値が変わる
    assert audit_chain.compute_hash("1" * 64, 1, row) != h and audit_chain.compute_hash(audit_chain.GENESIS, 2, row) != h
    for field, value in (("detail", '{"description":"更新2"}'), ("success", False), ("ip", "192.0.2.11"), ("at", row.at + timedelta(microseconds=1))):
        assert audit_chain.compute_hash(audit_chain.GENESIS, 1, SimpleNamespace(**{**vars(row), field: value})) != h


# ---------------------------------------------------------------- 無効のとき


def test_無効のときは何もしない(chain_db, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_HASH_CHAIN", False)
    chain_db.add(3)
    assert chain_db.tick() == {"disabled": True}
    assert all(r.chain_seq is None and r.chain_hash is None for r in chain_db.rows())
    from app import worker
    assert worker.audit_chain_tick.apply().get() == {"disabled": True}
    # 保持期間の削除は今までどおり（時刻で消す）
    chain_db.add(2, at=utcnow() - timedelta(days=400))
    r = chain_db.run(lambda db: _purge_and_commit(db, utcnow() - timedelta(days=365)))
    assert r == {"deleted": 2, "unsent": 0, "forced": 0, "stuck": 0} and len(chain_db.rows()) == 3
    comps = {c.key: c for c in chain_db.run(lambda db: system.check_audit_forwarding(db, utcnow()))}
    assert comps["audit_syslog"].status == comps["audit_chain"].status == "unknown"


# ---------------------------------------------------------------- 連鎖を埋める・検証する


def test_埋めた連鎖を検証できる(chain_db):
    ids = chain_db.add(5)
    assert chain_db.fill() == 5
    rows = chain_db.rows()
    assert [r.chain_seq for r in rows] == [1, 2, 3, 4, 5] and [r.id for r in rows] == ids  # 書いた順（時刻の順）
    assert all(re.fullmatch(r"[0-9a-f]{64}", r.chain_hash) for r in rows)
    st = chain_db.state()
    assert st.chained_seq == 5 and st.chained_hash == rows[-1].chain_hash and st.anchor_seq == 0
    v = chain_db.verify()
    assert v["ok"] and v["checked"] == 5 and v["problem_count"] == 0
    # 追加の分は続きの順番になる
    chain_db.add(2)
    assert chain_db.fill() == 2 and [r.chain_seq for r in chain_db.rows()][-2:] == [6, 7] and chain_db.verify()["ok"]
    assert chain_db.fill() == 0  # 埋めるものが無ければ何もしない


def test_書き換えを検出する(chain_db):
    chain_db.add(6)
    chain_db.fill()
    rows = chain_db.rows()
    # 内容だけを書き換える → その行が合わない
    chain_db.sql("update audit_logs set detail = :d where id = :i", d='{"description":"書き換え"}', i=rows[2].id)
    v = chain_db.verify()
    assert not v["ok"] and [(x["kind"], x["seq"]) for x in v["problems"]] == [("modified", 3)]
    # ハッシュも計算し直して書き換える → 次の行（前のハッシュを含む）が合わない
    async def recompute(db):
        r = (await db.execute(select(*audit_chain.HASH_COLUMNS).where(AuditLog.id == rows[2].id))).one()
        h = audit_chain.compute_hash(rows[1].chain_hash, 3, r)
        await db.execute(update(AuditLog).where(AuditLog.id == rows[2].id).values(chain_hash=h))
        await db.commit()
    chain_db.run(recompute)
    v = chain_db.verify()
    assert [(x["kind"], x["seq"]) for x in v["problems"]] == [("modified", 4)]
    # 末尾の行を書き換えて計算し直す → 状態の末尾のハッシュと合わない
    chain_db.sql("update audit_logs set chain_hash = :h where id = :i", h="f" * 64, i=rows[5].id)
    kinds = {x["kind"] for x in chain_db.verify()["problems"]}
    assert {"modified", "tail_modified"} <= kinds


def test_途中と末尾の削除を検出する(chain_db):
    chain_db.add(6)
    chain_db.fill()
    rows = chain_db.rows()
    chain_db.sql("delete from audit_logs where id = :i", i=rows[2].id)
    v = chain_db.verify()
    assert [(x["kind"], x.get("seq_from"), x.get("seq_to")) for x in v["problems"]] == [("missing", 3, 3)]
    chain_db.sql("delete from audit_logs where id = :i", i=rows[5].id)
    v = chain_db.verify()
    assert ("tail_missing", 6, 6) in [(x["kind"], x.get("seq_from"), x.get("seq_to")) for x in v["problems"]]
    # 先頭を（保持期間の削除ではなく）消す → 抜けとして報告する
    chain_db.sql("delete from audit_logs where id = :i", i=rows[0].id)
    assert ("missing", 1, 1) in [(x["kind"], x.get("seq_from"), x.get("seq_to")) for x in chain_db.verify()["problems"]]


def test_保持期間の削除は改ざんとして報告しない(chain_db):
    old = utcnow() - timedelta(days=400)
    chain_db.add(4, at=old)
    chain_db.add(3)
    chain_db.fill()
    r = chain_db.run(lambda db: _purge_and_commit(db, utcnow() - timedelta(days=365)))
    assert r == {"deleted": 4, "unsent": 0, "forced": 0, "stuck": 0}
    st = chain_db.state()
    assert st.anchor_seq == 4 and re.fullmatch(r"[0-9a-f]{64}", st.anchor_hash)
    assert [r.chain_seq for r in chain_db.rows()] == [5, 6, 7]
    v = chain_db.verify()
    assert v["ok"] and v["seq_from"] == 5 and v["checked"] == 3
    # アンカーの後の先頭を消す（正当でない削除）→ 報告する
    chain_db.sql("delete from audit_logs where chain_seq = 5")
    assert [(x["kind"], x.get("seq_from")) for x in chain_db.verify()["problems"]] == [("missing", 5)]
    # すべてが保持期間を過ぎても、アンカーが末尾になるだけで問題にならない
    chain_db.sql("delete from audit_logs")
    chain_db.add(2, at=old)
    chain_db.fill()
    chain_db.run(lambda db: _purge_and_commit(db, utcnow()))
    assert chain_db.rows() == [] and chain_db.state().anchor_seq == 9 and chain_db.verify()["ok"]


async def _purge_and_commit(db, cutoff):
    r = await audit_chain.purge_before(db, cutoff)
    await db.commit()
    return r


def test_遅れて書かれた古い時刻の行があっても途中を消さない(chain_db):
    """先に連鎖に入った新しい行より、あとから（古い時刻で）書かれた行がある。時刻だけで消すと途中が抜けるので、
    順番の先頭から連続した範囲だけを消す（古い行は、前の行が消えるまで残る。保持期間を過ぎて 1 日以内なら）"""
    old = utcnow() - timedelta(days=400)
    chain_db.add(1, at=old)          # 順番 1（古い）
    chain_db.add(1)                  # 順番 2（新しい）
    chain_db.fill()
    late = chain_db.add(1, at=utcnow() - timedelta(days=365, hours=12))  # 順番 3（古い時刻で、あとから入った）
    chain_db.fill()
    assert [r.chain_seq for r in chain_db.rows()] == [1, 2, 3]
    r = chain_db.run(lambda db: _purge_and_commit(db, utcnow() - timedelta(days=365)))
    assert r["deleted"] == 1 and chain_db.state().anchor_seq == 1
    assert late[0] in [x.id for x in chain_db.rows()]
    assert chain_db.verify()["ok"]


def test_連鎖に入る前の行は連鎖が有効なら消さない_対象外の行は時刻で消す(chain_db):
    old = utcnow() - timedelta(days=400)
    chain_db.add(2, at=old)  # まだ連鎖に入っていない
    chain_db.add(1, at=old)
    chain_db.sql("update audit_logs set chain_seq = 0 where id in (select id from audit_logs order by at desc limit 1)")
    r = chain_db.run(lambda db: _purge_and_commit(db, utcnow() - timedelta(days=365)))
    assert r["deleted"] == 1 and len(chain_db.rows()) == 2


def test_あとから対象外にされた行を検出する(chain_db):
    chain_db.add(3)
    chain_db.fill()
    rows = chain_db.rows()
    # 末尾以外の行を「対象外（0）」にして連鎖から外そうとする（この DB は空で作ったので、対象外の行はもともと無い）
    chain_db.sql("update audit_logs set chain_seq = 0, chain_hash = NULL where id = :i", i=rows[1].id)
    kinds = [x["kind"] for x in chain_db.verify()["problems"]]
    assert "legacy_marked" in kinds and "missing" in kinds


def test_直近の範囲だけの検証(chain_db):
    chain_db.add(10)
    chain_db.fill()
    v = chain_db.verify(recent=3)
    assert v["ok"] and v["mode"] == "recent" and v["checked"] == 3 and (v["seq_from"], v["seq_to"]) == (8, 10)
    chain_db.sql("update audit_logs set detail = 'x' where chain_seq = 2")  # 範囲の外
    assert chain_db.verify(recent=3)["ok"] and not chain_db.verify()["ok"]
    chain_db.sql("update audit_logs set detail = 'x' where chain_seq = 9")
    assert [x["seq"] for x in chain_db.verify(recent=3)["problems"]] == [9]


def test_順番の重複と状態の行が無いことを検出する(chain_db):
    chain_db.add(3)
    chain_db.fill()
    chain_db.sql("update audit_logs set chain_seq = 2 where chain_seq = 3")
    kinds = [x["kind"] for x in chain_db.verify()["problems"]]
    assert "duplicate" in kinds and "tail_missing" in kinds
    chain_db.sql("delete from audit_chain_state")
    assert chain_db.verify()["problems"][0]["kind"] == "no_state"
    chain_db.add(1)
    assert chain_db.fill() == 0  # 状態が無ければ埋めない（順番を 1 から振り直さない）


def test_書き込みと埋める処理が交互でも順番が決まる(chain_db):
    """複数の書き手（API・worker）が書く間に、埋める処理が何度も動いても、順番は抜けも重複もない"""
    for i in range(6):
        chain_db.add(3, username=f"user-{i}")
        if i % 2:
            chain_db.fill()
    chain_db.fill()
    seqs = [r.chain_seq for r in chain_db.rows()]
    assert seqs == list(range(1, 19))
    assert chain_db.verify()["ok"]


# ---------------------------------------------------------------- syslog（UDP）


def test_syslog_UDP_で届く内容と秘密を入れないこと(chain_db, monkeypatch):
    rx = UdpReceiver()
    try:
        monkeypatch.setattr(settings, "AUDIT_HASH_CHAIN", False)  # syslog だけでも連鎖は計算する
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "127.0.0.1")
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_PORT", rx.port)
        monkeypatch.setattr(settings, "PUBLIC_URL", "https://ncm.example.test")
        secret = {"name": "sw-core", "password": "（変更）", "enable_secret": "（変更）", "community": "public-x",
                  "v3_auth_key": "（変更）", "nested": {"private_key": "-----BEGIN"}, "via_token": "自動化"}
        chain_db.add(1, detail=secret)
        chain_db.add(1, action="auth.login_failed", success=False, detail={"reason": "パスワード誤り"})
        out = chain_db.tick()
        assert out["chained"] == 2 and out["forward"] == {"sent": 2, "error": None}
        msgs = rx.messages()
        assert len(msgs) == 2
        rows = chain_db.rows()
        (pri1, m1), (pri2, m2) = parse(msgs[0]), parse(msgs[1])
        assert pri1 == 22 * 8 + 6 and pri2 == 22 * 8 + 5  # local6・成功は info、失敗は notice
        assert SYSLOG_LINE.match(msgs[0]).group(3) == "ncm.example.test"
        assert (m1["seq"], m1["hash"], m1["id"]) == (1, rows[0].chain_hash, rows[0].id)
        assert m2["prev"] == rows[0].chain_hash and m2["success"] is False and m2["action"] == "auth.login_failed"
        assert m1["user"] == "user-a" and m1["ip"] == "192.0.2.10" and m1["target_name"] == "sw-00"
        assert m1["at"].endswith("Z") and SYSLOG_LINE.match(msgs[0]).group(2) == m1["at"]
        assert m1["detail"] == {"name": "sw-core", "nested": {}, "via_token": "自動化"}
        for word in ("password", "secret", "community", "public-x", "auth_key", "BEGIN"):
            assert word not in msgs[0]
        st = chain_db.state()
        assert st.sent_seq == 2 and st.sent_at is not None and st.send_error is None
        # 送ったものは二度送らない
        assert chain_db.tick()["forward"]["sent"] == 0 and rx.messages() == []
    finally:
        rx.close()


def test_syslog_長いdetailと読めないdetail(chain_db, monkeypatch):
    row = SimpleNamespace(id="i", at=datetime(2026, 12, 1), user_id=None, username="user-a", action="config.export",
                          target_type=None, target_id=None, target_name=None, success=True, ip=None, chain_seq=1,
                          chain_hash="a" * 64, detail=json.dumps({"devices": ["sw-" + "x" * 150] * 40}))
    _, body = parse(audit_chain.build_message(row, hostname="h").decode())
    assert isinstance(body["detail"], str) and len(body["detail"]) <= audit_chain.DETAIL_MAX_CHARS + 1
    row.detail = '{"description": "途中で切れた'  # 監査ログの detail の長さの上限で切れたもの
    _, body = parse(audit_chain.build_message(row, hostname="h").decode())
    assert "detail" not in body and body["detail_omitted"] is True
    monkeypatch.setattr(audit_chain, "MESSAGE_MAX_BYTES", 300)
    row.detail = json.dumps({"description": "あ" * 300})
    data = audit_chain.build_message(row, hostname="h")
    assert len(data) <= 400 and json.loads(SYSLOG_LINE.match(data.decode()).group(4))["detail_omitted"] is True


def test_syslog_UDP_の名前の解決に失敗したら進めない(chain_db, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "syslog.invalid")
    chain_db.add(2)
    out = chain_db.tick()
    assert out["forward"]["sent"] == 0 and "gaierror" in out["forward"]["error"]
    st = chain_db.state()
    assert st.sent_seq == 0 and "gaierror" in st.send_error and st.send_error_at is not None


def test_送る件数の上限と古いものからの順番(chain_db, monkeypatch):
    rx = UdpReceiver()
    try:
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "127.0.0.1")
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_PORT", rx.port)
        monkeypatch.setattr(audit_chain, "SEND_MAX_PER_RUN", 3)
        monkeypatch.setattr(audit_chain, "SEND_BATCH", 2)
        chain_db.add(7)
        assert chain_db.tick()["forward"]["sent"] == 3
        assert [parse(m)[1]["seq"] for m in rx.messages()] == [1, 2, 3]
        assert chain_db.tick()["forward"]["sent"] == 3 and chain_db.tick()["forward"]["sent"] == 1
        assert [parse(m)[1]["seq"] for m in rx.messages()] == [4, 5, 6, 7]
    finally:
        rx.close()


# ---------------------------------------------------------------- syslog（TCP）


def test_syslog_TCP_失敗したら止まり次の回にそこから再開する(chain_db, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_PROTOCOL", "tcp")
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_PORT", free_port())  # 待ち受けていない（接続を拒否される）
    chain_db.add(3)
    out = chain_db.tick()
    assert out["chained"] == 3 and out["forward"]["sent"] == 0 and "ConnectionRefused" in out["forward"]["error"]
    assert chain_db.state().sent_seq == 0
    rx = TcpReceiver()
    try:
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_PORT", rx.port)
        # 2 件送ったところで送信に失敗する
        real_send, sent = audit_chain.SyslogSender.send, []

        def flaky(self, data):
            if len(sent) == 2:
                raise BrokenPipeError("接続が切れました")
            sent.append(data)
            real_send(self, data)
        monkeypatch.setattr(audit_chain.SyslogSender, "send", flaky)
        out = chain_db.tick()
        assert out["forward"] == {"sent": 2, "error": "BrokenPipeError: 接続が切れました"}
        assert chain_db.state().sent_seq == 2 and chain_db.state().send_error
        monkeypatch.setattr(audit_chain.SyslogSender, "send", real_send)
        chain_db.add(1)
        out = chain_db.tick()
        assert out["forward"] == {"sent": 2, "error": None}
        msgs = rx.messages(4)
        assert [parse(m)[1]["seq"] for m in msgs] == [1, 2, 3, 4]  # 抜けも重複もない
        st = chain_db.state()
        assert st.sent_seq == 4 and st.send_error is None
    finally:
        rx.close()


def test_保持期間の削除で送る前に消えた件数を数える(chain_db, monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_PROTOCOL", "tcp")
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_PORT", free_port())
    chain_db.add(3, at=utcnow() - timedelta(days=400))
    chain_db.add(1)
    chain_db.tick()
    r = chain_db.run(lambda db: _purge_and_commit(db, utcnow() - timedelta(days=365)))
    assert r == {"deleted": 3, "unsent": 3, "forced": 0, "stuck": 0}
    assert chain_db.state().dropped_unsent == 3
    comps = {c.key: c for c in chain_db.run(lambda db: system.check_audit_forwarding(db, utcnow()))}
    assert "累計 3 件" in comps["audit_syslog"].summary


# ---------------------------------------------------------------- 監査ログの記録を止めない


def test_API_のリクエストの中では送らない_送れなくても記録は止まらない(monkeypatch):
    """転送先が応答しなくても、ログイン（成功・失敗）の監査ログは今までどおり DB に残る。API の中では接続しない"""
    from fastapi.testclient import TestClient

    from app.core.database import AsyncSessionLocal
    from app.main import app

    opened = []
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "192.0.2.1")
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_PROTOCOL", "tcp")
    monkeypatch.setattr(audit_chain.SyslogSender, "open", lambda self: opened.append(1) or (_ for _ in ()).throw(
        TimeoutError("timed out")))
    name = f"user-{uuid.uuid4().hex[:6]}"
    with TestClient(app) as c:
        assert c.post("/api/auth/token", data={"username": name, "password": "wrong-pass-0"}).status_code == 401
        assert c.post("/api/auth/token", data={"username": "admin", "password": "initial-pass-123"}).status_code == 200

    async def find():
        async with AsyncSessionLocal() as db:
            return (await db.execute(select(AuditLog.action, AuditLog.chain_seq).where(AuditLog.username == name))).all()
    assert [tuple(r) for r in asyncio.run(find())] == [("auth.login_failed", None)]  # 連鎖は worker があとで埋める
    assert opened == []


# ---------------------------------------------------------------- システム状態・通知


def test_システム状態と異常の通知(chain_db, monkeypatch):
    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: ["celery@test"])
    monkeypatch.setattr(system, "check_disk", lambda: system.Component("disk", "ディスクの空き", "ok", "ok"))
    sent = []

    async def capture(db, title, body, facts, ok=False):
        sent.append((title, body, ok))
    monkeypatch.setattr(notify, "notify_system", capture)
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "127.0.0.1")
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_PROTOCOL", "tcp")
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_PORT", free_port())
    now = utcnow()

    def comps():
        return {c.key: c for c in chain_db.run(lambda db: system.check_audit_forwarding(db, now))}
    c = comps()
    assert c["audit_syslog"].status == "ok" and "まだ送っていません" in c["audit_syslog"].summary
    assert c["audit_chain"].status == "ok" and "まだ検証していません" in c["audit_chain"].summary
    # 連鎖に入れられていない古い記録（worker が止まっている）
    chain_db.add(2, at=now - timedelta(minutes=30))
    c = comps()
    assert c["audit_chain"].status == "warn" and c["audit_chain"].items == ["stale"]
    assert c["audit_syslog"].status == "warn" and "30 分前" in c["audit_syslog"].summary
    # 連鎖には入ったが送れない（転送先が止まっている）
    chain_db.tick()
    c = comps()
    assert c["audit_chain"].status == "ok"
    assert c["audit_syslog"].status == "warn" and "ConnectionRefused" in c["audit_syslog"].summary
    assert c["audit_syslog"].detail["unsent"] == 2 and c["audit_syslog"].detail["destination"].startswith("tcp://127.0.0.1:")
    wd = system.Watchdog()
    chain_db.run(lambda db: wd.tick(db, now))
    assert any(t == "システムの異常: 監査ログの転送（syslog）" for t, _, _ in sent)
    # 検証で問題が見つかった → 異常（通知する）
    chain_db.sql("update audit_logs set detail = 'x' where chain_seq = 1")
    v = chain_db.run(lambda db: audit_chain.run_periodic_verify(db, now, force=True))
    assert not v["ok"]
    c = comps()
    assert c["audit_chain"].status == "error" and "verify_audit" in c["audit_chain"].summary
    assert c["audit_chain"].items == ["modified:1"]
    sent.clear()
    chain_db.run(lambda db: wd.tick(db, now))
    assert [t for t, _, _ in sent if "改ざん" in t] == ["システムの異常: 監査ログの改ざん検知"]
    # 1 日 1 回: すぐには検証し直さない
    assert chain_db.run(lambda db: audit_chain.run_periodic_verify(db, now + timedelta(hours=1))) is None
    assert "audit_syslog" in system.ALERT_KEYS and "audit_chain" in system.ALERT_KEYS


def test_定期の検証の結果をアクティビティに残す(chain_db):
    chain_db.add(2)
    chain_db.fill()
    ok = chain_db.run(lambda db: audit_chain.run_periodic_verify(db, force=True))
    assert ok["ok"] and chain_db.state().verify_ok is True
    chain_db.sql("delete from audit_logs where chain_seq = 1")
    bad = chain_db.run(lambda db: audit_chain.run_periodic_verify(db, force=True))
    assert not bad["ok"]
    events = chain_db.sql("select event, level from activity_logs").all()
    assert [tuple(e) for e in events] == [("system.audit_verify", "error")]


# ---------------------------------------------------------------- worker のタスク・検証のコマンド


def test_worker_のタスク(chain_db, monkeypatch):
    import fakeredis

    from app import worker

    fr = fakeredis.FakeRedis()
    monkeypatch.setattr(worker, "_redis", lambda: fr)
    monkeypatch.setattr(worker, "_sessionmaker", lambda: chain_db.maker)
    chain_db.add(3)
    out = worker.audit_chain_tick.apply().get()
    assert out["chained"] == 3 and out["verify"] == {"ok": True, "problem_count": 0}
    assert "forward" not in out  # syslog は無効
    # ほかの worker が動いている間は飛ばす
    lock = fr.lock(worker.AUDIT_CHAIN_LOCK, timeout=60)
    assert lock.acquire(blocking=False)
    assert worker.audit_chain_tick.apply().get() == {"skipped": True}
    lock.release()
    assert worker.celery_app.conf.beat_schedule["audit-chain-tick"]["task"] == "app.worker.audit_chain_tick"


def test_検証のコマンド(chain_db, monkeypatch, capsys):
    from app.core import database
    from app.tools import verify_audit

    monkeypatch.setattr(database, "AsyncSessionLocal", chain_db.maker)
    chain_db.add(3)
    chain_db.fill()
    assert asyncio.run(verify_audit.main([])) == 0
    assert "[OK]" in capsys.readouterr().out
    chain_db.sql("update audit_logs set target_name = 'sw-xx' where chain_seq = 2")
    assert asyncio.run(verify_audit.main([])) == 1
    out = capsys.readouterr().out
    assert "[NG]" in out and "書き換え" in out and "順番 2" in out
    assert asyncio.run(verify_audit.main(["--json"])) == 1
    assert json.loads(capsys.readouterr().out)["problems"][0]["kind"] == "modified"
    assert asyncio.run(verify_audit.main(["--show", "3"])) == 0
    assert chain_db.rows()[2].chain_hash in capsys.readouterr().out
    monkeypatch.setattr(settings, "AUDIT_HASH_CHAIN", False)
    assert asyncio.run(verify_audit.main([])) == 2


# ---------------------------------------------------------------- マイグレーション


def test_0050_既存の行は対象外_downgrade(monkeypatch):
    import sqlite3

    from alembic import command

    path = f"{TMP}/m0050.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0049_terminal_end_kind")
    con = sqlite3.connect(path)
    for i, at in enumerate(("2026-11-01 10:00:00.000000", "2026-11-02 10:00:00.000000")):
        con.execute("insert into audit_logs (id, at, action, success) values (?, ?, 'auth.login', 1)", (f"a{i}", at))
    con.commit()
    command.upgrade(cfg, "0050_audit_chain")
    assert con.execute("select chain_seq, chain_hash from audit_logs").fetchall() == [(0, None), (0, None)]
    st = con.execute("select id, chained_seq, anchor_seq, sent_seq, dropped_unsent, legacy_until from audit_chain_state").fetchall()
    assert len(st) == 1 and st[0][:5] == (1, 0, 0, 0, 0) and st[0][5].startswith("2026-11-02 10:00:00")
    assert any(r[1] == "ix_audit_logs_chain_seq" for r in con.execute("pragma index_list(audit_logs)"))
    # 既存の行を 0 にした既定は外れている（これから書く行は NULL）
    assert {r[1]: r[4] for r in con.execute("pragma table_info(audit_logs)")}["chain_seq"] is None
    con.execute("insert into audit_logs (id, at, action, success) values ('n1', '2026-12-01 10:00:00', 'auth.login', 1)")
    con.commit()
    assert con.execute("select chain_seq from audit_logs where id = 'n1'").fetchone() == (None,)
    assert con.execute("select accepted_seq from audit_chain_state").fetchone() == (0,)
    command.downgrade(cfg, "0049_terminal_end_kind")
    assert not {"chain_seq", "chain_hash"} & {r[1] for r in con.execute("pragma table_info(audit_logs)")}
    assert "audit_chain_state" not in {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    assert con.execute("select count(*) from audit_logs").fetchone()[0] == 3
    con.close()


def _verify_while_purging(d: "Db", monkeypatch) -> None:
    """T5: 検証が先頭の行を読んだところで、別の接続の保持期間の削除が進んでも、消えた範囲を問題にしない
    （PostgreSQL の READ COMMITTED では、検証の次の問い合わせに削除が見える）"""
    d.sql("delete from audit_logs")
    old = utcnow() - timedelta(days=400)
    d.add(6, at=old)
    d.add(4)
    d.fill()
    anchor = d.state().anchor_seq
    monkeypatch.setattr(audit_chain, "VERIFY_BATCH", 2)
    real, done = audit_chain.compute_hash, []

    def purge_once(prev, seq, row):
        if not done:
            done.append(1)
            t = threading.Thread(target=lambda: d.run(lambda db: _purge_and_commit(db, utcnow() - timedelta(days=365))))
            t.start()
            t.join(30)
        return real(prev, seq, row)
    monkeypatch.setattr(audit_chain, "compute_hash", purge_once)
    v = d.verify()
    monkeypatch.setattr(audit_chain, "compute_hash", real)
    assert done and d.state().anchor_seq == anchor + 60 + 6  # 前の部分の 60 件の続きの順番（61〜66 が消える）
    assert v["ok"], v["problems"]
    assert d.verify()["ok"]


def test_0050_と同時の書き込み_PostgreSQL(monkeypatch):
    """PostgreSQL 16 で: マイグレーション（既存の行は 0）・downgrade と、複数の書き手が書く間に、埋める処理が同時に
    いくつも動いても（状態の行の FOR UPDATE で 1 つずつになり）順番に抜けも重複もないこと。起動できない環境では skip"""
    from alembic import command
    from test_metrics import _pg_server

    port, stop = _pg_server()
    url = f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres"
    try:
        monkeypatch.setattr(settings, "DATABASE_URL", url)
        cfg = migrate._alembic_config()
        command.upgrade(cfg, "0049_terminal_end_kind")
        d = Db(url)
        d.sql("insert into audit_logs (id, at, action, success) values ('old-1', '2026-11-01 10:00:00', 'auth.login', true)")
        command.upgrade(cfg, "head")
        assert [(r.chain_seq, r.chain_hash) for r in d.rows()] == [(0, None)]
        assert d.state().legacy_until == datetime(2026, 11, 1, 10, 0)
        # 既定は外れている（既存の行の 0 は列の既定で入れた。UPDATE で表を書き直さない）。これから書く行は NULL
        assert d.sql("select column_default from information_schema.columns where table_name = 'audit_logs' "
                     "and column_name = 'chain_seq'").scalar() is None
        d.sql("insert into audit_logs (id, at, action, success) values ('new-1', '2026-12-01 10:00:00', 'auth.login', true)")
        assert d.sql("select chain_seq from audit_logs where id = 'new-1'").scalar() is None
        d.sql("delete from audit_logs where id = 'new-1'")
        monkeypatch.setattr(settings, "AUDIT_HASH_CHAIN", True)

        async def writer(i):
            for j in range(15):
                async with d.maker() as db:
                    db.add(make_log("device.update", username=f"user-{i}", target_name=f"sw-{j:02d}"))
                    await db.commit()
                await asyncio.sleep(0)

        async def filler():
            total = 0
            for _ in range(15):
                async with d.maker() as db:
                    total += await audit_chain.fill_chain(db, limit=7)
                await asyncio.sleep(0.005)
            return total

        async def main():
            results = await asyncio.gather(*[writer(i) for i in range(4)], *[filler() for _ in range(3)])
            async with d.maker() as db:
                rest = await audit_chain.fill_all(db)
            return sum(r for r in results if r) + rest
        assert asyncio.run(main()) == 60
        seqs = sorted(r.chain_seq for r in d.rows() if r.chain_seq)
        assert seqs == list(range(1, 61))
        v = d.verify()
        assert v["ok"], v["problems"]
        # 保持期間の削除（PostgreSQL の型でも同じ SQL が動く）
        r = d.run(lambda db: _purge_and_commit(db, datetime(2026, 11, 2)))
        assert r == {"deleted": 1, "unsent": 0, "forced": 0, "stuck": 0} and d.verify()["ok"]
        _verify_while_purging(d, monkeypatch)
        asyncio.run(d.engine.dispose())
        command.downgrade(cfg, "0049_terminal_end_kind")
        d2 = Db(url)
        cols = d2.sql("select column_name from information_schema.columns where table_name = 'audit_logs'").all()
        assert not {"chain_seq", "chain_hash"} & {c[0] for c in cols}
        asyncio.run(d2.engine.dispose())
    finally:
        stop()


# ---------------------------------------------------------------- レビューの指摘（M2〜M4・L3・T1）


def test_先頭に時刻の先の行があっても保持期間を過ぎた行は消える(chain_db):
    """順番 1 が 400 日先（時計が進んでいた）、順番 2〜5 が 400 日前。先頭から連続した範囲だけだと何も消えないが、
    保持期間を 1 日以上過ぎた行の最大の順番までは消す（間の時刻の先の行も一緒に消え、件数を数える）"""
    now = utcnow()
    chain_db.add(1, at=now + timedelta(days=400))
    chain_db.fill()
    chain_db.add(4, at=now - timedelta(days=400))
    chain_db.fill()
    chain_db.add(1)
    chain_db.fill()
    assert [r.chain_seq for r in chain_db.rows()] == [1, 2, 3, 4, 5, 6]
    r = chain_db.run(lambda db: _purge_and_commit(db, now - timedelta(days=365)))
    assert r == {"deleted": 5, "unsent": 0, "forced": 1, "stuck": 0}
    assert [x.chain_seq for x in chain_db.rows()] == [6] and chain_db.state().anchor_seq == 5
    assert chain_db.verify()["ok"]


def test_保持期間の削除で一緒に消した件数をアクティビティに残す(monkeypatch):
    from app.core.database import AsyncSessionLocal
    from app.services import audit as audit_svc

    async def fake(db, cutoff):
        return {"deleted": 5, "unsent": 0, "forced": 1, "stuck": 0}
    monkeypatch.setattr(audit_chain, "purge_before", fake)

    async def run():
        async with AsyncSessionLocal() as db:
            result = await audit_svc.purge_old(db)
            from app.models.activity import ActivityLog
            row = (await db.execute(select(ActivityLog).where(ActivityLog.event == "system.purge")
                                    .order_by(ActivityLog.at.desc()).limit(1))).scalar_one()
            return result, row
    result, row = asyncio.run(run())
    assert result["audit_forced"] == 1 and row.level == "warning" and "1 件も一緒に消しました" in row.message


def test_有効にしたあと無効に戻したときの保持期間の削除(chain_db, monkeypatch):
    """T1: 連鎖に入った行（先頭から）と、無効に戻したあとの NULL の行が混ざっていても、連鎖は崩れない"""
    old = utcnow() - timedelta(days=400)
    chain_db.add(3, at=old)
    chain_db.add(2)
    chain_db.fill()
    monkeypatch.setattr(settings, "AUDIT_HASH_CHAIN", False)
    chain_db.add(2, at=old)  # 無効の間に書かれた（NULL のまま）古い行
    chain_db.add(1)
    r = chain_db.run(lambda db: _purge_and_commit(db, utcnow() - timedelta(days=365)))
    assert r == {"deleted": 5, "unsent": 0, "forced": 0, "stuck": 0}  # 連鎖の先頭 3 件と、NULL の古い 2 件
    assert chain_db.state().anchor_seq == 3
    monkeypatch.setattr(settings, "AUDIT_HASH_CHAIN", True)
    assert chain_db.fill() == 1
    assert [x.chain_seq for x in chain_db.rows()] == [4, 5, 6] and chain_db.verify()["ok"]


def test_システム状態の数は全体を数えない(chain_db, monkeypatch):
    from sqlalchemy import event

    statements = []

    def listen(conn, cursor, statement, *a):
        statements.append(statement)
    event.listen(chain_db.engine.sync_engine, "before_cursor_execute", listen)
    try:
        chain_db.add(4, at=utcnow() - timedelta(minutes=30))
        chain_db.fill()
        statements.clear()
        n = chain_db.run(lambda db: audit_chain.status_numbers(db))
        assert "unsent" not in n and not [x for x in statements if "chain_seq > " in x]  # syslog が無効なら数えない
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "192.0.2.50")
        chain_db.sql("update audit_chain_state set sent_seq = 1")
        chain_db.add(1)  # まだ連鎖に入っていない
        statements.clear()
        n = chain_db.run(lambda db: audit_chain.status_numbers(db))
        assert not [x for x in statements if "count(" in x.lower() and "chain_seq > " in x]
        rows = chain_db.rows()
        assert n["unsent"] == 4  # 連鎖の 2〜4 と、まだ入っていない 1 件
        assert n["unsent_oldest"] == next(r.at for r in rows if r.chain_seq == 2)  # 次に送る順番 2 の時刻
    finally:
        event.remove(chain_db.engine.sync_engine, "before_cursor_execute", listen)


def test_問題を確認済みにする(chain_db, monkeypatch, capsys):
    from app.core import database
    from app.tools import verify_audit

    monkeypatch.setattr(database, "AsyncSessionLocal", chain_db.maker)
    chain_db.add(5)
    chain_db.fill()
    chain_db.sql("delete from audit_logs where chain_seq = 3")
    assert not chain_db.verify()["ok"]
    capsys.readouterr()
    # 理由が無い・確認で yes 以外・入力できない → 何もしない
    assert asyncio.run(verify_audit.main(["--accept", "4"])) == 1
    monkeypatch.setattr("builtins.input", lambda prompt="": "no")
    assert asyncio.run(verify_audit.main(["--accept", "4", "--reason", "調査済み"])) == 1

    def eof(prompt=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert asyncio.run(verify_audit.main(["--accept", "4", "--reason", "調査済み"])) == 1
    assert chain_db.state().anchor_seq == 0
    # 消えた順番そのもの・範囲の外は受け入れない
    assert asyncio.run(verify_audit.main(["--accept", "3", "--reason", "調査済み", "--yes"])) == 1
    assert asyncio.run(verify_audit.main(["--accept", "9", "--reason", "調査済み", "--yes"])) == 1
    assert "[NG]" in capsys.readouterr().out
    # 受け入れる（対話で yes）
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    assert asyncio.run(verify_audit.main(["--accept", "4", "--reason", "障害対応で DB を戻したため"])) == 0
    out = capsys.readouterr().out
    assert "0 → 4" in out and "[OK] 問題は見つかりませんでした" in out
    st = chain_db.state()
    assert (st.anchor_seq, st.accepted_seq) == (4, 4) and st.verify_ok is True
    assert len(chain_db.rows()) == 5  # 行は消さない（受け入れの記録の 1 件が増える）
    log = chain_db.sql("select username, detail from audit_logs where action = 'audit.chain_accept'").one()
    detail = json.loads(log.detail)
    assert log.username == "サーバー上のコマンド" and detail["reason"] == "障害対応で DB を戻したため"
    assert (detail["anchor_before"], detail["anchor_after"]) == (0, 4) and detail["os_user"]
    assert chain_db.sql("select level from activity_logs where event = 'system.audit_accept'").scalar() == "warning"
    # 受け入れの記録も連鎖に入り、そのあとの検証も通る。アンカーより前に残った行を「消えたはず」と報告しない
    assert chain_db.fill() == 1 and chain_db.verify()["ok"]
    # 保持期間を過ぎれば、受け入れた範囲の行も消える
    chain_db.sql("update audit_logs set at = :at where chain_seq <= 2", at=utcnow() - timedelta(days=400))
    r = chain_db.run(lambda db: _purge_and_commit(db, utcnow() - timedelta(days=365)))
    assert r["deleted"] == 2 and chain_db.state().anchor_seq == 4 and chain_db.verify()["ok"]


INJECTIONS = ("a\nb", "a\rb", "a\u2028b", "a\u2029b", "a\x85b", "a\x7fb",
              "x\n<14>1 2026-12-01T00:00:00Z evil netconfig-manager - audit - {\"seq\":1}")


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_syslog_の行に偽の行を入れさせない(chain_db, monkeypatch, protocol):
    rx = UdpReceiver() if protocol == "udp" else TcpReceiver()
    try:
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "127.0.0.1")
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_PORT", rx.port)
        monkeypatch.setattr(settings, "AUDIT_SYSLOG_PROTOCOL", protocol)
        for i, text_ in enumerate(INJECTIONS):
            chain_db.add(1, username=f"user{text_}"[:64], detail={"description": text_, f"k{text_}": i})
        chain_db.sql("update audit_logs set target_name = :t", t="sw" + "".join(INJECTIONS))
        assert chain_db.tick()["forward"]["sent"] == len(INJECTIONS)
        msgs = rx.messages() if protocol == "udp" else rx.messages(len(INJECTIONS))
        assert len(msgs) == len(INJECTIONS)
        for m in msgs:
            assert not set(m) & {"\n", "\r", "\u2028", "\u2029", "\x85", "\x7f"}  # 受け側で行が分かれない
            assert len(m.splitlines()) == 1  # Python の splitlines は U+2028・NEL なども行の区切りとして扱う
            _, body = parse(m)
            assert body["user"].startswith("user") and body["target_name"].startswith("sw")
        bodies = [parse(m)[1] for m in msgs]
        assert [b["detail"]["description"] for b in bodies] == list(INJECTIONS)  # JSON として読めば元の文字に戻る
    finally:
        rx.close()


# ---------------------------------------------------------------- 2 回目のレビューの指摘（H1・M1・M2）


def _seq_rows(chain_db, n, at):
    """n 件を書いて、すぐ連鎖に入れる（時刻の順ではなく、書いた順に順番を付けるため）"""
    chain_db.add(n, at=at)
    chain_db.fill()


def test_末尾に古い時刻の行が紛れ込んでも保持期間内の行を消さない(chain_db, monkeypatch):
    """30 日前の 100 件のあとに、9000 日前の時刻の行が 1 件（時計が戻っていた）。越えて消すと保持期間内の 100 件が
    消えるので、消さない。古い 1 件も前の行が消えるまで残し、システム状態で注意にする"""
    now = utcnow()
    _seq_rows(chain_db, 100, now - timedelta(days=30))
    _seq_rows(chain_db, 1, now - timedelta(days=9000))
    r = chain_db.run(lambda db: _purge_and_commit(db, now - timedelta(days=365)))
    assert r == {"deleted": 0, "unsent": 0, "forced": 0, "stuck": 1}
    assert len(chain_db.rows()) == 101 and chain_db.state().anchor_seq == 0 and chain_db.verify()["ok"]
    c = {x.key: x for x in chain_db.run(lambda db: system.check_audit_forwarding(db, now))}["audit_chain"]
    assert c.status == "warn" and c.items == ["stuck"] and "1 件残っています" in c.summary


def test_保持期間内の行を越えて消すのは上限まで(chain_db):
    """先頭に時刻の先の行が PURGE_FORCE_LIMIT 件までなら、後ろの古い行と一緒に消す。1 件でも超えたら越えて消さない"""
    now = utcnow()
    limit = audit_chain.PURGE_FORCE_LIMIT
    _seq_rows(chain_db, limit, now + timedelta(days=400))
    _seq_rows(chain_db, 3, now - timedelta(days=400))
    r = chain_db.run(lambda db: _purge_and_commit(db, now - timedelta(days=365)))
    assert r == {"deleted": limit + 3, "unsent": 0, "forced": limit, "stuck": 0} and chain_db.verify()["ok"]
    _seq_rows(chain_db, limit + 1, now + timedelta(days=400))
    _seq_rows(chain_db, 3, now - timedelta(days=400))
    r = chain_db.run(lambda db: _purge_and_commit(db, now - timedelta(days=365)))
    assert r == {"deleted": 0, "unsent": 0, "forced": 0, "stuck": 3} and chain_db.verify()["ok"]


def test_残した件数をアクティビティに残す(monkeypatch):
    from app.core.database import AsyncSessionLocal
    from app.models.activity import ActivityLog
    from app.services import audit as audit_svc

    async def fake(db, cutoff):
        return {"deleted": 0, "unsent": 0, "forced": 0, "stuck": 7}
    monkeypatch.setattr(audit_chain, "purge_before", fake)

    async def run():
        async with AsyncSessionLocal() as db:
            result = await audit_svc.purge_old(db)
            row = (await db.execute(select(ActivityLog).where(ActivityLog.event == "system.purge")
                                    .order_by(ActivityLog.at.desc()).limit(1))).scalar_one()
            return result, row
    result, row = asyncio.run(run())
    assert result["audit_stuck"] == 7 and row.level == "warning" and "後ろに 7 件残っています" in row.message


ACTOR = {"os_user": "ncm", "host": "container-x"}


def _rehash(chain_db, seq: int) -> None:
    """順番 seq の行の内容を書き換え、そのハッシュも前の行から計算し直す（後ろの行とはつながらなくなる）"""
    async def go(db):
        prev = (await db.execute(select(AuditLog.chain_hash).where(AuditLog.chain_seq == seq - 1))).scalar()
        await db.execute(update(AuditLog).where(AuditLog.chain_seq == seq).values(detail='{"description":"書き換え"}'))
        r = (await db.execute(select(*audit_chain.HASH_COLUMNS).where(AuditLog.chain_seq == seq))).one()
        await db.execute(update(AuditLog).where(AuditLog.chain_seq == seq)
                         .values(chain_hash=audit_chain.compute_hash(prev or audit_chain.GENESIS, seq, r)))
        await db.commit()
    chain_db.run(go)


def _accept(chain_db, seq):
    async def go(db):
        try:
            return await audit_chain.accept(db, seq, "調査済み", ACTOR)
        except audit_chain.AcceptError as e:
            await db.rollback()
            return str(e)
    return chain_db.run(go)


def test_ハッシュも書き換えられた行は受け入れない(chain_db):
    chain_db.add(5)
    chain_db.fill()
    _rehash(chain_db, 3)
    assert [(x["kind"], x["seq"]) for x in chain_db.verify()["problems"]] == [("modified", 4)]
    assert "1 つ後ろの順番（4）" in _accept(chain_db, 3)
    assert isinstance(_accept(chain_db, 4), dict) and chain_db.verify()["ok"]
    # 末尾の行: 状態の末尾のハッシュと合わなければ受け入れない（次の記録が入ってから）
    chain_db.fill()  # 受け入れの記録（順番 6）
    _rehash(chain_db, 6)
    assert "次の記録が連鎖に入ってから" in _accept(chain_db, 6)
    # 次の行が無い（消えた）順番も受け入れない
    chain_db.sql("delete from audit_logs where chain_seq = 6")
    assert "順番 6 の行が無い" in _accept(chain_db, 5)


def test_受け入れたあとの未送信の数(chain_db, monkeypatch):
    """送った位置 2・順番 6 まで・順番 5 を受け入れ → 未送信は順番 3〜6 の 4 件（受け入れは行を消さず、送るのは 3 から）"""
    chain_db.add(6)
    chain_db.fill()
    chain_db.sql("update audit_chain_state set sent_seq = 2")
    assert isinstance(_accept(chain_db, 5), dict)
    monkeypatch.setattr(settings, "AUDIT_SYSLOG_HOST", "192.0.2.50")
    n = chain_db.run(lambda db: audit_chain.status_numbers(db))
    assert n["unsent"] - n["pending_chain"] == 4 and n["pending_chain"] == 1  # 受け入れの記録はまだ連鎖の外
    assert n["unsent_oldest"] == next(r.at for r in chain_db.rows() if r.chain_seq == 3)


def test_検証のコマンドの終了コードと引数(chain_db, monkeypatch, capsys):
    from app.core import database
    from app.tools import verify_audit

    monkeypatch.setattr(database, "AsyncSessionLocal", chain_db.maker)
    for bad in (["--show", "1", "--accept", "1"], ["--reason", "x"], ["--yes"]):
        with pytest.raises(SystemExit) as e:
            verify_audit.parse_args(bad)
        assert e.value.code == 2
    chain_db.add(6)
    chain_db.fill()
    chain_db.sql("delete from audit_logs where chain_seq = 2")
    chain_db.sql("update audit_logs set detail = 'x' where chain_seq = 5")
    # 抜けは受け入れたが、書き換え（順番 5）が残る → 3
    assert asyncio.run(verify_audit.main(["--accept", "3", "--reason", "調査済み", "--yes"])) == 3
    out = capsys.readouterr().out
    assert "対象外（この版より前）の記録の問題（あとから対象外にされた疑い）も確認済み" in out and "書き換え" in out
