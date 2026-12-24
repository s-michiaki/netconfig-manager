"""ターミナルへの長い貼り付け（機器の SSH の受信ウィンドウが詰まるとき。api/terminal.py の送信）

機器の処理が遅いと、受信ウィンドウが空くまで送れない。その間に、入力を落とさない・順番を変えない・機器からの出力の中継と
切断の検出を止めないこと、まったく進まないときは上限の時間で終えることを確かめる
"""
import contextlib
import json
import queue
import re
import socket
import threading
import time
import uuid

import paramiko
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.api import terminal
from app.main import app
from app.services.terminal_end import ADMIN_LOGOUT, CONNECTION_LOST, INTERNAL_ERROR, USER_CLOSED

WINDOW = 32768  # 機器側の受信ウィンドウ（paramiko の下限に近い値）
# 機器の偽物はすべて同じ鍵にする（空きポートの番号が前のテストと重なると、ホスト鍵の不一致で接続を断られるため）
HOST_KEY = paramiko.RSAKey.generate(2048)


class _Server(paramiko.ServerInterface):
    def check_auth_password(self, u, p):
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, cid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, ch):
        return True

    def check_channel_window_change_request(self, ch, width, height, *a):
        self.on_resize((width, height))
        return True


class _Conn:
    """frozen を立てると、TCP の受信を止めるソケット（機器の側で TCP まで詰まったときのまね）"""

    def __init__(self, conn, frozen):
        self._conn, self._frozen = conn, frozen

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def recv(self, n):
        if self._frozen.is_set():
            time.sleep(0.05)
            raise TimeoutError
        return self._conn.recv(n)


class SlowDevice:
    """受信ウィンドウが小さく、gate が開くまで入力を読まない機器。received に読んだ入力が残る"""

    def __init__(self, window=WINDOW):
        self.window = window
        self.frozen = threading.Event()
        self.sockets = []  # つないだ WebSocket（まだ後始末していないもの）
        self.gate = threading.Event()
        self.received = b""
        self.channel = None
        self.on_resize = lambda size: None
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            conn, _ = self.sock.accept()
            t = paramiko.Transport(_Conn(conn, self.frozen), default_window_size=self.window)
            t.add_server_key(HOST_KEY)
            server = _Server()
            server.on_resize = lambda size: self.on_resize(size)
            t.start_server(server=server)
            ch = self.channel = t.accept(20)
            ch.send("R1#")
            self.gate.wait(60)
            while data := ch.recv(4096):
                self.received += data
        except Exception:  # noqa: BLE001 - テストの終わりに切れる
            pass


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        yield {"c": c, "admin": _login(c, "admin", "initial-pass-123")}


@pytest.fixture
def device():
    yield from _device()


@pytest.fixture
def jammed():
    """SSH のウィンドウは大きく、TCP の受信が止まる機器（frozen を立てたあとの送信は TCP で詰まる）"""
    yield from _device(256 * 1024 * 1024)


def _device(window=WINDOW):
    d = SlowDevice(window)
    try:
        yield d
    finally:
        # 途中の assert で落ちても、つないだままの WebSocket で TestClient の終了が止まらないようにする
        d.frozen.clear()
        d.gate.set()
        for ws in list(d.sockets):
            with contextlib.suppress(Exception):
                ws.close()
            with contextlib.suppress(Exception):
                _exit(ws)
        d.sock.close()


def _exit(ws):
    ws.device.sockets.remove(ws)
    ws.__exit__(None, None, None)

def _login(c, username, password):
    r = c.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _open(ctx, device, headers=None):
    name = f"paste-{uuid.uuid4().hex[:6]}"
    r = ctx["c"].post("/api/devices/", json=dict(name=name, hostname="127.0.0.1", port=device.port, platform="cisco_ios",
                                                 username="admin", password="pw"), headers=ctx["admin"])
    assert r.status_code == 201, r.text
    ws = ctx["c"].websocket_connect(f"/api/terminal/ws/{r.json()['id']}").__enter__()
    ws.device = device
    device.sockets.append(ws)
    ws.send_text(json.dumps({"type": "auth", "token": (headers or ctx["admin"])["Authorization"].split()[1]}))
    assert "R1#" in ws.receive_text()
    return ws, name


def _input(ws, data):
    ws.send_text(json.dumps({"type": "input", "data": data}))


def _session(ctx, name, timeout=8.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        items = ctx["c"].get("/api/audit/terminal-sessions", params={"device": name},
                             headers=ctx["admin"]).json()["items"]
        if items and items[0]["ended_at"]:
            return items[0]
        time.sleep(0.05)
    raise AssertionError("ターミナルが終わりませんでした")


def _detail(ctx, name):
    """操作履歴の terminal.close の詳細"""
    items = ctx["c"].get("/api/audit/logs", params={"action": "terminal.close", "q": name}, headers=ctx["admin"]).json()["items"]
    assert len(items) == 1
    return json.loads(items[0]["detail"])


def _close(ctx, ws, name):
    """ブラウザ側から閉じ、ターミナルの記録の終了を待つ。TestClient の __exit__ はサーバー側の処理を取り消すので
    （実際のサーバーではしない）、終わりを見届けてから呼ぶ"""
    ws.close()
    s = _session(ctx, name)
    _exit(ws)
    return s


def _wait(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while not cond() and time.monotonic() < end:
        time.sleep(0.05)
    assert cond()


def _read_until_closed(ws):
    out = ""
    with pytest.raises(WebSocketDisconnect) as e:
        while True:
            out += ws.receive_text()
    _exit(ws)
    return out, e.value


def test_ウィンドウが詰まる機器への長い貼り付けは_切れずに全部が順番どおりに届く(ctx, device):
    paste = "".join(f"line {i:06d}\r" for i in range(6000))  # 72,000 バイト（ウィンドウの 2 倍以上）
    ws, name = _open(ctx, device)
    _input(ws, paste)
    _input(ws, "after-1\r")
    _input(ws, "after-2\r")
    time.sleep(1.5)  # channel の時間切れ（0.5 秒）を何度か過ぎる間、機器はまったく読まない
    device.channel.send("still-alive")  # 送信を待つ間も、機器からの出力は届く
    assert "still-alive" in ws.receive_text()
    device.gate.set()
    expected = (paste + "after-1\rafter-2\r").encode()
    _wait(lambda: len(device.received) >= len(expected))
    assert device.received == expected
    assert _close(ctx, ws, name)["end_kind"] == USER_CLOSED


def test_送信を待つ間にブラウザが切れたら_すぐに終わる(ctx, device):
    ws, name = _open(ctx, device)
    _input(ws, "x" * (WINDOW * 3))
    time.sleep(0.7)
    assert _close(ctx, ws, name)["end_kind"] == USER_CLOSED


def test_送信を待つ間も_強制ログアウトで切れて残りは送らない(ctx, device):
    c, admin = ctx["c"], ctx["admin"]
    username = f"paste-{uuid.uuid4().hex[:6]}"
    uid = c.post("/api/users/", json={"username": username, "password": "password-1234", "role": "operator"},
                 headers=admin).json()["id"]
    ws, name = _open(ctx, device, _login(c, username, "password-1234"))
    _input(ws, "x" * (WINDOW * 3))
    time.sleep(0.7)
    assert c.post(f"/api/users/{uid}/logout", headers=admin).status_code == 200
    _, closed = _read_until_closed(ws)
    assert closed.code == 4401 and closed.reason == "revoked"
    assert _session(ctx, name)["end_kind"] == ADMIN_LOGOUT
    device.gate.set()
    time.sleep(0.5)
    assert len(device.received) <= WINDOW
    c.delete(f"/api/users/{uid}", headers=admin)


def test_まったく進まないまま上限の時間を過ぎたら_接続が切れた扱いで終わる(ctx, device, monkeypatch):
    monkeypatch.setattr(terminal, "SEND_STALL_SEC", 1)
    ws, name = _open(ctx, device)
    _input(ws, "x" * (WINDOW * 3))
    out, closed = _read_until_closed(ws)
    assert "途中までしか入っていない可能性" in out and closed.reason == CONNECTION_LOST
    assert _session(ctx, name)["end_kind"] == CONNECTION_LOST


def test_送信待ちの入力が上限を超えたら_理由を出して切る(ctx, device, monkeypatch):
    monkeypatch.setattr(terminal, "MAX_WAITING_INPUT", 1000)
    ws, name = _open(ctx, device)
    _input(ws, "x" * (WINDOW * 3))  # 1 回の貼り付けは上限に数えない
    _input(ws, "y" * 1000)
    device.channel.send("still-alive")
    assert "still-alive" in ws.receive_text()
    _input(ws, "z")
    out, closed = _read_until_closed(ws)
    assert "送信待ちの入力が多くなりすぎた" in out and closed.reason == CONNECTION_LOST
    assert _session(ctx, name)["end_kind"] == CONNECTION_LOST
    assert _detail(ctx, name)["unsent_chars"] == WINDOW * 2 + 1001


def test_流し込みは_Ctrl_C_で止まり_残りを捨ててから_Ctrl_C_を送る(ctx, device):
    ws, name = _open(ctx, device)
    _input(ws, "あ" * WINDOW)  # 1 文字 3 バイト。ウィンドウに入るのは 3 分の 1
    _input(ws, "waiting\r")
    time.sleep(0.7)
    _input(ws, "\x03")
    assert "まだ送っていなかった入力" in ws.receive_text()
    _input(ws, "after\r")
    device.gate.set()
    _wait(lambda: device.received.endswith(b"after\r"))
    # ウィンドウは 1 文字の途中で切れる（32768 = 3 × 10922 + 2）が、その 1 文字は残りを送って完結させる
    sent = WINDOW // 3 + 1
    assert device.received.decode() == "あ" * sent + "\x03after\r"
    assert _close(ctx, ws, name)["end_kind"] == USER_CLOSED
    detail = _detail(ctx, name)
    assert detail["unsent_chars"] == WINDOW - sent + len("waiting\r")
    assert "waiting" not in json.dumps(detail) and "あ" not in json.dumps(detail, ensure_ascii=False)


@pytest.fixture
def held(monkeypatch):
    """送信（SSHTerminal.send）を差し替え、1 件ごとに、送ってよいバイト数を渡すまで待たせる（時間に頼らないため）

    started: 送り始めたもの。allow に入れた数だけ送り、足りない分は、捨てる合図を待ってやめる
    """
    class Held:
        def __init__(self):
            self.started, self.allow, self.received = queue.Queue(), queue.Queue(), b""
            self.stuck = threading.Event()  # 立てている間は、捨てる合図でも戻らない

        def next(self, n=None):
            """次に送り始めたものを受け取り、n バイトだけ（省略すれば全部）送らせる"""
            payload = self.started.get(timeout=10)
            self.allow.put(len(payload) if n is None else n)
            return payload
    h = Held()

    def send(self, data, cancelled=lambda: False):
        payload = data if isinstance(data, bytes) else data.encode()
        h.started.put(payload)
        n = None
        while n is None and (h.stuck.is_set() or not cancelled()):
            with contextlib.suppress(queue.Empty):
                n = h.allow.get(timeout=0.02)
        n = n or 0
        h.received += payload[:n]
        self.sent_bytes = n
        while n < len(payload) and not cancelled():
            time.sleep(0.01)
        return True
    monkeypatch.setattr(terminal.SSHTerminal, "send", send)
    yield h
    h.stuck.clear()
    for _ in range(50):
        h.allow.put(1 << 30)  # 待ったままのスレッドを残さない


def _sync(ws, device, mark):
    """ここまでに送った入力を、サーバーが受け取り終えるのを待つ（resize は、受け取った順に機器へ届く）"""
    seen = threading.Event()
    device.on_resize = lambda size: size == mark and seen.set()
    ws.send_text(json.dumps({"type": "resize", "cols": mark[0], "rows": mark[1]}))
    assert seen.wait(10)


def _dropped(ws):
    return int(re.search(r"まだ送っていなかった入力 (\d+) 文字", ws.receive_text()).group(1))


def test_送信中の_Ctrl_C_を次の_Ctrl_C_で捨てても_画面の文字数は合う(ctx, device, held):
    ws, name = _open(ctx, device)
    _input(ws, "k")
    assert held.started.get(timeout=10) == b"k"  # 1 打鍵の送信中で止めておく
    _input(ws, "a" * 1000)
    _input(ws, "\x03")  # 「k」の残りと 1,000 文字を捨てる
    assert _dropped(ws) == 1001
    assert held.started.get(timeout=10) == b"\x03"  # 1 回目の Ctrl-C の送信中で止めておく
    _input(ws, "b" * 1000)
    _input(ws, "\x03")
    assert _dropped(ws) == 1001  # 送れなかった Ctrl-C も 1 文字
    assert held.next() == b"\x03"
    _close(ctx, ws, name)
    assert _detail(ctx, name)["unsent_chars"] == 2002


def test_捨てる入力の中の_Ctrl_C_が持っていた文字数も_画面に出す(ctx, device, held):
    """1 回目の Ctrl-C が送り始める前（列にある間）に、2 回目が届いたとき"""
    held.stuck.set()  # 捨てる合図が出ても「k」の送信が戻らない（TCP まで詰まったとき）
    ws, name = _open(ctx, device)
    _input(ws, "k")
    assert held.started.get(timeout=10) == b"k"
    for data in ("a" * 1000, "\x03", "b" * 300, "\x03"):
        _input(ws, data)
    _sync(ws, device, (90, 30))
    held.stuck.clear()
    assert _dropped(ws) == 1 + 1000 + 1 + 300
    assert held.next() == b"\x03"
    _close(ctx, ws, name)
    assert _detail(ctx, name)["unsent_chars"] == 1302


def test_少ししか残っていないときの_Ctrl_C_は_打鍵を捨てずに順に送る(ctx, device, held):
    ws, name = _open(ctx, device)
    for data in ("y", "\r", "x" * 254, "\x03"):  # Ctrl-C の時点で、残りは 256 文字
        _input(ws, data)
    _sync(ws, device, (91, 31))
    assert [held.next() for _ in range(4)] == [b"y", b"\r", b"x" * 254, b"\x03"]
    _wait(lambda: held.received == b"y\r" + b"x" * 254 + b"\x03")
    device.channel.send("done")
    assert ws.receive_text() == "done"  # 捨てた旨は出さない
    _close(ctx, ws, name)
    assert "unsent_chars" not in _detail(ctx, name)


def test_詰まっているときに続けて押した_Ctrl_C_は_少しの残りでも捨てる(ctx, device, held):
    ws, name = _open(ctx, device)
    for data in ("k", "reload\r", "y\r", "\x03", "\x03"):
        _input(ws, data)
    assert _dropped(ws) == 1 + 7 + 2 + 1  # 送れなかった 1 回目の Ctrl-C も 1 文字
    assert held.started.get(timeout=10) == b"k" and held.next() == b"\x03"
    _wait(lambda: held.received == b"\x03")
    _close(ctx, ws, name)
    assert _detail(ctx, name)["unsent_chars"] == 11


def test_Ctrl_C_だけを続けて押したときは_順に送る(ctx, device, held):
    ws, name = _open(ctx, device)
    for _ in range(3):
        _input(ws, "\x03")
    _sync(ws, device, (93, 33))
    assert [held.next() for _ in range(3)] == [b"\x03"] * 3
    _wait(lambda: held.received == b"\x03" * 3)
    _close(ctx, ws, name)
    assert "unsent_chars" not in _detail(ctx, name)


def test_残りが_256_文字を超えたら_Ctrl_C_で捨てる(ctx, device, held):
    ws, name = _open(ctx, device)
    for data in ("y", "\r", "x" * 255, "\x03"):
        _input(ws, data)
    assert _dropped(ws) == 257
    assert held.started.get(timeout=10) == b"y" and held.next() == b"\x03"
    _close(ctx, ws, name)


def test_打鍵の送信中に届いた_大きな_1_回の貼り付けは切らない(ctx, device, held, monkeypatch):
    monkeypatch.setattr(terminal, "MAX_WAITING_INPUT", 1000)
    ws, name = _open(ctx, device)
    _input(ws, "k")
    assert held.started.get(timeout=10) == b"k"
    _input(ws, "p" * 5000)
    _input(ws, "z" * 1000)  # 貼り付けのあとの打鍵も、上限までは待てる
    _sync(ws, device, (92, 32))
    held.allow.put(1)
    assert [held.next(), held.next()] == [b"p" * 5000, b"z" * 1000]
    _wait(lambda: len(held.received) == 6001)
    assert _close(ctx, ws, name)["end_kind"] == USER_CLOSED


def test_待っている貼り付けがあるときの_次の大きな貼り付けは_上限で切る(ctx, device, held, monkeypatch):
    """数えない貼り付けを続けて送って、いくらでもためることはできない"""
    monkeypatch.setattr(terminal, "MAX_WAITING_INPUT", 1000)
    ws, name = _open(ctx, device)
    _input(ws, "k")
    assert held.started.get(timeout=10) == b"k"
    _input(ws, "p" * 5000)
    _input(ws, "q" * 5000)
    out, closed = _read_until_closed(ws)
    assert "送信待ちの入力が多くなりすぎた" in out and closed.reason == CONNECTION_LOST
    assert _session(ctx, name)["end_kind"] == CONNECTION_LOST


BODY = "あ" * 1000
PASTE = f"\x1b[200~{BODY}\x1b[201~"
B = PASTE.encode()


@pytest.mark.parametrize(("cut", "received"), [
    (0, b""),  # 何も送っていない
    (3, B[:6] + B[-6:]),  # 始まりの印の途中
    (6, B[:6] + B[-6:]),
    (12, B[:12] + B[-6:]),  # 文字の境目
    (13, B[:15] + B[-6:]),  # 文字の途中（3 バイトのうち 1 バイト）
    (len(B) - 2, B),  # 終わりの印の途中
])
def test_貼り付けの途中の_Ctrl_C_は_貼り付けを閉じてから送る(ctx, device, held, cut, received):
    ws, name = _open(ctx, device)
    _input(ws, PASTE)
    held.next(cut)
    _wait(lambda: held.received == B[:cut])
    _input(ws, "w" * 300)
    _input(ws, "\x03")
    assert _dropped(ws) >= 300
    held.next()
    _wait(lambda: held.received == received + b"\x03")
    _close(ctx, ws, name)


def test_送り終えた貼り付けのあとの_Ctrl_C_には_何も足さない(ctx, device, held):
    ws, name = _open(ctx, device)
    _input(ws, PASTE)
    held.next()
    _input(ws, "k")
    assert held.started.get(timeout=10) == b"k"
    _input(ws, "w" * 300)
    _input(ws, "\x03")
    assert held.next() == b"\x03"
    _close(ctx, ws, name)


def test_後始末は_入力の境目をまたいでも_続けて切れても決まる():
    t = terminal._SentTail()
    t.sent(b"\x1b[20", 4)
    t.sent(b"0~abc", 5)  # 始まりの印が 2 つの入力に分かれた
    assert t.closing() == b"\x1b[201~"
    lead = t.closing() + b"\x03"
    t.sent(lead, 0)  # 後始末そのものも送れなかった
    assert t.closing() == b"\x1b[201~"
    t.sent(lead, 2)  # 後始末の途中で切れた
    assert t.closing() == b"201~"
    t.sent(t.closing() + b"\x03", 5)
    assert t.closing() == b""


def test_何もたまっていないときの_Ctrl_C_は_そのまま送る(ctx, device):
    device.gate.set()
    ws, name = _open(ctx, device)
    _input(ws, "\x03")
    _wait(lambda: device.received == b"\x03")
    device.channel.send("^C")
    assert ws.receive_text() == "^C"  # 捨てた旨は出さない
    _close(ctx, ws, name)
    assert "unsent_chars" not in _detail(ctx, name) and "recording" not in _detail(ctx, name)


def _send_threads():
    return [t for t in threading.enumerate() if t.name.startswith(("terminal-send", "terminal-close"))]


@pytest.mark.parametrize("how", ["browser", "stall"])
def test_TCP_まで詰まっても_終わりの記録が残り_送信のスレッドも終わる(ctx, jammed, monkeypatch, how):
    monkeypatch.setattr(terminal, "CLOSE_WAIT_SEC", 0.5)
    if how == "stall":
        monkeypatch.setattr(terminal, "SEND_STALL_SEC", 1)
    size = 40_000_000
    ws, name = _open(ctx, jammed)
    jammed.frozen.set()
    _input(ws, "x" * size)
    if how == "stall":
        out, closed = _read_until_closed(ws)
        assert "途中までしか入っていない" in out and closed.reason == CONNECTION_LOST
        s = _session(ctx, name)
    else:
        time.sleep(1.5)
        s = _close(ctx, ws, name)
    assert s["end_kind"] == (CONNECTION_LOST if how == "stall" else USER_CLOSED) and s["has_text"]
    assert 0 < _detail(ctx, name)["unsent_chars"] < size
    _wait(lambda: not _send_threads())


def test_SSH_の切断が例外になっても_終わりの記録が残る(ctx, device, monkeypatch):
    close = terminal.SSHTerminal.close

    def broken(self):
        close(self)
        raise EOFError
    monkeypatch.setattr(terminal.SSHTerminal, "close", broken)
    ws, name = _open(ctx, device)
    s = _close(ctx, ws, name)
    assert s["end_kind"] == USER_CLOSED and s["has_text"] and _detail(ctx, name)["reason"] == USER_CLOSED


def test_チャンネルを閉じられないときは_踏み台から先に通信ごと閉じる(monkeypatch):
    monkeypatch.setattr(terminal, "CLOSE_WAIT_SEC", 0.1)
    order, released = [], threading.Event()

    class Channel:
        def close(self):
            released.wait(10)
            raise EOFError

    class Transport:
        def close(self):
            order.append("device")
            released.set()

    class Client:
        def __init__(self, name):
            self.name = name

        def get_transport(self):
            return Transport()

        def close(self):
            order.append(self.name)

    t = terminal.SSHTerminal(type("D", (), {"name": "sw1"})())
    t.channel, t.ssh, t.jump_client = Channel(), Client("client"), Client("jump")
    t.close()
    assert order[:2] == ["jump", "device"]
    _wait(lambda: order == ["jump", "device", "client"])  # 例外のあとも残りを閉じる


def test_記録が上限で止まった理由と_理由が分からない記録(ctx, device, monkeypatch):
    monkeypatch.setattr(terminal.settings, "TERMINAL_LOG_MAX_BYTES", 100)
    ws, name = _open(ctx, device)
    device.channel.send("o" * 200)
    assert "ooo" in ws.receive_text()
    s = _close(ctx, ws, name)
    assert s["truncated"] is True and s["recording_stopped"] == "limit"
    # 理由を残していなかった版の記録（操作履歴に recording が無い）
    import asyncio

    from sqlalchemy import update

    from app.core.database import AsyncSessionLocal
    from app.models.audit import AuditLog

    async def forget():
        async with AsyncSessionLocal() as db:
            await db.execute(update(AuditLog).where(AuditLog.action == "terminal.close", AuditLog.target_name == name)
                             .values(detail=json.dumps({"session_id": s["id"]})))
            await db.commit()
    asyncio.run(forget())
    s = _session(ctx, name)
    assert s["truncated"] is True and s["recording_stopped"] is None


def test_打ってすぐ閉じても_受け取り済みの入力は送る(ctx, device, monkeypatch):
    """今までの動きを保つ確認（コマンドを打ってすぐタブを閉じたとき）。回線の途中で消える分を数えないよう、送信の呼び出しで見る"""
    sent = []

    def slow(self, data, cancelled=lambda: False):
        time.sleep(0.01)
        if not cancelled():
            sent.append(data)
        return True
    monkeypatch.setattr(terminal.SSHTerminal, "send", slow)
    ws, name = _open(ctx, device)
    for i in range(20):
        _input(ws, f"cmd-{i}\r")
    assert _close(ctx, ws, name)["end_kind"] == USER_CLOSED
    assert sent == [f"cmd-{i}\r" for i in range(20)]


def test_送信の内部のエラーは_内部のエラーとして終わる(ctx, device, monkeypatch):
    def broken(self, data, cancelled=None):
        raise ValueError("内部")
    monkeypatch.setattr(terminal.SSHTerminal, "send", broken)
    ws, name = _open(ctx, device)
    _input(ws, "x")
    out, closed = _read_until_closed(ws)
    assert closed.reason == INTERNAL_ERROR and "内部" not in out
    assert _session(ctx, name)["end_kind"] == INTERNAL_ERROR


def test_記録を書き込めなくなっても_ターミナルは使える(ctx, device, monkeypatch, caplog):
    """容量不足のまね（/dev/full への書き込みは ENOSPC）。記録だけを止め、途中までの印を付ける"""
    init = terminal.TerminalRecorder.__init__

    def full(self, *a):
        init(self, *a)
        self._f.close()
        self._f = open("/dev/full", "w", encoding="utf-8")  # noqa: SIM115
    monkeypatch.setattr(terminal.TerminalRecorder, "__init__", full)
    device.gate.set()
    ws, name = _open(ctx, device)
    device.channel.send("second")
    assert "second" in ws.receive_text()
    _input(ws, "show clock\r")
    _wait(lambda: device.received == b"show clock\r")
    ws.send_text(json.dumps({"type": "resize", "cols": 90, "rows": 30}))
    s = _close(ctx, ws, name)
    assert s["end_kind"] == USER_CLOSED and s["truncated"] is True
    assert s["recording_stopped"] == "write_failed" and _detail(ctx, name)["recording"] == "write_failed"
    assert sum("記録を書き込めない" in r.getMessage() for r in caplog.records) == 1
