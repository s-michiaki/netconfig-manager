"""ターミナルの終了の理由（種類）の記録（services/terminal_end.py・api/terminal.py・api/audit.py）

- 終わった・始まらなかった理由が、決まった種類で監査ログ（terminal.close / terminal.open の detail の reason）と
  ターミナルの記録（end_kind）に残ること。説明の文に秘密（パスワード・機器の出力）が入らないこと
- 画面の表示のため、WebSocket の close の reason に種類が入ること
- ターミナルの記録を種類で絞り込め、CSV にも出ること
"""
import csv
import io
import json
import re
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import fake_sshd
import paramiko
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core import ssh_hostkeys
from app.core.config import settings
from app.core.ssh_jump import JumpHostError
from app.core.ssh_keys import PrivateKeyError
from app.main import app
from app.services import idle, terminal_end
from app.services.terminal_end import (
    ACCOUNT_CHANGED,
    ADMIN_LOGOUT,
    APP_LOGOUT,
    AUTH_FAILED,
    CLIENT_LOST,
    CONNECTION_LOST,
    HOSTKEY_MISMATCH,
    HOSTKEY_UNKNOWN,
    IDLE_TIMEOUT,
    INTERNAL_ERROR,
    KEY_ERROR,
    REMOTE_LOGOUT,
    SERVER_SHUTDOWN,
    UNKNOWN,
    UNREACHABLE,
    USER_CLOSED,
)

ADMIN_PW = "initial-pass-123"
DEVICE_PW = "Device-Secret-PW-9"


def login(c, username, password):
    r = c.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        yield {"c": c, "admin": login(c, "admin", ADMIN_PW)}


def _token(h):
    return h["Authorization"].split()[1]


def _device(ctx, port, password=DEVICE_PW, name=None):
    name = name or f"te-{uuid.uuid4().hex[:6]}"
    r = ctx["c"].post("/api/devices/", json=dict(name=name, hostname="127.0.0.1", port=port, platform="cisco_ios",
                                                 username="admin", password=password), headers=ctx["admin"])
    assert r.status_code == 201, r.text
    return r.json()


def _session(ctx, name):
    """その機器の最新のターミナルの記録（終了の保存を待つ）"""
    for _ in range(80):
        items = ctx["c"].get("/api/audit/terminal-sessions", params={"device": name},
                             headers=ctx["admin"]).json()["items"]
        if items and items[0]["ended_at"]:
            return items[0]
        time.sleep(0.1)
    raise AssertionError("ターミナルの記録の終了が保存されませんでした")


def _logs(ctx, action, name):
    r = ctx["c"].get("/api/audit/logs", params={"action": action, "q": name}, headers=ctx["admin"])
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _close_detail(ctx, name):
    items = _logs(ctx, "terminal.close", name)
    assert items, "terminal.close が残っていません"
    return json.loads(items[0]["detail"])


def _read_until_closed(ws):
    """サーバーが閉じるまで読み、ブラウザと同じく閉じ返す（閉じ返すまでサーバー側の受信は終わらない）"""
    out = ""
    with pytest.raises(WebSocketDisconnect) as e:
        while True:
            out += ws.receive_text()
    ws.__exit__(None, None, None)
    return out, e.value


def _open(c, did, token):
    ws = c.websocket_connect(f"/api/terminal/ws/{did}").__enter__()
    ws.send_text(json.dumps({"type": "auth", "token": token}))
    assert "R1#" in ws.receive_text()
    return ws


# ---------------------------------------------------------------- 種類の判定（単体）

def test_接続の失敗の種類を例外の型で判定する():
    key = paramiko.RSAKey.generate(1024)
    assert terminal_end.connect_error_kind(paramiko.AuthenticationException("x")) == AUTH_FAILED
    assert terminal_end.connect_error_kind(paramiko.BadHostKeyException("h", key, key)) == HOSTKEY_MISMATCH
    assert terminal_end.connect_error_kind(ssh_hostkeys.UnknownHostKeyError("x")) == HOSTKEY_UNKNOWN
    assert terminal_end.connect_error_kind(PrivateKeyError("x")) == KEY_ERROR
    assert terminal_end.connect_error_kind(TimeoutError()) == UNREACHABLE
    assert terminal_end.connect_error_kind(ConnectionRefusedError()) == UNREACHABLE
    assert terminal_end.connect_error_kind(paramiko.SSHException("Error reading SSH protocol banner")) == UNREACHABLE
    assert terminal_end.connect_error_kind(ValueError("内部")) == INTERNAL_ERROR
    # 認証情報が 1 つも無い（paramiko は素の SSHException をこの文で投げる）
    assert terminal_end.connect_error_kind(paramiko.SSHException("No authentication methods available")) == AUTH_FAILED
    # 暗号方式などの合意の失敗・このサーバーのファイル（known_hosts）の読み書きの失敗は「接続できない」にしない
    assert terminal_end.connect_error_kind(paramiko.IncompatiblePeer("no matching cipher")) == INTERNAL_ERROR
    assert terminal_end.connect_error_kind(PermissionError(13, "Permission denied", "/data/ssh/known_hosts")) == INTERNAL_ERROR
    assert terminal_end.connect_error_kind(OSError(113, "No route to host")) == UNREACHABLE


def test_踏み台のエラーは元の例外で判定する():
    def jump_error(cause):
        try:
            raise JumpHostError("踏み台サーバ「jump1」: ...") from cause
        except JumpHostError as e:
            return e

    assert terminal_end.connect_error_kind(jump_error(paramiko.AuthenticationException())) == AUTH_FAILED
    assert terminal_end.connect_error_kind(jump_error(PrivateKeyError("x"))) == KEY_ERROR
    assert terminal_end.connect_error_kind(jump_error(paramiko.ChannelException(2, "x"))) == UNREACHABLE
    # 元の例外が無い（踏み台との接続が切れている）
    assert terminal_end.connect_error_kind(JumpHostError("踏み台サーバ「jump1」との接続が切れています")) == UNREACHABLE


def test_ブラウザ側の切断のコードから種類を決める():
    assert terminal_end.ws_disconnect_kind(1000) == USER_CLOSED
    assert terminal_end.ws_disconnect_kind(1001) == USER_CLOSED  # タブを閉じた・画面を移った
    assert terminal_end.ws_disconnect_kind(1005) == USER_CLOSED  # コードなし
    assert terminal_end.ws_disconnect_kind(None) == USER_CLOSED
    assert terminal_end.ws_disconnect_kind(1006) == CLIENT_LOST
    assert terminal_end.ws_disconnect_kind(1011) == CLIENT_LOST  # 正常でないコードは通信の途切れに寄せる
    assert terminal_end.ws_disconnect_kind(4000) == CLIENT_LOST
    # 1012 は、サーバーが停止の処理に入った印があるときだけ「サーバーの停止」。クライアントが送った 1012 は信用しない
    assert terminal_end.ws_disconnect_kind(1012, False) == CLIENT_LOST
    assert terminal_end.ws_disconnect_kind(1012, True) == SERVER_SHUTDOWN
    assert terminal_end.ws_disconnect_kind(1000, True) == USER_CLOSED  # 停止中でも、ほかのコードの扱いは変えない


def test_停止の合図で印を立て_もとの受け手も呼ぶ(monkeypatch):
    """uvicorn が入れた受け手（handle_exit）を包む。合図で印が立ち、もとの受け手（停止の処理）もそのまま呼ばれる"""
    import signal
    import threading

    monkeypatch.setattr(terminal_end, "_stopping", threading.Event())
    called = []
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        for sig in saved:
            signal.signal(sig, lambda signum, frame: called.append(signum))
        assert terminal_end.install_shutdown_marker() is True
        assert terminal_end.install_shutdown_marker() is True  # 2 回呼んでも二重に包まない
        assert not terminal_end.server_stopping()
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        assert terminal_end.server_stopping() and called == [signal.SIGTERM]
        assert terminal_end.ws_disconnect_kind(1012) == SERVER_SHUTDOWN
    finally:
        for sig, h in saved.items():
            signal.signal(sig, h)
    # メインのスレッドでなければ何もしない（TestClient の lifespan など）
    out = []
    t = threading.Thread(target=lambda: out.append(terminal_end.install_shutdown_marker()))
    t.start()
    t.join()
    assert out == [False]


def test_もとの受け手が_None_や既定なら_既定の動きに戻して合図を上げ直す(monkeypatch):
    """Python 以外で入れた受け手（getsignal が None）・SIG_DFL のとき、合図を飲まない（プロセスが止まらなくならない）。
    SIG_IGN は無視のまま。受け手を包めない環境では warning を出して False"""
    import signal
    import threading

    for prev, expect_reraise in ((None, True), (signal.SIG_DFL, True), (signal.SIG_IGN, False)):
        monkeypatch.setattr(terminal_end, "_stopping", threading.Event())
        installed, calls = {}, []
        monkeypatch.setattr(terminal_end.signal, "getsignal", lambda sig, p=prev: p)

        def fake_signal(sig, h, installed=installed, calls=calls):
            if callable(h):
                installed[sig] = h
            else:
                calls.append(("signal", sig, h))
        monkeypatch.setattr(terminal_end.signal, "signal", fake_signal)
        monkeypatch.setattr(terminal_end.signal, "raise_signal", lambda sig, calls=calls: calls.append(("raise", sig)))
        assert terminal_end.install_shutdown_marker() is True
        installed[signal.SIGTERM](signal.SIGTERM, None)
        assert terminal_end.server_stopping()
        if expect_reraise:
            assert calls == [("signal", signal.SIGTERM, signal.SIG_DFL), ("raise", signal.SIGTERM)], prev
        else:
            assert calls == [], prev

    def broken(sig, h):
        raise ValueError("signal only works in main thread")
    monkeypatch.setattr(terminal_end.signal, "getsignal", lambda sig: signal.SIG_DFL)
    monkeypatch.setattr(terminal_end.signal, "signal", broken)
    warned = []
    monkeypatch.setattr(terminal_end._logger, "warning", lambda *a, **k: warned.append(a))
    assert terminal_end.install_shutdown_marker() is False and warned
    # 包めなかったときは、lifespan の終わりの mark_server_stopping で印が立つ
    monkeypatch.setattr(terminal_end, "_stopping", threading.Event())
    terminal_end.mark_server_stopping()
    assert terminal_end.ws_disconnect_kind(1012) == SERVER_SHUTDOWN


def _channel(eof_received=False, exit_status=-1, eof_sent=False):
    """remote_end_kind が見る属性だけを持つ偽のチャネル"""
    return SimpleNamespace(eof_received=eof_received, exit_status=exit_status, eof_sent=eof_sent)


def test_機器側の終了か回線側の切断かを待たずに見分ける():
    assert terminal_end.remote_end_kind(_channel(eof_received=True)) == REMOTE_LOGOUT
    assert terminal_end.remote_end_kind(_channel(exit_status=0)) == REMOTE_LOGOUT
    # 相手の CLOSE を受けると paramiko がこちらの EOF を送る（eof_sent）。EOF・終了コードを送らない機器
    assert terminal_end.remote_end_kind(_channel(eof_sent=True)) == REMOTE_LOGOUT
    # どれも無い＝SSH の接続ごと落ちた
    assert terminal_end.remote_end_kind(_channel()) == CONNECTION_LOST


def test_種類の表は_frontend_と同じ():
    """frontend/src/terminalEnd.ts の TERMINAL_END_LABELS と、コード・表示名が一致すること"""
    ts = Path(__file__).resolve().parents[2] / "frontend" / "src" / "terminalEnd.ts"
    if not ts.is_file():
        pytest.skip("frontend/src が見つからない（backend だけのコンテナ）")
    body = re.search(r"TERMINAL_END_LABELS: Record<string, string> = \{(.*?)\n\};", ts.read_text(encoding="utf-8"), re.S)
    assert body, "TERMINAL_END_LABELS が見つからない"
    pairs = dict(re.findall(r'^\s*(\w+): "([^"]*)",', body.group(1), re.M))
    assert pairs == terminal_end.LABELS


def test_強制の切断の理由の文はすべて種類に対応している():
    """理由の文は terminal_end の定数（REVOKE_*）にまとめ、どれも種類に割り当てる。呼び出し元は文を直接書かない"""
    consts = {k: v for k, v in vars(terminal_end).items() if k.startswith("REVOKE_")}
    assert len(consts) == 12
    for name, reason in consts.items():
        assert terminal_end.revoke_kind(reason) != UNKNOWN, name
    # 文言そのものは今までのまま（端末の表示・記録の終了理由に使う）
    assert idle.CLOSE_REASON == terminal_end.REVOKE_IDLE == "無操作"
    assert terminal_end.revoke_kind(terminal_end.REVOKE_IDLE) == IDLE_TIMEOUT
    assert terminal_end.revoke_kind("管理者による強制ログアウト") == ADMIN_LOGOUT
    assert terminal_end.revoke_kind("ユーザーの無効化") == ACCOUNT_CHANGED
    assert terminal_end.revoke_kind("パスワードの変更") == ACCOUNT_CHANGED
    assert terminal_end.revoke_kind("すべての端末からのログアウト") == APP_LOGOUT
    assert terminal_end.revoke_kind("想定外の理由") == UNKNOWN
    assert terminal_end.describe_revoked("パスワードの変更") == "本人のパスワード変更で切断"
    assert terminal_end.describe_revoked("ロールの変更") == "管理者が切断（ロールの変更）"
    assert terminal_end.describe_revoked("無操作") == "無操作による切断"
    # 呼び出し元に、理由の文を直接書いた close_user_sessions が残っていない
    root = Path(__file__).resolve().parent.parent / "app"
    for f in ("api/users.py", "api/auth.py", "services/idle.py"):
        src = (root / f).read_text(encoding="utf-8")
        # 理由（2 つめ・3 つめの引数）に文字列を直接書いていない
        assert not re.search(r'close_user_sessions\([\w.]+, "', src), f
        assert not re.search(r'_close_sessions_for_self\(background, user, "', src), f
        assert not re.search(r'revoke = (?:revoke or )?"[^"]', src), f  # 空（切らない）は除く


def test_種類の一覧は監査ログの権限で取得できる(ctx):
    r = ctx["c"].get("/api/audit/terminal-end-kinds", headers=ctx["admin"])
    assert r.status_code == 200 and r.json()[REMOTE_LOGOUT] == "機器側で終了"
    assert set(r.json()) == set(terminal_end.KINDS)
    assert ctx["c"].get("/api/audit/terminal-end-kinds").status_code == 401


# ---------------------------------------------------------------- 始まったあとの終了

def test_利用者が閉じたときは_user_closed(ctx):
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    d = _device(ctx, port)
    with ctx["c"].websocket_connect(f"/api/terminal/ws/{d['id']}") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": _token(ctx["admin"])}))
        assert "R1#" in ws.receive_text()
        ws.send_text(json.dumps({"type": "input", "data": "show running-config\r"}))
        buf = ""
        deadline = time.time() + 10
        while "hostname R1" not in buf and time.time() < deadline:
            buf += ws.receive_text()
    s = _session(ctx, d["name"])
    assert s["end_kind"] == USER_CLOSED and s["end_reason"] == "利用者が切断"
    detail = _close_detail(ctx, d["name"])
    assert detail["reason"] == USER_CLOSED and detail["reason_text"] == "利用者が切断"
    # 記録に秘密（機器のパスワード）・機器の出力そのものを入れない
    blob = json.dumps(_logs(ctx, "terminal.", d["name"]), ensure_ascii=False)
    assert DEVICE_PW not in blob and "hostname R1" not in blob


def test_機器からログアウトしたときは_remote_logout(ctx):
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    d = _device(ctx, port)
    ws = _open(ctx["c"], d["id"], _token(ctx["admin"]))
    ws.send_text(json.dumps({"type": "input", "data": "exit\r"}))
    out, closed = _read_until_closed(ws)
    assert "機器側でセッションが終了しました" in out
    assert closed.code == 1000 and closed.reason == REMOTE_LOGOUT  # 画面の表示に使う
    s = _session(ctx, d["name"])
    assert s["end_kind"] == REMOTE_LOGOUT and s["end_reason"] == "機器側で終了"
    assert _close_detail(ctx, d["name"])["reason"] == REMOTE_LOGOUT


def test_SSH_の接続ごと切れたときは_connection_lost(ctx):
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    d = _device(ctx, port)
    ws = _open(ctx["c"], d["id"], _token(ctx["admin"]))
    ws.send_text(json.dumps({"type": "input", "data": "drop\r"}))
    out, closed = _read_until_closed(ws)
    assert "機器・回線側で SSH の接続が切れました" in out
    assert closed.reason == CONNECTION_LOST
    s = _session(ctx, d["name"])
    assert s["end_kind"] == CONNECTION_LOST and s["end_reason"] == "機器・回線側の切断"


def test_CLOSE_を送ってすぐ接続を閉じる機器は_remote_logout(ctx):
    """EOF・終了コードを送らずに CLOSE を送り、直後に TCP を閉じる機器（ログアウト後のネットワーク機器）"""
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    d = _device(ctx, port)
    ws = _open(ctx["c"], d["id"], _token(ctx["admin"]))
    ws.send_text(json.dumps({"type": "input", "data": "close_then_drop\r"}))
    out, closed = _read_until_closed(ws)
    assert "機器側でセッションが終了しました" in out and closed.reason == REMOTE_LOGOUT
    assert _session(ctx, d["name"])["end_kind"] == REMOTE_LOGOUT


@pytest.mark.parametrize(("code", "stopping", "kind", "text"), [
    (1012, True, SERVER_SHUTDOWN, "サーバーの停止・再起動"),
    (1012, False, CLIENT_LOST, "ブラウザとの通信が切断"),  # クライアントが送った 1012（停止の印なし）は信用しない
    (1006, False, CLIENT_LOST, "ブラウザとの通信が切断"),
    (1011, False, CLIENT_LOST, "ブラウザとの通信が切断"),
    (1001, False, USER_CLOSED, "利用者が切断"),
])
def test_WebSocket_の切断のコードで種類を分ける(ctx, code, stopping, kind, text, monkeypatch):
    """uvicorn の停止は 1012 で切れる（停止の合図で印が立つ）。閉じる合図なしに切れたときは 1006"""
    import threading
    ev = threading.Event()
    if stopping:
        ev.set()
    monkeypatch.setattr(terminal_end, "_stopping", ev)
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    d = _device(ctx, port)
    ws = _open(ctx["c"], d["id"], _token(ctx["admin"]))
    ws.close(code=code)
    ws.__exit__(None, None, None)
    s = _session(ctx, d["name"])
    assert s["end_kind"] == kind and s["end_reason"] == text


def test_管理者の強制ログアウトとロールの変更(ctx):
    c, admin = ctx["c"], ctx["admin"]
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    d = _device(ctx, port)
    name = f"te-op-{uuid.uuid4().hex[:4]}"
    uid = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "operator"},
                 headers=admin).json()["id"]
    try:
        # 管理者による強制ログアウト（切断の条件・コードは今までどおり 4401 / revoked）
        ws = _open(c, d["id"], _token(login(c, name, "password-1234")))
        assert c.post(f"/api/users/{uid}/logout", headers=admin).status_code == 200
        _, closed = _read_until_closed(ws)
        assert closed.code == 4401 and closed.reason == "revoked"
        s = _session(ctx, d["name"])
        assert s["end_kind"] == ADMIN_LOGOUT and s["end_reason"] == "管理者が切断（管理者による強制ログアウト）"
        assert _close_detail(ctx, d["name"])["reason"] == ADMIN_LOGOUT
        # ターミナルの権限が無くなるロールへの変更
        ws = _open(c, d["id"], _token(login(c, name, "password-1234")))
        assert c.patch(f"/api/users/{uid}", json={"role": "viewer"}, headers=admin).status_code == 200
        _, closed = _read_until_closed(ws)
        assert closed.code == 4401
        for _ in range(80):
            items = c.get("/api/audit/terminal-sessions", params={"username": name, "end_kind": ACCOUNT_CHANGED},
                          headers=admin).json()["items"]
            if items:
                break
            time.sleep(0.1)
        assert items and items[0]["end_reason"] == "管理者が切断（ロールの変更）"
    finally:
        c.delete(f"/api/users/{uid}", headers=admin)


def test_無操作の切断は_idle_timeout(ctx):
    """無操作の確認（idle.watch_ws）が切ったときと同じ呼び出しで切る"""
    from app.api import terminal

    c, admin = ctx["c"], ctx["admin"]
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    d = _device(ctx, port)
    name = f"te-idle-{uuid.uuid4().hex[:4]}"
    uid = c.post("/api/users/", json={"username": name, "password": "password-1234", "role": "operator"},
                 headers=admin).json()["id"]
    try:
        ws = _open(c, d["id"], _token(login(c, name, "password-1234")))
        c.portal.call(terminal.close_user_sessions, uid, idle.CLOSE_REASON)
        _, closed = _read_until_closed(ws)
        assert closed.code == 4401 and closed.reason == idle.REASON_CODE
        s = _session(ctx, d["name"])
        assert s["end_kind"] == IDLE_TIMEOUT and s["end_reason"] == "無操作による切断"
    finally:
        c.delete(f"/api/users/{uid}", headers=admin)


# ---------------------------------------------------------------- 始まらなかった理由

def _open_failure(ctx, d):
    """接続に失敗したときの画面の文と、close の reason、terminal.open（失敗）の detail"""
    ws = ctx["c"].websocket_connect(f"/api/terminal/ws/{d['id']}").__enter__()
    ws.send_text(json.dumps({"type": "auth", "token": _token(ctx["admin"])}))
    out, closed = _read_until_closed(ws)
    items = _logs(ctx, "terminal.open", d["name"])
    assert items and not items[0]["success"]
    return out, closed, json.loads(items[0]["detail"])


def test_SSH_のログインの失敗は_auth_failed_で秘密を残さない(ctx):
    port, _, _ = fake_sshd.start(password="other-password")
    d = _device(ctx, port)
    out, closed, detail = _open_failure(ctx, d)
    assert detail["reason"] == AUTH_FAILED and detail["error"] == "認証に失敗しました"
    assert closed.reason == AUTH_FAILED and "認証に失敗しました" in out
    blob = json.dumps(_logs(ctx, "terminal.", d["name"]), ensure_ascii=False) + out
    assert DEVICE_PW not in blob and "other-password" not in blob
    # 始まらなかったのでターミナルの記録は作らない（今までどおり）
    assert ctx["c"].get("/api/audit/terminal-sessions", params={"device": d["name"]},
                        headers=ctx["admin"]).json()["total"] == 0


def test_接続できないときは_unreachable(ctx):
    d = _device(ctx, 1)
    out, closed, detail = _open_failure(ctx, d)
    assert detail["reason"] == UNREACHABLE and closed.reason == UNREACHABLE and "SSH接続に失敗しました" in out


def test_ホスト鍵の不一致と未登録(ctx, monkeypatch):
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    # 不一致: 別の鍵を登録しておく
    ssh_hostkeys._append_known_host(ssh_hostkeys.host_key_name("127.0.0.1", port), paramiko.RSAKey.generate(1024))
    d = _device(ctx, port)
    _, closed, detail = _open_failure(ctx, d)
    assert detail["reason"] == HOSTKEY_MISMATCH and closed.reason == HOSTKEY_MISMATCH
    # 未登録: 自動登録をしない設定
    port2, _, _ = fake_sshd.start(password=DEVICE_PW)
    monkeypatch.setattr(settings, "SSH_HOST_KEY_POLICY", "strict")
    d2 = _device(ctx, port2)
    _, closed, detail = _open_failure(ctx, d2)
    assert detail["reason"] == HOSTKEY_UNKNOWN and closed.reason == HOSTKEY_UNKNOWN


def test_内部のエラーは例外の文を出さない(ctx):
    d = _device(ctx, 2)
    with mock.patch("app.api.terminal.SSHTerminal.connect", side_effect=ValueError("内部の秘密の文 secret-token-x")), \
            mock.patch("app.api.terminal.logger"):
        out, closed, detail = _open_failure(ctx, d)
    assert detail["reason"] == INTERNAL_ERROR and closed.reason == INTERNAL_ERROR
    assert "secret-token-x" not in out + json.dumps(detail, ensure_ascii=False)


# ---------------------------------------------------------------- 絞り込み・CSV

def test_種類で絞り込めて_CSV_に出る(ctx):
    c, admin = ctx["c"], ctx["admin"]
    port, _, _ = fake_sshd.start(password=DEVICE_PW)
    prefix = f"tk-{uuid.uuid4().hex[:4]}"
    d1 = _device(ctx, port, name=f"{prefix}-a")
    d2 = _device(ctx, port, name=f"{prefix}-b")
    with c.websocket_connect(f"/api/terminal/ws/{d1['id']}") as ws:
        ws.send_text(json.dumps({"type": "auth", "token": _token(admin)}))
        assert "R1#" in ws.receive_text()
    ws = _open(c, d2["id"], _token(admin))
    ws.send_text(json.dumps({"type": "input", "data": "exit\r"}))
    _read_until_closed(ws)
    _session(ctx, d1["name"])
    _session(ctx, d2["name"])

    def names(**params):
        r = c.get("/api/audit/terminal-sessions", params={"device": prefix, **params}, headers=admin)
        assert r.status_code == 200, r.text
        return [x["device_name"] for x in r.json()["items"]]

    assert sorted(names()) == [d1["name"], d2["name"]]
    assert names(end_kind=USER_CLOSED) == [d1["name"]]
    assert names(end_kind=REMOTE_LOGOUT) == [d2["name"]]
    assert names(end_kind="none") == []
    assert c.get("/api/audit/terminal-sessions", params={"end_kind": "bogus"}, headers=admin).status_code == 422
    # 記録の中の検索も同じ絞り込みを使える
    r = c.post("/api/audit/terminal-sessions/search", json={"query": "R1#", "device": prefix,
                                                            "end_kind": REMOTE_LOGOUT}, headers=admin)
    assert r.status_code == 200 and [x["device_name"] for x in r.json()["items"]] == [d2["name"]]
    # CSV: 終了理由（説明）と種類の列。絞り込みも効く
    r = c.get("/api/audit/terminal-sessions/export", params={"device": prefix, "end_kind": REMOTE_LOGOUT},
              headers=admin)
    assert r.status_code == 200
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    i, j = rows[0].index("終了理由"), rows[0].index("終了理由の種類")
    assert len(rows) == 2 and rows[1][i] == "機器側で終了" and rows[1][j] == REMOTE_LOGOUT
    # 操作履歴の CSV にも、terminal.close の詳細として種類が入る
    r = c.get("/api/audit/logs/export", params={"action": "terminal.close", "q": d2["name"]}, headers=admin)
    assert f'""reason"": ""{REMOTE_LOGOUT}""' in r.content.decode("utf-8-sig")


def test_種類の記録が無い行は_none_で絞り込める(ctx):
    """この版より前の記録（end_kind が NULL）"""
    import asyncio

    from app.core.database import AsyncSessionLocal
    from app.core.timeutil import utcnow
    from app.models.audit import TerminalSession

    sid = str(uuid.uuid4())
    name = f"legacy-{sid[:6]}"

    async def add():
        async with AsyncSessionLocal() as db:
            db.add(TerminalSession(id=sid, started_at=utcnow(), ended_at=utcnow(), end_reason="利用者が切断",
                                   bytes_out=0, truncated=False, device_name=name, device_host="192.0.2.10"))
            await db.commit()
    asyncio.run(add())
    r = ctx["c"].get("/api/audit/terminal-sessions", params={"device": name, "end_kind": "none"},
                     headers=ctx["admin"]).json()
    assert r["total"] == 1 and r["items"][0]["end_kind"] is None
    assert ctx["c"].get("/api/audit/terminal-sessions", params={"device": name, "end_kind": USER_CLOSED},
                        headers=ctx["admin"]).json()["total"] == 0
