"""SSH ホスト鍵の管理（一覧・削除）の API と、known_hosts の書き換え

- 一覧: ホスト・ポート・種類・指紋（SHA256）・対応する機器 / 踏み台。鍵の本文は返さない。ハッシュ化された行・壊れた行・踏み台ごとの記録
- 削除: 指定したホスト・ポート（・踏み台・種類）の行だけを消す。所有者と権限を保つ。監査ログに指紋を残す
- 収集・ターミナルの追記と同時に削除しても、追記した行は失われない
- 管理者だけ（オペレーター・閲覧者・API トークンは 403）
"""
import base64
import hashlib
import json
import os
import socket
import sqlite3
import stat
import threading
import uuid
from pathlib import Path

import fake_jump
import fake_sshd
import paramiko
import pytest
from conftest import TMP
from fastapi.testclient import TestClient

from app.core import ssh_hostkeys
from app.core.config import settings
from app.core.ssh_jump import JumpHostInfo
from app.main import app
from app.services import config_service as cs

ADMIN_PW = "initial-pass-123"
PW = "password-1234"
SESSION_REQUIRED = "この操作は API トークンでは行えません。ログインして操作してください"

RSA = paramiko.RSAKey.generate(1024)
ECDSA = paramiko.ECDSAKey.generate()
OTHER = paramiko.ECDSAKey.generate()


def _line(name: str, key: paramiko.PKey) -> str:
    return f"{name} {key.get_name()} {key.get_base64()}\n"


def _hashed(name: str, key: paramiko.PKey) -> str:
    return f"{paramiko.HostKeys.hash_host(name)} {key.get_name()} {key.get_base64()}\n"


def _login(c, username, password=PW):
    r = c.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as c:
        admin = _login(c, "admin", ADMIN_PW)
        for name, role in [("hk-op", "operator"), ("hk-view", "viewer")]:
            r = c.post("/api/users/", json={"username": name, "password": PW, "role": role}, headers=admin)
            assert r.status_code == 201, r.text
        jump = c.post("/api/jump-hosts/", headers=admin, json={
            "name": "hk-jump", "hostname": "192.0.2.1", "port": 22, "username": "u", "password": "p"}).json()
        jump2 = c.post("/api/jump-hosts/", headers=admin, json={
            "name": "hk-jump2", "hostname": "192.0.2.2", "port": 22, "username": "u", "password": "p"}).json()
        devs = {}
        # hk-sw4（直接）と hk-sw5（踏み台経由）は同じアドレス（以前の版の記録を消さない場合の確認用）
        for name, host, port, jid in [("hk-sw1", "192.0.2.11", 22, None), ("hk-sw2", "192.0.2.12", 2222, None),
                                      ("hk-sw3", "192.0.2.13", 22, jump["id"]), ("hk-sw4", "192.0.2.14", 22, None),
                                      ("hk-sw5", "192.0.2.14", 22, jump["id"]),
                                      # hk-sw6（踏み台 1 経由）と hk-sw7（踏み台 2 経由・無効）は同じアドレス
                                      ("hk-sw6", "192.0.2.16", 22, jump["id"]), ("hk-sw7", "192.0.2.16", 22, jump2["id"])]:
            r = c.post("/api/devices/", headers=admin, json={
                "name": name, "hostname": host, "port": port, "platform": "cisco_ios", "username": "u", "password": "p",
                "jump_host_id": jid})
            assert r.status_code == 201, r.text
            devs[name] = r.json()
        r = c.put(f"/api/devices/{devs['hk-sw7']['id']}", headers=admin, json={"is_active": False})
        assert r.status_code == 200, r.text
        yield {"c": c, "admin": admin, "op": _login(c, "hk-op"), "viewer": _login(c, "hk-view"), "jump": jump,
               "jump2": jump2, "devs": devs}


@pytest.fixture
def known(tmp_path, monkeypatch) -> Path:
    p = tmp_path / "ssh" / "known_hosts"
    p.parent.mkdir()
    monkeypatch.setattr(settings, "SSH_KNOWN_HOSTS", str(p))
    return p


def _db():
    con = sqlite3.connect(f"{TMP}/t.db")
    con.row_factory = sqlite3.Row
    return con


def test_fingerprint_matches_ssh_keygen_format():
    """指紋は ssh-keygen -lf と同じ（鍵の中身の SHA256 を、末尾の = を除いた base64）"""
    blob = base64.b64decode(RSA.get_base64())
    expect = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert ssh_hostkeys._parse_line(_line("h", RSA).encode())[2] == expect == ssh_hostkeys.fingerprint(RSA)
    # 種類と中身が合わない行は、paramiko も読まない
    assert ssh_hostkeys._parse_line(f"h ssh-ed25519 {RSA.get_base64()}".encode()) == ssh_hostkeys.BAD


def test_split_name():
    assert ssh_hostkeys.split_name("192.0.2.11") == (None, "192.0.2.11", 22)
    assert ssh_hostkeys.split_name("[192.0.2.12]:2222") == (None, "192.0.2.12", 2222)
    assert ssh_hostkeys.split_name("jump-abc/[192.0.2.13]:830") == ("abc", "192.0.2.13", 830)
    assert ssh_hostkeys.split_name("jump-abc/192.0.2.13") == ("abc", "192.0.2.13", 22)
    assert ssh_hostkeys.split_name("[2001:db8::1]:22") == (None, "2001:db8::1", 22)


def test_list_shows_hosts_types_fingerprints_and_targets(ctx, known):
    c, jump = ctx["c"], ctx["jump"]
    known.write_text(
        "# コメントの行\n\n"
        + _line("192.0.2.11", RSA) + _line("192.0.2.11", ECDSA)
        + _line("[192.0.2.12]:2222", ECDSA)
        + _line(f"jump-{jump['id']}/192.0.2.13", RSA)
        + _line("192.0.2.1", OTHER)  # 踏み台そのもの
        + _line("192.0.2.99,[192.0.2.98]:830", OTHER)  # 名前が複数の行（対応する機器なし）
        + _hashed("192.0.2.50", ECDSA)
        + "192.0.2.60 ssh-rsa !!!壊れた本文!!!\n"
        + "192.0.2.61 ssh-rsa\n"
        + f"@cert-authority *.example.test {RSA.get_name()} {RSA.get_base64()}\n"
        + "192.0.2.62 ssh-ed25519 " + RSA.get_base64() + "\n"  # 種類と中身が合わない
        + f"192.0.2.63  {RSA.get_name()} {RSA.get_base64()}\n"  # 空白 2 つ（paramiko は空の欄として読めない）
    )
    r = c.get("/api/hostkeys/", headers=ctx["admin"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["policy"] == "tofu" and "TOFU" in body["note"]
    assert body["skipped"] == 4 and body["markers"] == 1
    assert RSA.get_base64() not in r.text and ECDSA.get_base64() not in r.text  # 鍵の本文は返さない
    items = body["items"]
    assert len(items) == 8
    assert len({(i["line"], i["pos"]) for i in items}) == 8  # 画面の行の key に使う（重ならない）
    by = {(i["jump_id"], i["host"], i["port"], i["key_type"]): i for i in items if not i["hashed"]}
    sw1 = by[(None, "192.0.2.11", 22, "ssh-rsa")]
    assert sw1["fingerprint"] == ssh_hostkeys.fingerprint(RSA) and sw1["target_name"] == "hk-sw1"
    assert [{k: t[k] for k in ("type", "id", "name", "legacy", "jump_id", "active")} for t in sw1["targets"]] == [
        {"type": "device", "id": ctx["devs"]["hk-sw1"]["id"], "name": "hk-sw1", "legacy": False, "jump_id": None,
         "active": True}]
    assert by[(None, "192.0.2.11", 22, ECDSA.get_name())]["fingerprint"] == ssh_hostkeys.fingerprint(ECDSA)
    assert by[(None, "192.0.2.12", 2222, ECDSA.get_name())]["target_name"] == "hk-sw2"
    scoped = by[(jump["id"], "192.0.2.13", 22, "ssh-rsa")]
    assert scoped["jump_name"] == "hk-jump" and scoped["target_name"] == "hk-sw3"
    assert scoped["name"] == f"jump-{jump['id']}/192.0.2.13"
    jh = by[(None, "192.0.2.1", 22, OTHER.get_name())]
    assert jh["targets"][0]["type"] == "jump_host" and jh["target_name"] == "hk-jump"
    multi = [i for i in items if i["host"] in ("192.0.2.99", "192.0.2.98")]
    assert {(i["host"], i["port"]) for i in multi} == {("192.0.2.99", 22), ("192.0.2.98", 830)}
    assert all(i["target_name"] is None and i["targets"] == [] for i in multi)
    hashed = [i for i in items if i["hashed"]]
    assert len(hashed) == 1 and hashed[0]["host"] is None and hashed[0]["name"] is None
    assert hashed[0]["fingerprint"] == ssh_hostkeys.fingerprint(ECDSA)


def test_list_without_file_and_strict_note(ctx, known, monkeypatch):
    monkeypatch.setattr(settings, "SSH_HOST_KEY_POLICY", "strict")
    r = ctx["c"].get("/api/hostkeys/", headers=ctx["admin"])
    assert r.status_code == 200 and r.json()["items"] == [] and r.json()["skipped"] == 0
    assert r.json()["policy"] == "strict" and "失敗" in r.json()["note"]
    assert not known.exists()  # 一覧だけではファイルを作らない


def test_delete_by_type_and_all_types(ctx, known):
    c, h = ctx["c"], ctx["admin"]
    rest = "# 手で書いたコメント\n" + _line("[192.0.2.12]:2222", ECDSA) + "壊れた行\n"
    known.write_text(_line("192.0.2.11", RSA) + _line("192.0.2.11", ECDSA) + rest)
    os.chmod(known, 0o640)
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.11", "key_type": "ssh-rsa"}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["removed"] == [{"name": "192.0.2.11", "hashed": False, "legacy": False, "key_type": "ssh-rsa",
                                "fingerprint": ssh_hostkeys.fingerprint(RSA)}]
    assert "TOFU" in body["message"]
    assert known.read_text() == _line("192.0.2.11", ECDSA) + rest  # ほかの種類・行・コメント・壊れた行は残す
    assert stat.S_IMODE(known.stat().st_mode) == 0o640  # 権限を保つ
    # 監査ログ（だれが・どのホスト・指紋）
    row = _db().execute("select username, target_type, target_name, detail from audit_logs where action='ssh.hostkey_deleted'"
                        " order by rowid desc limit 1").fetchone()
    detail = json.loads(row["detail"])
    assert row["username"] == "admin" and row["target_type"] == "device" and row["target_name"] == "hk-sw1"
    assert detail["host"] == "192.0.2.11" and detail["port"] == 22
    assert detail["removed"][0]["fingerprint"] == ssh_hostkeys.fingerprint(RSA)
    # 種類を省くと、そのホストの全種類
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.11"}, headers=h)
    assert r.status_code == 200 and len(r.json()["removed"]) == 1
    assert known.read_text() == rest
    # もう無いものは 404（ファイルは変えない）
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.11"}, headers=h)
    assert r.status_code == 404
    assert "ssh.hostkey_deleted" in c.get("/api/audit/actions", headers=h).json()


def test_delete_keeps_other_scopes_names_and_removes_hashed(ctx, known):
    """踏み台ごとの記録と区別なしの記録は別。1 行に名前が複数なら、その名前だけ外す。ハッシュ化された同じホストの行も消す"""
    c, h, jid = ctx["c"], ctx["admin"], ctx["jump"]["id"]
    known.write_text(_line("192.0.2.13", RSA) + _line(f"jump-{jid}/192.0.2.13", RSA)
                     + _line("192.0.2.70,[192.0.2.71]:830", OTHER) + _hashed("192.0.2.13", ECDSA)
                     + _hashed("192.0.2.80", ECDSA))
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.13", "jump_id": jid, "legacy": "false"}, headers=h)
    assert r.status_code == 200, r.text
    assert [x["name"] for x in r.json()["removed"]] == [f"jump-{jid}/192.0.2.13"]
    assert f"jump-{jid}/" not in known.read_text() and known.read_text().startswith(_line("192.0.2.13", RSA))
    row = _db().execute("select target_name, detail from audit_logs where action='ssh.hostkey_deleted'"
                        " order by rowid desc limit 1").fetchone()
    assert row["target_name"] == "hk-sw3" and json.loads(row["detail"])["jump_name"] == "hk-jump"
    # 区別なしの記録を消すと、ハッシュ化された同じホストの行も消える（ほかのホストのハッシュは残る）
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.13"}, headers=h)
    assert sorted((x["hashed"], x["key_type"]) for x in r.json()["removed"]) == [
        (False, "ssh-rsa"), (True, ECDSA.get_name())]
    items = ssh_hostkeys.list_entries().items
    assert len([i for i in items if i["hashed"]]) == 1
    # 名前が複数の行は、指定した名前だけ外す
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.71", "port": 830}, headers=h)
    assert r.status_code == 200
    assert _line("192.0.2.70", OTHER) in known.read_text() and "192.0.2.71" not in known.read_text()


def test_delete_validates_input(ctx, known):
    c, h = ctx["c"], ctx["admin"]
    for params in ({}, {"host": "a b"}, {"host": "192.0.2.1", "port": 0}, {"host": "192.0.2.1", "port": 70000},
                   {"host": "192.0.2.1", "key_type": "ssh rsa"}, {"host": "192.0.2.1", "jump_id": "a/b"}):
        assert c.delete("/api/hostkeys/", params=params, headers=h).status_code == 422, params


def test_concurrent_appends_are_not_lost(known):
    """削除（置き換え）と同時に収集・ターミナルが追記しても、追記した行は失われない"""
    targets = [f"[192.0.2.10]:{p}" for p in range(1000, 1060)]
    known.write_text("".join(_line(n, RSA) for n in targets))
    appended = [f"[192.0.2.20]:{p}" for p in range(2000, 2160)]
    errors: list[BaseException] = []

    def appender(names):
        try:
            for n in names:
                ssh_hostkeys._append_known_host(n, ECDSA)
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    def deleter():
        try:
            for p in range(1000, 1060):
                assert ssh_hostkeys.remove_entries("192.0.2.10", p)
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=appender, args=(appended[i::4],)) for i in range(4)]
    threads.append(threading.Thread(target=deleter))
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors, errors
    text = known.read_text()
    for n in appended:
        assert _line(n, ECDSA) in text, n
    assert "192.0.2.10" not in text
    assert len(text.splitlines()) == len(appended)
    assert not [p for p in known.parent.iterdir() if p.name.endswith(".tmp")]  # 一時ファイルを残さない


def test_append_after_file_without_trailing_newline(known):
    known.write_text(_line("192.0.2.30", RSA).rstrip("\n"))
    ssh_hostkeys._append_known_host("192.0.2.31", RSA)
    assert known.read_text() == _line("192.0.2.30", RSA) + _line("192.0.2.31", RSA)


def test_operator_viewer_and_api_token_are_forbidden(ctx, known):
    c = ctx["c"]
    known.write_text(_line("192.0.2.11", RSA))
    for who in ("op", "viewer"):
        assert c.get("/api/hostkeys/", headers=ctx[who]).status_code == 403
        assert c.delete("/api/hostkeys/", params={"host": "192.0.2.11"}, headers=ctx[who]).status_code == 403
    me = c.get("/api/auth/me", headers=ctx["op"]).json()
    assert "hostkey:admin" not in me["permissions"]
    assert "hostkey:admin" in c.get("/api/auth/me", headers=ctx["admin"]).json()["permissions"]
    # 管理者の full のトークンでも使えない（ログインのセッションだけ）
    r = c.post("/api/auth/tokens/", headers=ctx["admin"],
               json={"name": "hk-full", "scope": "full", "days": 1, "password": ADMIN_PW})
    assert r.status_code == 201, r.text
    tok = {"Authorization": f"Bearer {r.json()['token']}"}
    for method, kw in (("GET", {}), ("DELETE", {"params": {"host": "192.0.2.11"}})):
        r = c.request(method, "/api/hostkeys/", headers=tok, **kw)
        assert r.status_code == 403 and r.json()["detail"] == SESSION_REQUIRED, r.text
    assert known.read_text() == _line("192.0.2.11", RSA)  # 何も消えていない


# ---------------------------------------------------------------- 機器の交換で、次の接続が通ること（M1・M2）


def _jump_info(port, jid):
    return JumpHostInfo(name="hk-jump-x", hostname="127.0.0.1", port=port, username="jumpuser", password="jpass",
                        private_key=None, key_passphrase=None, id=jid)


def _dev_info(port, jump):
    return cs.DeviceConnectionInfo(id=str(uuid.uuid4()), name="hk-r1", hostname="127.0.0.1", platform="cisco_ios",
                                   port=port, username="admin", password="pw", enable_secret=None, jump=jump)


@pytest.fixture
def no_events():
    ssh_hostkeys.take_events()
    yield
    ssh_hostkeys.take_events()


def test_jump_device_reconnects_after_deleting_scoped_and_legacy_records(ctx, known, no_events):
    """踏み台ごとの記録だけを消すと、以前の版の記録（古い鍵）と比べて失敗したまま。一緒に消せば TOFU で通る"""
    c, h = ctx["c"], ctx["admin"]
    new_key = paramiko.RSAKey.generate(1024)
    port, _, _ = fake_sshd.start(key=new_key)
    jport, _ = fake_jump.start(password="jpass")
    jid = str(uuid.uuid4())
    name = f"[127.0.0.1]:{port}"
    known.write_text(_line(name, RSA) + _line(f"jump-{jid}/{name}", RSA))  # 交換前の機器の鍵（両方の記録）
    dev = _dev_info(port, _jump_info(jport, jid))
    r = cs.collect_config_sync(dev)
    assert not r.success and "一致しません" in r.error, r
    # 踏み台ごとの記録だけ（legacy=false）では、以前の版の記録へ戻って失敗する
    r = c.delete("/api/hostkeys/", params={"host": "127.0.0.1", "port": port, "jump_id": jid, "legacy": "false"}, headers=h)
    assert r.status_code == 200 and [x["legacy"] for x in r.json()["removed"]] == [False]
    r = cs.collect_config_sync(dev)
    assert not r.success and "一致しません" in r.error, r
    # 既定（legacy=true）では、使われていない以前の版の記録も消す → 次の接続で新しい鍵を登録して通る
    known.write_text(known.read_text() + _line(f"jump-{jid}/{name}", RSA))
    r = c.delete("/api/hostkeys/", params={"host": "127.0.0.1", "port": port, "jump_id": jid}, headers=h)
    assert r.status_code == 200, r.text
    assert sorted(x["legacy"] for x in r.json()["removed"]) == [False, True] and r.json()["legacy_kept_for"] == []
    r = cs.collect_config_sync(dev)
    assert r.success, r
    assert f"jump-{jid}/{name} ssh-rsa {new_key.get_base64()}" in known.read_text()


def test_legacy_record_used_directly_is_kept_and_shown(ctx, known):
    """以前の版の記録を直接つなぐ機器が使っていれば消さず、その旨を返す。一覧では引き継ぎ元の機器も結び付ける"""
    c, h, jid = ctx["c"], ctx["admin"], ctx["jump"]["id"]
    known.write_text(_line("192.0.2.14", RSA) + _line(f"jump-{jid}/192.0.2.14", RSA) + _line("192.0.2.13", ECDSA))
    items = {(i["jump_id"], i["host"]): i for i in c.get("/api/hostkeys/", headers=h).json()["items"]}
    legacy13 = items[(None, "192.0.2.13")]  # hk-sw3 は踏み台経由。踏み台ごとの記録が無ければこれと比べる
    assert legacy13["targets"][0]["legacy"] is True and "引き継ぎ元" in legacy13["target_name"]
    assert legacy13["target_name"].startswith("hk-sw3")
    shared = items[(None, "192.0.2.14")]
    # hk-sw5 は自分の踏み台ごとの記録を持つので、もう以前の版の記録とは比べない（引き継ぎ元に出さない）
    assert [t["name"] for t in shared["targets"]] == ["hk-sw4"]
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.14", "jump_id": jid}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert [x["name"] for x in body["removed"]] == [f"jump-{jid}/192.0.2.14"]
    assert body["legacy_kept_for"] == ["hk-sw4"] and "残しました" in body["message"]
    assert _line("192.0.2.14", RSA) in known.read_text()


class _Srv(paramiko.ServerInterface):
    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL


def _serve(keys):
    """鍵を複数持つ SSH サーバー（交換後の機器。認証だけ通す）"""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(5)

    def handle(conn):
        t = paramiko.Transport(conn)
        for k in keys:
            t.add_server_key(k)
        try:
            t.start_server(server=_Srv())
            t.accept(5)
        except Exception:  # noqa: BLE001
            pass
        finally:
            t.close()

    def loop():
        while True:
            try:
                conn, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1], s


def _connect(port):
    client = paramiko.SSHClient()
    ssh_hostkeys.load_known_hosts(client)
    try:
        client.connect("127.0.0.1", port, username="u", password="p", look_for_keys=False, allow_agent=False, timeout=10)
    finally:
        client.close()


def test_deleting_one_type_is_not_enough_for_a_replaced_device(known, no_events):
    """paramiko は記録済みの種類を優先して鍵を取り決めるので、1 種類だけ消しても、残った種類の古い鍵と比べて失敗する"""
    new_rsa, new_ecdsa = paramiko.RSAKey.generate(1024), paramiko.ECDSAKey.generate()
    port, sock = _serve([new_rsa, new_ecdsa])
    try:
        name = f"[127.0.0.1]:{port}"
        known.write_text(_line(name, ECDSA) + _line(name, RSA))  # 交換前の 2 種類
        with pytest.raises(paramiko.BadHostKeyException):
            _connect(port)
        assert ssh_hostkeys.remove_entries("127.0.0.1", port, key_type="ssh-rsa")
        with pytest.raises(paramiko.BadHostKeyException):
            _connect(port)  # 古い ECDSA が残っている
        assert ssh_hostkeys.remove_entries("127.0.0.1", port)  # 全種類
        _connect(port)  # TOFU で新しい鍵を登録して通る
        assert name in known.read_text()
    finally:
        sock.close()


# ---------------------------------------------------------------- 行の読み書き（paramiko と同じ分け方・バイトのまま）


def test_lines_are_split_like_paramiko_and_unchanged_lines_are_kept_byte_for_byte(known):
    """U+2028・\x85・\x0c では行を分けない（コメントの中が鍵の行に化けない）。改行の書き方（\r\n）も保つ"""
    hidden = f"# メモ 192.0.2.90 {RSA.get_name()} {RSA.get_base64()}\x85\x0c"
    data = (hidden + "\n" + _line("192.0.2.91", RSA).rstrip("\n") + "\r\n" + _line("192.0.2.92", ECDSA).rstrip("\n")
            + "\r" + _line("192.0.2.93", ECDSA)).encode()
    known.write_bytes(data)
    items, skipped = ssh_hostkeys.list_entries()[:2]
    assert sorted(i["host"] for i in items) == ["192.0.2.91", "192.0.2.92", "192.0.2.93"] and skipped == 0
    # paramiko も同じ行を読む
    assert set(paramiko.HostKeys(str(known)).keys()) == {"192.0.2.91", "192.0.2.92", "192.0.2.93"}
    assert ssh_hostkeys.remove_entries("192.0.2.92", 22)
    assert known.read_bytes() == (hidden + "\n" + _line("192.0.2.91", RSA).rstrip("\n") + "\r\n"
                                  + _line("192.0.2.93", ECDSA)).encode()
    assert "192.0.2.90" not in [i["host"] for i in ssh_hostkeys.list_entries()[0]]


def test_hashed_name_with_unexpected_salt_does_not_break_delete(known):
    """salt が 20 バイトでない・形の崩れたハッシュの名前は「一致しない」（削除全体を失敗させない）"""
    bad_salt = "|1|" + base64.b64encode(b"x" * 16).decode() + "|" + base64.b64encode(b"y" * 20).decode()
    broken = "|1|***|***"
    text = f"{bad_salt} {RSA.get_name()} {RSA.get_base64()}\n{broken} {RSA.get_name()} {RSA.get_base64()}\n"
    known.write_text(text + _line("192.0.2.40", ECDSA) + _hashed("192.0.2.40", ECDSA))
    removed = ssh_hostkeys.remove_entries("192.0.2.40", 22)
    assert sorted(r["hashed"] for r in removed) == [False, True]
    assert known.read_text() == text


def test_non_utf8_file_is_kept_on_delete_and_append(known):
    """UTF-8 でない行があっても、削除・追記で落ちず、その行のバイト列を変えない"""
    odd = b"# \xff\xfe latin-1 \xe9\n" + b"h\xe9te " + _line("x", RSA).split(" ", 1)[1].encode()
    known.write_bytes(odd + _line("192.0.2.41", RSA).encode())
    assert ssh_hostkeys.remove_entries("192.0.2.41", 22)
    assert known.read_bytes() == odd
    ssh_hostkeys._append_known_host("192.0.2.42", ECDSA)
    assert known.read_bytes() == odd + _line("192.0.2.42", ECDSA).encode()
    items = ssh_hostkeys.list_entries().items
    assert {i["host"] for i in items} == {"h\udce9te", "192.0.2.42"}


def test_marker_lines_are_counted_separately_and_kept(ctx, known):
    marks = (f"@revoked 192.0.2.43 {RSA.get_name()} {RSA.get_base64()}\n"
             f"@cert-authority 192.0.2.43 {RSA.get_name()} {RSA.get_base64()}\n")
    known.write_text(marks + _line("192.0.2.43", RSA))
    body = ctx["c"].get("/api/hostkeys/", headers=ctx["admin"]).json()
    assert body["markers"] == 2 and body["skipped"] == 0 and len(body["items"]) == 1
    r = ctx["c"].delete("/api/hostkeys/", params={"host": "192.0.2.43"}, headers=ctx["admin"])
    assert r.status_code == 200 and len(r.json()["removed"]) == 1
    assert known.read_text() == marks


def test_wildcard_and_negated_names_match_only_literally(known):
    """`*`・`!` を含む名前はパターンとして扱わない（文字どおりの名前のときだけ消す）"""
    keep = _line("192.0.2.*", RSA) + _line("!192.0.2.44", RSA) + _line("*", RSA)
    known.write_text(keep + _line("192.0.2.44", RSA))
    assert [r["name"] for r in ssh_hostkeys.remove_entries("192.0.2.44", 22)] == ["192.0.2.44"]
    assert known.read_text() == keep
    assert [r["name"] for r in ssh_hostkeys.remove_entries("192.0.2.*", 22)] == ["192.0.2.*"]


def test_append_waiting_for_lock_reopens_the_replaced_file(known, monkeypatch):
    """削除がロックを持っている間に追記が古いファイルを開いて待ち、置き換えのあとロックを取ったら、開き直して新しいファイルへ書く"""
    known.write_text(_line("192.0.2.45", RSA) + _line("192.0.2.46", RSA))
    real_flock = ssh_hostkeys.fcntl.flock
    waiting = threading.Event()
    attempts = []

    def flock(f, op):
        if threading.current_thread().name == "appender" and op == ssh_hostkeys.fcntl.LOCK_EX:
            attempts.append(os.fstat(f.fileno()).st_ino)
            waiting.set()
        return real_flock(f, op)

    monkeypatch.setattr(ssh_hostkeys.fcntl, "flock", flock)
    t = threading.Thread(target=ssh_hostkeys._append_known_host, args=("192.0.2.47", ECDSA), name="appender")
    with ssh_hostkeys._locked(known) as f:
        old_ino = os.fstat(f.fileno()).st_ino
        t.start()
        assert waiting.wait(10)  # 追記は古いファイルを開いて、ロックを待っている
        f.seek(0)
        ssh_hostkeys._replace_file(f, known, f.read().replace(_line("192.0.2.45", RSA).encode(), b""))
    t.join(10)
    assert not t.is_alive()
    assert attempts[0] == old_ino and len(attempts) == 2 and attempts[1] != old_ino  # 開き直した
    assert known.read_text() == _line("192.0.2.46", RSA) + _line("192.0.2.47", ECDSA)



# ---------------------------------------------------------------- 2 回目のレビュー（別の踏み台の引き継ぎ前の機器など）


def _last_audit():
    return _db().execute("select detail from audit_logs where action='ssh.hostkey_deleted' order by rowid desc limit 1"
                         ).fetchone()


def test_legacy_record_relied_on_by_another_jump_device_is_kept(ctx, known):
    """別の踏み台経由で、自分の踏み台ごとの記録をまだ持たない機器（hk-sw7）が頼る以前の版の記録は消さない。
    その機器が自分の記録を持てば消す"""
    c, h, j1, j2 = ctx["c"], ctx["admin"], ctx["jump"]["id"], ctx["jump2"]["id"]
    known.write_text(_line("192.0.2.16", RSA) + _line(f"jump-{j1}/192.0.2.16", RSA))
    legacy = next(i for i in c.get("/api/hostkeys/", headers=h).json()["items"] if i["name"] == "192.0.2.16")
    assert [t["name"] for t in legacy["targets"]] == ["hk-sw7"]  # hk-sw6 は自分の記録を持つので出さない
    assert "hk-jump2" in legacy["target_name"] and "引き継ぎ元" in legacy["target_name"]
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.16", "jump_id": j1}, headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert [x["legacy"] for x in body["removed"]] == [False]
    assert body["legacy_kept_for"] == ["hk-sw7（踏み台「hk-jump2」経由・引き継ぎ前）（無効）"]
    assert "hk-sw7" in body["message"]
    assert json.loads(_last_audit()["detail"])["legacy_kept_for"] == body["legacy_kept_for"]
    assert known.read_text() == _line("192.0.2.16", RSA)
    # hk-sw7 が自分の踏み台ごとの記録を持てば、もう頼っていないので一緒に消す
    known.write_text(_line("192.0.2.16", RSA) + _line(f"jump-{j1}/192.0.2.16", RSA) + _line(f"jump-{j2}/192.0.2.16", ECDSA))
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.16", "jump_id": j1}, headers=h)
    assert sorted(x["legacy"] for x in r.json()["removed"]) == [False, True] and r.json()["legacy_kept_for"] == []
    assert known.read_text() == _line(f"jump-{j2}/192.0.2.16", ECDSA)


def test_hashed_legacy_record_is_reported_as_kept(ctx, known):
    c, h, jid = ctx["c"], ctx["admin"], ctx["jump"]["id"]
    hashed = _hashed("192.0.2.14", RSA)
    known.write_text(hashed + _line(f"jump-{jid}/192.0.2.14", RSA))
    r = c.delete("/api/hostkeys/", params={"host": "192.0.2.14", "jump_id": jid}, headers=h)
    assert r.status_code == 200 and r.json()["legacy_kept_for"] == ["hk-sw4"], r.text
    assert known.read_text() == hashed


def test_non_utf8_lines_are_counted(ctx, known):
    known.write_bytes(b"# \xff\n" + b"h\xe9 " + _line("x", RSA).split(" ", 1)[1].encode() + _line("192.0.2.17", RSA).encode())
    body = ctx["c"].get("/api/hostkeys/", headers=ctx["admin"]).json()
    assert body["non_utf8"] == 2
    known.write_text(_line("192.0.2.17", RSA))
    assert ctx["c"].get("/api/hostkeys/", headers=ctx["admin"]).json()["non_utf8"] == 0


def test_append_checks_whole_lines_only(known):
    """踏み台ごとの記録や、長いアドレス（110.0.0.1）の行の中の部分一致を「もう書いてある」と取り違えない"""
    known.write_text(_line("jump-j1/10.0.0.1", RSA) + _line("110.0.0.1", RSA))
    ssh_hostkeys._append_known_host("10.0.0.1", RSA)
    assert known.read_text().endswith(_line("10.0.0.1", RSA))
    ssh_hostkeys._append_known_host("10.0.0.1", RSA)  # 同じ行は 2 回書かない
    lines = known.read_text().splitlines()
    assert len(lines) == 3 and lines[2] == _line("10.0.0.1", RSA).rstrip("\n")
    # 改行が \r\n・前後に空白のある同じ行も「ある」とみなす
    known.write_bytes((" " + _line("10.0.0.2", RSA).rstrip("\n") + " \r\n").encode())
    ssh_hostkeys._append_known_host("10.0.0.2", RSA)
    assert len(known.read_text().splitlines()) == 1


def test_host_with_brackets_slash_or_control_chars_is_rejected(ctx, known):
    for host in ("[192.0.2.1]:22", "[192.0.2.1", "192.0.2.1]", "jump-x/192.0.2.1", "a\x01b", "a\x7fb", "a\u0085b", "a b"):
        r = ctx["c"].delete("/api/hostkeys/", params={"host": host}, headers=ctx["admin"])
        assert r.status_code == 422, host
