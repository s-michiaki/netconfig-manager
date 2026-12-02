"""暗号鍵の入れ替え（DEVICE_ENCRYPTION_KEY_OLD と app.tools.rotate_key）

鍵を差し替えるテストは、必ず元の鍵に戻す（fixture の keys）。DB は共有のテスト用 DB ではなく、テストごとの SQLite に
全テーブルを作って使う（共有の DB のデータを、テストの鍵で暗号化し直してしまわないため）
"""
import asyncio
import json
import os
import time
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

import pytest
from cryptography.fernet import Fernet, InvalidToken
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core import crypto
from app.core.config import Settings, settings
from app.services import audit, key_rotation, login_limit
from app.tools import rotate_key

OLD_KEY = Fernet.generate_key().decode()
NEW_KEY = Fernet.generate_key().decode()
OTHER_KEY = Fernet.generate_key().decode()  # どこにも設定しない鍵（復号できないデータを作る）
SECRET = "plain-secret-value"  # 暗号化する中身。出力・ログ・記録に出ないことを確かめる


@pytest.fixture
def keys():
    """テストの中で crypto.configure で鍵を差し替える。終わったら、必ず起動時の鍵に戻す"""
    yield
    crypto.configure(settings.DEVICE_ENCRYPTION_KEY, settings.device_old_keys)


def enc(value: str, key: str) -> str:
    return "enc:" + Fernet(key.encode()).encrypt(value.encode()).decode()


def _dummy(col):
    try:
        t = col.type.python_type
    except NotImplementedError:
        t = str
    if t is bool:
        return False
    if t in (int, float):
        return 0
    if t is datetime:
        return datetime.now(UTC).replace(tzinfo=None)
    if t in (dict, list):
        return "{}"
    return "x"


@pytest.fixture
def db(tmp_path):
    """テスト用の DB（全テーブル）と、暗号化の列ごとに 1 行（古い鍵で暗号化した値）"""
    import app.models  # noqa: F401
    from app.models.base import Base

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/rotate.db", poolclass=NullPool)

    async def setup():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            for table in Base.metadata.sorted_tables:
                cols = [c for c in table.columns if isinstance(c.type, crypto.EncryptedString)]
                if not cols:
                    continue
                row = {}
                for c in table.columns:
                    if c in cols:
                        row[c.name] = enc(f"{SECRET}-{table.name}.{c.name}", OLD_KEY)
                    elif c.primary_key:
                        row[c.name] = f"{table.name}-1"
                    elif not c.nullable:
                        row[c.name] = _dummy(c)
                names = ", ".join(f'"{k}"' for k in row)
                await conn.execute(text(f'INSERT INTO "{table.name}" ({names}) VALUES ({", ".join(":" + k for k in row)})'),
                                   row)
    asyncio.run(setup())
    yield engine
    asyncio.run(engine.dispose())


def raw_values(engine) -> dict[str, str]:
    async def go():
        out = {}
        async with engine.connect() as conn:
            for table, pk, col in key_rotation.encrypted_columns():
                for key, value in (await conn.execute(text(f'SELECT "{pk}", "{col}" FROM "{table}"'))).all():
                    out[f"{table}.{col}:{key}"] = value
        return out
    return asyncio.run(go())


def write_recording(base: Path, name: str, lines: list[str], key: str, age: int = 3600) -> Path:
    p = base / "2026" / "11" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    f = Fernet(key.encode())
    p.write_text("".join(f.encrypt(x.encode()).decode() + "\n" for x in lines), encoding="utf-8")
    t = time.time() - age
    os.utime(p, (t, t))
    return p


@pytest.fixture
def logs(tmp_path):
    base = tmp_path / "terminal-logs"
    cast = write_recording(base, "s1.cast.enc", ['{"version": 2}', f'[0.1, "o", "{SECRET}-cast"]'], OLD_KEY)
    txt = write_recording(base, "s1.txt.enc", [f"{SECRET}-txt", "", "show run"], OLD_KEY)
    return base, cast, txt


def run(engine, base, apply=False):
    return asyncio.run(key_rotation.run(apply=apply, engine=engine, base=base))


def tool(monkeypatch, engine, base, *args) -> int:
    """python -m app.tools.rotate_key と同じ入口（DB と記録の場所だけテスト用にする）"""
    monkeypatch.setattr(key_rotation, "run", partial(key_rotation.run, engine=engine, base=base))
    return asyncio.run(rotate_key.main(list(args)))


def all_readable(engine, base) -> None:
    for name, value in raw_values(engine).items():
        assert crypto.decrypt(value).startswith(SECRET), name
    for p in base.rglob("*.enc"):
        if p.name.endswith(".cast.enc"):
            assert SECRET in audit.read_recording(p)
        else:
            assert SECRET in audit.read_text_log(p)


def test_columns_cover_every_encrypted_field():
    """洗い出した列（docs/operations.md の一覧と同じ）がすべて対象になっている"""
    cols = {f"{t}.{c}" for t, _, c in key_rotation.encrypted_columns()}
    for name in ("devices.password", "devices.private_key", "devices.key_passphrase", "devices.enable_secret",
                 "devices.startup_diff", "jump_hosts.password", "jump_hosts.private_key", "jump_hosts.key_passphrase",
                 "credential_profiles.password", "credential_profiles.private_key", "credential_profiles.key_passphrase",
                 "credential_profiles.enable_secret", "snmp_settings.community", "snmp_settings.v3_auth_key",
                 "snmp_settings.v3_priv_key", "command_results.outputs", "notification_settings.discord_webhook",
                 "notification_settings.slack_webhook", "notification_settings.teams_webhook", "users.mfa_secret",
                 "users.mfa_pending", "mail_server.password", "mail_server.ms_client_secret",
                 "mail_server.google_sa_json", "mail_server.google_client_secret", "mail_server.google_refresh_token"):
        assert name in cols, name


def test_old_key_decrypts_only_when_configured(keys, db, logs):
    base, cast, txt = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    assert crypto.old_key_count() == 1
    all_readable(db, base)

    # ORM（EncryptedString の型）を通しても読める
    async def orm():
        from app.models.device import Device
        async with AsyncSession(db) as s:
            return (await s.execute(select(Device.password))).scalar_one()
    assert asyncio.run(orm()) == f"{SECRET}-devices.password"
    # 新しく書くものは今の鍵
    assert crypto.rotate_value(crypto.encrypt("new"))[0] == crypto.CURRENT
    Fernet(NEW_KEY.encode()).decrypt(crypto.encrypt("new")[4:].encode())

    # 古い鍵が無ければ、今までどおり読めない
    crypto.configure(NEW_KEY)
    assert crypto.old_key_count() == 0
    with pytest.raises(InvalidToken):
        crypto.decrypt(raw_values(db)["devices.password:devices-1"])
    with pytest.raises(InvalidToken):
        audit.read_recording(cast)
    with pytest.raises(InvalidToken):
        audit.read_text_log(txt)


def test_check_only_changes_nothing(keys, db, logs, monkeypatch, capsys):
    base, cast, txt = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    before, files = raw_values(db), {p: p.read_bytes() for p in (cast, txt)}
    assert tool(monkeypatch, db, base) == 0
    assert raw_values(db) == before and all(p.read_bytes() == b for p, b in files.items())
    out = capsys.readouterr().out
    n = len(key_rotation.encrypted_columns())
    assert f"古い鍵のまま {n + 2} 件" in out and "確認だけです" in out and "--apply で今の鍵に暗号化し直して" in out
    assert "devices.password: 1 件・今の鍵 0・古い鍵のまま 1" in out
    # 確認だけではロックを取らない
    assert asyncio.run(login_limit.client().get(key_rotation.LOCK_KEY)) is None
    # 確認だけの実行はアクティビティに残さず、結果（件数・印）だけを Redis に残す
    async def acts():
        async with db.connect() as conn:
            return (await conn.execute(text("SELECT count(*) FROM activity_logs"))).scalar()
    assert asyncio.run(acts()) == 0
    st = json.loads(asyncio.run(login_limit.client().get(key_rotation.STATE_KEY)))
    assert st["apply"] is False and st["old"] == n + 2 and st["keys_id"] == crypto.keys_id() and st["at"]


def test_apply_rotates_everything_and_is_idempotent(keys, db, logs, monkeypatch, capsys):
    base, _, txt = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    before = raw_values(db)
    assert tool(monkeypatch, db, base, "--apply") == 0
    out = capsys.readouterr().out
    n = len(key_rotation.encrypted_columns())
    assert f"暗号化し直した {n + 2} 件" in out and ".env から DEVICE_ENCRYPTION_KEY_OLD を外して" in out
    after = raw_values(db)
    assert all(after[k] != before[k] for k in before)
    # 古い鍵を外しても全部読める（空行はそのまま）
    crypto.configure(NEW_KEY)
    all_readable(db, base)
    assert audit.read_text_log(txt) == f"{SECRET}-txt\n\nshow run\n"
    # 2 回目は 0 件（古い鍵を外した設定では「外してよい」の判定はしない）
    r = run(db, base, apply=True)
    assert r.old == r.rotated == r.invalid == 0 and not r.can_drop_old_keys
    crypto.configure(NEW_KEY, [OLD_KEY])
    assert run(db, base, apply=True).can_drop_old_keys
    # ロックは外れている。アクティビティに件数が残る
    assert asyncio.run(login_limit.client().get(key_rotation.LOCK_KEY)) is None

    async def acts():
        from app.models.activity import ActivityLog
        async with AsyncSession(db) as s:
            return (await s.execute(select(ActivityLog).where(ActivityLog.event == "system.key_rotation")
                                    .order_by(ActivityLog.at))).scalars().all()
    logs_ = asyncio.run(acts())
    assert len(logs_) == 3 and json.loads(logs_[0].detail)["rotated"] == n + 2 and logs_[0].level == "info"
    assert json.loads(logs_[1].detail)["rotated"] == 0


def test_interrupted_run_can_be_resumed(keys, db, logs, monkeypatch):
    base, _, _ = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    real = crypto.rotate_token
    calls = {"n": 0}

    def flaky(token):
        calls["n"] += 1
        if calls["n"] == 5:
            raise RuntimeError("途中で止まった")
        return real(token)
    monkeypatch.setattr(crypto, "rotate_token", flaky)
    with pytest.raises(RuntimeError):
        run(db, base, apply=True)
    monkeypatch.setattr(crypto, "rotate_token", real)
    # ロックは外れていて、すぐにやり直せる
    assert asyncio.run(login_limit.client().get(key_rotation.LOCK_KEY)) is None
    mid = run(db, base)
    n = len(key_rotation.encrypted_columns())
    assert 0 < mid.old < n + 2  # 一部は済んでいる（BATCH ごとに commit）
    r = run(db, base, apply=True)
    assert r.old == 0 and r.rotated == mid.old
    crypto.configure(NEW_KEY)
    all_readable(db, base)


def test_tool_error_is_reported_without_values(keys, db, logs, monkeypatch, capsys):
    base, _, _ = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    monkeypatch.setattr(crypto, "rotate_token", lambda token: (_ for _ in ()).throw(RuntimeError(token)))
    assert tool(monkeypatch, db, base, "--apply") == 1
    out = capsys.readouterr().out
    assert "途中で止まりました（RuntimeError）" in out and "gAAAA" not in out


def test_unreadable_data_is_kept_and_reported(keys, db, logs, monkeypatch, capsys):
    base, _, _ = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    bad = enc("other-secret", OTHER_KEY)

    async def spoil():
        async with db.begin() as conn:
            await conn.execute(text("UPDATE devices SET password = :v"), {"v": bad})
    asyncio.run(spoil())
    broken = write_recording(base, "s2.cast.enc", ['{"version": 2}'], OTHER_KEY)
    # 古い鍵の行と、どの鍵でも読めない行（書き込みの途中で止まった行）が混ざったファイル
    mixed = write_recording(base, "s3.cast.enc", ['{"version": 2}', '[0.1, "o", "x"]'], OLD_KEY)
    mixed.write_text(mixed.read_text() + "gAAAAAbroken\n")
    os.utime(mixed, (time.time() - 3600,) * 2)
    broken_bytes = broken.read_bytes()
    assert tool(monkeypatch, db, base, "--apply") == 2
    out = capsys.readouterr().out
    assert "復号できない 3 件" in out and "id=devices-1" in out and "2026/11/s2.cast.enc（読めない行 1）" in out
    assert "2026/11/s3.cast.enc（読めない行 1）" in out
    # 消さない・ほかは処理する
    assert raw_values(db)["devices.password:devices-1"] == bad and broken.read_bytes() == broken_bytes
    assert mixed.read_text().endswith("gAAAAAbroken\n")
    crypto.configure(NEW_KEY)
    assert crypto.decrypt(raw_values(db)["devices.enable_secret:devices-1"]) == f"{SECRET}-devices.enable_secret"
    assert '[0.1, "o", "x"]' in audit.read_recording(mixed)
    # 古い鍵のものは残っていない（外してよい）。読めないものは外しても外さなくても読めない
    crypto.configure(NEW_KEY, [OLD_KEY])
    r = run(db, base)
    assert r.old == 0 and r.invalid == 3 and r.can_drop_old_keys
    assert "外しても外さなくても読めません" in out


def test_file_replace_failure_keeps_original(keys, db, logs, monkeypatch, capsys):
    base, cast, _ = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    orig = cast.read_bytes()
    real_replace = os.replace

    def fail(src, dst):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(key_rotation.os, "replace", fail)
    assert tool(monkeypatch, db, base, "--apply") == 2
    out = capsys.readouterr().out
    assert "失敗 2" in out and "書き換えに失敗: No space left on device" in out and "外さないでください" in out
    assert cast.read_bytes() == orig and not list(base.rglob("*" + key_rotation.TMP_SUFFIX))
    monkeypatch.setattr(os, "replace", real_replace)
    # やり直せる
    r = run(db, base, apply=True)
    assert r.rotated == 2 and r.old == 0


def test_recent_file_is_skipped(keys, db, tmp_path):
    base = tmp_path / "logs"
    p = write_recording(base, "live.cast.enc", ['{"version": 2}'], OLD_KEY, age=0)
    leftover = p.with_name(p.name + key_rotation.TMP_SUFFIX)
    leftover.write_text("partial")
    crypto.configure(NEW_KEY, [OLD_KEY])
    r = run(db, base, apply=True)
    t = r.targets[-1]
    assert t.skipped == 1 and t.old == 1 and not r.can_drop_old_keys
    assert not leftover.exists()  # 前に止まった実行の一時ファイルは消す


def test_lock_prevents_concurrent_runs(keys, db, logs, monkeypatch, capsys):
    base, _, _ = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    asyncio.run(login_limit.client().set(key_rotation.LOCK_KEY, "another-run"))
    before = raw_values(db)
    assert tool(monkeypatch, db, base, "--apply") == 1
    assert "別の rotate_key が実行中です" in capsys.readouterr().out
    assert raw_values(db) == before
    assert asyncio.run(login_limit.client().get(key_rotation.LOCK_KEY)) == b"another-run"  # 他人のロックは外さない
    # 確認だけはロックが無くても動く
    assert tool(monkeypatch, db, base) == 0


def test_no_keys_or_contents_in_output_and_records(keys, db, logs, monkeypatch, capsys, caplog):
    base, _, _ = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    tool(monkeypatch, db, base)
    tool(monkeypatch, db, base, "--apply")
    out = capsys.readouterr().out + caplog.text

    async def records():
        async with db.connect() as conn:
            rows = (await conn.execute(text("SELECT message, detail FROM activity_logs"))).all()
        state = await login_limit.client().get(key_rotation.STATE_KEY)
        return json.dumps([list(r) for r in rows], ensure_ascii=False) + state.decode()
    rec = asyncio.run(records())
    for s in (out, rec):
        for secret in (OLD_KEY, NEW_KEY, SECRET, "gAAAA"):
            assert secret not in s


def test_settings_validation_of_old_keys(keys):
    base = {"_env_file": None, "SECRET_KEY": "x" * 40, "DEVICE_ENCRYPTION_KEY": NEW_KEY}
    assert Settings(**base).device_old_keys == []
    s = Settings(**base, DEVICE_ENCRYPTION_KEY_OLD=f" {OLD_KEY} , ,{OTHER_KEY},{OLD_KEY}")
    assert s.device_old_keys == [OLD_KEY, OTHER_KEY]
    with pytest.raises(ValidationError) as e:
        Settings(**base, DEVICE_ENCRYPTION_KEY_OLD=f"{OLD_KEY},not-a-key-MARK")
    assert "DEVICE_ENCRYPTION_KEY_OLD の 2 番目の鍵が不正です" in str(e.value) and "MARK" not in str(e.value)
    assert OLD_KEY not in str(e.value)
    # 今の鍵と同じ値は使わない（注意の文に鍵の値は入れない）
    notes = crypto.configure(NEW_KEY, [NEW_KEY, OLD_KEY])
    assert crypto.old_key_count() == 1 and len(notes) == 1 and "1 番目" in notes[0] and NEW_KEY not in notes[0]
    assert crypto.configure(NEW_KEY, [NEW_KEY]) and crypto.old_key_count() == 0


def _state(**kw) -> None:
    """Redis に rotate_key の最後の結果を置く（今の crypto の設定の印をつける。keys_id を渡せばそれを使う）"""
    v = {"apply": True, "old_keys": crypto.old_key_count(), "old": 0, "rotated": 0, "invalid": 0, "failed": 0, "skipped": 0,
         "at": "2026-11-30T01:00:00", "keys_id": crypto.keys_id(), **kw}
    asyncio.run(login_limit.client().set(key_rotation.STATE_KEY, json.dumps(v)))


def _keys_id(current, old) -> str:
    crypto.configure(current, old)
    try:
        return crypto.keys_id()
    finally:
        crypto.configure(settings.DEVICE_ENCRYPTION_KEY, settings.device_old_keys)


def test_keys_id_identifies_the_combination_without_revealing_keys(keys):
    a = _keys_id(NEW_KEY, [OLD_KEY])
    assert a == _keys_id(NEW_KEY, [OLD_KEY])
    assert len({a, _keys_id(NEW_KEY, []), _keys_id(NEW_KEY, [OTHER_KEY]), _keys_id(OLD_KEY, [NEW_KEY]),
                _keys_id(NEW_KEY, [OLD_KEY, OTHER_KEY]), _keys_id(NEW_KEY, [OTHER_KEY, OLD_KEY])}) == 6
    for k in (NEW_KEY, OLD_KEY):
        assert k not in a


def test_system_status_item(keys, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app
    from app.services import system

    monkeypatch.setattr(system, "ping_workers", lambda timeout=1.5: ["celery@test"])
    cur = settings.DEVICE_ENCRYPTION_KEY  # 今の鍵は起動時のまま（共有の DB のデータを読めるように）、古い鍵を足す
    with TestClient(app) as c:
        admin = {"Authorization": "Bearer " + c.post(
            "/api/auth/token", data={"username": "admin", "password": "initial-pass-123"}).json()["access_token"]}

        def comp():
            r = c.get("/api/system/status", headers=admin)
            return {x["key"]: x for x in r.json()["components"]}["key_rotation"]
        x = comp()
        assert x["status"] == "unknown" and "入れ替えの途中ではありません" in x["summary"]
        crypto.configure(cur, [OTHER_KEY])
        x = comp()
        assert x["status"] == "warn" and "暗号鍵の入れ替えの途中です" in x["summary"] and x["detail"]["old_keys"] == 1
        assert "まだ確認していません" in x["summary"] and x["detail"]["rotation"] is None

        # (b) 古い鍵を設定する前に確認だけを流していた（全部が今の鍵なので 0 件）: 根拠にしない
        crypto.configure(cur)
        _state(apply=False)
        crypto.configure(cur, [OTHER_KEY])
        x = comp()
        assert "0 件でした" not in x["summary"] and "まだ確認していません" in x["summary"]
        # 古い鍵の数は合っていても、組み合わせの印が無い・違う結果は使わない
        _state(keys_id=None)
        assert "まだ確認していません" in comp()["summary"]
        # (a) 前の入れ替え（別の古い鍵の組み合わせ）で 0 件だった結果が残っている
        _state(keys_id=_keys_id(cur, [OLD_KEY]), old_keys=1)
        crypto.configure(cur, [OTHER_KEY])
        x = comp()
        assert "0 件でした" not in x["summary"] and "まだ確認していません" in x["summary"]
        # (c) 入れ替えの途中のバックアップを戻した: restore.sh が Redis の結果を消す（test_restore_script）。
        #     .env の鍵が変わったときは、消せなくても印が合わないので使わない（上の (a) と同じ）

        # 今の設定で数えた結果: 件数と日時（TIMEZONE）を出す
        _state(apply=False, old=3)
        x = comp()
        assert "最後の確認（2026-11-30 10:00）では、古い鍵のまま 3 件でした。rotate_key --apply を実行してください" in x["summary"]
        assert x["detail"]["rotation"]["old"] == 3 and x["detail"]["rotation"]["at_text"] == "2026-11-30 10:00"
        assert "keys_id" not in x["detail"]["rotation"] and crypto.keys_id() not in json.dumps(x)  # 印は API に出さない
        # 0 件でも「外して」とは言い切らない
        _state(old=0, rotated=5)
        x = comp()
        assert x["status"] == "warn"
        assert "最後の確認（2026-11-30 10:00）では、古い鍵のままのデータは 0 件でした。外す前に、もう一度 rotate_key で確かめて" in x["summary"]
        assert "外して setup.sh" not in x["summary"]
        # 飛ばした・失敗したものがあれば 0 件とは言わない
        _state(old=0, failed=1)
        assert "0 件でした" not in comp()["summary"]
        _state(old=0, invalid=2)
        assert "復号できないデータが 2 件" in comp()["summary"]
        assert OTHER_KEY not in json.dumps(comp())
    assert "key_rotation" not in system.ALERT_KEYS  # 画面に出すだけ（通知はしない）


def _sqlite_write(engine, table, col, pk_value, value):
    """アプリ（別の接続）が同じ行を書き換えたことにする（テスト用 DB に、同期の sqlite3 で直接書く）"""
    import sqlite3

    con = sqlite3.connect(engine.url.database)
    try:
        con.execute(f'UPDATE "{table}" SET "{col}" = ? WHERE id = ?', (value, pk_value))
        con.commit()
    finally:
        con.close()


@pytest.mark.parametrize("writer_key", ["old", "new"])
def test_row_changed_during_rotation_is_not_overwritten_and_recounted(keys, db, tmp_path, monkeypatch, writer_key):
    """読んでから書き換えるまでに、アプリが同じ行を書いた: 上書きせず、今の値で数え直す
    （古い設定のままのプロセスが古い鍵で書いたなら「古い鍵のまま」＝外してよいとは言わない）"""
    crypto.configure(NEW_KEY, [OLD_KEY])
    original = raw_values(db)["devices.password:devices-1"]
    written = enc("written-by-app", OLD_KEY if writer_key == "old" else NEW_KEY)
    real = crypto.rotate_value
    done = []

    def racing(value):
        if value == original and not done:
            done.append(1)
            _sqlite_write(db, "devices", "password", "devices-1", written)
        return real(value)
    monkeypatch.setattr(crypto, "rotate_value", racing)
    r = run(db, tmp_path / "none", apply=True)
    t = next(x for x in r.targets if x.name == "devices.password")
    assert raw_values(db)["devices.password:devices-1"] == written  # アプリの書いた値はそのまま
    assert t.total == 1 and t.rotated == 0
    if writer_key == "old":
        assert t.old == 1 and t.current == 0 and not r.can_drop_old_keys
        monkeypatch.setattr(crypto, "rotate_value", real)
        assert run(db, tmp_path / "none", apply=True).rotated == 1  # 次の実行で処理される
    else:
        assert t.current == 1 and t.old == 0 and r.can_drop_old_keys


def test_file_appended_during_rotation_is_skipped(keys, db, logs, monkeypatch):
    """読んでから置き換えるまでに書き足された（記録中）ファイルは置き換えず、古い鍵のままとして数える"""
    base, cast, _ = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    extra = Fernet(NEW_KEY.encode()).encrypt(b'[9.9, "o", "late"]').decode() + "\n"
    real = crypto.rotate_token
    done = []

    def racing(token):
        if not done and cast.exists() and token.strip() == cast.read_text().split("\n")[0]:
            done.append(1)
            with open(cast, "a", encoding="utf-8") as f:
                f.write(extra)
        return real(token)
    monkeypatch.setattr(crypto, "rotate_token", racing)
    r = run(db, base, apply=True)
    t = r.targets[-1]
    assert done and t.skipped == 1 and t.old == 1 and t.rotated == 1 and not r.can_drop_old_keys
    assert cast.read_text().endswith(extra)  # 書き足した行は残る
    assert not list(base.rglob("*" + key_rotation.TMP_SUFFIX))


def test_file_bytes_other_than_tokens_are_kept(keys, db, tmp_path):
    """CRLF・UTF-8 でない行・前後の空白・最後の改行なし: 差し替える行のトークン以外は 1 バイトも変えない"""
    base = tmp_path / "logs"
    p = base / "2026" / "11" / "raw.txt.enc"
    p.parent.mkdir(parents=True)
    old, new = Fernet(OLD_KEY.encode()), Fernet(NEW_KEY.encode())
    t1, t2, t3 = old.encrypt(b"one").decode(), old.encrypt(b"two").decode(), new.encrypt(b"three").decode()
    data = (t1.encode() + b"\r\n" + b"\xff\xfe broken \x00\n" + b"  " + t2.encode() + b" \t\n" + b"\n" + t3.encode())
    p.write_bytes(data)
    os.utime(p, (time.time() - 3600,) * 2)
    crypto.configure(NEW_KEY, [OLD_KEY])
    r = run(db, base, apply=True)
    assert r.targets[-1].rotated == 1 and r.targets[-1].invalid == 1
    before, after = data.split(b"\n"), p.read_bytes().split(b"\n")
    assert len(before) == len(after)
    assert after[0].endswith(b"\r") and new.decrypt(after[0][:-1]) == b"one"
    assert after[1] == before[1] and after[3] == before[3] and after[4] == before[4]
    assert after[2].startswith(b"  ") and after[2].endswith(b" \t") and new.decrypt(after[2].strip()) == b"two"
    assert not p.read_bytes().endswith(b"\n")


def _session(engine, rel: str, started: datetime, ended: datetime | None = None, sid: str = "live-1") -> None:
    """テスト用 DB に terminal_sessions の行を置く（同じ id があれば置き換える）"""
    from app.models.audit import TerminalSession

    async def go():
        async with AsyncSession(engine) as s:
            old = await s.get(TerminalSession, sid)
            if old:
                await s.delete(old)
                await s.flush()
            s.add(TerminalSession(id=sid, username="user01", device_name="rt-01", started_at=started, ended_at=ended,
                                  log_file=rel, bytes_out=0, truncated=False, cols=80, rows=24))
            await s.commit()
    asyncio.run(go())


def test_live_terminal_recording_is_not_replaced(keys, db, logs, monkeypatch, capsys):
    """記録中（ended_at が NULL・始まって間もない）のセッションの記録は、1 分以上書かれていなくても置き換えない
    （開いたまま書き足しているので、置き換えると以後の記録が失われる）。.cast.enc と .txt.enc の両方"""
    from app.core.timeutil import utcnow

    base, cast, txt = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    _session(db, "2026/11/s1.cast.enc", utcnow())
    before = {p: p.read_bytes() for p in (cast, txt)}
    # 確認だけは今までどおり数える
    r = run(db, base)
    assert r.targets[-1].old == 2 and r.live == 0
    assert tool(monkeypatch, db, base, "--apply") == 0
    out = capsys.readouterr().out
    assert all(p.read_bytes() == b for p, b in before.items())
    assert "記録中のターミナルが 2 件" in out and "（うち記録中のターミナル 2）" in out
    assert "外して、setup.sh" not in out and "まだ古い鍵のままのデータがあります" in out
    r = run(db, base, apply=True)
    f = r.targets[-1]
    assert f.skipped == 2 and f.live == 2 and f.old == 2 and f.rotated == 0 and not r.can_drop_old_keys
    # 終わったら、次の実行で処理される
    _session(db, "2026/11/s1.cast.enc", utcnow(), ended=utcnow())
    r = run(db, base, apply=True)
    assert r.targets[-1].rotated == 2 and r.old == 0 and r.can_drop_old_keys


def test_stale_unfinished_session_is_treated_as_finished(keys, db, logs):
    """異常終了で ended_at が NULL のまま 24 時間を過ぎた行は、終わったものとして処理する"""
    from datetime import timedelta

    from app.core.timeutil import utcnow

    base, _, _ = logs
    crypto.configure(NEW_KEY, [OLD_KEY])
    _session(db, "2026/11/s1.cast.enc", utcnow() - timedelta(hours=25))
    r = run(db, base, apply=True)
    assert r.targets[-1].rotated == 2 and r.live == 0 and r.can_drop_old_keys
