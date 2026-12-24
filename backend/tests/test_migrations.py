"""Alembic 導入前（create_all で作成された v1.1 相当）のDBが、起動時に正しく最新化されること"""
import sqlite3

import pytest
from conftest import TMP

from app.core import migrate
from app.core.config import settings

V11_SCHEMA = """
CREATE TABLE devices (id VARCHAR(36) PRIMARY KEY, name VARCHAR(128) NOT NULL UNIQUE, hostname VARCHAR(256) NOT NULL,
  platform VARCHAR(64) NOT NULL, port INTEGER NOT NULL, username VARCHAR(128) NOT NULL, password VARCHAR(256) NOT NULL,
  enable_secret VARCHAR(256), description TEXT, is_active BOOLEAN NOT NULL, created_at DATETIME NOT NULL,
  updated_at DATETIME NOT NULL);
CREATE TABLE config_snapshots (id VARCHAR(36) PRIMARY KEY, device_id VARCHAR(36) NOT NULL REFERENCES devices(id),
  commit_hash VARCHAR(40) NOT NULL, collected_at DATETIME NOT NULL, lines_added INTEGER NOT NULL,
  lines_removed INTEGER NOT NULL, triggered_by VARCHAR(64) NOT NULL);
CREATE TABLE collect_logs (id VARCHAR(36) PRIMARY KEY, device_id VARCHAR(36) NOT NULL REFERENCES devices(id),
  status VARCHAR(7) NOT NULL, message TEXT, started_at DATETIME NOT NULL, finished_at DATETIME);
CREATE TABLE schedules (id VARCHAR(36) PRIMARY KEY, name VARCHAR(128) NOT NULL, cron_expression VARCHAR(64) NOT NULL,
  target VARCHAR(256) NOT NULL, is_active BOOLEAN NOT NULL, created_at DATETIME NOT NULL);
CREATE TABLE users (id VARCHAR(36) PRIMARY KEY, username VARCHAR(64) NOT NULL UNIQUE,
  hashed_password VARCHAR(128) NOT NULL, role VARCHAR(32) NOT NULL, is_active BOOLEAN NOT NULL,
  created_at DATETIME NOT NULL);
"""
V11_DATA = """
INSERT INTO devices VALUES ('d1','sw1','10.0.0.1','cisco_ios',22,'u','enc:x',NULL,NULL,1,'2026-01-01','2026-01-01');
"""


@pytest.mark.parametrize("with_users", [True, False], ids=["v1.1", "v1.0"])
def test_legacy_db_is_stamped_and_upgraded(monkeypatch, with_users):
    path = f"{TMP}/legacy-{with_users}.db"
    con = sqlite3.connect(path)
    schema = V11_SCHEMA if with_users else V11_SCHEMA.split("CREATE TABLE users")[0]
    con.executescript(schema + V11_DATA)
    if with_users:
        con.execute("INSERT INTO users VALUES ('u1','admin','hash','admin',1,'2026-01-01')")
    con.commit()
    con.close()

    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    migrate.run_migrations()
    migrate.run_migrations()  # 2回目は何もしない（冪等）

    con = sqlite3.connect(path)
    assert con.execute("select version_num from alembic_version").fetchone()[0] == "0052_collect_logs_index"
    cols = [r[1] for r in con.execute("pragma table_info(devices)")]
    assert "jump_host_id" in cols and "private_key" in cols and "credential_profile_id" in cols
    # 既存の機器はプロファイルなし・ユーザー名はそのまま（今までどおり機器側の認証情報で接続する）
    assert con.execute("select username, credential_profile_id from devices").fetchall() == [("u", None)]
    assert con.execute("select name, jump_host_id from devices").fetchall() == [("sw1", None)]  # 既存データは保持
    # コンプライアンスのルールの直し方・根拠・分野（既存のルールは NULL）
    rule_cols = [r[1] for r in con.execute("pragma table_info(compliance_rules)")]
    assert {"remediation", "reference", "category"} <= set(rule_cols)
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    assert {"users", "jump_hosts", "config_comments", "credential_profiles", "command_runs", "command_results", "api_tokens",
            "report_sends", "maintenance_windows", "mail_address_verifications", "mail_verify_sends",
            "maintenance_window_tags", "schedule_tags", "notification_setting_tags"} <= tables
    # メンテナンス時間帯: 空のテーブルが増えるだけ（既存の環境は何もしなくてよい）
    assert con.execute("select count(*) from maintenance_windows").fetchone()[0] == 0
    mw_cols = {r[1] for r in con.execute("pragma table_info(maintenance_windows)")}
    assert {"scope", "group_ids_json", "device_ids_json", "kind", "starts_at", "ends_at", "weekdays_json", "start_time",
            "duration_min", "until_date", "is_enabled"} <= mw_cols
    # 定期レポート: 通知設定の report の既定は off、送信の記録は (設定, 種類, 期間) が一意
    ns_cols = [r[1] for r in con.execute("pragma table_info(notification_settings)")]
    assert "report" in ns_cols and "report_week_since" in ns_cols and "report_month_since" in ns_cols
    con.execute("insert into report_sends (id, setting_id, kind, period_start, status, attempts, claimed_at) values ('r1','s','week','2026-02-23','sent',1,'2026-03-02')")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("insert into report_sends (id, setting_id, kind, period_start, status, attempts, claimed_at) values ('r2','s','week','2026-02-23','sent',1,'2026-03-02')")
    # 機器の属性: 既存の機器は設置場所・担当が NULL、タグなし。タグは大文字小文字を区別せず一意
    assert {"location", "owner"} <= set(cols)
    assert con.execute("select location, owner from devices").fetchall() == [(None, None)]
    assert {"tags", "device_tags"} <= tables and con.execute("select count(*) from tags").fetchone()[0] == 0
    assert {r[1] for r in con.execute("pragma table_info(tags)")} == {"id", "name", "name_key"}
    assert {r[1] for r in con.execute("pragma table_info(device_tags)")} == {"device_id", "tag_id"}
    fks = {r[2]: r[6] for r in con.execute("pragma foreign_key_list(device_tags)")}  # 参照先 → ON DELETE
    assert fks == {"devices": "CASCADE", "tags": "CASCADE"}
    assert any(r[1] == "ix_device_tags_tag_id" for r in con.execute("pragma index_list(device_tags)"))
    con.execute("insert into tags (id, name, name_key) values ('t1', 'Prod', 'prod')")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("insert into tags (id, name, name_key) values ('t2', 'PROD', 'prod')")
    con.rollback()
    if with_users:
        assert con.execute("select username from users").fetchall() == [("admin",)]
        # 最終ログインの列（既存の行は NULL）
        assert con.execute("select last_login_at, last_login_ip from users").fetchall() == [(None, None)]
        # 初回のパスワード変更の印（既存の利用者はすべて false。更新で誰も締め出さない）
        assert con.execute("select must_change_password from users").fetchall() == [(0,)]


def test_empty_db_is_created(monkeypatch):
    path = f"{TMP}/empty.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    migrate.run_migrations()
    con = sqlite3.connect(path)
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    assert {"devices", "users", "jump_hosts", "schedules", "alembic_version"} <= tables


def test_0040_marks_only_notifiable_existing_matches(monkeypatch):
    """0040: 既存の照合結果のうち、通知の条件（確定で、重大度が高以上か悪用確認済み）に当たるものだけ「通知済み」にする。
    候補・中以下は印を付けない（あとで確定・悪用確認済みになったときに通知されるように）"""
    from alembic import command

    path = f"{TMP}/m0040.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0039_rule_remediation")
    con = sqlite3.connect(path)
    con.execute("insert into devices (id, name, hostname, platform, port, username, password, is_active, created_at, updated_at)"
                " values ('d1','fw1','192.0.2.1','fortinet',22,'u','p',1,'2026-01-01','2026-01-01')")
    for aid, sev, kev in (("a-crit", "critical", 0), ("a-med", "medium", 0), ("a-kev", "medium", 1), ("a-high", "high", 0)):
        con.execute("insert into vuln_advisories (id, source, ext_id, cve_ids, title, severity, products, affected, kev, rejected,"
                    " fetched_at) values (?, 'fortinet', ?, '[]', 't', ?, '[]', '[]', ?, 0, '2026-01-01')", (aid, aid, sev, kev))
    for mid, aid, conf in (("m1", "a-crit", "confirmed"), ("m2", "a-med", "confirmed"), ("m3", "a-kev", "confirmed"),
                           ("m4", "a-high", "candidate")):
        con.execute("insert into vuln_matches (id, device_id, advisory_id, confidence, first_seen, last_seen, state, stale)"
                    " values (?, 'd1', ?, ?, '2026-01-01', '2026-01-02', 'open', 0)", (mid, aid, conf))
    con.commit()
    con.close()
    command.upgrade(cfg, "head")
    con = sqlite3.connect(path)
    got = dict(con.execute("select id, notified_at from vuln_matches").fetchall())
    assert got["m1"] and got["m3"] and got["m2"] is None and got["m4"] is None
    command.downgrade(cfg, "0039_rule_remediation")
    command.upgrade(cfg, "head")


def test_0041_startup_diff_downgrade_drops_only_encrypted_values(monkeypatch):
    """0041: 列の型は変わらず、既存の平文の差分は残る（アプリが平文も読める。次の比較で暗号化される）。
    downgrade では、前の版が読めない暗号化された差分だけを消す（状態・行数は残す）"""
    from alembic import command

    path = f"{TMP}/m0041.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0040_vuln_notify")
    con = sqlite3.connect(path)
    for did, diff in (("d1", "--- startup\n+++ running\n+plain"), ("d2", None)):
        con.execute("insert into devices (id, name, hostname, platform, port, username, password, is_active, created_at,"
                    " updated_at, startup_state, startup_added, startup_removed, startup_diff)"
                    " values (?, ?, '192.0.2.1', 'cisco_ios', 22, 'u', 'p', 1, '2026-01-01', '2026-01-01', 'unsaved', 1, 0, ?)",
                    (did, did, diff))
    con.commit()
    command.upgrade(cfg, "head")
    assert con.execute("select startup_diff from devices where id='d1'").fetchone()[0].endswith("+plain")  # 平文は残る
    con.execute("update devices set startup_diff='enc:gAAAA-x' where id='d2'")  # 新しい版が暗号化して書いた値
    con.commit()
    command.downgrade(cfg, "0040_vuln_notify")
    rows = dict(con.execute("select id, startup_diff from devices").fetchall())
    assert rows["d1"].endswith("+plain") and rows["d2"] is None
    assert con.execute("select startup_state, startup_added from devices where id='d2'").fetchone() == ("unsaved", 1)
    command.upgrade(cfg, "head")
    con.close()


def test_0042_backfills_last_login_from_audit_log(monkeypatch):
    """0042: 監査ログの「ログインの完了」（auth.login・成功）から、利用者ごとの最新の日時と接続元を初期値にする。
    ログインの失敗・パスワードだけの段階（auth.login ではない）の記録は拾わない。記録の無い人は NULL のまま"""
    from alembic import command

    path = f"{TMP}/m0042.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0041_startup_diff_encrypted")
    con = sqlite3.connect(path)
    for uid in ("u1", "u2", "u3", "u4"):
        con.execute("insert into users (id, username, hashed_password, role, is_active, created_at, token_version, mfa_enabled)"
                    " values (?, ?, 'h', 'viewer', 1, '2026-01-01', 0, 0)", (uid, uid))
    logs = [  # (id, at, user_id, action, success, ip)
        ("a1", "2026-03-01 10:00:00", "u1", "auth.login", 1, "192.0.2.1"),
        ("a2", "2026-03-05 10:00:00", "u1", "auth.login", 1, "192.0.2.2"),  # u1 の最新
        ("a3", "2026-03-09 10:00:00", "u1", "auth.login_failed", 0, "192.0.2.9"),  # 失敗は拾わない
        ("a4", "2026-03-09 11:00:00", "u1", "auth.password_change", 1, "192.0.2.9"),  # ログインではない
        ("a5", "2026-03-02 10:00:00", "u2", "auth.login", 1, None),  # 接続元が無くても日時は入る
        ("a6", "2026-03-03 10:00:00", "u3", "auth.login_failed", 0, "192.0.2.3"),  # u3 は完了の記録が無い
        ("a7", "2026-03-03 10:00:00", None, "auth.login", 1, "192.0.2.4"),  # 利用者が分からない記録は使わない
        ("a8", "2026-03-07 10:00:00", "u4", "auth.login", 1, "192.0.2.5"),  # u4: 同じ日時の行が 2 つ（どちらかの接続元が入る）
        ("a9", "2026-03-07 10:00:00", "u4", "auth.login", 1, "192.0.2.6"),
    ]
    for i, at, uid, action, ok, ip in logs:
        con.execute("insert into audit_logs (id, at, user_id, username, action, success, ip) values (?, ?, ?, 'x', ?, ?, ?)",
                    (i, at, uid, action, ok, ip))
    con.commit()
    command.upgrade(cfg, "0042_user_last_login")
    rows = {r[0]: r[1:] for r in con.execute("select id, last_login_at, last_login_ip from users")}
    assert rows["u1"] == ("2026-03-05 10:00:00.000000", "192.0.2.2")
    assert rows["u2"][0].startswith("2026-03-02 10:00:00") and rows["u2"][1] is None
    assert rows["u3"] == (None, None)
    assert rows["u4"][0].startswith("2026-03-07 10:00:00") and rows["u4"][1] in ("192.0.2.5", "192.0.2.6")
    command.downgrade(cfg, "0041_startup_diff_encrypted")
    assert "last_login_at" not in [r[1] for r in con.execute("pragma table_info(users)")]
    con.close()


def _seed_0046(con):
    """0045 の DB に、利用者 2 人と通知設定（利用者の宛先・グループの宛先・宛先なし・消えた利用者の設定）を入れる"""
    for uid in ("u1", "u2"):
        con.execute("insert into users (id, username, hashed_password, role, is_active, created_at, token_version,"
                    " mfa_enabled, must_change_password) values (?, ?, 'h', 'viewer', true, '2026-01-01', 0, false, false)",
                    (uid, uid))
    rows = [("s1", "user", "u1", "Me@Example.test, team@example.test,me@example.test"), ("s2", "user", "u2", None),
            ("s3", "group", "g1", "grp@example.test"), ("s4", "user", "gone", "x@example.test")]
    for sid, ot, oid, to in rows:
        con.execute("insert into notification_settings (id, owner_type, owner_id, mode, email_to, all_devices,"
                    " include_ungrouped, updated_at) values (?, ?, ?, 'custom', ?, true, false, '2026-01-01')",
                    (sid, ot, oid, to))


def _check_0046(fetch):
    got = sorted(fetch("select user_id, address, status, verified_via, token_hash from mail_address_verifications"))
    # 既存の利用者の宛先は確認済み（小文字にそろえ、重複は 1 行）。グループ・消えた利用者の宛先は入れない
    assert got == [("u1", "me@example.test", "verified", "migration", None),
                   ("u1", "team@example.test", "verified", "migration", None)]


def test_0046_marks_existing_addresses_verified(monkeypatch):
    """0046: いま登録されている利用者の通知の宛先を「確認済み」で入れる（更新で通知を止めない）。downgrade で表を消す"""
    from alembic import command

    path = f"{TMP}/m0046.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0045_device_attributes")
    con = sqlite3.connect(path)
    _seed_0046(con)
    con.commit()
    command.upgrade(cfg, "0046_mail_verify")
    _check_0046(lambda q: con.execute(q).fetchall())
    con.execute("insert into mail_verify_sends (id, user_id, address, sent_at) values ('v1', 'u1', 'a@example.test', '2026-01-01')")
    with pytest.raises(sqlite3.IntegrityError):  # 利用者とアドレスの組は一意
        con.execute("insert into mail_address_verifications (id, user_id, address, status, send_count, failed_attempts,"
                    " created_at) values ('d', 'u1', 'me@example.test', 'pending', 0, 0, '2026-01-01')")
    con.commit()
    command.downgrade(cfg, "0045_device_attributes")
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    assert "mail_address_verifications" not in tables and "mail_verify_sends" not in tables
    assert con.execute("select email_to from notification_settings where id='s1'").fetchone()[0].startswith("Me@")
    command.upgrade(cfg, "head")
    con.close()


def test_0046_on_postgresql(monkeypatch):
    """0046 を PostgreSQL 16 でも（真偽値・日時の型が SQLite と違う）。起動できない環境では skip"""
    import asyncio

    from alembic import command
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from test_metrics import _pg_server

    port, stop = _pg_server()
    url = f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres"
    try:
        monkeypatch.setattr(settings, "DATABASE_URL", url)
        cfg = migrate._alembic_config()
        command.upgrade(cfg, "0045_device_attributes")

        async def run(fn):
            engine = create_async_engine(url)
            try:
                async with engine.begin() as conn:
                    return await conn.run_sync(fn)
            finally:
                await engine.dispose()

        class Con:
            def __init__(self, c):
                self.c = c

            def execute(self, q, params=()):
                names = [f"p{i}" for i in range(len(params))]
                for n in names:
                    q = q.replace("?", f":{n}", 1)
                return self.c.execute(text(q), dict(zip(names, params, strict=True)))
        asyncio.run(run(lambda c: _seed_0046(Con(c))))
        command.upgrade(cfg, "0046_mail_verify")
        asyncio.run(run(lambda c: _check_0046(lambda q: [tuple(r) for r in c.execute(text(q))])))
        command.downgrade(cfg, "0045_device_attributes")
        left = asyncio.run(run(lambda c: [r[0] for r in c.execute(text(
            "select tablename from pg_tables where tablename like 'mail_%'"))]))
        assert sorted(left) == ["mail_server"]
    finally:
        stop()


def test_0047_compliance_check_state(monkeypatch):
    """0047: コンプライアンスのルールに再検査の予約・進み具合の列を足す（既存のルールは idle・0 件）。downgrade で外す"""
    from alembic import command

    path = f"{TMP}/m0047.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0046_mail_verify")
    con = sqlite3.connect(path)
    con.execute("insert into compliance_rules (id, name, platforms, match_type, expect, pattern, scope, severity,"
                " enabled, created_at, updated_at) values ('r1', 'n', '[]', 'contains', 'present', 'x', 'config', 'low',"
                " 1, '2026-01-01', '2026-01-01')")
    con.commit()
    command.upgrade(cfg, "0047_compliance_check_state")
    assert con.execute("select check_state, check_done, check_total, check_token from compliance_rules").fetchall() == [
        ("idle", 0, 0, None)]
    command.downgrade(cfg, "0046_mail_verify")
    assert not [c for (_, c, *_) in con.execute("pragma table_info(compliance_rules)") if c.startswith("check_")]
    con.close()


def _seed_0048(con):
    """0047 の DB に、タグ・時間帯（グループ）・スケジュール（全機器）・通知設定（グループ）を入れる"""
    con.execute("insert into tags (id, name, name_key) values ('t1', '本番', '本番')")
    con.execute("insert into maintenance_windows (id, name, is_enabled, scope, group_ids_json, kind) "
                "values ('w1', '作業', true, 'groups', '[\"g1\"]', 'once')")
    con.execute("insert into schedules (id, name, cron_expression, target, is_active, created_at, kind) "
                "values ('s1', '夜間', '0 3 * * *', 'all', true, '2026-01-01', 'collect')")
    con.execute("insert into notification_settings (id, owner_type, owner_id, mode, all_devices, device_group_ids, "
                "include_ungrouped, updated_at) values ('n1', 'user', 'u1', 'custom', false, '[\"g1\"]', false, "
                "'2026-01-01')")


def _check_0048(q, ex):
    """既存の行はそのまま。中間の表は空。設定を消すと行も消え（CASCADE）、参照されているタグは消せない（NO ACTION）"""
    assert q("select scope, group_ids_json from maintenance_windows") == [("groups", '["g1"]')]
    assert q("select target from schedules") == [("all",)]
    assert q("select all_devices, device_group_ids from notification_settings") in ([(False, '["g1"]')], [(0, '["g1"]')])
    for t in ("maintenance_window_tags", "schedule_tags", "notification_setting_tags"):
        assert q(f"select count(*) from {t}") == [(0,)]
    ex("insert into maintenance_window_tags (window_id, tag_id) values ('w1', 't1')")
    ex("insert into schedule_tags (schedule_id, tag_id) values ('s1', 't1')")
    ex("insert into notification_setting_tags (setting_id, tag_id) values ('n1', 't1')")


def test_0048_setting_tags_sqlite(monkeypatch):
    """0048: 設定の対象のタグの中間の表を足す（既存の設定は変わらない）。downgrade で外す"""
    from alembic import command

    path = f"{TMP}/m0048.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0047_compliance_check_state")
    con = sqlite3.connect(path)
    _seed_0048(con)
    con.commit()
    command.upgrade(cfg, "0048_setting_tags")
    _check_0048(lambda x: con.execute(x).fetchall(), con.execute)
    con.commit()
    for t, owner in (("maintenance_window_tags", "maintenance_windows"), ("schedule_tags", "schedules"),
                     ("notification_setting_tags", "notification_settings")):
        fks = {r[2]: r[6] for r in con.execute(f"pragma foreign_key_list({t})")}  # 参照先 → ON DELETE
        assert fks == {owner: "CASCADE", "tags": "NO ACTION"}
        assert any(r[1] == f"ix_{t}_tag_id" for r in con.execute(f"pragma index_list({t})"))
    command.downgrade(cfg, "0047_compliance_check_state")
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    assert not {"maintenance_window_tags", "schedule_tags", "notification_setting_tags"} & tables
    assert con.execute("select scope from maintenance_windows").fetchall() == [("groups",)]
    con.close()


def test_0048_on_postgresql(monkeypatch):
    """0048 を PostgreSQL 16 でも。外部キー（設定の側は CASCADE、タグの側は NO ACTION）と、付いていないタグを消す処理・
    統合の付け替えの SQL を確かめる。起動できない環境では skip"""
    import asyncio

    import sqlalchemy.exc
    from alembic import command
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from test_metrics import _pg_server

    from app.services import device_tags

    port, stop = _pg_server()
    url = f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres"
    try:
        monkeypatch.setattr(settings, "DATABASE_URL", url)
        cfg = migrate._alembic_config()
        command.upgrade(cfg, "0047_compliance_check_state")

        async def run(fn):
            engine = create_async_engine(url)
            try:
                async with engine.begin() as conn:
                    return await conn.run_sync(fn)
            finally:
                await engine.dispose()

        asyncio.run(run(lambda c: _seed_0048(type("C", (), {"execute": lambda self, q: c.execute(text(q))})())))
        command.upgrade(cfg, "0048_setting_tags")
        asyncio.run(run(lambda c: _check_0048(lambda q: [tuple(r) for r in c.execute(text(q))],
                                              lambda q: c.execute(text(q)))))

        async def app_sql():
            engine = create_async_engine(url)
            try:
                async with AsyncSession(engine) as db:
                    # 参照されているタグは、どの機器にも付いていなくても消さない
                    await device_tags.lock_tag_writes(db)
                    await device_tags.prune_unused(db)
                    assert (await db.execute(text("select count(*) from tags"))).scalar_one() == 1
                    # 参照されているタグを消すと外部キーで弾かれる（黙って「対象なし」にならない）
                    try:
                        await db.execute(text("delete from tags where id = 't1'"))
                        raise AssertionError("参照されているタグを消せてしまった")
                    except sqlalchemy.exc.IntegrityError:
                        await db.rollback()
                    # 統合の付け替え: t2 が残る。n1 は両方を参照していたので 1 つにまとまる
                    await db.execute(text("insert into tags (id, name, name_key) values ('t2', '本番系', '本番系')"))
                    await db.execute(text("insert into notification_setting_tags values ('n1', 't2')"))
                    assert await device_tags._move_setting_refs(db, "t1", "t2") == 3
                    await db.execute(text("delete from tags where id = 't1'"))
                    rows = (await db.execute(text(
                        "select 'w', tag_id from maintenance_window_tags union all select 's', tag_id from schedule_tags "
                        "union all select 'n', tag_id from notification_setting_tags order by 1"))).all()
                    assert [tuple(r) for r in rows] == [("n", "t2"), ("s", "t2"), ("w", "t2")]
                    # 設定を消すと中間の行も消える（CASCADE）。参照が無くなったタグは消える
                    await db.execute(text("delete from maintenance_windows"))
                    await db.execute(text("delete from schedules"))
                    await db.execute(text("delete from notification_settings"))
                    await device_tags.prune_unused(db)
                    assert (await db.execute(text("select count(*) from tags"))).scalar_one() == 0
                    await db.commit()
            finally:
                await engine.dispose()
        asyncio.run(app_sql())
        command.downgrade(cfg, "0047_compliance_check_state")
        left = asyncio.run(run(lambda c: [r[0] for r in c.execute(text(
            "select tablename from pg_tables where tablename like '%\\_tags' order by 1"))]))
        assert left == ["device_tags"]
    finally:
        stop()


def _seed_0049(con):
    """0048 の DB に、終わったターミナルの記録と接続中（終了が無い）の記録を入れる"""
    con.execute("insert into terminal_sessions (id, username, device_name, device_host, started_at, ended_at, end_reason,"
                " bytes_out, truncated, cols, rows) values ('ts1', 'operator1', 'core-sw1', '192.0.2.1', '2026-01-01',"
                " '2026-01-01', '利用者が切断', 10, false, 80, 24)")
    con.execute("insert into terminal_sessions (id, username, device_name, device_host, started_at, bytes_out, truncated,"
                " cols, rows) values ('ts2', 'operator1', 'core-sw1', '192.0.2.1', '2026-01-02', 0, false, 80, 24)")


def _check_0049(q):
    """既存の行の種類は NULL（「不明（この版より前の記録）」）。終了理由の文はそのまま"""
    assert q("select id, end_reason, end_kind from terminal_sessions order by id") == [
        ("ts1", "利用者が切断", None), ("ts2", None, None)]


def test_0049_terminal_end_kind_sqlite(monkeypatch):
    """0049: ターミナルの記録に終了の理由の種類（end_kind）と索引を足す。downgrade で外す"""
    from alembic import command

    path = f"{TMP}/m0049.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0048_setting_tags")
    con = sqlite3.connect(path)
    _seed_0049(con)
    con.commit()
    command.upgrade(cfg, "0049_terminal_end_kind")
    _check_0049(lambda x: con.execute(x).fetchall())
    assert any(r[1] == "ix_terminal_sessions_end_kind" for r in con.execute("pragma index_list(terminal_sessions)"))
    command.downgrade(cfg, "0048_setting_tags")
    cols = {r[1] for r in con.execute("pragma table_info(terminal_sessions)")}
    assert "end_kind" not in cols and "end_reason" in cols
    assert con.execute("select count(*) from terminal_sessions").fetchone()[0] == 2  # 行は消えない
    con.close()


def test_0049_on_postgresql(monkeypatch):
    """0049 を PostgreSQL 16 でも（upgrade・downgrade）。起動できない環境では skip"""
    import asyncio

    from alembic import command
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from test_metrics import _pg_server

    port, stop = _pg_server()
    url = f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres"
    try:
        monkeypatch.setattr(settings, "DATABASE_URL", url)
        cfg = migrate._alembic_config()
        command.upgrade(cfg, "0048_setting_tags")

        async def run(fn):
            engine = create_async_engine(url)
            try:
                async with engine.begin() as conn:
                    return await conn.run_sync(fn)
            finally:
                await engine.dispose()

        asyncio.run(run(lambda c: _seed_0049(type("C", (), {"execute": lambda self, q: c.execute(text(q))})())))
        command.upgrade(cfg, "0049_terminal_end_kind")
        asyncio.run(run(lambda c: _check_0049(lambda q: [tuple(r) for r in c.execute(text(q))])))
        idx = asyncio.run(run(lambda c: [r[0] for r in c.execute(text(
            "select indexname from pg_indexes where tablename = 'terminal_sessions'"))]))
        assert "ix_terminal_sessions_end_kind" in idx
        command.downgrade(cfg, "0048_setting_tags")
        cols = asyncio.run(run(lambda c: [r[0] for r in c.execute(text(
            "select column_name from information_schema.columns where table_name = 'terminal_sessions'"))]))
        assert "end_kind" not in cols and "end_reason" in cols
    finally:
        stop()


def _seed_0051(con):
    """0050 の DB に、1 回だけ・毎週の時間帯を入れる（0051 で意味が変わらないことの確認用）"""
    con.execute("insert into maintenance_windows (id, name, is_enabled, scope, kind, starts_at, ends_at, created_at, updated_at)"
                " values ('mw1', '入れ替え', true, 'all', 'once', '2030-01-01 00:00:00', '2030-01-01 01:00:00',"
                " '2026-01-01', '2026-01-01')")
    con.execute("insert into maintenance_windows (id, name, is_enabled, scope, kind, weekdays_json, start_time, duration_min,"
                " created_at, updated_at) values ('mw2', '定例', true, 'all', 'weekly', '[4]', '22:00', 120, '2026-01-01', '2026-01-01')")


def _check_0051(q):
    """既存の行の month_rule_json は NULL。それ以外の値はそのまま"""
    assert q("select id, kind, weekdays_json, start_time, duration_min, month_rule_json from maintenance_windows"
             " where id in ('mw1', 'mw2') order by id") == [
        ("mw1", "once", None, None, None, None), ("mw2", "weekly", "[4]", "22:00", 120, None)]


def test_0051_monthly_maintenance_sqlite(monkeypatch):
    """0051: メンテナンス時間帯に month_rule_json を足す。既存の行は変わらず、downgrade で列だけ外す（monthly の行は残る）"""
    from alembic import command

    path = f"{TMP}/m0051.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0050_audit_chain")
    con = sqlite3.connect(path)
    _seed_0051(con)
    con.commit()
    command.upgrade(cfg, "0051_monthly_maintenance")
    _check_0051(lambda x: con.execute(x).fetchall())
    con.execute("insert into maintenance_windows (id, name, is_enabled, scope, kind, start_time, duration_min, month_rule_json,"
                " created_at, updated_at) values ('mw3', '月次', true, 'all', 'monthly', '02:00', 60, '{\"mode\": \"last_day\"}',"
                " '2026-01-01', '2026-01-01')")
    con.commit()
    command.downgrade(cfg, "0050_audit_chain")
    cols = {r[1] for r in con.execute("pragma table_info(maintenance_windows)")}
    assert "month_rule_json" not in cols and "kind" in cols
    assert con.execute("select count(*) from maintenance_windows where id in ('mw1', 'mw2', 'mw3')").fetchone()[0] == 3
    # 古い版は monthly を毎週として読むが、曜日（weekdays_json）が空なので、何も止めない
    assert con.execute("select kind, weekdays_json from maintenance_windows where id = 'mw3'").fetchone() == ("monthly", None)
    command.upgrade(cfg, "0051_monthly_maintenance")  # 戻して上げ直せる
    con.close()


def test_0051_on_postgresql(monkeypatch):
    """0051 を PostgreSQL 16 でも（upgrade・downgrade）。起動できない環境では skip"""
    import asyncio

    from alembic import command
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from test_metrics import _pg_server

    port, stop = _pg_server()
    url = f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres"
    try:
        monkeypatch.setattr(settings, "DATABASE_URL", url)
        cfg = migrate._alembic_config()
        command.upgrade(cfg, "0050_audit_chain")

        async def run(fn):
            engine = create_async_engine(url)
            try:
                async with engine.begin() as conn:
                    return await conn.run_sync(fn)
            finally:
                await engine.dispose()

        asyncio.run(run(lambda c: _seed_0051(type("C", (), {"execute": lambda self, q: c.execute(text(q))})())))
        command.upgrade(cfg, "0051_monthly_maintenance")
        asyncio.run(run(lambda c: _check_0051(lambda q: [tuple(r) for r in c.execute(text(q))])))
        command.downgrade(cfg, "0050_audit_chain")
        cols = asyncio.run(run(lambda c: [r[0] for r in c.execute(text(
            "select column_name from information_schema.columns where table_name = 'maintenance_windows'"))]))
        assert "month_rule_json" not in cols and "kind" in cols
    finally:
        stop()


IX_0052 = "ix_collect_logs_device_id_started_at"


def test_0052_collect_logs_index_sqlite(monkeypatch):
    """0052: 収集ログの索引 (device_id, started_at)。行は変わらず、戻して上げ直せる"""
    from alembic import command

    path = f"{TMP}/m0052.db"
    monkeypatch.setattr(settings, "DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    cfg = migrate._alembic_config()
    command.upgrade(cfg, "0051_monthly_maintenance")
    con = sqlite3.connect(path)
    con.execute("insert into collect_logs (id, device_id, status, started_at) values ('l1', 'd1', 'success', '2026-01-01')")
    con.commit()

    def indexes():
        return {r[1] for r in con.execute("pragma index_list(collect_logs)")}
    command.upgrade(cfg, "0052_collect_logs_index")
    assert IX_0052 in indexes()  # 別の接続で変わった表の定義を、ここで読み直す
    assert [r[2] for r in con.execute(f"pragma index_info({IX_0052})")] == ["device_id", "started_at"]
    command.downgrade(cfg, "0051_monthly_maintenance")
    assert IX_0052 not in indexes()
    command.upgrade(cfg, "0052_collect_logs_index")
    assert IX_0052 in indexes() and con.execute("select id from collect_logs").fetchall() == [("l1",)]
    con.close()


def test_0052_on_postgresql(monkeypatch):
    """0052 を PostgreSQL 16 でも。空の DB から一度に上げても通り、前回の失敗で残った使えない索引は作り直す。
    作っている間も書き込みを止めない（CONCURRENTLY）"""
    import asyncio

    from alembic import command
    from sqlalchemy import event, text
    from sqlalchemy.engine import Engine
    from sqlalchemy.ext.asyncio import create_async_engine
    from test_metrics import _pg_server

    port, stop = _pg_server()
    url = f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres"
    seen = []

    def watch(conn, cursor, statement, *a):
        if IX_0052 in statement and "INDEX" in statement:
            seen.append(statement)

    async def sql(q):
        engine = create_async_engine(url)
        try:
            async with engine.begin() as conn:
                r = await conn.execute(text(q))
                return [tuple(x) for x in r] if r.returns_rows else None
        finally:
            await engine.dispose()

    def valid():
        return asyncio.run(sql("select i.indisvalid from pg_index i join pg_class c on c.oid = i.indexrelid"
                               f" where c.relname = '{IX_0052}'"))
    event.listen(Engine, "before_cursor_execute", watch)
    try:
        monkeypatch.setattr(settings, "DATABASE_URL", url)
        cfg = migrate._alembic_config()
        command.upgrade(cfg, "head")
        assert valid() == [(True,)]
        assert seen and all("CONCURRENTLY" in s for s in seen)
        command.downgrade(cfg, "0051_monthly_maintenance")
        assert valid() == []
        # 途中で失敗したときに残る形（使えない索引）から、もう一度上げる
        asyncio.run(sql(f"create index {IX_0052} on collect_logs (device_id)"))
        asyncio.run(sql(f"update pg_index set indisvalid = false where indexrelid = '{IX_0052}'::regclass"))
        command.upgrade(cfg, "0052_collect_logs_index")
        assert valid() == [(True,)]
        assert "started_at" in asyncio.run(sql(f"select indexdef from pg_indexes where indexname = '{IX_0052}'"))[0][0]
        assert asyncio.run(sql("select version_num from alembic_version")) == [("0052_collect_logs_index",)]
    finally:
        event.remove(Engine, "before_cursor_execute", watch)
        stop()


@pytest.mark.parametrize("sqlstate,fails,calls", [("40P01", 2, 3), ("40P01", 9, 4), ("42P07", 9, 1)])
def test_upgrade_retries_only_on_deadlock(monkeypatch, sqlstate, fails, calls):
    """適用が重なってデッドロックになったときだけ、3 回までやり直す（ほかの失敗はそのまま）"""
    from sqlalchemy.exc import DBAPIError
    seen, waits = [], []

    def upgrade(cfg, rev):
        seen.append(rev)
        if len(seen) <= fails:
            orig = Exception("x")
            orig.sqlstate = sqlstate
            raise DBAPIError("CREATE INDEX", None, orig)
    monkeypatch.setattr(migrate.command, "upgrade", upgrade)
    monkeypatch.setattr(migrate.time, "sleep", waits.append)
    if fails < calls:
        migrate._upgrade(None)
    else:
        with pytest.raises(DBAPIError):
            migrate._upgrade(None)
    assert len(seen) == calls and len(waits) == calls - 1


def test_overlapping_upgrades_on_postgresql(monkeypatch):
    """索引の作成中に別の適用が重なっても、どちらも落ちずに終わる（PostgreSQL 16。デッドロックは SQLSTATE で見分ける）"""
    import asyncio
    import os
    import subprocess
    import sys

    from alembic import command
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine
    from test_metrics import _pg_server

    port, stop = _pg_server()
    url = f"postgresql+asyncpg://pg@127.0.0.1:{port}/postgres"

    async def sql(q):
        engine = create_async_engine(url)
        try:
            async with engine.begin() as conn:
                r = await conn.execute(text(q))
                return [tuple(x) for x in r] if r.returns_rows else None
        finally:
            await engine.dispose()
    try:
        monkeypatch.setattr(settings, "DATABASE_URL", url)
        command.upgrade(migrate._alembic_config(), "0051_monthly_maintenance")
        asyncio.run(sql("insert into devices (id, name, hostname, platform, port, username, password, is_active, created_at,"
                        " updated_at) values ('d1', 'n', '192.0.2.1', 'cisco_ios', 22, 'u', 'p', true, now(), now())"))
        asyncio.run(sql("insert into collect_logs (id, device_id, status, started_at) select g::text, 'd1', 'success',"
                        " now() - g * interval '1 second' from generate_series(1, 300000) g"))
        procs = [subprocess.Popen([sys.executable, "-m", "app.core.migrate"], cwd=migrate.BACKEND_DIR,
                                  env={**os.environ, "DATABASE_URL": url}, stderr=subprocess.PIPE, text=True)
                 for _ in range(2)]
        errs = [p.communicate(timeout=120)[1] for p in procs]
        assert [p.returncode for p in procs] == [0, 0], errs
        assert asyncio.run(sql("select i.indisvalid from pg_index i join pg_class c on c.oid = i.indexrelid"
                               f" where c.relname = '{IX_0052}'")) == [(True,)]
        assert asyncio.run(sql("select version_num from alembic_version")) == [("0052_collect_logs_index",)]
    finally:
        stop()
