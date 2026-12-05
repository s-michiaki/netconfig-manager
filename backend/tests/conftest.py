"""テスト用設定: SQLite + 一時ディレクトリで動かす（PostgreSQL / Redis 不要）

実行方法（backend ディレクトリで）:
    pip install -r requirements.txt -r requirements-dev.txt
    pytest
"""
import os
import sys
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet

TMP = tempfile.mkdtemp(prefix="netconfig-test-")
os.environ.update(
    SECRET_KEY="test-secret-key-" + "x" * 32,
    DEVICE_ENCRYPTION_KEY=Fernet.generate_key().decode(),
    DATABASE_URL=f"sqlite+aiosqlite:///{TMP}/t.db",
    GIT_REPO_PATH=f"{TMP}/configs",
    SSH_KNOWN_HOSTS=f"{TMP}/ssh/known_hosts",
    TERMINAL_LOG_PATH=f"{TMP}/terminal-logs",
    ADMIN_USERNAME="admin",
    ADMIN_PASSWORD="initial-pass-123",
    # 共有の初期管理者（ほとんどのテストが使う）には変更を求めない。求める動きは test_first_login.py で確かめる
    ADMIN_MUST_CHANGE_PASSWORD="false",
    ALLOWED_ORIGINS="",
    SYSTEM_WATCHDOG_ENABLED="false",  # テストでは定期確認を動かさない（必要なテストが直接呼ぶ）
    NOTIFY_FAILURE_BATCH_SEC="0",  # 収集失敗の通知はすぐ送る（まとめる動きは test_failure_batch.py で確かめる）
    SYSTEM_CERT_ENDPOINT="",
)
HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import fakeredis  # noqa: E402
import pytest  # noqa: E402

from app.services import login_limit  # noqa: E402


def _fake_redis():
    return fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer())


# ログインの失敗回数は Redis で数える。テストでは偽の Redis を使い、テストごとに空にする
login_limit._client = _fake_redis()


@pytest.fixture(autouse=True)
def _login_limit_redis(monkeypatch):
    monkeypatch.setattr(login_limit, "_client", _fake_redis())
    # ログアウトの確認（services/sessions.py）が、前のテストで Redis を止めたときの「しばらく確かめない」を引き継がない
    from app.services import sessions
    monkeypatch.setattr(sessions, "_skip_until", 0.0)
    monkeypatch.setattr(sessions, "_warned", False)
    # 無操作の確認（services/idle.py）も同じ
    from app.services import idle
    monkeypatch.setattr(idle, "_skip_until", 0.0)
    monkeypatch.setattr(idle, "_warned", False)
    monkeypatch.setattr(idle, "_error_logged", -1e9)
    # テストの環境は ADMIN_PASSWORD を設定したまま、初期管理者がそのパスワードで使い続けるので、システム状態の
    # 「初期管理者が ADMIN_PASSWORD のまま」の注意（notes の warn）がすべてのテストに出る。確かめるテスト（test_redis_auth.py）だけが元に戻す
    from app.services import system

    async def _no_admin_password_note(db):
        return None
    monkeypatch.setattr(system, "admin_password_state", _no_admin_password_note)


@pytest.fixture(autouse=True)
def _no_container_marker(monkeypatch):
    """テスト中は「コンテナの中」の印（/run/.containerenv・/.dockerenv）を見ない（#38）

    開発用の構成（docker-compose.yml。root で動く）のコンテナで pytest を実行すると、システム状態の「通信の設定の注意」に
    root の注意が加わり、注意の有無・文を確かめるテストが環境によって変わるため。root の注意そのものを確かめるテストは、
    system.CONTAINER_MARKERS をその中で明示的に差し替える
    """
    from app.services import system
    monkeypatch.setattr(system, "CONTAINER_MARKERS", ())


@pytest.fixture(autouse=True)
def _reset_mail_verify_sends():
    """メールの宛先の確認（#30）のメールを送った記録を、テストごとに消す

    同じ例示のアドレス（me@example.test など）を、いくつものテストが別々の利用者で登録するため、アドレスごとの
    回数・間隔の制限が前のテストから持ち越されないように。制限そのものは test_mail_verify.py で確かめる
    """
    import sqlite3
    try:
        con = sqlite3.connect(f"{TMP}/t.db", timeout=5)
        try:
            con.execute("DELETE FROM mail_verify_sends")
            con.commit()
        finally:
            con.close()
    except sqlite3.Error:
        pass  # まだ表が無い（アプリを起動する前のテスト）


def confirm_mail(c, headers, sent, address):
    """確認のメール（偽の SMTP に届いたもの。sent は [(送信元, メール)]）のコードで、宛先を確認済みにする（#30）"""
    import re
    msg = next(m for _, m in reversed(sent)
               if m["To"].lower() == address.lower() and "メールアドレスの確認" in m["Subject"])
    code = re.search(r"確認コード: ([A-Z2-7-]+)", msg.get_body(("plain",)).get_content()).group(1)
    r = c.post("/api/notifications/verify-mail", json={"token": code}, headers=headers)
    assert r.status_code == 200, r.text
