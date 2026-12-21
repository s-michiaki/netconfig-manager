"""compose の backend の起動コマンド: 停止のときに処理中のリクエストを待つ時間を抑える（--timeout-graceful-shutdown）

podman の停止は 10 秒で SIGKILL になる。uvicorn は処理中のリクエストが終わってから lifespan の後片付け
（コンプライアンスの再検査の予約を pending に戻す。app.services.compliance_jobs.shutdown）に入るので、
待ちの上限と後片付けの上限の合計が 10 秒に収まることを確かめる
"""
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from app.services import compliance_jobs

ROOT = Path(__file__).resolve().parents[2]
STOP_GRACE = 10  # podman stop の既定の猶予（秒）


@pytest.mark.parametrize("file", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_backend_graceful_shutdown_fits_stop_grace(file):
    path = ROOT / file
    if not path.is_file():
        pytest.skip(f"{file} が無い（backend だけをマウントした環境）")
    cmd = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]["backend"]["command"]
    m = re.search(r"--timeout-graceful-shutdown (\d+)", cmd)
    assert m, cmd
    assert int(m.group(1)) + compliance_jobs.SHUTDOWN_WAIT + 1 <= STOP_GRACE  # 1 秒は DB を閉じるなどの余裕


def test_uvicorn_accepts_timeout_graceful_shutdown():
    """入っている uvicorn の版がこの引数を受け付ける"""
    r = subprocess.run([sys.executable, "-m", "uvicorn", "--help"], capture_output=True, text=True, timeout=60)
    assert "--timeout-graceful-shutdown" in r.stdout


def test_terminal_wait_cleanup_waits_until_timeout():
    """API の停止時に、ターミナルの切断後の後片付けを待つ（終われば待たずに戻り、長くても上限で戻る）"""
    import asyncio
    import time

    from app.api import terminal

    async def main():
        done = []

        async def short():
            await asyncio.sleep(0.2)
            done.append(1)
        t1 = asyncio.ensure_future(short())
        terminal._cleanup_tasks.add(t1)
        t1.add_done_callback(terminal._cleanup_tasks.discard)
        await terminal.wait_cleanup(5)
        assert done == [1]
        t2 = asyncio.ensure_future(asyncio.sleep(30))
        terminal._cleanup_tasks.add(t2)
        t2.add_done_callback(terminal._cleanup_tasks.discard)
        t0 = time.monotonic()
        await terminal.wait_cleanup(0.3)
        assert time.monotonic() - t0 < 2 and not t2.done()
        t2.cancel()
    asyncio.run(main())


# ---- .env のキーが backend の環境に渡っていること（compose は env_file を使わず、変数を 1 つずつ渡している）
# .env.example にあって backend の環境に渡さないキー（理由つき。足すときは理由を書く）
_BACKUP_SH = "scripts/backup.sh が読む（ホストで動く。backend のコンテナの環境には要らない）"
NOT_FOR_BACKEND = {
    **dict.fromkeys(("BACKUP_COPY_DIR", "BACKUP_COPY_KEEP_DAYS", "BACKUP_COPY_REQUIRE_MOUNT", "BACKUP_DIR", "BACKUP_ENCRYPT_PASSPHRASE_FILE", "BACKUP_KEEP_DAYS", "BACKUP_POST_COMMAND", "BACKUP_TERMINAL_LOGS"), _BACKUP_SH),
    "BACKUP_ON_CALENDAR": "scripts/setup.sh がタイマーに登録する（ホストの systemd）",
    "HTTP_PORT": "frontend の公開ポート（compose の ports）",
    "HTTPS_PORT": "frontend の公開ポート（compose の ports）",
    "HTTPS_REQUIRED": "本番の構成の frontend のコンテナだけが読む（証明書が無いときの起動）",
    "POSTGRES_PASSWORD": "db のコンテナと、backend の DATABASE_URL の中で使う（変数としては渡さない）",
}


def _example_keys() -> set[str]:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    return set(re.findall(r"^([A-Z][A-Z0-9_]*)=", text, re.M))


@pytest.mark.parametrize("file", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_env_example_keys_reach_backend(file):
    path = ROOT / file
    if not path.is_file() or not (ROOT / ".env.example").is_file():
        pytest.skip("compose・.env.example が無い（backend だけをマウントした環境）")
    env = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]["backend"]["environment"]
    missing = sorted(_example_keys() - set(env) - set(NOT_FOR_BACKEND))
    assert not missing, f"{file} の backend の環境に渡っていない（.env に書いても反映されない）: {missing}"


# ---- docs・.env.example が「.env で設定できる」と案内しているキーが、本番の compose で実際に渡っていること（#5）
# 本番の compose では渡さないキー（理由つき）。docs・.env.example では案内しているが、本番では使わないもの
NOT_IN_PROD = {
    "DOCS_ENABLED": "API の一覧は開発用（本番の nginx は中継せず、本番では既定の false のまま。.env.example も「開発のときだけ」と案内）",
}
# 値を compose で固定しているキー（.env では変えられない。理由つき）
FIXED_BY_DESIGN = {
    "REDIS_URL": "コンテナ間の接続先（認証は REDIS_PASSWORD をアプリが入れる）",
    "GIT_REPO_PATH": "ボリュームのマウント先",
    "SSH_KNOWN_HOSTS": "ボリュームのマウント先",
    "TERMINAL_LOG_PATH": "ボリュームのマウント先",
    **dict.fromkeys(("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"),
                    "podman が起動したプロセスのプロキシをコンテナに入れないよう空で固定（アプリは OUTBOUND_* だけを使う）"),
}
# Settings の項目のうち、本番の compose で渡さないもの（既定値のまま。docs では .env で変えられるとは案内していない）。
# 新しい項目を Settings に足したら、compose で渡すか、ここに理由を書く
SETTINGS_NOT_PASSED = {
    "ACCESS_TOKEN_EXPIRE_MINUTES", "ADMIN_MUST_CHANGE_PASSWORD", "ALGORITHM", "DOCS_ENABLED", "GIT_EXPORT_AUTHOR",
    "GIT_EXPORT_KNOWN_HOSTS", "GIT_EXPORT_PATH", "GIT_EXPORT_TIMEOUT", "INVENTORY_TIMEOUT", "MONITOR_UP_ONLY",
    "SNMP_RETRIES", "SNMP_TIMEOUT", "SSH_AUTH_TIMEOUT", "SSH_TIMEOUT", "SYSTEM_CHECK_INTERVAL_SEC", "TERMINAL_LOG_MAX_BYTES",
}


def _documented_keys() -> set[str]:
    """.env で設定できると案内しているキー: .env.example の行（コメントにした例の行も）、docs/configuration.md の表、
    docs の「.env の `KEY`」の書き方"""
    keys = set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]{2,})=", (ROOT / ".env.example").read_text(encoding="utf-8"), re.M))
    conf = (ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
    for cell in re.findall(r"^\|\s*(`[A-Z][^|]*)\|", conf, re.M):
        keys |= set(re.findall(r"`([A-Z][A-Z0-9_]{2,})`", cell))
    for doc in [*sorted((ROOT / "docs").glob("*.md")), ROOT / "README.md"]:
        if doc.is_file():
            keys |= set(re.findall(r"\.env`?\s*の\s*`([A-Z][A-Z0-9_]{2,})`", doc.read_text(encoding="utf-8")))
    return keys


def _prod_env() -> dict:
    path = ROOT / "docker-compose.prod.yml"
    if not path.is_file() or not (ROOT / ".env.example").is_file() or not (ROOT / "docs").is_dir():
        pytest.skip("compose・.env.example・docs が無い（backend だけをマウントした環境）")
    return yaml.safe_load(path.read_text(encoding="utf-8"))["services"]["backend"]["environment"]


def test_documented_keys_reach_backend_in_prod():
    env = _prod_env()
    host_only = set(NOT_FOR_BACKEND) | {"ENV_BACKUP_KEEP"}  # ENV_BACKUP_KEEP: setup.sh・import_cert.sh が読む（ホスト）
    missing = sorted(_documented_keys() - set(env) - host_only - set(NOT_IN_PROD))
    assert not missing, f"docs・.env.example で案内しているのに本番の backend の環境に渡っていない: {missing}"
    # 渡していても、値を固定していれば .env は効かない
    fixed = sorted(k for k in _documented_keys() & set(env) if "${" + k not in str(env[k]))
    assert not fixed, f"docs・.env.example で案内しているのに本番の compose で値を固定している: {fixed}"


def test_prod_env_fixed_values_are_intended():
    env = _prod_env()
    fixed = {k for k, v in env.items() if "${" not in str(v)}
    assert fixed == set(FIXED_BY_DESIGN), f"値を固定しているキーが変わった（理由を FIXED_BY_DESIGN に書く）: {sorted(fixed ^ set(FIXED_BY_DESIGN))}"
    assert env["TIMEZONE"] == "${TIMEZONE:-Asia/Tokyo}" and env["ALLOWED_ORIGINS"] == "${ALLOWED_ORIGINS:-}"


def test_settings_fields_are_passed_or_listed():
    from app.core.config import Settings

    env = _prod_env()
    not_passed = set(Settings.model_fields) - set(env)
    assert not_passed == SETTINGS_NOT_PASSED, (
        f"Settings の項目のうち本番の compose で渡さないものが変わった: {sorted(not_passed ^ SETTINGS_NOT_PASSED)}")
