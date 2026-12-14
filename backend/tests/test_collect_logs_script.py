"""scripts/collect_logs.sh（調査用ログの収集）のテスト

podman の代わりに偽のコマンド（CONTAINER_CMD）を使う。コンテナが動いている場合・止まっている場合・
podman 自体が無い場合のどれでも最後まで進むこと、秘密の値を伏せること、大きさを抑えることを確かめる
"""
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "collect_logs.sh"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash が必要")

WEBHOOK = "https://hooks.slack.com/services/T000/B000/abcdefSECRETxyz"
_TEAMS_PATH = "/powerautomate/automations/direct/workflows/WFIDEXAMPLE{n}/triggers/manual/paths/invoke?api-version=1&sig=SIGEXAMPLE{n}"
# 実際の URL は :443 が付く形。付かない形・大文字のホストも伏せる
TEAMS_WEBHOOKS = [
    "https://xxxx.environment.api.powerplatform.com:443" + _TEAMS_PATH.format(n=1),
    "https://xxxx.environment.api.powerplatform.com" + _TEAMS_PATH.format(n=2),
    "HTTPS://XXXX.Environment.Api.PowerPlatform.com:443" + _TEAMS_PATH.format(n=3),
]
TEAMS_WEBHOOK = " ".join(TEAMS_WEBHOOKS)
FAKE = r"""#!/bin/bash
# 偽の podman。呼ばれた引数を記録し、それらしい出力を返す
printf '%s\n' "$*" >> "$FAKE_LOG"
case "$1" in
  version) echo "podman version 5.4.0" ;;
  ps)
    if [[ "$*" == *service=* ]]; then
      for s in $FAKE_DOWN; do [[ "$*" == *"service=$s"* ]] && exit 0; done
      [[ "$*" == *service=backend* ]] && echo bect
      [[ "$*" == *service=db* ]] && echo dbct
      [[ "$*" == *service=redis* ]] && echo rdct
    elif [[ "$*" == *-aq* ]]; then
      echo bect; echo wkct
    else
      echo "bect  ncm_backend_1  Up 2 hours  localhost/ncm_backend"
    fi ;;
  inspect)
    if [[ "$*" == *"{{.Name}}"* && "$*" != *State* ]]; then
      [[ "${@: -1}" == bect ]] && echo "/ncm_backend_1" || echo "/ncm_worker_1"
    else
      echo "名前          : /ncm_x"; echo "状態          : exited"; echo "終了コード    : 137"; echo "メモリ不足    : true"
    fi ;;
  logs)
    echo "2026-11-16T10:00:00Z INFO 起動しました"
    echo "2026-11-16T10:00:01Z ERROR 通知に失敗 url=$FAKE_WEBHOOK teams=$FAKE_TEAMS"
    echo "2026-11-16T10:00:02Z DEBUG connect postgresql+asyncpg://netconfig:Pg-Secret-99@db:5432/netconfig"
    echo "2026-11-16T10:00:03Z WARN password=Hunter2-plain token: abcDEF123"
    echo "2026-11-16T10:00:04Z INFO Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlLXZhbHVl" ;;
  exec)
    shift; [ "$1" = "-i" ] && shift; shift
    case "$*" in
      *selfcheck*) echo "[OK] worker"; echo "[OK] beat" ;;
      *alembic_version*) [ "$1" = python ] && echo "DB のマイグレーションの版: 0025_credential_profile_owner" || { cat >/dev/null; echo "DB の大きさ: 12 MB"; } ;;
      *"pip freeze"*) echo "fastapi==0.162.2" ;;
      *pg_isready*) echo "/var/run/postgresql:5432 - accepting connections" ;;
      *psql*) cat > "$FAKE_SQL"; echo "2026-11-16 09:00:00  error  collect.failed  same-fw  認証に失敗しました" ;;
      *redis-cli*) echo PONG ;;
    esac ;;
  images|volume|system) echo "(fake $1)" ;;
esac
"""


@pytest.fixture
def env(tmp_path):
    install = tmp_path / "ncm"
    (install / "backend" / "app").mkdir(parents=True)
    (install / "certs").mkdir()
    (install / "backend" / "app" / "main.py").write_text('app = FastAPI(title="x", version="1.42.0")\n')
    (install / ".env").write_text(
        "# コメント\nHTTP_PORT=8080\nPOSTGRES_PASSWORD=Pg-Secret-99\nDEVICE_ENCRYPTION_KEY=enc-key-value\n"
        "DEVICE_ENCRYPTION_KEY_OLD=old-key-one,old-key-two\n"
        "SECRET_KEY=jwt-secret-value\nADMIN_PASSWORD=\nPUBLIC_URL=https://10.20.0.10\n"
        "BACKUP_POST_COMMAND=rsync -e 'ssh -i /root/.ssh/id' x nas:/b\nTIMEZONE=Asia/Tokyo\n"
        "METRICS_ENABLED=true\nMETRICS_TOKEN=metrics-token-value-0123456789abcdef\n"
        "EXTRA_URL_A=http://u:it's-Apw@h.example.test/x\nEXTRA_URL_B=http://u:pa\"ss-Bpw@h.example.test/x\n"
        "EXTRA_URL_C=http://u:p<w>-Cpw@h.example.test/x\nEXTRA_URL_D=http://u:p@ss-Dpw@h.example.test/x\n"
        "EXTRA_URL_E=jdbc:postgresql://db.example.test?user=app&password=p@ss-Epw\n"
        "EXTRA_URL_F=https://api.example.test?token=abcdef-Fpw@Fpw2\nEXTRA_URL_G=HTTP://h.example.test?q=a@b\n")
    fake = tmp_path / "podman"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    e = {**os.environ, "INSTALL_DIR": str(install), "PROJECT_NAME": "ncm", "CONTAINER_CMD": str(fake), "SUDO": "",
         "COLLECT_OUT_DIR": str(tmp_path / "out"), "FAKE_LOG": str(tmp_path / "calls.log"),
         "FAKE_SQL": str(tmp_path / "sql.txt"), "FAKE_DOWN": "", "FAKE_WEBHOOK": WEBHOOK,
         "FAKE_TEAMS": TEAMS_WEBHOOK}
    return tmp_path, e


def run(e, *args, **extra):
    return subprocess.run(["bash", str(SCRIPT), *args], env={**e, **extra}, capture_output=True, text=True, timeout=180)


def bundle(tmp_path) -> dict[str, str]:
    """できたファイルを展開して {相対パス: 中身} にする"""
    files = sorted((tmp_path / "out").glob("netconfig-logs-*.tar.gz"))
    assert files, "ファイルができていない"
    out = {}
    with tarfile.open(files[-1]) as tar:
        for m in tar.getmembers():
            if m.isfile():
                out[m.name.split("/", 1)[1]] = tar.extractfile(m).read().decode("utf-8", errors="replace")
    return out


def test_collects_and_redacts(env):
    tmp_path, e = env
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "✅ ログを集めました" in r.stdout and "netconfig-logs-" in r.stdout and "圧縮前" in r.stdout
    f = bundle(tmp_path)
    # 概要: 版、対象の期間、入っているファイルの一覧
    assert "アプリの版   : 1.42.0" in f["summary.txt"] and "直近 3 日" in f["summary.txt"]
    assert "containers/ncm_backend_1.log" in f["summary.txt"]
    # コンテナ: 一覧・状態（止まった理由が分かる項目）・ログ（止まっているコンテナの分も）
    assert "ncm_backend_1" in f["containers/ps.txt"]
    assert "終了コード    : 137" in f["containers/ncm_worker_1.state.txt"] and "メモリ不足" in f["containers/ncm_worker_1.state.txt"]
    log = f["containers/ncm_backend_1.log"]
    assert "起動しました" in log and "containers/ncm_worker_1.log" in f
    # 秘密の値は伏せる（Webhook の URL・URL に埋め込んだパスワード・パスワード・トークン）
    whole = "\n".join(f.values())
    teams_secrets = [f"{k}EXAMPLE{n}" for n in (1, 2, 3) for k in ("SIG", "WFID")]
    for secret in ("abcdefSECRETxyz", "Pg-Secret-99", "Hunter2-plain", "abcDEF123", *teams_secrets, "enc-key-value",
                   "old-key-one", "old-key-two", "jwt-secret-value", "c2lnbmF0dXJlLXZhbHVl", "/root/.ssh/id"):
        assert secret not in whole, secret
    assert log.lower().count("powerplatform.com/***") == 3  # :443 付き・なし・大文字のホスト
    assert "hooks.slack.com/services/***" in log and "://***@db:5432" in log and "password=***" in log
    # .env: 秘密は伏せ、それ以外は読める。空の値は空と分かる。コメントは入れない
    env_txt = f["app/env.txt"]
    assert "HTTP_PORT=8080" in env_txt and "TIMEZONE=Asia/Tokyo" in env_txt and "PUBLIC_URL=https://10.20.0.10" in env_txt
    assert "DEVICE_ENCRYPTION_KEY_OLD=***" in env_txt  # 暗号鍵の入れ替えの古い鍵も伏せる
    # 外部の監視システム向けのトークン（キー名の末尾が TOKEN）は伏せ、有効かどうかは読める
    assert "METRICS_TOKEN=***（36 文字）" in env_txt and "METRICS_ENABLED=true" in env_txt
    assert "metrics-token-value" not in env_txt
    # URL の認証情報（引用符・<>・生の @ を含むパスワードも）は、.env の一覧でも伏せる
    for secret in ("it's-Apw", 'pa"ss-Bpw', "p<w>-Cpw", "ss-Dpw", "-Apw", "-Bpw", "-Cpw", "-Epw", "-Fpw", "Fpw2"):
        assert secret not in env_txt, secret
    assert "EXTRA_URL_D=http://***@h.example.test/x" in env_txt
    # クエリの password=・token= は、URL の規則にのみ込まれずに伏せる。パスの無い URL のクエリの @ でホスト名は消さない
    assert "EXTRA_URL_E=jdbc:postgresql://db.example.test?user=app&password=***" in env_txt
    assert "EXTRA_URL_F=https://api.example.test?token=***" in env_txt
    assert "EXTRA_URL_G=HTTP://h.example.test?q=a@b" in env_txt
    assert "POSTGRES_PASSWORD=***（12 文字）" in env_txt and "ADMIN_PASSWORD=（空）" in env_txt and "コメント" not in env_txt
    # 動いているコンテナに聞いたもの
    assert "[OK] worker" in f["app/selfcheck.txt"] and "0025_credential_profile_owner" in f["app/migration.txt"]
    assert "accepting connections" in f["app/db-ready.txt"] and "PONG" in f["app/redis.txt"]
    assert "collect.failed" in f["app/activity-warnings.txt"]
    assert "interval '3 days'" in (tmp_path / "sql.txt").read_text()
    # ログは期間と行数で絞る（podman logs の --since は時間で指定する）
    calls = (tmp_path / "calls.log").read_text()
    assert "logs --timestamps --since 72h --tail 5000 bect" in calls
    # 機器のコンフィグ・DB のダンプ・ターミナルの記録は集めない
    assert "pg_dump" not in calls and "terminal" not in calls and "configs" not in calls
    # ファイルは実行した人だけが読める
    out = sorted((tmp_path / "out").glob("*.tar.gz"))[-1]
    assert oct(out.stat().st_mode)[-3:] == "600"


def test_options_and_rotation(env):
    tmp_path, e = env
    assert run(e, "--days", "7", "--lines", "200").returncode == 0
    calls = (tmp_path / "calls.log").read_text()
    assert "--since 168h --tail 200 bect" in calls
    (tmp_path / "calls.log").unlink()
    r = run(e, "--full", "--out", str(tmp_path / "other"))
    assert r.returncode == 0 and list((tmp_path / "other").glob("netconfig-logs-*.tar.gz"))
    assert "logs --timestamps --since 72h bect" in (tmp_path / "calls.log").read_text()  # 行数の上限なし
    # 古いものは消す（保存先にたまり続けない）
    out = tmp_path / "out"
    for old in out.glob("netconfig-logs-*.tar.gz"):  # ここまでに作ったものは片付けて、古いものだけの状態から始める
        old.unlink()
    for i in range(6):
        p = out / f"netconfig-logs-20260101-00000{i}.tar.gz"
        p.write_bytes(b"x")
        os.utime(p, (1_700_000_000 + i, 1_700_000_000 + i))
    assert run(e, "--keep", "2").returncode == 0
    left = sorted(x.name for x in out.glob("netconfig-logs-*.tar.gz"))
    # 残るのは、いま作ったものと、古いものの中でいちばん新しい 1 つ
    assert len(left) == 2 and left[0] == "netconfig-logs-20260101-000005.tar.gz" and left[1] > "netconfig-logs-2026"
    # 引数の誤り
    assert run(e, "--days", "abc").returncode == 1 and run(e, "--nope").returncode == 1
    assert "使い方" in run(e, "--help").stdout


def test_works_when_things_are_broken(env):
    tmp_path, e = env
    # コンテナが全部止まっている: 止まっていることを記録して、ログは集める
    r = run(e, FAKE_DOWN="backend db redis")
    assert r.returncode == 0, r.stdout + r.stderr
    f = bundle(tmp_path)
    assert "backend コンテナが動いていません" in f["app/selfcheck.txt"] and "動いていません" in f["app/db.txt"]
    assert "backend コンテナが動いていません" in f["collect-errors.txt"] and "集められなかったもの" in r.stdout
    assert "起動しました" in f["containers/ncm_backend_1.log"]
    # podman が無い・.env も無い（setup.sh が途中で止まった状態）でも、最後まで進んでファイルを作る
    (Path(e["INSTALL_DIR"]) / ".env").unlink()
    shutil.rmtree(tmp_path / "out")
    r = run(e, CONTAINER_CMD=str(tmp_path / "no-such-podman"))
    assert r.returncode == 0, r.stdout + r.stderr
    f = bundle(tmp_path)
    assert "見つかりません" in f["containers/ps.txt"] and ".env がありません" in f["app/env.txt"]
    assert "収集日時" in f["summary.txt"] and "system/df.txt" in f


def test_output_is_never_readable_by_others_while_being_written(env):
    """#39: 以前は保存先に tee で（umask のまま 644 で）書いてから chmod 600 していたので、その間はほかの人が読めた。
    いまは自分だけが読める作業用のディレクトリで作り、install -m 600 で置く。書き込み中の権限を偽の tee・gzip で確かめる"""
    tmp_path, e = env
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    # 保存先へ tee で書く形を使わない（使われたら目印を残す）
    (stubs / "tee").write_text(f'#!/bin/bash\nfor a in "$@"; do [[ "$a" == {tmp_path}/out/* ]] && touch {tmp_path}/tee-used; done\nexec /usr/bin/tee "$@"\n')
    (stubs / "tee").chmod(0o755)
    r = run(e, PATH=f"{stubs}:{os.environ['PATH']}")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "tee-used").exists()
    [f] = list((tmp_path / "out").glob("netconfig-logs-*.tar.gz"))
    assert f.stat().st_mode & 0o777 == 0o600
    assert bundle(tmp_path)["summary.txt"]


def test_redis_password_is_passed_inside_container_and_redacted(env):
    """#39 の 10: Redis の認証があっても redis-cli が動くよう、コンテナの中で REDISCLI_AUTH に入れる（値は引数・記録に出さない）。
    .env の REDIS_PASSWORD は伏せる"""
    tmp_path, e = env
    with open(Path(e["INSTALL_DIR"]) / ".env", "a") as f:
        f.write("REDIS_PASSWORD=RedisSecretValue123\n")
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    f = bundle(tmp_path)
    assert "RedisSecretValue123" not in "\n".join(f.values()) + r.stdout
    assert "REDIS_PASSWORD=***（19 文字）" in f["app/env.txt"]
    assert 'export REDISCLI_AUTH="$REDIS_PASSWORD"' in f["app/redis.txt"] and "PONG" in f["app/redis.txt"]


FAKE_SED = """#!/bin/bash
# 偽の sed: redact() の sed（規則に powerplatform を含む）だけ、環境変数 FAKE_SED_FAIL（first / second）の段で失敗させる。
#   first = 今のロケールの 1 回目、second = LC_ALL=C の 2 回目。FAKE_SED_MODE=partial は、伏せ字をしたあとに失敗する（途中で切れる想定）
if [[ "$*" == *powerplatform* ]]; then
  stage=first; [ "${LC_ALL:-}" = "C" ] && stage=second
  if [ "$stage" = "${FAKE_SED_FAIL:-}" ]; then
    [ "${FAKE_SED_MODE:-}" = "partial" ] && "$FAKE_REAL_SED" "$@" | head -n 2
    cat > /dev/null
    exit 2
  fi
fi
exec "$FAKE_REAL_SED" "$@"
"""


@pytest.mark.parametrize("stage", ["first", "second"])
@pytest.mark.parametrize("mode", ["empty", "partial"])
def test_redact_failure_is_recorded_and_never_leaks_plaintext(env, stage, mode):
    """sed が失敗しても、collect-errors.txt と要約に記録し、平文は出さない。ほかのログは集め続け、終了コードは 0"""
    tmp_path, e = env
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    sed = stubs / "sed"
    sed.write_text(FAKE_SED)
    sed.chmod(0o755)
    r = run(e, PATH=f"{stubs}:{os.environ['PATH']}", FAKE_REAL_SED=shutil.which("sed"), FAKE_SED_FAIL=stage,
            FAKE_SED_MODE=mode, LC_ALL="en_US.UTF-8")
    assert r.returncode == 0, r.stdout + r.stderr
    f = bundle(tmp_path)
    msg = "伏せ字の処理に失敗（中身が欠けている可能性）"
    assert f"containers/ncm_backend_1.log: {msg}" in f["collect-errors.txt"]
    assert f"app/env.txt: {msg}" in f["collect-errors.txt"] and f"app/backup.txt: {msg}" in f["collect-errors.txt"]
    n = f["collect-errors.txt"].count(msg)
    assert n >= 4
    assert f"伏せ字の処理に失敗: {n} 件" in f["summary.txt"] and f"伏せ字の処理に失敗: {n} 件" in r.stdout
    assert "欠けている可能性があります" in f["containers/ncm_backend_1.log"]
    whole = "\n".join(f.values()) + r.stdout
    for secret in ("abcdefSECRETxyz", "Pg-Secret-99", "Hunter2-plain", "abcDEF123", "SIGEXAMPLE1", "WFIDEXAMPLE1",
                   "enc-key-value", "jwt-secret-value", "c2lnbmF0dXJlLXZhbHVl", "metrics-token-value", "Dpw", "Epw", "Fpw"):
        assert secret not in whole, secret
    # ほかのファイルは集まっている（概要・コンテナ・システム）
    assert {"summary.txt", "containers/ps.txt", "containers/ncm_worker_1.log", "system/df.txt", "app/env.txt"} <= set(f)


def test_redact_failure_is_not_reported_when_sed_works(env):
    tmp_path, e = env
    assert run(e).returncode == 0
    f = bundle(tmp_path)
    assert "伏せ字の処理に失敗" not in f["collect-errors.txt"] + f["summary.txt"]


def test_redact_takes_only_rule_strings_and_ignores_empty_ones():
    """追加の引数は規則の文字列だけ（関数の中で -e を付ける）。-e 付きの値・空の引数でファイル名として読んだり、出力が空になったりしない"""
    src = SCRIPT.read_text(encoding="utf-8")
    start = src.index("redact() {")
    func = src[start:src.index("\n}\n", start) + 3]
    for args in (["s#EXTRA#X#g"], ["", "s#EXTRA#X#g"]):
        r = subprocess.run(["bash", "-c", func + 'redact "$@"', "x", *args], input="EXTRA password=abc12345\n",
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0 and r.stdout == "X password=***\n", (args, r.stdout, r.stderr)
    r = subprocess.run(["bash", "-c", func + 'redact ""'], input="a password=zzz\n", capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and r.stdout == "a password=***\n"


def _redact(text: str) -> str:
    """collect_logs.sh の redact() だけを取り出して通す"""
    src = SCRIPT.read_text(encoding="utf-8")
    start = src.index("redact() {")
    func = src[start:src.index("\n}\n", start) + 3]
    r = subprocess.run(["bash", "-c", func + "redact"], input=text, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.mark.parametrize("line, expect", [
    # ユーザー名が空の URL（Redis の認証つきの REDIS_URL）も伏せる
    ("connect redis://:RedisPw0123@redis:6379/0 failed", "connect redis://***@redis:6379/0 failed"),
    # 今までの伏せ方は変わらない
    ("postgresql+asyncpg://netconfig:Pg-Secret-99@db:5432/netconfig", "postgresql+asyncpg://***@db:5432/netconfig"),
    ("http://user01:p%40ss@proxy.example.test:8080", "http://***@proxy.example.test:8080"),
    ("redis://redis:6379/0", "redis://redis:6379/0"),  # 認証情報なし・ポートつきはそのまま
    ("https://gitlab.example.test:8443/net/configs.git", "https://gitlab.example.test:8443/net/configs.git"),
    ("ssh://git@gitea.example.test/net.git", "ssh://***@gitea.example.test/net.git"),  # ユーザー名だけも、伏せる側に倒す
    # パスワードに生の @ を含む: 最後の @ までを認証情報として伏せる（後ろにパスワードの一部が残らない）
    ("https://user01:p@ss@host.example.test/x", "https://***@host.example.test/x"),
    ("https://user01:p@ss@host.example.test", "https://***@host.example.test"),  # パスの無い URL
    # パスワードに : を含む
    ("https://user01:pa:ss@host.example.test:8443/x", "https://***@host.example.test:8443/x"),
    # IPv6 のホスト（認証つき・なし）
    ("http://user01:p@ss@[2001:db8::1]:8080/x", "http://***@[2001:db8::1]:8080/x"),
    ("http://[2001:db8::1]:8080/x", "http://[2001:db8::1]:8080/x"),
    # ポートつき
    ("http://user01:pw@192.0.2.10:3128", "http://***@192.0.2.10:3128"),
    # 1 行に複数の URL（間の文・メールアドレスは伏せすぎない）
    ("a https://u1:p@1@h1.example.test/x b mail ops@example.com c http://u2:p2@h2.example.test/y",
     "a https://***@h1.example.test/x b mail ops@example.com c http://***@h2.example.test/y"),
    # 引用符の中（JSON）でも、次の項目まで伏せない
    ('{"url":"https://u1:p@ss@h1.example.test","mail":"ops@example.com"}',
     '{"url":"https://***@h1.example.test","mail":"ops@example.com"}'),
    ("HTTP_PROXY=http://u1:p@ss@proxy.example.test:3128", "HTTP_PROXY=http://***@proxy.example.test:3128"),
    # ユーザー名に @ がある URL（最後の @ までを伏せる）
    ("https://a@b.example.test:pw-Zq@host.example.test/x", "https://***@host.example.test/x"),
    # 意図した伏せすぎ: ポートのあとに続けて書かれた別の宛先（, のあと）までを 1 つの認証情報として伏せる（漏らさない側に倒す）
    ("http://u:p@host.example.test:8080,admin@example.test", "http://***@example.test"),
    ("連絡先は ops@example.com です", "連絡先は ops@example.com です"),  # URL でないメールアドレス
    # クエリの password=・token= は、URL の規則にのみ込ませず、その規則で伏せる（@ の後ろにパスワードの一部を残さない）
    ("jdbc:postgresql://db.example.test?user=app&password=p@ssZq", "jdbc:postgresql://db.example.test?user=app&password=***"),
    ("https://api.example.test?token=abcdefZq1@Zq2", "https://api.example.test?token=***"),
    ("DSN=postgresql://db?password=Zq@Zq", "DSN=postgresql://db?password=***"),
    # パスの無い URL のクエリ・フラグメントの @ で、ホスト名までは消さない（以前と同じ）
    ("HTTP://h.example.test?q=a@b", "HTTP://h.example.test?q=a@b"),
    ("https://h.example.test#a@b", "https://h.example.test#a@b"),
])
def test_redact_urls(line, expect):
    assert _redact(line + "\n") == expect + "\n"


# master の規則（最初の @ まで。引用符・<> を含んでもよい）で伏せられていた入力の一覧: (入力, 出力に残ってはいけないパスワード)。
# 新しい規則（最後の @ まで。引用符・<> の手前で止まる）に変えても、これらは必ず伏せる。ほかのテスト（Python 側）も使う
MASTER_MASKED = [
    ("http://u:it's@host.example.test/x", "it's"),
    ('http://u:pa"ss@host.example.test/x', 'pa"ss'),
    ("http://u:p<w>@host.example.test/x", "p<w>"),
    ("https://user01:Zq9-Plain@host.example.test:8443/x", "Zq9-Plain"),
    ("redis://:RedisPw0123@redis:6379/0", "RedisPw0123"),
    ("HTTPS://U:Zq9-Upper@HOST.example.test/x", "Zq9-Upper"),
    ("postgresql+asyncpg://netconfig:Pg'Secret@db:5432/netconfig", "Pg'Secret"),
    ("ssh://user01:Zq9-Ssh\"x@git.example.test/a.git", 'Zq9-Ssh"x'),
    ("http://user01:p<a>ss@192.0.2.10:3128", "p<a>ss"),
]


@pytest.mark.parametrize("line, secret", MASTER_MASKED)
def test_redact_keeps_everything_master_masked(line, secret):
    out = _redact(f"x {line} y\n")
    assert secret not in out and "***@" in out, out


# collect_logs.sh の redact() だけが master で伏せていた入力（password= などの規則で伏せる。URL の規則は使わない）
MASTER_MASKED_BY_KEYWORD = [
    ("jdbc:postgresql://db.example.test?user=app&password=p@ssZq", "ssZq"),
    ("https://api.example.test?token=abcdefZq1@Zq2", "Zq"),
    ("DSN=postgresql://db?password=Zq@Zq", "Zq"),
    ("postgresql://db.example.test/app?api_key=Zq3@x#Zq4", "Zq"),
]


@pytest.mark.parametrize("line, secret", MASTER_MASKED_BY_KEYWORD)
def test_redact_keeps_keyword_rules_before_url_rule(line, secret):
    out = _redact(f"x {line} y\n")
    assert secret not in out and "=***" in out, out


def _redact_bytes(data: bytes, locale: str) -> bytes:
    src = SCRIPT.read_text(encoding="utf-8")
    start = src.index("redact() {")
    func = src[start:src.index("\n}\n", start) + 3]
    r = subprocess.run(["bash", "-c", func + "redact"], input=data, capture_output=True, timeout=30,
                       env={**os.environ, "LC_ALL": locale})
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.mark.parametrize("locale", ["C", "C.UTF-8"])
def test_redact_hides_secrets_with_invalid_utf8_bytes(locale):
    """UTF-8 のロケールでも、パスワードに UTF-8 として正しくないバイトがあれば伏せる。日本語の本文は壊さない"""
    data = ("パスワード: password=p\udcffZq1 です\nhttp://u:p\udcffZq2@h.example.test/x 日本語\n"
            "2026-12-12 警告 ログの本文　全角の空白 https://h.example.test/ok ops@example.com\n").encode("utf-8", "surrogateescape")
    out = _redact_bytes(data, locale)
    assert b"Zq" not in out, out
    lines = out.decode("utf-8", "surrogateescape").splitlines()
    assert lines[0] == "パスワード: password=*** です" and lines[1] == "http://***@h.example.test/x 日本語"
    assert lines[2] == "2026-12-12 警告 ログの本文　全角の空白 https://h.example.test/ok ops@example.com"
