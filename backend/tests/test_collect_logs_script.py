"""scripts/collect_logs.sh（調査用ログの収集）のテスト

podman の代わりに偽のコマンド（CONTAINER_CMD）を使う。コンテナが動いている場合・止まっている場合・
podman 自体が無い場合のどれでも最後まで進むこと、秘密の値を伏せること、大きさを抑えることを確かめる
"""
import os
import re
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
# 偽の sed: redact() の 6 つの段を見分け、環境変数 FAKE_SED_FAIL（1〜6）の段だけを失敗させる。
#   1 = 行を分ける（split・LC_ALL=C）、2 = 今までの規則（rules）・今のロケール、3 = 行をつなぐ（join・LC_ALL=C）、
#   4 = rules・LC_ALL=C、5 = 足した規則（more）・今のロケール、6 = more・LC_ALL=C。
#   split・join の段はラベル ncm_split・ncm_join を、rules の段は規則に「PRIVATE KEY」を、more の段は「ncm_url_end」を含む（ほかの段には無い）。
#   FAKE_SED_MODE=partial は、伏せ字をしたあとに失敗する（途中で切れる想定）。FAKE_SED_SEEN に通った段を書く
stage=""
if [[ "$*" == *ncm_split* ]]; then stage=1
elif [[ "$*" == *ncm_join* ]]; then stage=3
elif [[ "$*" == *"PRIVATE KEY"* ]]; then stage=2; [ "${LC_ALL:-}" = "C" ] && stage=4
elif [[ "$*" == *ncm_url_end* ]]; then stage=5; [ "${LC_ALL:-}" = "C" ] && stage=6
fi
if [ -n "$stage" ]; then
  [ -z "${FAKE_SED_SEEN:-}" ] || echo "$stage" >> "$FAKE_SED_SEEN"
  if [ "$stage" = "${FAKE_SED_FAIL:-}" ]; then
    [ "${FAKE_SED_MODE:-}" = "partial" ] && "$FAKE_REAL_SED" "$@" | head -n 2
    cat > /dev/null
    exit 2
  fi
fi
exec "$FAKE_REAL_SED" "$@"
"""


def _fake_sed(tmp_path):
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    sed = stubs / "sed"
    sed.write_text(FAKE_SED)
    sed.chmod(0o755)
    return stubs


def test_fake_sed_tells_the_four_stages_apart(env):
    """偽の sed が 6 つの段を見分けられること（どの段も、ほかの段と一緒に失敗させていない）"""
    tmp_path, e = env
    stubs = _fake_sed(tmp_path)
    seen = tmp_path / "seen.txt"
    r = run(e, PATH=f"{stubs}:{os.environ['PATH']}", FAKE_REAL_SED=shutil.which("sed"), FAKE_SED_FAIL="",
            FAKE_SED_SEEN=str(seen), LC_ALL="en_US.UTF-8")
    assert r.returncode == 0, r.stdout + r.stderr
    stages = seen.read_text().split()
    # redact の呼び出しごとに 1〜6 が 1 回ずつ
    assert set(stages) == set("123456") and all(stages.count(x) == stages.count("1") for x in "23456"), stages


@pytest.mark.parametrize("stage", ["1", "2", "3", "4", "5", "6"])
@pytest.mark.parametrize("mode", ["empty", "partial"])
def test_redact_failure_is_recorded_and_never_leaks_plaintext(env, stage, mode):
    """どの段の sed（1 段だけ）が失敗しても、collect-errors.txt と要約に記録し、平文は出さない。ほかのログは集め続け、終了コードは 0"""
    tmp_path, e = env
    stubs = _fake_sed(tmp_path)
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


# ---- v1.82.0: トークン・ヘッダー・キーと値の伏せ字（既存の規則のあとに、さらに伏せるだけの規則を別の sed で通す）

# master（v1.81.0）の redact() が伏せていた入力: (入力, 出力に残ってはいけない秘密)。新しい規則を足しても必ず伏せる
MASTER_MASKED_V181 = [
    ("password=Hunter2-plain", "Hunter2-plain"),
    ("Password: Zq1-colon", "Zq1-colon"),
    ("token: abcDEF123", "abcDEF123"),
    ('{"access_token": "Zq2-json"}', "Zq2-json"),
    ("X-Auth-Token: Zq3-header", "Zq3-header"),
    ("client_secret=Zq4-query&x=1", "Zq4-query"),
    ('192.0.2.1 - - [17/Dec/2026:10:00:00 +0900] "GET /verify-mail?token=Zq5-nginx HTTP/1.1" 200 612', "Zq5-nginx"),
    ("https://hooks.slack.com/services/T000/B000/Zq6slack", "Zq6slack"),
    ("https://discord.com/api/webhooks/123/Zq7discord", "Zq7discord"),
    ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.Zq8c2lnbmF0dXJl", "Zq8c2lnbmF0dXJl"),
    ("api_key=Zq9-key;x", "Zq9-key"),
    ("パスワード: password=Zq10-ja です", "Zq10-ja"),
    ("Cookie: csrftoken=Zq11-cookie", "Zq11-cookie"),
    ('AuthError("password=Zq12-celery")', "Zq12-celery"),
]


@pytest.mark.parametrize("line, secret", MASTER_MASKED_V181)
def test_redact_v182_keeps_everything_v181_masked(line, secret):
    out = _redact(f"2026-12-17T10:00:00Z ERROR {line} 本文\n")
    assert secret not in out and "***" in out and out.startswith("2026-12-17T10:00:00Z ERROR "), out


# v1.82.0 で新しく伏せる入力: (入力, 出力に残ってはいけない秘密)
NEWLY_MASKED_V182 = [
    # Authorization（スキームを問わず、値を丸ごと）・Proxy-Authorization
    ("Authorization: Bearer Zq20-opaque-token-value", "Zq20"),
    ("Authorization: Basic Zq21dXNlcjpwYXNz", "Zq21"),
    ("Authorization: Token Zq22", "Zq22"),
    ('Authorization: Digest username="admin", response="Zq23"', "Zq23"),
    ("Proxy-Authorization: Basic Zq24", "Zq24"),
    ('{"Authorization": "Bearer Zq25"}', "Zq25"),
    ("headers={'Authorization': 'Bearer Zq26', 'Accept': '*/*'}", "Zq26"),
    ("[(b'host', b'h'), (b'authorization', b'Bearer Zq27')]", "Zq27"),
    # ヘッダー名の無い Bearer（16 文字以上）・API トークン（ncm_。先頭 12 文字は残す）・METRICS_TOKEN（Bearer で送る）
    ("retry with Bearer Zq28abcdefghijklmnop failed", "Zq28"),
    ("used ncm_abcd1234Zq29efghijklmnopqrstuvwxyz0123456789", "Zq29"),
    ("Authorization: Bearer 0123456789abcdef0123456789abcdefZq30", "Zq30"),
    # Cookie・Set-Cookie（値を丸ごと）
    ("Cookie: session=Zq31; csrftoken=abc", "Zq31"),
    ("Set-Cookie: sid=Zq32; Path=/; HttpOnly", "Zq32"),
    # パスワードの「: 値」の形（コロンの前後の空白・タブ・= の前後の空白・値の中の空白と #）
    ("Password : Zq33", "Zq33"),
    ("password = Zq34", "Zq34"),
    ('"password" : "Zq35"', "Zq35"),
    ("password\tZq36", "Zq36"),
    ('password: "a b Zq37"', "Zq37"),
    ("password: a Zq38", "Zq38"),
    ("Password:  Zq39", "Zq39"),
    ("password: 'a Zq40'", "Zq40"),
    ('"password": "a\\"Zq41"', "Zq41"),
    ("password=a;Zq42", "Zq42"),
    # 大文字のキー・キー名を含む長い名前・コマンドの引数
    ("PASSWORD=Zq43", "Zq43"),
    ("METRICS_TOKEN=Zq44", "Zq44"),
    ("X-Api-Key=Zq45", "Zq45"),
    ("cmd --password Zq46 --host h", "Zq46"),
    ("cmd --api-key Zq47", "Zq47"),
    # Webhook の URL（Discord の別のホスト・版つき、Slack の services 以外、Teams の旧形式、Logic Apps の sig）
    ("https://canary.discord.com/api/v10/webhooks/123/Zq48", "Zq48"),
    ("https://hooks.slack.com/workflows/T000/Zq49", "Zq49"),
    ("https://example.webhook.office.com/webhookb2/Zq50/IncomingWebhook/x", "Zq50"),
    ("https://prod-01.japaneast.logic.azure.com:443/workflows/Zq51/triggers/manual/paths/invoke?sig=Zq52", "Zq5"),
    ("https://storage.example.test/a.bin?sv=2024&sig=Zq53&se=1", "Zq53"),
    # JWT（署名が短いもの）
    ("jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.Zq54", "Zq54"),
    # 単独の Slack・GitHub のトークン（BACKUP_POST_COMMAND などに書かれたもの）
    # トークンの形の文字列は、隣り合う文字列に分けて書く（GitHub の秘密の検出が、テスト用の値を本物と見て push を止めるため）
    ("curl -H x xo" "xb-123456789012-Zq55abcdefghij", "Zq55"),
    ("xa" "pp-1-A0123-Zq56abcdefghij", "Zq56"),
    ("git clone https://x.example.test gh" "p_Zq57abcdefghijklmnopqrstuvwxyz", "Zq57"),
    ("github_" "pat_11ABCDEFG0_Zq58abcdefghijklmnopqrstuvwxyz", "Zq58"),
    # パスワード系以外のキーとタブ区切り・URL エンコードした = ・private key・sessionid・pwd
    ("refresh_token\tZq59", "Zq59"),
    ("Api-Key\tZq60", "Zq60"),
    ("https://h.example.test/cb?state=x%26token%3DZq61%26y", "Zq61"),
    ('{"privateKey": "Zq62"}', "Zq62"),
    ("private_key: Zq63", "Zq63"),
    ("Cookie sessionid=Zq64; x", "Zq64"),
    ("pwd=Zq65", "Zq65"),
    # 数だけの値でも、キー名が長さ・回数などを表さないものは伏せる（数字だけのパスワード）
    ("PASSWORD=123456789", "123456789"),
    ('{"admin_password": 2468013579}', "2468013579"),
]


@pytest.mark.parametrize("line, secret", NEWLY_MASKED_V182)
def test_redact_v182_masks_tokens_headers_and_key_values(line, secret):
    prefix = "2026-12-17T10:00:00Z ERROR ncm_backend_1 "
    out = _redact(prefix + line + "\n")
    # 秘密は残らない。行は消さない（時刻・レベル・コンテナ名は残る）
    assert secret not in out and "***" in out and out.startswith(prefix), out


@pytest.mark.parametrize("line, expect", [
    ("Authorization: Bearer Zq20-opaque", "Authorization: ***"),
    ("x-auth-token: Zq abc", "x-auth-token: *** abc"),          # トークン系は空白まで（後ろの文は残す）
    ("password: a b #c", "password: ***"),                      # パスワード系の「: 値」は行末まで
    ('{"user": "admin", "password": "a b", "host": "h"}', '{"user": "admin", "password": "***", "host": "h"}'),
    ("used ncm_abcd1234efghijklmnopqrstuvwxyz0123456789ABC ok", "used ncm_abcd1234*** ok"),
    ("https://discord.com/api/v10/webhooks/123/abc 204", "https://discord.com/api/v10/webhooks/*** 204"),
    ("GET /verify-mail?token=abc HTTP/1.1", "GET /verify-mail?token=*** HTTP/1.1"),
    # Logic Apps の URL のポート番号は残す
    ("https://prod-01.japaneast.logic.azure.com:443/workflows/abc/x?sig=s", "https://prod-01.japaneast.logic.azure.com:443/***"),
    # 種類が分かる先頭は残す
    ("t=xo" "xb-123456789012-abcdefghij x", "t=xoxb-*** x"),
    ("gh" "p_abcdefghijklmnopqrstuvwxyz0123 x", "ghp_*** x"),
    # 元の行の \x1f（内部で使う印と同じ文字）は変えない
    ("a \x1f b \x1f1 c \x1f0 password_hash=$1", "a \x1f b \x1f1 c \x1f0 password_hash=$1"),
])
def test_redact_v182_exact_output(line, expect):
    assert _redact(line + "\n") == expect + "\n"


# 秘密を含まない普通のログの行: 新しい規則で変えない（診断に使う情報。token・password という語を含むだけの行も）
UNCHANGED_V182 = [
    'INFO:     192.0.2.10:51235 - "POST /api/auth/login HTTP/1.1" 401 Unauthorized',
    'INFO:     192.0.2.10:51239 - "DELETE /api/auth/tokens/12 HTTP/1.1" 204 No Content',
    'INFO:     192.0.2.10:51243 - "POST /api/users/5/password HTTP/1.1" 204 No Content',
    "WARNING:  Invalid token for user admin01",
    "WARNING:  token expired (exp=1765900000)",
    "WARNING:  csrf_token missing in request",
    "fastapi.exceptions.HTTPException: 401: Invalid token",
    "[2026-12-17 10:00:07,008: INFO/ForkPoolWorker-3] api_token.revoke expired tokens: 3",
    "[2026-12-17 10:00:08,011: WARNING/ForkPoolWorker-1] password policy check: 2 users need change",
    "[2026-12-17 10:00:17,020: INFO/ForkPoolWorker-3] max_tokens=4096 for report summary",
    '2026-12-17 01:00:10.003 UTC [55] FATAL:  password authentication failed for user "netconfig"',
    '2026-12-17 01:00:16.012 UTC [60] ERROR:  column "password_hash" does not exist',
    '192.0.2.10 - - [17/Dec/2026:10:00:07 +0900] "GET /settings/api-tokens HTTP/1.1" 200 612 "-" "Mozilla/5.0"',
    '2026/12/17 10:00:12 [notice] 1#1: signal process started',
    '  File "/app/app/services/api_tokens.py", line 44, in create',
    "    plain = TOKEN_PREFIX + secrets.token_urlsafe(32)",
    "    payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[\"HS256\"])",
    "jwt.exceptions.ExpiredSignatureError: Signature has expired",
    "paramiko.ssh_exception.PasswordRequiredException: private key file is encrypted",
    "app/api/api_tokens.py:44: in create",
    "used token ncm_abcd1234 (prefix) on ncm_backend_1 and ncm_postgres_data",
    # 記録したコマンドのシェルの展開（値ではない）・.env の一覧の伏せ済みの行
    '$ podman exec rdct sh -c [ -z "${REDIS_PASSWORD:-}" ] || export REDISCLI_AUTH="$REDIS_PASSWORD"; redis-cli ping',
    "POSTGRES_PASSWORD=***（12 文字）",
    "METRICS_TOKEN=***（36 文字）",
    "ADMIN_PASSWORD=（空）",
    # レビューの例（v1.82.0 の途中の版で伏せすぎていた）: プレースホルダー・長さなどの数・配列の要素・列の型・ファイルの場所
    "UPDATE users SET password_hash=$1, token_version=1, updated_at=now() WHERE id=$2",
    "SELECT * FROM api_tokens WHERE token_hash = %s AND revoked_at IS NULL",
    'INSERT INTO users (password_hash) VALUES (:password_hash)',
    '{"token_ttl_minutes": 60, "password_min_length": 12}',
    '{"changed": ["password", "enable_secret"]}',
    "password_hash: VARCHAR(255) NOT NULL",
    '{"token_hash": null, "api_key_id": None, "secret_set": false}',
    "BACKUP_ENCRYPT_PASSPHRASE_FILE=/etc/netconfig/passphrase",
    "TLS_PRIVATE_KEY_PATH=/opt/netconfig-manager/certs/server.key",
    "PWD=/opt/netconfig-manager",
    "has_private_key=True",
    "https://prod-01.japaneast.logic.azure.com:443/***",
]


@pytest.mark.parametrize("line", UNCHANGED_V182)
def test_redact_v182_leaves_ordinary_lines(line):
    assert _redact(line + "\n") == line + "\n"


@pytest.mark.parametrize("locale", ["C", "C.UTF-8"])
def test_redact_v182_keeps_trailing_cr(locale):
    """行末まで伏せる規則でも、行末の \\r（CRLF のログ）は残す"""
    out = _redact_bytes(b"Password : a b\r\nAuthorization: Bearer abc\r\nCookie: a=b\r\n", locale)
    assert out == b"Password : ***\r\nAuthorization: ***\r\nCookie: ***\r\n", out


@pytest.mark.parametrize("locale", ["C", "C.UTF-8"])
def test_redact_v182_with_invalid_utf8_and_japanese(locale):
    """UTF-8 として正しくないバイト・全角文字を含む値も伏せる（新しい規則も 2 つのロケールで通す）"""
    data = ("Password : a\udcffZq1 です\nAuthorization: Bearer x\udcffZq2 日本語\n"
            "設定 password: 値Zq3　全角の空白\n2026-12-17 警告 本文　https://h.example.test/ok\n").encode("utf-8", "surrogateescape")
    out = _redact_bytes(data, locale)
    assert b"Zq" not in out, out
    lines = out.decode("utf-8", "surrogateescape").splitlines()
    assert lines == ["Password : ***", "Authorization: ***", "設定 password: ***", "2026-12-17 警告 本文　https://h.example.test/ok"]


@pytest.mark.parametrize("unit", [
    "secret_", "password_", "token-", "Token,", "password: ", '"token": "', "'secret',", "--", "--token ",
    "eyJ", "ncm_", "Bearer ", "authorization", "(b'token', ", "xoxb-",
    "あ" + "secret_" * 72,   # 日本語を含む行（今のロケールの段も通る。512 文字未満の語の繰り返し）
])
def test_redact_time_grows_linearly_with_line_length(unit):
    """長い行（キー名の繰り返し・引用符の繰り返し・-- の繰り返しなど）で、時間が行の長さの 2 乗にならない。
    8 KB と 256 KB（32 倍）の 1 行で比べ、256 KB の時間が 8 KB の 32 倍の 10 倍（余裕）以内・絶対値でも 10 秒以内。
    以前の版では 'secret_' の繰り返し 256 KB の 1 行に 5 秒以上かかった"""
    import time

    def took(n):
        line = (unit * (n // len(unit) + 1))[:n] + ": x\n"
        best = None
        for _ in range(2):
            t0 = time.perf_counter()
            for loc in ("C.UTF-8", "C"):
                _redact_bytes(line.encode(), loc)
            dt = time.perf_counter() - t0
            best = dt if best is None else min(best, dt)
        return best

    small, big = took(8 * 1024), took(256 * 1024)
    assert big < 10 and big < max(small, 0.05) * 32 * 10, (unit, small, big)


# ---- 再レビュー（wip a2）の指摘

# 秘密でない値とみなす形を狭めた: 値のすぐ後ろに続きがあるもの・長い数・パスでない _PATH の値・Authorization/Cookie は伏せる
@pytest.mark.parametrize("line, expect", [
    ("PASSWORD=$12345678", "PASSWORD=***"),                       # $ と 3 桁以上はプレースホルダーではない
    ("PASSWORD: VARCHAR ZQ30", "PASSWORD: ***"),                  # 列の型の後ろに SQL の語でないもの
    ("PASSWORD: TEXT,ZQ31", "PASSWORD: ***"),
    ("Authorization: None ZQ32", "Authorization: ***"),           # Authorization・Cookie は印の対象外
    ("Authorization: null", "Authorization: ***"),
    ("Cookie: true", "Cookie: ***"),
    ("TOKEN=None,ZQ24", "TOKEN=***,ZQ24"),                        # , のすぐ後ろに続き: None も伏せる（, の後ろは今までどおり）
    ("PASSWORD=true&ZQ44", "PASSWORD=***&ZQ44"),
    ("PASSWORD=? ZQ12", "PASSWORD=*** ZQ12"),
    ("secret_version: 12345678901234567890", "secret_version: ***"),   # 11 桁以上の数は伏せる
    ("secret_ttl: 12abc", "secret_ttl: ***"),                     # 数だけでない値は伏せる
    ("SECRET_KEY_PATH=ZQabcdef", "SECRET_KEY_PATH=***"),          # パスの形でない値
    ('"token_file": "ZQinline"', '"token_file": "***"'),
    ("DB_PWD=ZQsecret", "DB_PWD=***"),                            # PWD= の例外は語の頭の PWD・OLDPWD だけ
    ("DB_PWD=/ZQsecret", "DB_PWD=***"),                           # / で始まっても、語の頭の PWD でなければ伏せる
    ("PWD=ZQsecret", "PWD=***"),                                  # PWD= でもパスでない値は伏せる
    # --key 値 が後ろのキー名をのみ込まない（キー名と値の規則が先に働く）
    ("user=--token PASSWORD: ZQ1 two words", "user=--token *** ***"),
    ("--pwd password=ZQ2 x", "--pwd *** x"),
    ("--token X-Auth-Token: ZQ3", "--token *** ***"),
    ("--api-key token=ZQ4", "--api-key ***"),
    # URL エンコードの直後・英数字に続くトークンの形
    ("Authorization%3A%20Bearer%20eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.ZQsig", "Authorization%3A%20Bearer%20***TOKEN***"),
    ("x=%20gh" "p_ZQabcdefghijklmnopqrstuvwxyz", "x=%20ghp_***"),
    ("x=%22xo" "xb-1234567890-ZQabcdefgh%22", "x=%22xoxb-***%22"),
    ("Bearer%20ncm_abcd1234ZQefghijklmnopqrstuvwxyz0123456789", "Bearer%20ncm_abcd1234***"),
    ("abceyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.ZQsig", "abc***TOKEN***"),
    # 秘密でない値として残すもの
    ("SELECT * FROM t WHERE token_hash = %s AND revoked_at IS NULL", "SELECT * FROM t WHERE token_hash = %s AND revoked_at IS NULL"),
    ('"token_file": "/run/secrets/x"', '"token_file": "/run/secrets/x"'),
    ("TOKEN_FILE=", "TOKEN_FILE="),
    ("secret_version: 1234567890", "secret_version: 1234567890"),
])
def test_redact_v182_narrowed_non_secret_values(line, expect):
    out = _redact(line + "\n")
    assert out == expect + "\n", out
    assert "ZQ" not in expect or expect.count("ZQ") == out.count("ZQ")


@pytest.mark.parametrize("locale", ["C", "C.UTF-8"])
@pytest.mark.parametrize("line, expect", [
    ("password\u3000=\u3000ZQ1", "password\u3000=\u3000***"),
    ("token\u3000=\u3000ZQ2", "token\u3000=\u3000***"),
    ("Bearer\u3000ZQabcdefghijklmnopqrst", "Bearer\u3000***"),
    ("Bearer\u00a0ZQabcdefghijklmnopqrst", "Bearer\u00a0***"),
    # コロンのあとの全角の空白・NBSP は、伏せ字に含まれる（LC_ALL=C の段では空白のバイト列を値の先頭と区別できないため。秘密は残らない）
    ("password\u00a0:\u00a0ZQ3", "password\u00a0:***"),
    ("token\u3000:\u3000ZQ4", "token\u3000:***"),
])
def test_redact_v182_fullwidth_space_separators_in_both_locales(locale, line, expect):
    """全角の空白（U+3000）・NBSP（U+00A0）を区切りとして読む。今のロケールの段を飛ばした行（LC_ALL=C の段だけ）でも同じ"""
    out = _redact_bytes((line + "\n").encode(), locale).decode()
    assert out == expect + "\n", out


def _took(data: bytes, reps=2):
    import time
    best = None
    for _ in range(reps):
        t0 = time.perf_counter()
        _redact_bytes(data, "C.UTF-8")
        dt = time.perf_counter() - t0
        best = dt if best is None else min(best, dt)
    return best


@pytest.mark.parametrize("width", [100, 255, 256, 350, 450, 511, 600])
def test_redact_time_with_japanese_lines(width):
    """日本語の行（今のロケールの段の境目の前後の長さ）を 1 MB 分。以前の版は 450 文字 × 7600 行（10 MB）で 118 秒かかった"""
    line = ("警告 " + "あ" * width + " token=abc").encode()
    n = (1024 * 1024) // (len(line) + 1)
    out = _redact_bytes((line + b"\n") * 3, "C.UTF-8")
    assert out.count(b"token=***") == 3
    assert _took((line + b"\n") * n) < 10


@pytest.mark.parametrize("unit", [
    "あ" + "xoxb-" * 90, "あ" + "password: " * 50, "あ" + "ncm_" * 120, "あ" + "password_length=1 " * 25, "あ" + "xoxb-x" * 80,
])
def test_redact_time_with_invalid_bytes_in_long_lines(unit):
    """正しくないバイトを 512 文字未満ごとに挟んだ長い行（1 MB の 1 行）。以前の版は 1 MB で 12 秒、4 MB で 60 秒を超えた"""
    piece = unit.encode() + b"\xff"
    small = _took(piece * ((64 * 1024) // len(piece)) + b"\n")
    big = _took(piece * ((1024 * 1024) // len(piece)) + b"\n")
    assert big < 10 and big < max(small, 0.05) * 16 * 10, (small, big)



# ---- 再レビュー（wip a3）の指摘

@pytest.mark.parametrize("locale", ["C", "C.UTF-8"])
@pytest.mark.parametrize("prefix, tail", [("", b""), ("x" * 300 + " ", b""), ("a ", b"\xff")])
@pytest.mark.parametrize("space", ["\u2000", "\u2003", "\u200a", "\u205f", "\u1680", "\u3000", "\u00a0"])
def test_redact_unicode_spaces_as_separators(locale, prefix, tail, space):
    """Unicode の空白を区切りにした形を、今のロケールの段を飛ばした行（256 文字以上・不正なバイトを含む行）でも伏せる"""
    data = (prefix + f"PASSWORD{space}={space}ZQ1 | token{space}={space}ZQ2").encode() + tail + b"\n"
    out = _redact_bytes(data, locale)
    assert b"ZQ" not in out, out


def _more_slices():
    """redact() の more 配列と、1 回目（今のロケール）に渡す部分を取り出す"""
    src = SCRIPT.read_text(encoding="utf-8")
    start = src.index("redact() {")
    func = src[start:src.index("\n}\n", start) + 3]
    body = func[:func.index('  LC_ALL=C sed -E "${split[@]}" | sed -E "${rules[@]}"')]
    script = body + ('  printf "%s\\n" "${more[@]: -1}"; printf "@@\\n"; printf "%s\\n" "${more[@]:2:${#more[@]}-4}"\n}\nredact\n')
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    last, stage3 = r.stdout.split("@@\n")
    return func, last.strip(), stage3.splitlines()


def test_key_arg_rule_is_applied_only_in_the_c_stage():
    """--key 値 の規則は配列の最後にあり、1 回目（今のロケール）に渡す部分には入らない（添字がずれていない）"""
    func, last, stage3 = _more_slices()
    assert '"${more[@]:2:${#more[@]}-4}"' in func
    assert "(--" in last and last.startswith("s#")
    assert stage3[-2:] == ["-e", ":ncm_kv_end"]           # 1 回目はキー名と値の規則の終わりまで
    assert not any("(--" in x for x in stage3)


@pytest.mark.parametrize("locale", ["C", "C.UTF-8"])
@pytest.mark.parametrize("line", [
    "user=--token TOKEN = None\u3000ZQ1 x",
    "user=--token PASSWORD: ZQ2 two words",
])
def test_key_arg_rule_does_not_swallow_following_keys(locale, line):
    out = _redact_bytes((line + "\n").encode(), locale)
    assert b"ZQ" not in out, out


@pytest.mark.parametrize("locale", ["C", "C.UTF-8"])
@pytest.mark.parametrize("line, expect", [
    # 2 回当てている規則の 2 回目も、後方参照が正しい（項目が並んでも全部残す）
    ("SECRET=null, TOKEN=true, PASSWORD=None", "SECRET=null, TOKEN=true, PASSWORD=None"),
    ("SECRET_TTL=1, TOKEN_MAX=2, PASSWORD_LEN=3", "SECRET_TTL=1, TOKEN_MAX=2, PASSWORD_LEN=3"),
    ("UPDATE t SET password_hash=$1, token_hash=$2, secret_hash=$3 WHERE id=$4",
     "UPDATE t SET password_hash=$1, token_hash=$2, secret_hash=$3 WHERE id=$4"),
    # Bearer・--key の後方参照（区切りをそのまま残す）
    ("Bearer%20abcdefghijklmnopqr", "Bearer%20***"),
    ("--token\u3000abcdef", "--token\u3000***"),
    ("--token\tabcdef", "--token\t***"),
    ("--token  \u3000abcdef", "--token  \u3000***"),          # 区切りの空白の並びを全部残す
    # 列の型の DEFAULT の後ろは、数・引用符の文字列・NULL・TRUE/FALSE・now()・CURRENT_TIMESTAMP だけ
    ("PASSWORD: VARCHAR(255) DEFAULT ZQ08", "PASSWORD: ***"),
    ("password_hash: VARCHAR(255) DEFAULT NULL", "password_hash: VARCHAR(255) DEFAULT NULL"),
    ("password_hash: TEXT DEFAULT 'x'", "password_hash: TEXT DEFAULT 'x'"),
    ("token_hash: TIMESTAMP DEFAULT now()", "token_hash: TIMESTAMP DEFAULT now()"),
    # %(名前)s は、名前がキー名を含むものだけ
    ("PASSWORD: %(ZQ39)s", "PASSWORD: ***"),
    ("INSERT INTO t VALUES (password_hash=%(password_hash)s)", "INSERT INTO t VALUES (password_hash=%(password_hash)s)"),
])
def test_redact_a3_review_examples(locale, line, expect):
    out = _redact_bytes((line + "\n").encode(), locale).decode()
    assert out == expect + "\n", out


# ---- v1.84.0: 今までの規則（rules）を今のロケールで通す段の前後で、正しくないバイトの所で行を分けてつなぎ直す

def _rules_stage_scripts():
    """redact() の rules までの定義を取り出し、(1 行のまま rules を通す, 分けて通してつなぐ) の 2 つの bash を返す"""
    src = SCRIPT.read_text(encoding="utf-8")
    start = src.index("redact() {")
    func = src[start:src.index("\n}\n", start) + 3]
    body = func[:func.index('  LC_ALL=C sed -E "${split[@]}" | sed -E "${rules[@]}"')]
    whole = body + '  sed -E "${rules[@]}"\n}\nredact "$@"\n'
    pieces = body + '  LC_ALL=C sed -E "${split[@]}" | sed -E "${rules[@]}" | LC_ALL=C sed "${join[@]}"\n}\nredact "$@"\n'
    split_join = body + '  LC_ALL=C sed -E "${split[@]}" | LC_ALL=C sed "${join[@]}"\n}\nredact "$@"\n'
    return whole, pieces, split_join


def _random_lines(seed: int, n: int) -> bytes:
    import random
    rnd = random.Random(seed)
    toks = [b"https://", b"http://", b"://", b"u", b"p", b":", b"@", b"/", b" ", b"\t", b'"', b"'", b"?", b"#", b"<",
            "あ".encode(), "\u3000".encode(), "é".encode(), "ſ".encode(), "日本語".encode(), "\u00a0".encode(),
            b"\xff", b"\xfe", b"\x80", b"\xbf", b"\xe3\x81", b"\xe3", b"\xc0\x80", b"\xc1", b"\xed\xa0\x80", b"\xe0\x80\x80",
            b"\xf4\x90\x80\x80", b"\xf8\x88\x80\x80\x80", b"\xfc\x84\x80\x80\x80\x80", b"\xf0\x9f\x98",
            b"password=", b"token: ", b"secret", b"api_key=", b"HTTPS_PROXY=", b"all_proxy=", b"eyJabcdefghijk.",
            b"lmnopqrstuvw.", b"gAAAA" + b"x" * 40, b"-----BEGIN RSA PRIVATE KEY-----", b"discord.com/api/webhooks/",
            b"hooks.slack.com/services/", b"x.environment.api.powerplatform.com", b":443", b"ab", b"Z9", b"-", b".",
            b",", b";", b"&", b"\x1f", b"\r"]
    return b"".join(b"".join(rnd.choice(toks) for _ in range(rnd.randint(0, 30))) + b"\n" for _ in range(n))


@pytest.mark.parametrize("locale", ["C", "C.UTF-8"])
def test_rules_stage_with_split_lines_is_byte_identical(locale):
    """行を分けて rules を通してつなぎ直した結果が、1 行のまま通した結果（v1.83.0 まで）とバイト単位で同じ。
    正しくないバイト（0xff・0xfe・続きのバイトだけ・途中で切れた文字・冗長な形・サロゲート・5・6 バイトの形）を混ぜた行で確かめる"""
    whole, pieces, _ = _rules_stage_scripts()
    data = _random_lines(1, 3000) + "末尾に改行の無い行 password=x\udcff".encode("utf-8", "surrogateescape")
    env = {**os.environ, "LC_ALL": locale}
    a = subprocess.run(["bash", "-c", whole, "x"], input=data, capture_output=True, timeout=60, env=env)
    b = subprocess.run(["bash", "-c", pieces, "x"], input=data, capture_output=True, timeout=60, env=env)
    assert a.returncode == 0 and b.returncode == 0, (a.stderr, b.stderr)
    assert a.stdout != data          # 規則がちゃんと働く入力であること
    assert a.stdout == b.stdout
    # .env の一覧用の規則を足しても同じ
    extra = "s#(https?://)[^/@[:space:]]+@#\\1***@#g"
    a = subprocess.run(["bash", "-c", whole, "x", extra], input=data, capture_output=True, timeout=60, env=env)
    b = subprocess.run(["bash", "-c", pieces, "x", extra], input=data, capture_output=True, timeout=60, env=env)
    assert a.stdout == b.stdout


@pytest.mark.parametrize("data", [
    b"", b"\n", b"\n\n", b"abc", b"\xff", b"\xff\n", b"\xff\xff\xfe\n\xfe\n", "あ\n".encode(), b"\xe3\x81\n\xe3\x81\x82\xff",
    b"a\x00b\xff\x00c\n", b"\x80" * 1000 + b"\n", b"x\n\xffy\n\xff\n",
])
def test_split_and_join_restore_the_bytes(data):
    """分けてつなぐだけなら、元のバイト列に戻る（空の行・末尾に改行が無い・行の頭の 0xff・NUL も）"""
    _, _, split_join = _rules_stage_scripts()
    r = subprocess.run(["bash", "-c", split_join, "x"], input=data, capture_output=True, timeout=30,
                       env={**os.environ, "LC_ALL": "C.UTF-8"})
    assert r.returncode == 0 and r.stdout == data, r.stdout


def test_split_and_join_restore_random_bytes():
    import random
    rnd = random.Random(7)
    data = bytes(rnd.choice(b"ab \n\x80\xbf\xc2\xe3\xf0\xf8\xfc\xfe\xff\x81\x82") for _ in range(200_000))
    _, _, split_join = _rules_stage_scripts()
    r = subprocess.run(["bash", "-c", split_join, "x"], input=data, capture_output=True, timeout=60,
                       env={**os.environ, "LC_ALL": "C.UTF-8"})
    assert r.returncode == 0 and r.stdout == data


def test_split_is_off_outside_utf8_locales():
    """UTF-8 でないロケール（C）では分けない（どのバイトにも規則が一致するので、分けると結果が変わる）"""
    src = SCRIPT.read_text(encoding="utf-8")
    start = src.index("redact() {")
    func = src[start:src.index("\n}\n", start) + 3]
    body = func[:func.index('  LC_ALL=C sed -E "${split[@]}" | sed -E "${rules[@]}"')]
    script = body + '  printf "%s\\n" "${split[@]}"\n}\nredact\n'
    for locale, off in (("C", True), ("C.UTF-8", False)):
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, env={**os.environ, "LC_ALL": locale})
        assert (r.stdout.splitlines() == ["-e", ":ncm_split"]) == off, (locale, r.stdout)


@pytest.mark.parametrize("stage", ["1", "3"])
@pytest.mark.parametrize("mode", ["empty", "partial"])
def test_split_join_failure_never_leaks_plaintext_in_utf8(env, stage, mode):
    """UTF-8 のロケール（分ける・つなぐ段が働く）で、分ける段・つなぐ段が失敗しても平文を出さない"""
    tmp_path, e = env
    stubs = _fake_sed(tmp_path)
    r = run(e, PATH=f"{stubs}:{os.environ['PATH']}", FAKE_REAL_SED=shutil.which("sed"), FAKE_SED_FAIL=stage,
            FAKE_SED_MODE=mode, LC_ALL="C.UTF-8")
    assert r.returncode == 0, r.stdout + r.stderr
    f = bundle(tmp_path)
    assert "containers/ncm_backend_1.log: 伏せ字の処理に失敗（中身が欠けている可能性）" in f["collect-errors.txt"]
    whole = "\n".join(f.values()) + r.stdout
    for secret in ("abcdefSECRETxyz", "Pg-Secret-99", "Hunter2-plain", "abcDEF123", "SIGEXAMPLE1", "WFIDEXAMPLE1",
                   "enc-key-value", "jwt-secret-value", "c2lnbmF0dXJlLXZhbHVl", "metrics-token-value", "Dpw", "Epw", "Fpw"):
        assert secret not in whole, secret


@pytest.mark.parametrize("unit, mb", [
    ("あ" + "a://b:c@ " * 40, 1), ("あ" + "a://b:c@ " * 40, 4),   # 以前の版は 1 MB で 20 秒ほど（rules の最後の URL の規則）
    ("a://b:c@", 1), ("", 1),                                      # 正しくないバイトが 9 バイトごと・全部が正しくないバイト
])
def test_rules_stage_time_with_many_invalid_bytes(unit, mb):
    """正しい全角文字と正しくないバイトを両方含む長い 1 行で、rules を今のロケールで通す段が行の長さの 2 乗の時間にならない"""
    piece = unit.encode() + b"\xff"
    data = piece * ((mb * 1024 * 1024) // len(piece)) + b"\n"
    out = _redact_bytes(piece * 3 + b"\n", "C.UTF-8")
    if unit:
        assert out.count(b"://***@") == 3 * unit.count("://")
    assert _took(data, reps=1) < 10


# ---- 本番の確認で見つかった「正常なのに集められなかったものに出る」3 件
def _stubs(tmp_path):
    d = tmp_path / "stubs2"
    d.mkdir(exist_ok=True)
    return d


def test_migration_uses_only_what_production_image_has(env):
    """migration.txt: 本番のイメージには asyncpg だけがある。python -c の中身に psycopg2 を使うと失敗する偽の podman で確かめる"""
    tmp_path, e = env
    real = e["CONTAINER_CMD"]
    wrap = tmp_path / "podman-nopsycopg"
    wrap.write_text(f'#!/bin/bash\nif [[ "$*" == *psycopg2* ]]; then echo "ModuleNotFoundError: No module named psycopg2"; exit 1; fi\nexec {real} "$@"\n')
    wrap.chmod(0o755)
    r = run(e, CONTAINER_CMD=str(wrap))
    assert r.returncode == 0, r.stdout + r.stderr
    f = bundle(tmp_path)
    assert "0025_credential_profile_owner" in f["app/migration.txt"]
    assert "migration.txt" not in f["collect-errors.txt"]
    calls = Path(e["FAKE_LOG"]).read_text()
    assert "create_async_engine" in calls and "psycopg2" not in calls


def test_selfcheck_alone_gets_longer_timeout(env):
    """selfcheck だけ待ち時間が長い（偽の timeout が引数を記録する）。ほかは 30 秒のまま。画面に所要時間を出す"""
    tmp_path, e = env
    stubs = _stubs(tmp_path)
    log = tmp_path / "timeout.log"
    (stubs / "timeout").write_text(f'#!/bin/bash\necho "$*" >> {log}\nexec {shutil.which("timeout")} "$@"\n')
    (stubs / "timeout").chmod(0o755)
    r = run(e, PATH=f"{stubs}:{os.environ['PATH']}")
    assert r.returncode == 0, r.stdout + r.stderr
    lines = [ln for ln in log.read_text().splitlines() if ln.split() and ln.split()[0].isdigit()]  # python -c の複数行の続きは除く
    sc = [ln for ln in lines if "app.tools.selfcheck" in ln]
    assert len(sc) == 1 and int(sc[0].split()[0]) >= 150 + 60 + 10
    others = [ln for ln in lines if "app.tools.selfcheck" not in ln]
    assert others and all(ln.split()[0] == "30" for ln in others)
    assert "自己診断は最大 4 分かかります" in r.stdout and re.search(r"\d\d:\d\d:\d\d 自己診断は最大", r.stdout)


def test_timeout_and_exit_code_are_named_in_errors(env):
    tmp_path, e = env
    stubs = _stubs(tmp_path)
    (stubs / "free").write_text("#!/bin/bash\nexit 7\n")
    (stubs / "free").chmod(0o755)
    run(e, PATH=f"{stubs}:{os.environ['PATH']}")
    assert "memory.txt: 「free -m」が終了コード 7" in bundle(tmp_path)["collect-errors.txt"]
    # 時間切れ: CMD_TIMEOUT を短くできないので、偽の timeout が 124 を返す
    shutil.rmtree(tmp_path / "out")
    (stubs / "timeout").write_text('#!/bin/bash\n[[ "$*" == *"free -m"* ]] && exit 124\nshift; exec "$@"\n')
    (stubs / "timeout").chmod(0o755)
    run(e, PATH=f"{stubs}:{os.environ['PATH']}")
    assert "memory.txt: 「free -m」が終了コード 124（30 秒で打ち切り）" in bundle(tmp_path)["collect-errors.txt"]


@pytest.mark.parametrize("rc, recorded", [(3, False), (4, True), (1, True)])
def test_systemctl_status_3_is_not_a_failure(env, rc, recorded):
    """止まっているユニット（バックアップの service は timer から 1 回動いて終わる）の systemctl status は 3。失敗にしない。出力は保存する"""
    tmp_path, e = env
    stubs = _stubs(tmp_path)
    (stubs / "systemctl").write_text(
        '#!/bin/bash\ncase "$1" in\n  cat) [ "$2" = netconfig-backup.service ] && exit 0; exit 1 ;;\n'
        f'  status) echo "● $4 - inactive (dead)"; exit {rc} ;;\n  *) exit 0 ;;\nesac\n')
    (stubs / "systemctl").chmod(0o755)
    r = run(e, PATH=f"{stubs}:{os.environ['PATH']}")
    assert r.returncode == 0, r.stdout + r.stderr
    f = bundle(tmp_path)
    assert "inactive (dead)" in f["system/systemd-netconfig-backup.service.txt"]
    assert ("systemd-netconfig-backup.service.txt" in f["collect-errors.txt"]) is recorded


def test_save_ok_rc_applies_only_to_that_save(env):
    """SAVE_OK_RC=3 はその save だけに効く（次の save が 3 で終われば失敗として記録される）。外の環境変数は拾わない"""
    tmp_path, e = env
    stubs = _stubs(tmp_path)
    (stubs / "free").write_text("#!/bin/bash\nexit 3\n")
    (stubs / "free").chmod(0o755)
    (stubs / "systemctl").write_text('#!/bin/bash\ncase "$1" in\n  cat) [ "$2" = netconfig-backup.service ] && exit 0; exit 1 ;;\n  status) exit 3 ;;\n  *) exit 0 ;;\nesac\n')
    (stubs / "systemctl").chmod(0o755)
    # 外から SAVE_OK_RC=3 を渡されても、free の 3 は失敗として記録される
    run(e, PATH=f"{stubs}:{os.environ['PATH']}", SAVE_OK_RC="3")
    errors = bundle(tmp_path)["collect-errors.txt"]
    assert "memory.txt: 「free -m」が終了コード 3" in errors
    assert "systemd-netconfig-backup.service.txt" not in errors


# ---- 保存先と古いものの削除（セキュリティチェック #4）
def test_rotation_never_removes_files_outside_by_newline_names(env):
    """名前に改行を含むファイルを保存先に置かれても、実行時のフォルダーのファイル（.env）を消さない。
    以前は find の出力を改行で区切って rm -f していたため、「netconfig-logs-x<改行>.env<改行>.tar.gz」で
    実行時のフォルダーの .env が消えた"""
    tmp_path, e = env
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (cwd / ".env").write_text("keep")
    (cwd / ".tar.gz").write_text("keep")
    evil = out / "netconfig-logs-x\n.env\n.tar.gz"
    evil.write_text("x")
    os.utime(evil, (1_600_000_000, 1_600_000_000))
    olds = []
    for i in range(3):
        p = out / f"netconfig-logs-20260101-00000{i}.tar.gz"
        p.write_bytes(b"x")
        os.utime(p, (1_700_000_000 + i, 1_700_000_000 + i))
        olds.append(p)
    # 形の違う名前・リンクは消さない
    other = out / "netconfig-logs-memo.tar.gz"
    other.write_text("x")
    os.utime(other, (1_500_000_000, 1_500_000_000))
    link = out / "netconfig-logs-20200101-000000.tar.gz"
    link.symlink_to(cwd / ".env")
    r = subprocess.run(["bash", str(SCRIPT), "--keep", "1"], env=e, cwd=cwd, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (cwd / ".env").read_text() == "keep" and (cwd / ".tar.gz").exists()
    assert evil.exists() and other.exists() and link.is_symlink()
    assert not any(p.exists() for p in olds)  # 正規の名前の古いものは消える
    assert len(list(out.glob("netconfig-logs-2*.tar.gz"))) == 2  # いま作ったもの＋リンク（消さない）


def test_out_dir_writable_by_others_is_refused(env):
    tmp_path, e = env
    out = tmp_path / "shared"
    out.mkdir()
    out.chmod(0o777)  # sticky ビットなし: 止める
    r = run(e, "--out", str(out))
    assert r.returncode == 1 and "ほかの人が書き込めます" in r.stdout
    assert not list(out.glob("**/netconfig-logs-*.tar.gz"))
    out.chmod(0o775)  # グループが書ける: 止める
    r = run(e, "--out", str(out))
    assert r.returncode == 1 and "ほかの人が書き込めます" in r.stdout


def test_out_dir_symlink_is_refused(env):
    tmp_path, e = env
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    r = run(e, "--out", str(link))
    assert r.returncode == 1 and "シンボリックリンク" in r.stdout
    assert not list(real.iterdir())
    # 既定の場所に、先回りしてリンクを置かれた場合も同じ
    r = run(e, COLLECT_OUT_DIR=str(link))
    assert r.returncode == 1 and "シンボリックリンク" in r.stdout


@pytest.mark.skipif(os.geteuid() != 0, reason="ほかの利用者の持ち物のフォルダーを作るには root が要る")
def test_out_dir_owned_by_someone_else_is_refused(env):
    tmp_path, e = env
    out = tmp_path / "planted"
    out.mkdir(mode=0o755)
    os.chown(out, 65534, 65534)
    r = run(e, "--out", str(out))
    assert r.returncode == 1 and "所有者" in r.stdout and not list(out.iterdir())


def test_world_writable_sticky_out_dir_uses_own_subdir(env):
    """--out /tmp の形（誰でも書けて sticky ビットつき）: その下に自分だけのフォルダーを作って置く。
    そのフォルダーを先回りして作られていれば（ほかの人が書ける・リンク）止める"""
    tmp_path, e = env
    tmpdir = tmp_path / "pubtmp"
    tmpdir.mkdir()
    tmpdir.chmod(0o1777)
    r = run(e, "--out", str(tmpdir))
    assert r.returncode == 0, r.stdout + r.stderr
    sub = tmpdir / "netconfig-logs"
    assert sub.is_dir() and not sub.is_symlink() and sub.stat().st_mode & 0o777 == 0o700
    [f] = list(sub.glob("netconfig-logs-*.tar.gz"))
    assert f.stat().st_mode & 0o777 == 0o600 and str(f) in r.stdout
    assert not list(tmpdir.glob("netconfig-logs-*.tar.gz"))
    # 先回りして作られたフォルダー（誰でも書ける）
    shutil.rmtree(sub)
    sub.mkdir()
    sub.chmod(0o777)
    r = run(e, "--out", str(tmpdir))
    assert r.returncode == 1 and "ほかの人が書き込めます" in r.stdout and not list(sub.iterdir())
    # 先回りして置かれたリンク
    sub.rmdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    sub.symlink_to(elsewhere)
    r = run(e, "--out", str(tmpdir))
    assert r.returncode == 1 and "シンボリックリンク" in r.stdout and not list(elsewhere.iterdir())


def test_new_out_dir_is_private(env):
    tmp_path, e = env
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "out").stat().st_mode & 0o777 == 0o700
    # 中身を見る手順は、決まった名前で /tmp に展開しない
    assert "mktemp -d" in r.stdout and "-C /tmp" not in r.stdout


def test_rotation_and_chown_do_not_follow_links_in_script():
    """古いものの削除は NUL 区切り・正規の名前の普通のファイルだけ、chown は -h（ソースの形で確かめる）"""
    src = SCRIPT.read_text()
    assert "while read -r old" not in src
    assert "-type f" in src and "-printf '%T@ %p\\0'" in src and "xargs -0 -r" in src
    assert 'chown -h "$(id -u):$(id -g)" -- "$OUT"' in src
    assert 'OUT_DIR="${TMPDIR:-/tmp}"' not in src  # 書き込めないときに /tmp へ置く、はしない


# ---- 保存先の書き方・上の階層・所有者（レビューの指摘）
def _old_files(d: Path, n: int, base=1_700_000_000):
    out = []
    for i in range(n):
        p = d / f"netconfig-logs-20260101-0000{i:02d}.tar.gz"
        p.write_bytes(b"x")
        os.utime(p, (base + i, base + i))
        out.append(p)
    return out


@pytest.mark.parametrize("suffix", ["/", "//", "/.", "/./"])
def test_trailing_slash_does_not_bypass_link_check(env, suffix):
    """sticky のフォルダーの下に置かれたリンクを「…/netconfig-logs/」の形で指定しても、リンク先に書かず、消さない"""
    tmp_path, e = env
    pub = tmp_path / "pub"
    pub.mkdir()
    pub.chmod(0o1777)
    target = tmp_path / "rootonly"
    target.mkdir(mode=0o700)
    [old] = _old_files(target, 1)
    (pub / "netconfig-logs").symlink_to(target)
    r = run(e, "--out", str(pub / "netconfig-logs") + suffix, "--keep", "1")
    assert r.returncode == 1 and "シンボリックリンク" in r.stdout, r.stdout + r.stderr
    assert old.exists() and [p.name for p in target.iterdir()] == [old.name]
    # sticky の場所そのもの（--out pub/）でも、下のリンクで止まる
    r = run(e, "--out", str(pub) + "/", "--keep", "1")
    assert r.returncode == 1 and "シンボリックリンク" in r.stdout and old.exists()


def test_dot_dot_in_path_is_refused(env):
    tmp_path, e = env
    (tmp_path / "a").mkdir()
    r = run(e, "--out", str(tmp_path / "a" / ".." / "out"))
    assert r.returncode == 1 and ". や .. を含む" in r.stdout


def test_parent_writable_by_others_is_refused_unless_sticky(env):
    tmp_path, e = env
    mid = tmp_path / "mid"
    mid.mkdir()
    mid.chmod(0o777)  # sticky なし: 確かめたあとで out をすり替えられる
    r = run(e, "--out", str(mid / "out"))
    assert r.returncode == 1 and f"上の階層 {mid} をほかの人が書き換えられます" in r.stdout, r.stdout
    mid.chmod(0o1777)  # sticky つき（/tmp の形）: 自分の持ち物の out は通る
    r = run(e, "--out", str(mid / "out"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert list((mid / "out").glob("netconfig-logs-*.tar.gz"))


def test_relative_out_dir_works(env):
    tmp_path, e = env
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    r = subprocess.run(["bash", str(SCRIPT), "--out", "rel/logs/"], env=e, cwd=cwd, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout + r.stderr
    [f] = list((cwd / "rel" / "logs").glob("netconfig-logs-*.tar.gz"))
    assert str(f) in r.stdout  # 実際の場所（絶対パス）で表示する


def _fake_stat(tmp_path, path: Path, owner: int):
    """指定のフォルダーだけ、所有者を owner と答える偽の stat（root でなくても、他人の持ち物の場合を試せる）"""
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    real = shutil.which("stat")
    (stubs / "stat").write_text(f'#!/bin/bash\nif [ "${{@: -1}}" = "{path}" ]; then echo "{owner} 755"; exit 0; fi\nexec {real} "$@"\n')
    (stubs / "stat").chmod(0o755)
    return stubs


def test_out_dir_owned_by_someone_else_is_refused_with_fake_stat(env):
    tmp_path, e = env
    out = tmp_path / "planted"
    out.mkdir(mode=0o755)
    stubs = _fake_stat(tmp_path, out, 54321)
    r = run(e, "--out", str(out), PATH=f"{stubs}:{os.environ['PATH']}")
    assert r.returncode == 1 and "所有者が自分でも root でもありません（uid 54321）" in r.stdout and not list(out.iterdir())


def test_parent_owned_by_someone_else_is_refused_with_fake_stat(env):
    tmp_path, e = env
    parent = tmp_path / "theirs"
    parent.mkdir(mode=0o755)
    stubs = _fake_stat(tmp_path, parent, 54321)
    r = run(e, "--out", str(parent / "out"), PATH=f"{stubs}:{os.environ['PATH']}")
    assert r.returncode == 1 and f"上の階層 {parent} の所有者" in r.stdout


def test_sudo_flow_creates_711_and_chowns_without_following_links(env):
    """sudo で動くとき（偽の sudo）: 保存先は 711 で作り、できたファイルは chown -h で実行した人に渡す"""
    tmp_path, e = env
    stubs = tmp_path / "sudostub"
    stubs.mkdir()
    (stubs / "sudo").write_text('#!/bin/bash\nprintf "%s\\n" "$*" >> "$FAKE_SUDO_LOG"\nexec "$@"\n')
    (stubs / "sudo").chmod(0o755)
    log = tmp_path / "sudo.log"
    r = run(e, SUDO="sudo", FAKE_SUDO_LOG=str(log), PATH=f"{stubs}:{os.environ['PATH']}")
    assert r.returncode == 0, r.stdout + r.stderr
    out = tmp_path / "out"
    assert out.stat().st_mode & 0o777 == 0o711
    calls = log.read_text().splitlines()
    assert f"mkdir -p -m 711 -- {out}" in calls
    [f] = list(out.glob("netconfig-logs-*.tar.gz"))
    assert f"chown -h {os.getuid()}:{os.getgid()} -- {f}" in calls


def test_numbers_with_leading_zero_are_decimal(env):
    """--keep 08・--days 08 は 8 進数として読まない（以前は削除が飛び、終了コードは 0 だった）"""
    tmp_path, e = env
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    _old_files(out, 10)
    r = run(e, "--keep", "08", "--days", "08", "--lines", "010")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "--since 192h --tail 10 bect" in (tmp_path / "calls.log").read_text()
    assert len(list(out.glob("netconfig-logs-*.tar.gz"))) == 8


def test_refused_parent_leaves_no_new_folder(env):
    """上の階層で止まるときは、作る前に止まる（空のフォルダーを残さない）"""
    tmp_path, e = env
    mid = tmp_path / "mid"
    mid.mkdir()
    mid.chmod(0o777)
    r = run(e, "--out", str(mid / "a" / "b"))
    assert r.returncode == 1 and "上の階層" in r.stdout
    assert not (mid / "a").exists()


def test_parent_owned_by_someone_else_suggests_what_to_do(env):
    tmp_path, e = env
    parent = tmp_path / "home-user"
    parent.mkdir(mode=0o755)
    stubs = _fake_stat(tmp_path, parent, 54321)
    r = run(e, "--out", str(parent / "logs"), PATH=f"{stubs}:{os.environ['PATH']}")
    assert r.returncode == 1 and "sudo を付けずに実行するか、root の場所（例 --out /root/netconfig-logs）" in r.stdout
    assert not (parent / "logs").exists()


def test_link_in_the_middle_uses_real_place_and_says_so(env):
    tmp_path, e = env
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    (tmp_path / "via").symlink_to(real)
    r = run(e, "--out", str(tmp_path / "via" / "logs"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"実際の保存先: {real / 'logs'}" in r.stdout
    [f] = list((real / "logs").glob("netconfig-logs-*.tar.gz"))
    assert f"ファイル : {f}" in r.stdout


@pytest.mark.parametrize("opt", ["--keep", "--days", "--lines"])
def test_too_large_numbers_are_refused(env, opt):
    _, e = env
    r = run(e, opt, "9" * 20)
    assert r.returncode == 1 and "7 桁までの整数" in r.stdout
    assert run(e, opt, "1234567").returncode == 0  # 7 桁は通る
