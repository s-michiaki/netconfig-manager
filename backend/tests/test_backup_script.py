"""scripts/backup.sh の流れ（外部へのコピー・後処理のコマンド・結果の報告）のテスト

podman の代わりに偽のコマンド（CONTAINER_CMD）を使う。偽のコマンドは pg_dump・tar に適当な中身を返し、
app.tools.backup_report の呼び出しを記録する。systemd・実際の NAS は使わない
"""
import functools
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "backup.sh"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash が必要")

FAKE = """#!/bin/bash
# 偽の podman: ps -q でコンテナ ID を返し、exec の中身を真似る
case "$1" in
  ps)
    # FAKE_BACKEND_GONE: 起動時は見えるが、結果の報告のとき（id で探すとき）には止まっている
    [ -n "${FAKE_BACKEND_GONE:-}" ] && [[ "$*" == *"id=bect"* ]] && exit 0
    # FAKE_PS_FAIL: 結果の報告のとき、ps 自体が失敗する（状態を確かめられない）
    [ -n "${FAKE_PS_FAIL:-}" ] && [[ "$*" == *"id=bect"* ]] && exit 1
    for s in $FAKE_DOWN; do [[ "$*" == *"service=$s"* ]] && exit 0; done
    [[ "$*" == *service=db* ]] && echo dbct || echo bect ;;
  exec)
    shift 2
    case "$1" in
      pg_dump) [ -n "$FAKE_PGFAIL" ] && exit 1; echo "PGDMP fake dump" ;;
      tar)
        # FAKE_TAR_SHORT: 出力が途中で切れる（書いた大きさは全体のまま）。FAKE_TAR_REMOVED: 読む前に消えたファイルの知らせ
        if [ -n "${FAKE_TAR_SHORT:-}" ]; then tar -C "$FAKE_EMPTY" --totals -cf - . | head -c "$FAKE_TAR_SHORT"
        else tar -C "$FAKE_EMPTY" --totals -cf - .; fi
        [[ "$*" == *"/app/configs "* ]] && [ -n "${FAKE_TAR_REMOVED:-}" ] && echo "tar: ./dev1/x: File removed before we read it" >&2
        # FAKE_TAR_RC: コンフィグ履歴（/app/configs）の取り出しの終了コード。FAKE_TAR_TIMES 回目まで返し、そのあとは成功
        # FAKE_TAR_CUT: 書庫のあとに壊れた中身を出す（最後まで読めない書庫）
        if [[ "$*" == *"/app/configs "* ]] && [ -n "${FAKE_TAR_RC:-}" ]; then
          printf 'x\n' >> "$FAKE_LOG.tar"
          if [ "$(wc -l < "$FAKE_LOG.tar")" -le "${FAKE_TAR_TIMES:-99}" ]; then exit "$FAKE_TAR_RC"; fi
        fi ;;
      python) shift 3
        # FAKE_HANG: 応答しない backend（秒数だけ待つ）。FAKE_EXEC_RC: exec 自体の失敗（コンテナが止まっているときの 125 など）
        [ -n "${FAKE_HANG:-}" ] && sleep "$FAKE_HANG"
        [ -n "${FAKE_EXEC_RC:-}" ] && { printf 'attempt\n' >> "$FAKE_LOG.attempts"; exit "$FAKE_EXEC_RC"; }
        printf 'attempt\n' >> "$FAKE_LOG.attempts"
        # FAKE_REJECT_ARG: 古い backend のまね（知らない引数があると argparse のエラーで 2）
        [ -n "${FAKE_REJECT_ARG:-}" ] && [[ " $* " == *" $FAKE_REJECT_ARG "* ]] && exit 2
        printf '%s\\n' "$*" >> "$FAKE_LOG" ;;
    esac ;;
esac
"""


@pytest.fixture
def env(tmp_path):
    install = tmp_path / "install"
    (install / "certs").mkdir(parents=True)
    (install / ".env").write_text("DEVICE_ENCRYPTION_KEY=abc\n")
    (install / "certs" / "server.crt").write_text("crt")
    fake = tmp_path / "podman"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    (tmp_path / "empty").mkdir()
    e = {**os.environ, "INSTALL_DIR": str(install), "PROJECT_NAME": "ncm", "CONTAINER_CMD": str(fake),
         "BACKUP_DIR": str(tmp_path / "backups"), "BACKUP_WORK_DIR": str(tmp_path / "work"), "FAKE_EMPTY": str(tmp_path / "empty"),
         "FAKE_LOG": str(tmp_path / "report.log"), "FAKE_DOWN": "", "FAKE_PGFAIL": ""}
    return tmp_path, e


def run(e, *args, **extra):
    return subprocess.run(["bash", str(SCRIPT), *args], env={**e, **extra}, capture_output=True, text=True, timeout=60)


def reports(tmp_path) -> list[str]:
    log = tmp_path / "report.log"
    return log.read_text().splitlines() if log.exists() else []


def arg(line: str, name: str) -> str:
    """記録した引数から --name の値を取り出す（値に空白が無いものだけ）"""
    parts = line.split()
    return parts[parts.index(name) + 1] if name in parts and parts.index(name) + 1 < len(parts) else ""


def test_backup_without_offsite(env):
    tmp, e = env
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    files = list((tmp / "backups").glob("netconfig-backup-*.tar.gz"))
    assert len(files) == 1 and oct(files[0].stat().st_mode & 0o777) == "0o600"
    # アーカイブの形式は restore.sh が読むまま（manifest・db.dump・env・certs.tar を含む）
    with tarfile.open(files[0]) as tar:
        names = tar.getnames()
    assert {"./manifest.txt", "./db.dump", "./env", "./certs.tar", "./configs.tar"} <= set(names)
    [line] = reports(tmp)
    assert line.startswith("result --status ok") and arg(line, "--copy") == "none" and arg(line, "--post") == "none"
    assert arg(line, "--file") == files[0].name and int(arg(line, "--size")) == files[0].stat().st_size
    result = json.loads((tmp / "backups" / "last-result.json").read_text())
    assert result["status"] == "ok" and result["file"] == files[0].name
    assert "最後の結果" in run(e, "--list").stdout


def test_copy_to_mounted_dir_and_prune(env):
    tmp, e = env
    dest = tmp / "nas"
    dest.mkdir()
    old = dest / "netconfig-backup-20200101-000000.tar.gz"
    old.write_text("old")
    os.utime(old, (1_600_000_000, 1_600_000_000))
    other = dest / "keep-me.txt"
    other.write_text("x")
    # 同じディスクの一時ディレクトリなので、マウントの確認は外して試す
    r = run(e, BACKUP_COPY_DIR=str(dest), BACKUP_COPY_REQUIRE_MOUNT="false", BACKUP_COPY_KEEP_DAYS="3")
    assert r.returncode == 0, r.stdout + r.stderr
    copies = list(dest.glob("netconfig-backup-2*.tar.gz"))
    assert len(copies) == 1 and not old.exists() and other.exists()  # 古い世代だけ消える
    local = next((tmp / "backups").glob("netconfig-backup-*.tar.gz"))
    assert copies[0].name == local.name and copies[0].read_bytes() == local.read_bytes()
    assert oct(copies[0].stat().st_mode & 0o777) == "0o600" and not list(dest.glob(".*.part"))
    assert "root 相当の人だけが読める" in r.stdout
    line = reports(tmp)[-1]
    assert arg(line, "--status") == "ok" and arg(line, "--copy") == "ok" and arg(line, "--copy-dir") == str(dest)


def test_copy_failures_keep_local_backup(env):
    tmp, e = env
    # マウントが外れている（コピー先がサーバーのディスク上）→ コピーしない。サーバー内のバックアップは残り、終了コード 2
    dest = tmp / "nas"
    dest.mkdir()
    r = run(e, BACKUP_COPY_DIR=str(dest))
    assert r.returncode == 2, r.stdout + r.stderr
    assert not list(dest.iterdir()) and len(list((tmp / "backups").glob("*.tar.gz"))) == 1
    line = reports(tmp)[-1]
    assert arg(line, "--status") == "ok" and arg(line, "--copy") == "failed" and "マウントが外れている" in line
    # コピー先が無い
    r = run(e, BACKUP_COPY_DIR=str(tmp / "missing"))
    assert r.returncode == 2 and "がありません" in reports(tmp)[-1]
    # 書き込めない（root ではテストできない）
    if os.geteuid() != 0:
        dest.chmod(0o500)
        try:
            r = run(e, BACKUP_COPY_DIR=str(dest), BACKUP_COPY_REQUIRE_MOUNT="false")
            assert r.returncode == 2 and "コピーに失敗しました" in reports(tmp)[-1]
        finally:
            dest.chmod(0o700)


@pytest.mark.skipif(not Path("/dev/shm").is_dir(), reason="別のファイルシステム（/dev/shm）が必要")
def test_copy_to_other_filesystem_passes_mount_check(env, tmp_path):
    tmp, e = env
    if os.stat("/dev/shm").st_dev == os.stat(tmp).st_dev:
        pytest.skip("/dev/shm が同じファイルシステム")
    dest = Path(f"/dev/shm/ncm-test-{os.getpid()}")
    dest.mkdir()
    try:
        r = run(e, BACKUP_COPY_DIR=str(dest))
        assert r.returncode == 0, r.stdout + r.stderr
        assert len(list(dest.glob("netconfig-backup-*.tar.gz"))) == 1
    finally:
        shutil.rmtree(dest)


def test_post_command(env):
    tmp, e = env
    marker = tmp / "posted.txt"
    r = run(e, BACKUP_POST_COMMAND=f'cp "$BACKUP_FILE" {tmp}/posted.tar.gz && echo done > {marker}')
    assert r.returncode == 0, r.stdout + r.stderr
    assert marker.read_text() == "done\n" and (tmp / "posted.tar.gz").exists()
    assert arg(reports(tmp)[-1], "--post") == "ok"
    r = run(e, BACKUP_POST_COMMAND="exit 3")
    assert r.returncode == 2
    line = reports(tmp)[-1]
    assert arg(line, "--status") == "ok" and arg(line, "--post") == "failed" and "終了コード 3" in line


def test_failures_are_reported(env):
    tmp, e = env
    # DB のダンプに失敗 → バックアップは残らず、失敗を報告する
    r = run(e, FAKE_PGFAIL="1")
    assert r.returncode != 0
    assert not list((tmp / "backups").glob("*.tar.gz")) and not list((tmp / "backups").glob(".work-*"))
    line = reports(tmp)[-1]
    assert arg(line, "--status") == "failed" and "「DB のダンプ」で失敗しました" in line
    assert json.loads((tmp / "backups" / "last-result.json").read_text())["status"] == "failed"
    # DB のコンテナだけが止まっている → backend 経由で失敗を報告できる
    r = run(e, FAKE_DOWN="db")
    assert r.returncode != 0 and "コンテナ（db）が起動していません" in r.stderr
    assert "「コンテナの確認」で失敗しました" in reports(tmp)[-1]
    # backend も止まっている → 画面には伝えられない（ファイルにだけ残す）
    n = len(reports(tmp))
    r = run(e, FAKE_DOWN="backend db")
    assert r.returncode != 0 and len(reports(tmp)) == n and "画面に伝えられません" in r.stdout
    # 設定の誤り
    r = run(e, BACKUP_COPY_KEEP_DAYS="x")
    assert r.returncode == 1 and "BACKUP_COPY_KEEP_DAYS" in r.stdout


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg が必要")
def test_encrypted_backup_and_restore_decrypt(env):
    """#15: パスフレーズのファイルを設定すると .tar.gz.gpg（平文のアーカイブを残さない）。restore.sh の手順で復号できる"""
    tmp, e = env
    pw = tmp / "backup.pass"
    pw.write_text("test-passphrase-123\n")
    dest = tmp / "nas"
    dest.mkdir()
    r = run(e, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(pw), BACKUP_COPY_DIR=str(dest), BACKUP_COPY_REQUIRE_MOUNT="false")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not list((tmp / "backups").glob("*.tar.gz"))
    [f] = list((tmp / "backups").glob("netconfig-backup-*.tar.gz.gpg"))
    assert (dest / f.name).exists() and b"DEVICE_ENCRYPTION_KEY" not in f.read_bytes()
    line = reports(tmp)[-1]
    assert arg(line, "--encrypted") == "yes" and arg(line, "--file") == f.name
    assert json.loads((tmp / "backups" / "last-result.json").read_text())["encrypted"] is True
    assert f.name in run(e, "--list").stdout
    # 復号（restore.sh と同じコマンド）。違うパスフレーズでは復号できない
    out = tmp / "restored"
    out.mkdir()
    import tempfile

    home = tempfile.mkdtemp()  # gpg-agent のソケットのパスが長すぎないよう短い場所にする
    gpg = ["gpg", "--batch", "--quiet", "--pinentry-mode", "loopback", "--homedir", home]
    plain = subprocess.run([*gpg, "--passphrase-file", str(pw), "-d", str(f)], capture_output=True, timeout=60)
    assert plain.returncode == 0
    subprocess.run(["tar", "-C", str(out), "-xzf", "-"], input=plain.stdout, check=True)
    assert (out / "env").read_text() == "DEVICE_ENCRYPTION_KEY=abc\n" and "暗号化: gpg" in (out / "manifest.txt").read_text()
    assert not (out / ".gnupg").exists()
    bad = tmp / "bad.pass"
    bad.write_text("wrong")
    assert subprocess.run([*gpg, "--passphrase-file", str(bad), "-d", str(f)], capture_output=True).returncode != 0
    subprocess.run(["gpgconf", "--homedir", home, "--kill", "gpg-agent"], capture_output=True)
    shutil.rmtree(home, ignore_errors=True)
    # 暗号化しないで外部へコピー → 結果に encrypted=no（システム状態で注意）
    r = run(e, BACKUP_COPY_DIR=str(dest), BACKUP_COPY_REQUIRE_MOUNT="false")
    assert r.returncode == 0 and "暗号化していません" in r.stdout and arg(reports(tmp)[-1], "--encrypted") == "no"


def test_encryption_key_missing_fails(env):
    tmp, e = env
    r = run(e, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(tmp / "nothing.pass"))
    assert r.returncode == 1
    assert not list((tmp / "backups").glob("netconfig-backup-*"))  # 暗号化しないで作る、ということはしない
    line = reports(tmp)[-1]
    assert arg(line, "--status") == "failed" and "パスフレーズのファイル" in line


# ------------------------------------------------------------------ #36: 平文の作業用のファイル
def test_work_dir_is_outside_backup_dir_and_removed_before_post_command(env):
    """BACKUP_DIR をディレクトリごと同期する BACKUP_POST_COMMAND でも、平文の作業用のファイル（.env・DB のダンプ）が送られない。
    作業用のディレクトリは BACKUP_DIR の外に作り、アーカイブができたらすぐ（外部への保管より前に）消す"""
    tmp, e = env
    seen = tmp / "seen.txt"
    cmd = f'{{ echo "== backup"; ls -A "{tmp}/backups"; echo "== work"; ls -A "{tmp}/work"; }} > "{seen}"'
    pw = tmp / "backup.pass"
    pw.write_text("test-passphrase-123\n")
    pw.chmod(0o600)
    extra = {"BACKUP_ENCRYPT_PASSPHRASE_FILE": str(pw)} if shutil.which("gpg") else {}
    r = run(e, BACKUP_POST_COMMAND=cmd, **extra)
    assert r.returncode == 0, r.stdout + r.stderr
    backup_part, work_part = seen.read_text().split("== work\n")
    names = backup_part.split("\n", 1)[1].split()
    assert names and all(n.startswith("netconfig-backup-") or n == "last-result.json" for n in names), names
    assert work_part.strip() == ""  # 作業用のディレクトリは、コマンドの実行より前に消えている
    assert not list((tmp / "work").iterdir()) and not list((tmp / "backups").glob(".work-*"))


def test_stale_work_dirs_are_removed_only_when_they_match(env):
    """SIGKILL・電源断で残った作業用のディレクトリを、次の実行で消す。消すのは自分が作る名前の形のものだけ"""
    tmp, e = env
    backups, work = tmp / "backups", tmp / "work"
    backups.mkdir()
    work.mkdir()
    old_ts = 1_600_000_000

    def mkdir(p, old=True):
        p.mkdir()
        (p / "env").write_text("DEVICE_ENCRYPTION_KEY=secret\n")
        if old:
            os.utime(p, (old_ts, old_ts))
        return p

    stale_old_format = mkdir(backups / ".work-20260101-000000-AbC1")          # 以前の版が BACKUP_DIR に残したもの
    stale_dead_pid = mkdir(work / "netconfig-backup-work.999999999.AbCdEf12")  # 動いていない PID
    alive = mkdir(work / f"netconfig-backup-work.{os.getpid()}.AbCdEf12", old=False)  # 動いている PID（新しい）
    recent_old_format = mkdir(backups / ".work-20260101-000000-ZzZz", old=False)      # 1 時間以内（動いているかもしれない）
    decoys = [mkdir(backups / ".work-x"), mkdir(work / "netconfig-backup-work.1.short"), mkdir(work / "other-dir")]
    target = tmp / "outside"
    mkdir(target)
    (backups / ".work-20260101-000000-LnK1").symlink_to(target)               # シンボリックリンクはたどらない・消さない
    plain_file = backups / ".work-20260101-000000-FiLe"
    plain_file.write_text("x")
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not stale_old_format.exists() and not stale_dead_pid.exists()
    for p in (alive, recent_old_format, *decoys, target, plain_file):
        assert p.exists(), p
    assert (target / "env").exists() and (backups / ".work-20260101-000000-LnK1").is_symlink()
    assert "前に途中で止まったバックアップの作業用ディレクトリを消します" in r.stdout


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg が必要")
def test_passphrase_file_permissions_are_checked(env):
    """#39: パスフレーズのファイルがほかの人にも読めるなら知らせる（バックアップは止めない）"""
    tmp, e = env
    pw = tmp / "backup.pass"
    pw.write_text("test-passphrase-123\n")
    pw.chmod(0o644)
    r = run(e, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(pw))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "[WARN] パスフレーズのファイル" in r.stdout and "chmod 600" in r.stdout
    pw.chmod(0o600)
    r = run(e, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(pw))
    assert r.returncode == 0 and "[WARN] パスフレーズのファイル" not in r.stdout


def test_failure_while_writing_shows_free_space(env):
    """作業場所の空きが足りずにダンプ・取り出しが失敗したときに分かるよう、空きを添える"""
    tmp, e = env
    r = run(e, FAKE_PGFAIL="1")
    assert r.returncode != 0
    assert f"作業場所 {tmp}/work の空き" in r.stdout and "MB" in r.stdout and "BACKUP_WORK_DIR" in r.stdout
    assert "作業場所" in reports(tmp)[-1]



def test_weak_passphrase_file_is_reported_to_the_app(env):
    """#39 の 8: パスフレーズのファイルをほかの人が読めるなら、警告して続け、結果の報告にも載せる（画面「システム状態」）"""
    if shutil.which("gpg") is None:
        pytest.skip("gpg が必要")
    tmp, e = env
    pw = tmp / "backup.pass"
    pw.write_text("test-passphrase-123\n")
    gnupg = tmp / "g"
    gnupg.mkdir(mode=0o700)
    for mode, weak in ((0o640, True), (0o600, False)):
        pw.chmod(mode)
        r = run(e, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(pw), GNUPGHOME=str(gnupg))
        assert r.returncode == 0, r.stdout + r.stderr  # 止めない
        line = reports(tmp)[-1]
        assert ("--passphrase-weak" in line) is weak and ("root だけが読める形ではありません" in r.stdout) is weak
        result = json.loads((tmp / "backups" / "last-result.json").read_text())
        assert result["passphrase_weak"] is weak and result["encrypted"] is True



def test_report_retries_without_new_flag_for_old_backend(env):
    """backup.sh だけが新しく、backend が古い（--passphrase-weak を知らない）とき: その引数なしで送り直し、結果の報告を落とさない"""
    if shutil.which("gpg") is None:
        pytest.skip("gpg が必要")
    tmp, e = env
    pw = tmp / "backup.pass"
    pw.write_text("test-passphrase-123\n")
    pw.chmod(0o644)
    gnupg = tmp / "g"
    gnupg.mkdir(mode=0o700)
    r = run(e, BACKUP_ENCRYPT_PASSPHRASE_FILE=str(pw), GNUPGHOME=str(gnupg), FAKE_REJECT_ARG="--passphrase-weak")
    assert r.returncode == 0, r.stdout + r.stderr
    [line] = reports(tmp)
    assert line.startswith("result --status ok") and "--passphrase-weak" not in line
    assert "パスフレーズのファイルの注意は伝えられませんでした" in r.stdout
    assert "結果を画面に伝えられませんでした" not in r.stdout
    assert json.loads((tmp / "backups" / "last-result.json").read_text())["passphrase_weak"] is True


def attempts(tmp_path) -> int:
    f = tmp_path / "report.log.attempts"
    return len(f.read_text().splitlines()) if f.exists() else 0


def test_report_gives_up_quickly_when_backend_container_is_gone(env):
    """結果の報告のときに backend のコンテナが動いていない: 引数なしで送り直さず、原因（コンテナが動いていない）を書いて終える。
    バックアップそのもの（アーカイブ・終了コード）は変えない"""
    tmp, e = env
    r = run(e, FAKE_EXEC_RC="125", FAKE_BACKEND_GONE="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "backend のコンテナが動いていないため、結果を画面に伝えられませんでした" in r.stdout
    assert "backend が古い" not in r.stdout and "応答しなかった" not in r.stdout
    assert attempts(tmp) == 1  # 送り直さない
    assert len(list((tmp / "backups").glob("netconfig-backup-*.tar.gz"))) == 1
    assert json.loads((tmp / "backups" / "last-result.json").read_text())["status"] == "ok"


def test_report_gives_up_quickly_when_backend_does_not_respond(env):
    """backend が応答しない（時間切れ）: 送り直さず、「応答しなかった」と書く。待ち時間は 1 回ぶんだけ"""
    tmp, e = env
    slow = {"BACKUP_REPORT_TIMEOUT": "1", "FAKE_HANG": "5"}
    start = time.monotonic()
    r = run(e, **slow)
    assert r.returncode == 0, r.stdout + r.stderr
    assert time.monotonic() - start < 4  # 1 秒の待ちを 2 回（送り直し）ではなく 1 回
    assert "1 秒以内に応答しなかったため" in r.stdout and "backend が古い" not in r.stdout
    assert len(list((tmp / "backups").glob("netconfig-backup-*.tar.gz"))) == 1


def test_report_failure_with_running_backend_is_not_called_unreachable(env):
    """コンテナは動いていて、報告のコマンドだけが失敗する: 「止まっている」とは書かず、そのとおりに書く"""
    _tmp, e = env
    r = run(e, FAKE_EXEC_RC="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "backend のコンテナは動いていますが、報告のコマンドが失敗しました" in r.stdout
    assert "動いていないため" not in r.stdout and "応答しなかった" not in r.stdout


def test_report_does_not_claim_container_is_down_when_ps_fails(env):
    """ps 自体が失敗したときは、「動いていない」と断定せず「確かめられなかった」と書き、送り直さない"""
    tmp, e = env
    r = run(e, FAKE_EXEC_RC="1", FAKE_PS_FAIL="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "コンテナの状態を確かめられなかったため" in r.stdout
    assert "動いていないため" not in r.stdout and "backend が古い" not in r.stdout
    assert attempts(tmp) == 1


@pytest.mark.parametrize("value", ["0", "-5", "abc", "1.5", ""])
def test_report_timeout_falls_back_to_default_when_not_positive_integer(env, value):
    """BACKUP_REPORT_TIMEOUT が 0（timeout 0 は無制限）・負・数字以外なら、既定の 60 秒に戻す"""
    tmp, e = env
    stubs = tmp / "stubs"
    stubs.mkdir()
    real = shutil.which("timeout")
    (stubs / "timeout").write_text(f'#!/bin/bash\necho "$1" >> {tmp}/timeouts.log\nexec {real} "$@"\n')
    (stubs / "timeout").chmod(0o755)
    r = run({**e, "PATH": f"{stubs}:{e['PATH']}"}, BACKUP_REPORT_TIMEOUT=value)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "60" in (tmp / "timeouts.log").read_text().split()


@pytest.mark.parametrize(
    "names, expect_none",
    [
        (["netconfig-backup-20261203-031553.tar.gz", "netconfig-backup-20261204-031958.tar.gz"], False),
        (["netconfig-backup-20261203-031553.tar.gz.gpg"], False),
        (["netconfig-backup-20261204-031958.tar.gz.gpg", "netconfig-backup-20261203-031553.tar.gz",
          "netconfig-backup-20261205-031751.tar.gz"], False),
        ([], True),
    ],
)
def test_list_shows_none_message_only_when_empty(env, names, expect_none):
    """--list: 1 件でもあれば一覧だけ（「ありません」を出さない）、0 件のときだけ「ありません」。混在しても日付順"""
    tmp, e = env
    d = tmp / "backups"
    d.mkdir()
    for n in names:
        (d / n).write_text("x")
    r = run(e, "--list")
    assert r.returncode == 0
    assert ("バックアップはありません" in r.stdout) is expect_none
    listed = [ln.split()[-1].rsplit("/", 1)[-1] for ln in r.stdout.splitlines() if "netconfig-backup-" in ln]
    assert listed == sorted(names, key=lambda n: n.split("netconfig-backup-")[1])


def test_list_copy_dir_same_rule(env):
    tmp, e = env
    (tmp / "backups").mkdir()
    dest = tmp / "nas"
    dest.mkdir()
    (dest / "netconfig-backup-20261203-031553.tar.gz").write_text("x")
    r = run(e, "--list", BACKUP_COPY_DIR=str(dest))
    assert "コピーはありません" not in r.stdout and "20261203-031553" in r.stdout
    (dest / "netconfig-backup-20261203-031553.tar.gz").unlink()
    assert "コピーはありません" in run(e, "--list", BACKUP_COPY_DIR=str(dest)).stdout


HAS_OPENSSL = shutil.which("openssl") is not None


@functools.cache
def _real_ca() -> tuple[str, bytes]:
    """本物の自己署名の証明書（PEM と DER）。openssl が無ければ形だけのもの"""
    if not HAS_OPENSSL:
        return "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", b"0\x82der"
    d = Path(tempfile.mkdtemp(prefix="ncm-ca-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Example CA",
                    "-keyout", str(d / "k"), "-out", str(d / "c")], check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-in", str(d / "c"), "-outform", "DER", "-out", str(d / "c.der")], check=True)
    out = ((d / "c").read_text(), (d / "c.der").read_bytes())
    shutil.rmtree(d)
    return out


def test_outbound_ca_is_backed_up_without_private_keys(env):
    """外部への接続で追加で信頼する CA（certs-outbound/）を入れる。.pem・.crt・.cer と OUTBOUND_CA_FILE が指すファイルだけ。
    秘密鍵らしいもの・リンク・ほかの拡張子・形の違う名前は入れない（#6）"""
    tmp, e = env
    install = Path(e["INSTALL_DIR"])
    ca = install / "certs-outbound"
    ca.mkdir()
    pem, der = _real_ca()
    (ca / "outbound-ca.pem").write_text(pem)
    (ca / "second.crt").write_text(pem)
    (ca / "third.cer").write_bytes(der)  # DER の .cer も証明書として読める
    (ca / "org-ca.bundle").write_text(pem)  # OUTBOUND_CA_FILE が指す（拡張子は問わない）
    (ca / "other.txt").write_text("memo")
    (ca / "with-key.pem").write_text(pem + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    (ca / "link.pem").symlink_to(install / ".env")
    (ca / "-bad name.pem").write_text(pem)
    (ca / "not-a-cert.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    (ca / "key.cer").write_bytes(b"0\x82\x01\x00binary-key-like")  # DER の鍵・PKCS#12 などは PRIVATE KEY の文字が無い
    (install / ".env").write_text("DEVICE_ENCRYPTION_KEY=abc\nOUTBOUND_CA_FILE= org-ca.bundle \n")
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    [f] = list((tmp / "backups").glob("netconfig-backup-*.tar.gz"))
    with tarfile.open(f) as tar:
        inner = tar.extractfile("./certs-outbound.tar").read()
    with tarfile.open(fileobj=io.BytesIO(inner)) as t:
        names = sorted(m.name for m in t.getmembers())
        assert all(m.isfile() for m in t.getmembers())
    expect = ["certs-outbound/org-ca.bundle", "certs-outbound/outbound-ca.pem", "certs-outbound/second.crt",
              "certs-outbound/third.cer"]
    if not HAS_OPENSSL:  # openssl が無い環境では、PRIVATE KEY の文字の判定だけ
        expect = sorted([*expect, "certs-outbound/key.cer", "certs-outbound/not-a-cert.pem"])
    assert names == expect
    assert "with-key.pem は秘密鍵を含むよう" in r.stdout and "名前の形が違う" in r.stdout
    if HAS_OPENSSL:
        assert "not-a-cert.pem は証明書として読めない" in r.stdout and "key.cer は証明書として読めない" in r.stdout


def test_outbound_ca_missing_file_is_warned_and_no_archive_without_ca(env):
    tmp, e = env
    install = Path(e["INSTALL_DIR"])
    (install / ".env").write_text("DEVICE_ENCRYPTION_KEY=abc\nOUTBOUND_CA_FILE=gone.pem\n")
    (install / "certs-outbound").mkdir()
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "OUTBOUND_CA_FILE（gone.pem）のファイルが certs-outbound/ にありません" in r.stdout
    [f] = list((tmp / "backups").glob("netconfig-backup-*.tar.gz"))
    with tarfile.open(f) as tar:
        assert "./certs-outbound.tar" not in tar.getnames()


def test_prune_keeps_newest_and_ignores_links_and_odd_names(env):
    """古いバックアップの削除: 普通のファイルだけ（リンクは消さない・たどらない）、改行を含む名前があっても最新のものは残す"""
    tmp, e = env
    b = tmp / "backups"
    b.mkdir()
    old = b / "netconfig-backup-20200101-000000.tar.gz"
    old.write_text("old")
    os.utime(old, (1_600_000_000, 1_600_000_000))
    target = tmp / "precious.txt"
    target.write_text("keep")
    lnk = b / "netconfig-backup-20200102-000000.tar.gz"
    lnk.symlink_to(target)
    os.utime(lnk, (1_600_000_000, 1_600_000_000), follow_symlinks=False)
    odd = b / "netconfig-backup-x\nnetconfig-backup-20200103-000000.tar.gz"
    odd.write_text("odd")
    os.utime(odd, (1_600_000_000, 1_600_000_000))
    r = run(e, BACKUP_KEEP_DAYS="3")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not old.exists() and not odd.exists()  # 古い普通のファイルは消える（名前に改行があっても、そのファイル自体だけ）
    assert lnk.is_symlink() and target.read_text() == "keep"
    assert len(list(b.glob("netconfig-backup-2*.tar.gz"))) == 2  # いま作ったもの＋リンク
    assert "削除: " in r.stdout and "netconfig-backup-x?netconfig-backup-20200103" in r.stdout  # 改行は ? にして 1 行で出す


def test_outbound_ca_fifo_does_not_hang_and_backup_continues(env):
    """名前の形が合う FIFO（確かめたあとに差し替えられた形）があっても止まらず、本体のバックアップは作る"""
    tmp, e = env
    install = Path(e["INSTALL_DIR"])
    ca = install / "certs-outbound"
    ca.mkdir()
    (ca / "ok.pem").write_text(_real_ca()[0])
    os.mkfifo(ca / "fifo.pem")
    # find -type f が FIFO を拾うように、find を偽のものにして FIFO も返す（差し替えの競合を再現する）
    stubs = tmp / "stubs"
    stubs.mkdir()
    real = shutil.which("find")
    (stubs / "find").write_text(f'#!/bin/bash\nif [ "$1" = "{ca}" ]; then printf "%s\\0" "{ca}/fifo.pem" "{ca}/ok.pem"; exit 0; fi\nexec {real} "$@"\n')
    (stubs / "find").chmod(0o755)
    t0 = time.monotonic()
    r = run(e, PATH=f"{stubs}:{os.environ['PATH']}")
    assert r.returncode == 0, r.stdout + r.stderr
    assert time.monotonic() - t0 < 50
    assert "fifo.pem を写せない" in r.stdout
    [f] = list((tmp / "backups").glob("netconfig-backup-*.tar.gz"))
    with tarfile.open(f) as tar:
        assert {"./db.dump", "./env", "./certs-outbound.tar"} <= set(tar.getnames())
        inner = tar.extractfile("./certs-outbound.tar").read()
    with tarfile.open(fileobj=io.BytesIO(inner)) as t:
        assert t.getnames() == ["certs-outbound/ok.pem"]


@pytest.mark.parametrize("mode", [0o777, 0o775])
def test_outbound_ca_dir_writable_by_others_is_skipped(env, mode):
    tmp, e = env
    install = Path(e["INSTALL_DIR"])
    ca = install / "certs-outbound"
    ca.mkdir()
    (ca / "ok.pem").write_text(_real_ca()[0])
    ca.chmod(mode)
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "root 以外が書き換えられる" in r.stdout
    [f] = list((tmp / "backups").glob("netconfig-backup-*.tar.gz"))
    with tarfile.open(f) as tar:
        assert "./certs-outbound.tar" not in tar.getnames() and "./db.dump" in tar.getnames()


@functools.cache
def _p12() -> bytes:
    """パスフレーズつきの PKCS#12（openssl が標準入力からパスフレーズを読もうとする形）"""
    d = Path(tempfile.mkdtemp(prefix="ncm-p12-"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=p12",
                    "-keyout", str(d / "k"), "-out", str(d / "c")], check=True, capture_output=True)
    subprocess.run(["openssl", "pkcs12", "-export", "-in", str(d / "c"), "-inkey", str(d / "k"), "-passout", "pass:x",
                    "-out", str(d / "p.p12")], check=True, capture_output=True)
    out = (d / "p.p12").read_bytes()
    shutil.rmtree(d)
    return out


@pytest.mark.skipif(not HAS_OPENSSL, reason="openssl が必要")
def test_outbound_ca_after_pkcs12_is_not_dropped(env):
    """PKCS#12 を読ませた openssl が標準入力（find の一覧）を食って、名前順で後ろの CA が黙って抜けない"""
    tmp, e = env
    ca = Path(e["INSTALL_DIR"]) / "certs-outbound"
    ca.mkdir()
    (ca / "p12.crt").write_bytes(_p12())
    (ca / "single.pem").write_text(_real_ca()[0])
    (ca / "zz-last.pem").write_text(_real_ca()[0])
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    [f] = list((tmp / "backups").glob("netconfig-backup-*.tar.gz"))
    with tarfile.open(f) as tar:
        inner = tar.extractfile("./certs-outbound.tar").read()
    with tarfile.open(fileobj=io.BytesIO(inner)) as t:
        assert t.getnames() == ["certs-outbound/single.pem", "certs-outbound/zz-last.pem"]
    assert "p12.crt は証明書として読めない" in r.stdout


def _fake_sleep(tmp_path, e) -> dict:
    """取り直しの前の待ちを待たない"""
    d = tmp_path / "sleepbin"
    d.mkdir(exist_ok=True)
    (d / "sleep").write_text("#!/bin/bash\nexit 0\n")
    (d / "sleep").chmod(0o755)
    return {**e, "PATH": f"{d}:{e['PATH']}"}


def _tar_calls(tmp_path) -> int:
    return len((tmp_path / "report.log.tar").read_text().splitlines())


def test_changed_file_while_reading_is_retried(env):
    """コンテナ内の tar が 1（読んでいる間にファイルが変わった）なら取り直す"""
    tmp, e = env
    r = run(_fake_sleep(tmp, e), FAKE_TAR_RC="1", FAKE_TAR_TIMES="2")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _tar_calls(tmp) == 3 and r.stdout.count("秒おいて取り直します") == 2
    assert "このまま続けます" not in r.stdout
    assert len(list((tmp / "backups").glob("*.tar.gz"))) == 1


def test_file_changing_every_time_continues_with_warning_when_readable(env):
    tmp, e = env
    r = run(_fake_sleep(tmp, e), FAKE_TAR_RC="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _tar_calls(tmp) == 3 and "書庫は最後まで読めるため、このまま続けます" in r.stdout
    assert arg(reports(tmp)[-1], "--status") == "ok" and len(list((tmp / "backups").glob("*.tar.gz"))) == 1


def test_unreadable_archive_after_retries_fails(env):
    """3 回とも 1 で、書庫を最後まで読めないときは失敗（1 を無視するだけにしない）"""
    tmp, e = env
    e = _fake_sleep(tmp, e)
    fake = Path(e["CONTAINER_CMD"])
    fake.write_text(fake.read_text().replace('else tar -C "$FAKE_EMPTY" --totals -cf - .; fi\n',
                                         'else echo broken-archive; echo "Total bytes written: 15" >&2; fi\n'))
    r = run(e, FAKE_TAR_RC="1")
    assert r.returncode != 0 and "書庫を最後まで読めません" in r.stderr
    assert not list((tmp / "backups").glob("*.tar.gz"))
    assert arg(reports(tmp)[-1], "--status") == "failed"


def test_tar_error_is_not_retried(env):
    tmp, e = env
    r = run(_fake_sleep(tmp, e), FAKE_TAR_RC="2")
    assert r.returncode == 2 and _tar_calls(tmp) == 1
    assert not list((tmp / "backups").glob("*.tar.gz"))
    assert "終了コード 2" in reports(tmp)[-1]


def test_missing_env_file_is_warned_and_reported(env):
    """.env が無くても作る（終了コードは 0）が、暗号鍵が入らないことを知らせる"""
    tmp, e = env
    r = run(e)
    assert "--env-missing" not in reports(tmp)[-1] and ".env がありません" not in r.stdout
    assert json.loads((tmp / "backups" / "last-result.json").read_text())["env_missing"] is False
    (tmp / "install" / ".env").unlink()
    r = run(e)
    assert r.returncode == 0, r.stdout + r.stderr
    assert ".env がありません" in r.stdout and ".env が入っていないバックアップです" in r.stdout
    assert "--env-missing" in reports(tmp)[-1]
    assert json.loads((tmp / "backups" / "last-result.json").read_text())["env_missing"] is True
    # 古い backend（引数を知らない）には、引数なしで送り直す
    n = len(reports(tmp))
    r = run(e, FAKE_REJECT_ARG="--env-missing")
    assert r.returncode == 0 and len(reports(tmp)) == n + 1 and "--env-missing" not in reports(tmp)[-1]
    assert ".env が無いという注意は伝えられませんでした" in r.stdout


def test_removed_files_are_retried_more_and_reported(env):
    """消えたファイルは書庫から欠ける（tar -tf は通る）。5 回まで取り直し、最後まで 1 なら欠けた可能性を結果に載せる"""
    tmp, e = env
    r = run(_fake_sleep(tmp, e), FAKE_TAR_RC="1", FAKE_TAR_REMOVED="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _tar_calls(tmp) == 5 and "欠けたファイルがある可能性" in r.stdout
    assert "File removed before we read it" in r.stderr
    assert "--files-changed" in reports(tmp)[-1]
    assert json.loads((tmp / "backups" / "last-result.json").read_text())["files_changed"] is True
    [archive] = (tmp / "backups").glob("*.tar.gz")
    with tarfile.open(archive) as t:
        assert not [n for n in t.getnames() if n.endswith(".err")]


def test_removed_once_then_ok_is_not_flagged(env):
    tmp, e = env
    r = run(_fake_sleep(tmp, e), FAKE_TAR_RC="1", FAKE_TAR_TIMES="3", FAKE_TAR_REMOVED="1")
    assert r.returncode == 0 and _tar_calls(tmp) == 4
    assert "--files-changed" not in reports(tmp)[-1]
    assert json.loads((tmp / "backups" / "last-result.json").read_text())["files_changed"] is False


@pytest.mark.parametrize("rc", [None, "1"])
def test_truncated_output_fails(env, rc):
    """コンテナの中で書いた大きさより短い書庫は、項目の境目で切れて tar -tf が通っても失敗にする"""
    tmp, e = env
    (tmp / "empty" / "a.txt").write_text("a")
    extra = {"FAKE_TAR_RC": rc} if rc else {}
    r = run(_fake_sleep(tmp, e), FAKE_TAR_SHORT="1536", **extra)
    assert r.returncode != 0 and "途中で切れています" in r.stderr
    assert not list((tmp / "backups").glob("*.tar.gz"))
    assert arg(reports(tmp)[-1], "--status") == "failed"


def test_missing_env_file_keeps_old_backups(env):
    """.env が無いと保存日数などが既定に戻るので、古いバックアップ（コピー先も）を消さない"""
    tmp, e = env
    dest = tmp / "nas"
    dest.mkdir()
    (tmp / "backups").mkdir()
    olds = [d / "netconfig-backup-20200101-000000.tar.gz" for d in (tmp / "backups", dest)]
    for old in olds:
        old.write_text("old")
        os.utime(old, (1_600_000_000, 1_600_000_000))
    (tmp / "install" / ".env").unlink()
    r = run(e, BACKUP_COPY_DIR=str(dest), BACKUP_COPY_REQUIRE_MOUNT="false")
    assert r.returncode == 0, r.stdout + r.stderr
    assert all(old.exists() for old in olds) and "保存日数の設定も読めていない" in r.stdout


@pytest.mark.parametrize("label, expected", [("actualname", "actualname"), ("", "install")])
def test_project_name_comes_from_container_label(env, label, expected):
    """PROJECT_NAME の指定が無ければ、コンテナの label のプロジェクト名（取れなければ設置場所の名前）で探す"""
    tmp_path, e = env
    wrapper = tmp_path / "podman-label"
    wrapper.write_text(f"""#!/bin/bash
printf '%s\\n' "$*" >> "{tmp_path}/ps.log"
if [ "$1" = inspect ]; then
  [[ "$*" == *State.Running* ]] && echo true || echo "{label}"; exit 0
fi
exec "{e['CONTAINER_CMD']}" "$@"
""")
    wrapper.chmod(0o755)
    e = {k: v for k, v in e.items() if k != "PROJECT_NAME"}
    r = run({**e, "CONTAINER_CMD": f"env {wrapper}"})  # 引数つきの指定でも label を読める
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"compose のプロジェクト名: {expected}" in r.stdout
    log = (tmp_path / "ps.log").read_text()
    assert f"ps -q --filter label=com.docker.compose.project={expected} --filter label=com.docker.compose.service=db" in log
