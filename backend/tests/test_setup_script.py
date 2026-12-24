"""scripts/setup.sh 全体の流れ（初回・更新・失敗・対象外の OS）を、偽のコマンドで通すテスト

test_os_scripts.py は lib/os.sh の関数と初回の OS 判定だけを確かめる。ここでは setup.sh を最初から最後まで走らせ、
呼ばれたコマンドの記録（FAKE_LOG）を検査する。

作り:
- 一時ディレクトリの中に「導入先」（リポジトリの scripts・compose・Dockerfile の写し。.git は空のディレクトリ）を作り、
  その中の scripts/setup.sh を実行する（リポジトリの中の setup.sh は、隣の lib と、上の階層を導入先として使う）
- PATH は「偽のコマンド」「導入済みのコマンド」「必要な本物の最小限のコマンド」の 3 か所だけ。本物の git・podman・
  systemctl・curl には届かない。dnf / apt-get が「入れた」ことにしたコマンドは、導入済みの置き場に増える
- 偽の sudo は呼び出しを記録し、本物のパス（/opt・/etc・/root・/var など。一時ディレクトリの外）を引数に持つ呼び出しは
  実行せず 99 で落とす（記録に VIOLATION が残り、テストが失敗する）
- /root・/etc/systemd・/usr/local/libexec への書き込みは、setup.sh の環境変数（NCM_ENV_BACKUP_DIR・NCM_SYSTEMD_UNIT_DIR・
  NCM_LIBEXEC_DIR）で一時ディレクトリへ向ける
- sleep は偽物（起動確認の待ちを待たない）。ネットワークには出ない
"""
import base64
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from test_os_scripts import ALMA, LIB, UBUNTU

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash が必要")

# 偽のコマンド。呼ばれた名前と引数を $FAKE_LOG に 1 行ずつ記録する。動きは環境変数で変える
#   FAKE_FAIL_ON    "|" 区切りで「コマンド名 引数」の一部。当てはまる呼び出しは 1 で失敗する
#   FAKE_ENV_LOG    設定すると、受け取ったプロキシ・CA の環境変数を 1 行ずつ記録する（tests/test_proxy_scripts.py）
STUB = r"""#!/bin/bash
name=$(basename "$0")
printf '%s %s\n' "$name" "$*" >> "$FAKE_LOG"
if [ -n "${FAKE_ENV_LOG:-}" ]; then
  printf '%s\thttp_proxy=%s\thttps_proxy=%s\tHTTP_PROXY=%s\tHTTPS_PROXY=%s\tno_proxy=%s\tNO_PROXY=%s\tGIT_SSL_CAINFO=%s\n' "$name $*" \
    "${http_proxy:-}" "${https_proxy:-}" "${HTTP_PROXY:-}" "${HTTPS_PROXY:-}" "${no_proxy:-}" "${NO_PROXY:-}" "${GIT_SSL_CAINFO:-}" >> "$FAKE_ENV_LOG"
  [ -z "${GIT_SSL_CAINFO:-}" ] || [ "$name" != git ] || cp "$GIT_SSL_CAINFO" "$FAKE_ENV_LOG.gitca"
fi
IFS='|' read -ra pats <<<"${FAKE_FAIL_ON:-}"
for pat in "${pats[@]}"; do
  if [ -n "$pat" ] && [[ "$name $*" == *"$pat"* ]]; then echo "fake $name: 失敗させました" >&2; exit 1; fi
done
case "$name" in
  dnf|apt-get)
    # install の引数のパッケージを「入れた」ことにする（同じ名前の偽のコマンドを導入済みの置き場に作る）
    if [[ " $* " == *" install "* ]]; then
      for a in "$@"; do
        case "$a" in -*|install|update) ;; *) cp "$FAKE_STUB_SRC" "$FAKE_INSTALLED/$a"; chmod 755 "$FAKE_INSTALLED/$a" ;; esac
      done
    fi ;;
  rpm) [ -e "$FAKE_INSTALLED/${*: -1}" ]; exit $? ;;
  dpkg) [ -e "$FAKE_INSTALLED/${*: -1}" ]; exit $? ;;
  git)
    if [ "$1" = -C ]; then
      case "$3" in
        pull) [ -n "${FAKE_PULL_CHANGES_SELF:-}" ] && echo "# 更新された" >> "$2/scripts/setup.sh"
              [ -n "${FAKE_PULL_CHANGES_LIB:-}" ] && echo "# 更新された" >> "$2/scripts/lib/proxy.sh" ;;
        log) echo "abc1234 fake commit" ;;
      esac
    elif [ "$1" = clone ]; then
      cp -a "$FAKE_REPO_SRC" "${*: -1}"
    fi ;;
  podman)
    case "$1" in
      volume)
        # FAKE_VOLUME_ROOT の下のディレクトリ（ボリューム名）を、ボリュームとその場所として扱う
        case "$2" in
          ls) exit "${FAKE_VOLUME_LS_RC:-0}" ;;
          exists) [ -n "${FAKE_VOLUME_EXISTS:-}" ] && exit 0
                  [ -n "${FAKE_VOLUME_ROOT:-}" ] && [ -d "$FAKE_VOLUME_ROOT/$3" ] && exit 0; exit 1 ;;
          inspect) [ -n "${FAKE_VOLUME_MP_SET:-}" ] && { echo "${FAKE_VOLUME_MP:-}"; exit 0; }   # 場所を差し替える（形の検査のテスト）
                   [ -n "${FAKE_VOLUME_ROOT:-}" ] && [ -d "$FAKE_VOLUME_ROOT/${*: -1}" ] && { echo "$FAKE_VOLUME_ROOT/${*: -1}/_data"; exit 0; }
                   exit 1 ;;
        esac
        exit 1 ;;
      ps) if [ "$2" = -q ] || [ "$2" = -aq ]; then
            svc=$(printf '%s\n' "$@" | sed -n 's/^label=com.docker.compose.service=//p' | head -1)
            # アプリのコンテナの label: プロジェクト名は FAKE_CT_PROJECT（既定 netconfig-manager）、working_dir は FAKE_CT_WORKDIR
            # （既定は導入先）。フィルタの値と比べ、違えば見つからない。FAKE_STOPPED_SERVICES のサービスは止まっている（-a でだけ出る）。
            # FAKE_OLD_BACKEND: 同じ設置場所に、別のプロジェクト名（FAKE_OLD_PROJECT）の止まった backend（oldbackendct）が残っている
            proj=$(printf '%s\n' "$@" | sed -n 's/^label=com.docker.compose.project=//p' | head -1)
            wd=$(printf '%s\n' "$@" | sed -n 's/^label=com.docker.compose.project.working_dir=//p' | head -1)
            [ -z "$proj" ] || [ "$proj" = "${FAKE_CT_PROJECT:-netconfig-manager}" ] || exit 0
            [ -z "$wd" ] || [ "$wd" = "${FAKE_CT_WORKDIR:-}" ] || exit 0
            if [ "${svc:-backend}" = backend ] && [ -n "${FAKE_NO_BACKEND:-}" ]; then exit 0; fi
            if [[ " ${FAKE_STOPPED_SERVICES:-} " == *" ${svc:-backend} "* ]] && [ "$2" = -q ]; then exit 0; fi
            echo "${svc:-backend}ct"
            [ "$2" = -aq ] && [ "${svc:-backend}" = backend ] && [ -n "${FAKE_OLD_BACKEND:-}" ] && [ -n "$wd" ] && echo oldbackendct
          else echo "${FAKE_PS_NAME:-ncm_backend_1	Up}"; fi
          exit 0 ;;
      inspect)
        ct="${*: -1}"
        if [[ "$*" == *com.docker.compose.project* ]]; then
          if [ "$ct" = oldbackendct ]; then printf '%s\n' "${FAKE_OLD_PROJECT:-}"; else printf '%s\n' "${FAKE_CT_PROJECT:-netconfig-manager}"; fi
        elif [[ "$*" == *State.Running* ]]; then
          if [ "$ct" = oldbackendct ] || [[ " ${FAKE_STOPPED_SERVICES:-} " == *" ${ct%ct} "* ]]; then echo false; else echo true; fi
        else echo "${FAKE_PODMAN_MOUNTS:-}"; fi ;;
      network) [ "$2" = reload ] && echo "0123456789ab" ;;   # 失敗は FAKE_FAIL_ON="podman network reload"
      port) echo "${FAKE_PODMAN_PORT:-}" ;;
      image) [ "$2" = inspect ] && echo "2026-11-20T00:00:00Z" ;;
      exec) [[ "$*" == *selfcheck* ]] && exit "${FAKE_SELFCHECK_RC:-0}"
            [[ "$*" == *"test -w"* ]] && exit "${FAKE_WRITABLE_RC:-0}"
            [ "${*: -2}" = "id -u" ] && echo "${FAKE_CT_UID:-10001}" ;;
    esac ;;
  podman-compose)
    # FAKE_UP_CREATES_VOLUMES: up で、アプリのボリュームを root の持ち物として作る（初回の起動で新しく作られる場合）
    if [[ " $* " == *" up "* ]] && [ -n "${FAKE_UP_CREATES_VOLUMES:-}" ]; then
      for v in config_repo ssh_data terminal_logs; do mkdir -p "$FAKE_VOLUME_ROOT/netconfig-manager_$v/_data"; done
    fi ;;
  curl) [ -n "${FAKE_CURL_FAIL:-}" ] && exit 22; echo '{"status":"ok"}' ;;
  firewall-cmd)
    # FAKE_FW_ALLOWED: 許可済みの印を空白区切りで（run|perm:service|port:値）。既定は未許可
    mode=run; [ "$1" = --permanent ] && { mode=perm; shift; }
    case "$1" in
      --query-service=*) [[ " ${FAKE_FW_ALLOWED:-} " == *" $mode:service:${1#*=} "* ]]; exit $? ;;
      --query-port=*) [[ " ${FAKE_FW_ALLOWED:-} " == *" $mode:port:${1#*=} "* ]]; exit $? ;;
    esac ;;
  ufw) [ "$1" = status ] && cat "${FAKE_UFW_STATUS:-/dev/null}" ;;
  systemctl)
    case "$1" in
      is-active) exit "${FAKE_FIREWALLD_RC:-3}" ;;   # 0 = firewalld が動いている
      list-unit-files) [ -n "${FAKE_RESTART_UNIT:-}" ] && echo "podman-restart.service enabled" ; exit 0 ;;
      cat) exit 0 ;;
    esac ;;
  systemd-analyze) exit "${FAKE_ANALYZE_RC:-0}" ;;
  ip) echo "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0" ;;
  hostname) echo 192.0.2.10 ;;
esac
exit 0
"""
# 偽の sudo: 記録して、本物のパスに触れる呼び出しは実行しない。check_env.sh は偽の結果を返す
#   本物の sudo（env_reset）と同じく、プロキシ・CA の環境変数は --preserve-env=名前,... で引き継いだものだけを残す
#   FAKE_SUDO_NO_PRESERVE を設定すると、--preserve-env を許さない sudo の設定のまねをする（1 で失敗する）。
#   本物と同じく、root（偽の sudo の中）からの sudo には許す
SUDO = r"""#!/bin/bash
printf 'sudo %s\n' "$*" >> "$FAKE_LOG"
keep=","
while [[ "${1:-}" == -* ]]; do case "$1" in
  -v) [ -n "${FAKE_SUDO_V_FAIL:-}" ] && exit 1; exit 0 ;;
  -u) shift 2 ;;
  --preserve-env=*) [ -n "${FAKE_SUDO_NO_PRESERVE:-}" ] && [ -z "${FAKE_IN_SUDO:-}" ] && { echo "sudo: sorry, you are not allowed to preserve the environment" >&2; exit 1; }
                    keep=",${1#*=},"; shift ;;
  *) shift ;;
esac; done
for v in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY GIT_SSL_CAINFO OUTBOUND_CA_FILE; do
  [[ "$keep" == *",$v,"* ]] || unset "$v"
done
[ $# -gt 0 ] || exit 0
export FAKE_IN_SUDO=1
# 引数のどこかに、一時ディレクトリの外の本物のパスが含まれていれば（--opt=/etc/x や sh -c '... /etc/crontab' も）実行しない
for a in "$@"; do
  pre="$FAKE_ROOT/"
  b="${a//"$pre"/@R@:}"   # 一時ディレクトリの中（その下の opt・etc を含む）は、本物のパスと見分けられる形にしておく
  b="${b//"$FAKE_ROOT"/@R@}"
  # 一時ディレクトリの中の 1 つのパスだけの引数（空白・.. を含まない）は、途中の /lib/ など（scripts/lib/os.sh）を本物と見なさない
  if [[ "$a" == "$FAKE_ROOT/"* && "$a" != *[[:space:]]* && "$a" != *..* ]]; then b="@R@:inside"; fi
  case "$b" in
    *"/etc/"*|*"/opt/"*|*"/root/"*|*"/var/"*|*"/usr/"*|*"/run/"*|*"/sys/"*|*"/home/"*|*"/mnt/"*|*"/lib/"*|*"/boot/"*|*"/srv/"*|/etc|/opt|/root|/var|/usr|/run|/sys|*=/etc|*=/opt|*=/root|*=/var|*=/usr|*=/run|*=/sys)
      echo "VIOLATION sudo $*" >> "$FAKE_LOG"
      echo "fake sudo: 本物のパスには触れません: $a" >&2
      exit 99 ;;
  esac
done
# check_env.sh は偽の結果を返す（sudo env 変数=値 bash check_env.sh・sudo bash -c '. ファイル ...' _ ファイル bash check_env.sh の形でも）
cmd=("$@")
if [ "${cmd[0]}" = env ]; then cmd=("${cmd[@]:1}"); while [[ "${cmd[0]:-}" == *=* ]]; do cmd=("${cmd[@]:1}"); done; fi
if [ "${cmd[0]:-}" = bash ] && [ "${cmd[1]:-}" = -c ] && [ "${cmd[3]:-}" = _ ]; then cmd=("${cmd[@]:5}"); fi
if [ "${cmd[0]:-}" = bash ] && [[ "${cmd[1]:-}" == */check_env.sh ]]; then
  echo "[ ${FAKE_CHECK_ENV:-OK} ] fake check_env"
  [ "${FAKE_CHECK_ENV:-OK}" = OK ]; exit $?
fi
exec "$@"
"""
# install: 所有者の指定（-o root -g root）は root でないと失敗するので外し、あとは本物を使う
INSTALL = r"""#!/bin/bash
printf 'install %s\n' "$*" >> "$FAKE_LOG"
args=()
while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
exec "$FAKE_REAL_INSTALL" "${args[@]}"
"""
# 所有者の検査（-uid を含む find）と chown は偽物（root でなくても、テストの環境の所有者に左右されずに通すため）。
#   ボリュームの所有者は、その中の .fake-owner（無ければ 0:0 ＝ root の持ち物）で表す。chown -R がそれを書き換える
#   FAKE_CHOWN_NOOP: chown は成功するが所有者が変わらない（変えたあとの確認で止まること）。FAKE_FIND_RC: find の終了コード
FIND = r"""#!/bin/bash
if [[ " $* " == *" -uid "* ]]; then
  printf 'find %s\n' "$*" >> "$FAKE_LOG"
  owner=$(cat "$1/.fake-owner" 2>/dev/null || echo 0:0)
  [ "$owner" = 10001:10001 ] || echo "$1/dev1/.git/objects/root-owned"
  exit "${FAKE_FIND_RC:-0}"
fi
exec "$FAKE_REAL_FIND" "$@"
"""
CHOWN = r"""#!/bin/bash
printf 'chown %s\n' "$*" >> "$FAKE_LOG"
IFS='|' read -ra pats <<<"${FAKE_FAIL_ON:-}"
for pat in "${pats[@]}"; do
  if [ -n "$pat" ] && [[ "chown $*" == *"$pat"* ]]; then echo "fake chown: 失敗させました" >&2; exit 1; fi
done
case "${*: -1}" in "$FAKE_ROOT"/*) ;; *) printf 'VIOLATION chown %s\n' "$*" >> "$FAKE_LOG"; exit 99 ;; esac   # 一時ディレクトリの外には触れない
[ -n "${FAKE_CHOWN_NOOP:-}" ] || printf '%s' "${*: -2:1}" > "${*: -1}/.fake-owner"
"""
# chmod: FAKE_CHMOD_FAIL を設定すると、certs-outbound/ の中への chmod だけを失敗させる（ほかは本物）
CHMOD = r"""#!/bin/bash
if [ -n "${FAKE_CHMOD_FAIL:-}" ] && [[ "$*" == *certs-outbound* ]]; then printf 'chmod %s\n' "$*" >> "$FAKE_LOG"; exit 1; fi
exec "$FAKE_REAL_CHMOD" "$@"
"""
RM = r"""#!/bin/bash
printf 'rm %s\n' "$*" >> "$FAKE_LOG"
[ -n "${FAKE_RM_MARK_FAIL:-}" ] && [[ "$*" == *first-install-pending* ]] && exit 1
exec "$FAKE_REAL_RM" "$@"
"""
# 本物のまま使ってよいコマンド（ファイルの読み書き・文字列の加工だけ）
REAL_TOOLS = ["bash", "sh", "sed", "awk", "grep", "tr", "head", "tail", "cut", "base64", "sort", "mktemp", "date", "stat",
              "id", "basename", "dirname", "cat", "tee", "mkdir", "chmod", "cp", "env", "readlink", "wc", "seq",
              "sha256sum", "uniq", "ls", "test", "[", "touch", "true", "false", "find"]
# OS ごとに「ある」コマンド（dnf と apt-get が両方ある環境は無い）
OS_COMMANDS = {
    "alma": ["dnf", "rpm", "firewall-cmd"],
    "ubuntu": ["apt-get", "dpkg", "ufw"],
}
COMMON_COMMANDS = ["systemctl", "systemd-analyze", "ip", "hostname", "sleep"]
BASE_PKGS = ["git", "podman", "podman-compose", "curl"]
# 実行する人の環境から外す変数（プロキシ・追加の CA）
PROXY_ENV = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY",
             "GIT_SSL_CAINFO", "OUTBOUND_CA_FILE", "NCM_OS_CA_BUNDLE")
UBUNTU_EXTRA = ["netavark", "aardvark-dns", "uidmap"]
OLD_ENV = ("POSTGRES_PASSWORD=pgpass\nSECRET_KEY=secretkey\nDEVICE_ENCRYPTION_KEY=Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo=\n"
           "ADMIN_USERNAME=admin\nADMIN_PASSWORD=admin-password-1\nSSH_HOST_KEY_POLICY=tofu\nALLOWED_ORIGINS=\n"
           "HTTP_PORT=80\nHTTPS_PORT=443\nPUBLIC_URL=http://192.0.2.10\n")
# 破壊的な操作（通常の導入・更新では呼ばれない）
DESTRUCTIVE = [r"\brm\b.* -[a-zA-Z]*[rR]", r"system prune", r"volume (rm|remove|prune)", r"\bdown\b.* (-v\b|--volumes)",
               r"\bpodman (rm|rmi|kill)\b", r"\bimage rm\b", r"\bnetwork (rm|prune)", r"\bpod rm\b",
               r"\bsystemctl (stop|disable|mask)\b.*podman-restart",
               r"\b(dnf|yum) (remove|autoremove|erase)\b", r"\bapt(-get)? (remove|purge|autoremove)\b",
               r"\brpm (-\w*e\w*|--erase)\b", r"\bdpkg (-r|-P|--remove|--purge)\b"]


def real_command(name):
    """本物のコマンドの場所（PATH の先頭に rm を包む仕組みがある環境でも、包みではなく本体を使う）"""
    for d in ("/usr/bin", "/bin"):
        if os.access(f"{d}/{name}", os.X_OK):
            return f"{d}/{name}"
    return shutil.which(name)


def stub(path, text):
    path.write_text(text)
    path.chmod(0o755)


class Box:
    """一時ディレクトリの中の導入先・偽のコマンド・記録。os は alma / ubuntu"""

    def __init__(self, tmp, os_name):
        self.tmp = tmp
        self.os = os_name
        self.log = tmp / "calls.log"
        self.log.write_text("")
        self.install = tmp / "opt" / "netconfig-manager"
        self.installed = tmp / "installed"
        self.stubs = tmp / "stubs"
        self.realbin = tmp / "realbin"
        self.workdir = tmp / "work"
        self.backup_dir = tmp / "rootbackup"
        self.units = tmp / "systemd"
        self.libexec = tmp / "libexec" / "netconfig-manager"  # 定期バックアップが実行する root 所有の写しの置き場
        self.dropin = tmp / "dropin"
        for d in (self.installed, self.stubs, self.realbin, self.workdir, self.units, self.tmp / "tmp"):
            d.mkdir(parents=True, exist_ok=True)
        stub(self.tmp / "stub-src", STUB)
        for n in REAL_TOOLS:
            p = shutil.which(n)
            if p:
                (self.realbin / n).symlink_to(p)
        for n in OS_COMMANDS[os_name] + COMMON_COMMANDS:
            stub(self.stubs / n, STUB)
        stub(self.stubs / "sudo", SUDO)
        stub(self.stubs / "install", INSTALL)
        stub(self.stubs / "rm", RM)
        stub(self.stubs / "find", FIND)
        stub(self.stubs / "chown", CHOWN)
        stub(self.stubs / "chmod", CHMOD)
        self.release_file = tmp / "os-release"
        self.release_file.write_text(ALMA if os_name == "alma" else UBUNTU)
        self.make_source()

    def make_source(self):
        """導入先（リポジトリの写し）と、clone で取得される元（FAKE_REPO_SRC）を作る"""
        src = self.tmp / "repo-src"
        for rel in ("scripts", "docker-compose.prod.yml", "docker-compose.yml", "backend/Dockerfile", "frontend/Dockerfile"):
            dst = src / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if (REPO / rel).is_dir():
                shutil.copytree(REPO / rel, dst, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy(REPO / rel, dst)
        self.src = src
        self.install.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, self.install)
        (self.install / ".git").mkdir()

    def preinstall(self, *names):
        for n in names:
            stub(self.installed / n, STUB)

    def env_file(self, text=OLD_ENV):
        (self.install / ".env").write_text(text)
        return self.install / ".env"

    def env(self, **extra):
        # 実行する人の環境のプロキシ（開発機・CI の設定）は外す（プロキシのテストは tests/test_proxy_scripts.py で明示して渡す）
        base = {k: v for k, v in os.environ.items() if k not in ("DEBIAN_FRONTEND", "NETCONFIG_SETUP_REEXEC", *PROXY_ENV)}
        base.update(
            PATH=f"{self.stubs}:{self.installed}:{self.realbin}",
            HOME=str(self.tmp / "home"), TMPDIR=str(self.tmp / "tmp"), LC_ALL="C",
            FAKE_LOG=str(self.log), FAKE_ROOT=str(self.tmp), FAKE_INSTALLED=str(self.installed),
            FAKE_STUB_SRC=str(self.tmp / "stub-src"), FAKE_REPO_SRC=str(self.src),
            FAKE_REAL_INSTALL=real_command("install"), FAKE_REAL_RM=real_command("rm"), FAKE_REAL_FIND=real_command("find"),
            FAKE_REAL_CHMOD=real_command("chmod"),
            NCM_OS_RELEASE_FILE=str(self.release_file), NCM_ENV_BACKUP_DIR=str(self.backup_dir),
            NCM_SYSTEMD_UNIT_DIR=str(self.units), NCM_SYSTEMD_DROPIN_DIR=str(self.dropin), NCM_LIBEXEC_DIR=str(self.libexec),
            FAKE_RESTART_UNIT="1", FAKE_CT_WORKDIR=str(self.install),
        )
        base.update(extra)
        return {k: v for k, v in base.items() if v is not None}

    def run(self, args=(), stdin="", script=None, cwd=None, **extra):
        return subprocess.run(["bash", str(script or self.install / "scripts" / "setup.sh"), *args], env=self.env(**extra),
                              input=stdin, capture_output=True, text=True, timeout=60, cwd=cwd or self.workdir)

    def calls(self):
        return self.log.read_text().splitlines()

    def index(self, prefix, start=0):
        """記録の中で、prefix で始まる最初の行の位置（無ければ -1）"""
        for i, c in enumerate(self.calls()[start:], start):
            if c.startswith(prefix):
                return i
        return -1

    def count(self, prefix):
        return len([c for c in self.calls() if c.startswith(prefix)])


@pytest.fixture(params=["alma", "ubuntu"])
def box(request, tmp_path):
    return Box(tmp_path, request.param)


@pytest.fixture
def alma(tmp_path):
    return Box(tmp_path, "alma")


@pytest.fixture
def ubuntu(tmp_path):
    return Box(tmp_path, "ubuntu")


def all_installed(b):
    """更新（2 回目以降）の前提: 必要なパッケージは導入済み"""
    b.preinstall(*BASE_PKGS)
    if b.os == "ubuntu":
        b.preinstall(*UBUNTU_EXTRA)


def pulled_images(b):
    return sorted(c.split()[-1] for c in b.calls() if c.startswith("podman pull "))


def expected_images():
    """compose と Dockerfile から、別の書き方（正規表現）でイメージを取り出す（タグの更新で固定の一覧が古くならないように）"""
    out = set()
    text = (REPO / "docker-compose.prod.yml").read_text(encoding="utf-8")
    out.update(re.findall(r"^\s*image:\s*(\S+)", text, re.M))
    for f in ("backend/Dockerfile", "frontend/Dockerfile"):
        out.update(re.findall(r"^FROM\s+(\S+)", (REPO / f).read_text(encoding="utf-8"), re.M))
    return sorted(i for i in out if "/" in i)


def assert_safe(b):
    """どの流れでも守ること: 本物のパスに触れない・消す操作をしない・触ってはいけないものに触れない"""
    calls = b.calls()
    assert not [c for c in calls if c.startswith("VIOLATION")], [c for c in calls if c.startswith("VIOLATION")]
    for c in calls:
        for pat in DESTRUCTIVE:
            assert not re.search(pat, c), f"消す操作が呼ばれました: {c}"
    # rm は一時ファイルの後始末（rm -f <mktemp の名前>）と、ビルド用の追加の CA の写し（CA を使わない設定に戻したとき）と、
    # .env の古い控え（ncm_prune_env_backups。env-YYYYmmdd-HHMMSS の名前だけ）と、初回の完了の印だけ
    for c in calls:
        if c.startswith("rm "):
            assert (re.fullmatch(r"rm -f \S*/tmp/tmp\.\S+", c) or re.fullmatch(r"rm -f \S*/(backend|frontend)/build-ca/outbound-ca\.crt", c)
                    or re.fullmatch(r"rm -f -- \S*/rootbackup/env-\d{8}-\d{6}", c)
                    or re.fullmatch(r"rm -f \S*/rootbackup/first-install-pending", c)), c
    # コンテナを止めるのは、ボリュームの所有者を合わせる間のアプリのコンテナ（backend・worker・beat）だけ（#38）
    for c in calls:
        if re.search(r"\bpodman stop\b", c):
            assert re.fullmatch(r"(sudo )?podman stop( (backendct|workerct|beatct))+", c), c
    # chown は、ボリュームの場所（一時ディレクトリの中）を、アプリの利用者（10001）にするものだけ
    for c in calls:
        if c.startswith("chown ") or c.startswith("sudo chown "):
            assert re.fullmatch(r"(sudo )?chown -R -h 10001:10001 \S*/volumes/[a-z0-9_-]+_(config_repo|ssh_data|terminal_logs)/_data", c), c
    # podman image prune -f（使われなくなった古いイメージ）以外の prune は呼ばない
    for c in calls:
        if "prune" in c:
            assert c in ("sudo podman image prune -f", "podman image prune -f"), c
    # 同じサーバーで動いている endfield-news-bot・root の crontab・python3-pip には触れない
    for c in calls:
        assert "endfield" not in c and "crontab" not in c and "pip" not in c, c


# ------------------------------------------------------------------ (a) 初回
def test_first_install_flow(box):
    """初回（.env が無い）: パッケージ → チェック → .env → バックアップ → ポート → ビルド・起動 → 自動起動 → 確認"""
    r = box.run(stdin="\n" * 8)  # 入力は全部 Enter（既定の値を採用）
    assert r.returncode == 0, r.stdout + r.stderr
    calls = box.calls()
    assert_safe(box)

    # パッケージ（足りないものを、その OS のコマンドで 1 回で入れる）
    if box.os == "alma":
        assert "dnf install -y epel-release" in calls  # podman-compose は EPEL にある
        assert "dnf install -y git podman podman-compose curl" in calls
        assert not [c for c in calls if c.startswith(("apt", "dpkg", "ufw"))]
        assert box.index("dnf install -y epel-release") < box.index("dnf install -y git")
    else:
        assert "apt-get update" in calls
        assert "apt-get install -y git podman podman-compose curl netavark aardvark-dns uidmap" in calls
        assert not [c for c in calls if c.startswith(("dnf", "rpm", "firewall-cmd"))]

    # 導入前チェック（初回だけ）→ .env → バックアップ
    assert box.index("sudo bash") >= 0 and "check_env.sh -m prod" in calls[box.index("sudo bash")]
    env = (box.install / ".env").read_text()
    kv = dict(line.split("=", 1) for line in env.splitlines() if "=" in line and not line.startswith("#"))
    for k in ("POSTGRES_PASSWORD", "SECRET_KEY", "DEVICE_ENCRYPTION_KEY", "ADMIN_USERNAME", "ADMIN_PASSWORD",
              "SSH_HOST_KEY_POLICY", "HTTP_PORT", "HTTPS_PORT", "PUBLIC_URL"):
        assert kv.get(k), f"{k} が .env に無い"
    assert len(kv["POSTGRES_PASSWORD"]) == 32 and len(kv["SECRET_KEY"]) == 64 and len(kv["ADMIN_PASSWORD"]) == 20
    assert len(base64.urlsafe_b64decode(kv["DEVICE_ENCRYPTION_KEY"])) == 32  # Fernet の鍵
    assert (kv["ADMIN_USERNAME"], kv["SSH_HOST_KEY_POLICY"], kv["HTTP_PORT"], kv["HTTPS_PORT"]) == ("admin", "tofu", "80", "443")
    assert kv["PUBLIC_URL"] == "http://192.0.2.10"
    assert (box.install / ".env").stat().st_mode & 0o777 == 0o600
    backups = list(box.backup_dir.glob("env-*"))
    # .env のバックアップは PUBLIC_URL を自動設定する前に取る（中身はそれ以外が同じ。次の更新のバックアップには入る）
    assert len(backups) == 1 and backups[0].read_text() == env.replace("PUBLIC_URL=http://192.0.2.10", "PUBLIC_URL=")
    assert f"パスワード: {kv['ADMIN_PASSWORD']}" in r.stdout  # 初期管理者の案内
    assert (box.install / "certs").is_dir()

    # イメージの取り直し → ビルド → コンテナの再作成 → 自動起動 → 確認
    assert pulled_images(box) == expected_images() and len(pulled_images(box)) >= 5
    build = box.index("podman-compose -f docker-compose.prod.yml build")
    up = box.index("podman-compose -f docker-compose.prod.yml up -d --force-recreate")
    enable = box.index("systemctl enable --now podman-restart.service")
    health = box.index("curl ")
    selfcheck = box.index("podman exec backendct python -m app.tools.selfcheck")
    report = box.index("podman exec backendct python -m app.tools.image_report")
    assert 0 <= box.index("podman pull") < build < up < enable < health < selfcheck < report
    assert "systemctl enable --now netconfig-backup.timer" in calls
    assert "[INFO] Pulling" in r.stdout and "✅ 完了" in r.stdout
    assert "FAKE" not in r.stdout
    # 定期バックアップのユニットは、差し替えた置き場にだけ書く。実行するのは root 所有の写し（#39 の 3）
    unit = (box.units / "netconfig-backup.service").read_text()
    assert f"ExecStart=/bin/bash {box.libexec}/backup.sh" in unit and f'Environment="INSTALL_DIR={box.install}"' in unit
    assert (box.libexec / "backup.sh").read_bytes() == (box.install / "scripts" / "backup.sh").read_bytes()
    assert (box.libexec / "lib" / "os.sh").read_bytes() == (box.install / "scripts" / "lib" / "os.sh").read_bytes()
    assert box.index(f"install -m 755 -o root -g root {box.install}/scripts/backup.sh {box.libexec}/backup.sh") >= 0
    # 新規の導入: Redis の認証を作る（英数字 32 文字）。初期のパスワードは最後の案内の 1 回だけ
    assert re.fullmatch(r"[A-Za-z0-9]{32}", kv["REDIS_PASSWORD"])
    assert r.stdout.count(kv["ADMIN_PASSWORD"]) == 1 and kv["REDIS_PASSWORD"] not in r.stdout + r.stderr
    assert "最初のログインでパスワードの変更を求めます" in r.stdout
    assert not [c for c in calls if kv["ADMIN_PASSWORD"] in c or kv["REDIS_PASSWORD"] in c]  # コマンドの引数に出さない
    assert "OnCalendar=*-*-* 03:15:00" in (box.units / "netconfig-backup.timer").read_text()


def test_first_install_firewall_and_autostart_by_os(box):
    # 既定のポート（80・443）。firewalld・ufw が動いているとき
    box.preinstall(*BASE_PKGS, *(UBUNTU_EXTRA if box.os == "ubuntu" else []))
    ufw_status = box.tmp / "ufw-status"
    ufw_status.write_text("Status: active\n")
    r = box.run(stdin="\n" * 8, FAKE_FIREWALLD_RC="0", FAKE_UFW_STATUS=str(ufw_status))
    assert r.returncode == 0, r.stdout + r.stderr
    calls = box.calls()
    assert_safe(box)
    if box.os == "alma":
        assert "firewall-cmd --permanent --add-service=http" in calls and "firewall-cmd --permanent --add-service=https" in calls
        assert "firewall-cmd --reload" in calls
        assert not box.dropin.exists()  # RHEL 系は podman-restart.service をそのまま有効にする
        assert "dnf" not in " ".join(c.split()[0] for c in calls)
    else:
        assert "ufw allow 80/tcp" in calls and "ufw allow 443/tcp" in calls
        assert not [c for c in calls if c.startswith("firewall-cmd")]
        # unless-stopped のコンテナも起動するドロップインを置く
        assert "unless-stopped" in (box.dropin / "10-netconfig-manager.conf").read_text()
        assert box.index("systemctl daemon-reload") < box.index("systemctl enable --now podman-restart.service")
    assert "systemctl enable --now podman-restart.service" in calls


def test_first_install_reloads_podman_network_after_firewalld_reload_before_recreate(alma):
    """firewalld を再読み込みしたら、podman network reload --all を呼び、そのあとにコンテナを作り直す"""
    alma.preinstall(*BASE_PKGS)
    r = alma.run(stdin="\n" * 8, FAKE_FIREWALLD_RC="0")
    assert r.returncode == 0, r.stdout + r.stderr
    reload_fw = alma.index("sudo firewall-cmd --reload")
    net = alma.index("sudo podman network reload --all")
    up = alma.index("podman-compose -f docker-compose.prod.yml up -d --force-recreate")
    assert 0 <= reload_fw < net < up
    assert_safe(alma)


def test_update_with_ports_already_open_does_not_reload_firewalld(alma):
    """更新で、80・443 がすでに開いていれば、再読み込みも podman network reload もしない（同じサーバーのコンテナを止めない）"""
    all_installed(alma)
    alma.env_file()
    allowed = "run:service:http perm:service:http run:service:https perm:service:https"
    r = alma.run(FAKE_FIREWALLD_RC="0", FAKE_FW_ALLOWED=allowed)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "already open in firewalld (not reloaded)" in r.stdout
    assert not [c for c in alma.calls() if "--reload" in c or "firewall-cmd --permanent --add" in c or "network reload" in c]
    assert alma.index("podman-compose -f docker-compose.prod.yml up -d --force-recreate") >= 0


def test_setup_continues_when_podman_network_reload_fails(alma):
    alma.preinstall(*BASE_PKGS)
    r = alma.run(stdin="\n" * 8, FAKE_FIREWALLD_RC="0", FAKE_FAIL_ON="podman network reload")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "[WARN] コンテナのネットワークの設定を入れ直せませんでした" in r.stdout
    assert alma.index("podman-compose -f docker-compose.prod.yml up -d --force-recreate") > alma.index("sudo podman network reload --all")


def test_first_install_custom_ports_and_answers(box):
    """入力した値（IP・ポート・管理者）が .env・ファイアウォール・案内に反映される"""
    box.preinstall(*BASE_PKGS, *(UBUNTU_EXTRA if box.os == "ubuntu" else []))
    ufw_status = box.tmp / "ufw-status"
    ufw_status.write_text("Status: active\n")
    answers = ["", "203.0.113.5", "8080", "8443", "netadmin", "long-password-123", "strict"]
    r = box.run(stdin="\n".join(answers) + "\n", FAKE_FIREWALLD_RC="0", FAKE_UFW_STATUS=str(ufw_status))
    assert r.returncode == 0, r.stdout + r.stderr
    assert_safe(box)
    env = (box.install / ".env").read_text()
    for line in ("HTTP_PORT=8080", "HTTPS_PORT=8443", "ADMIN_USERNAME=netadmin", "ADMIN_PASSWORD=long-password-123",
                 "SSH_HOST_KEY_POLICY=strict", "PUBLIC_URL=http://203.0.113.5:8080"):
        assert line in env.splitlines(), line
    calls = box.calls()
    if box.os == "alma":
        assert "firewall-cmd --permanent --add-port=8080/tcp" in calls and "firewall-cmd --permanent --add-port=8443/tcp" in calls
    else:
        assert "ufw allow 8080/tcp" in calls and "ufw allow 8443/tcp" in calls
    assert "http://203.0.113.5:8080/" in r.stdout


@pytest.mark.parametrize("stdin,message", [
    ("\n\n99999\n", "HTTP_PORT が不正です"),
    ("\n\n8080\n8080\n", "HTTPS_PORT と HTTP_PORT が同じです"),
    ("\n\n\n\nadmin\nshort\n", "10文字以上"),
    ("\n\n\n\nadmin\nlong-password-123\nloose\n", "tofu か strict"),
])
def test_first_install_rejects_bad_answers(alma, stdin, message):
    alma.preinstall(*BASE_PKGS)
    r = alma.run(stdin=stdin)
    assert r.returncode == 1 and message in r.stdout, r.stdout + r.stderr
    assert not (alma.install / ".env").exists()
    assert alma.count("podman") == 0 and alma.count("dnf") == 0
    assert_safe(alma)


def test_first_install_stops_when_check_env_fails_and_user_declines(alma):
    alma.preinstall(*BASE_PKGS)
    r = alma.run(stdin="\n" * 7 + "n\n", FAKE_CHECK_ENV="NG")
    assert r.returncode == 1 and "中止しました" in r.stdout
    assert not (alma.install / ".env").exists() and alma.count("podman-compose") == 0
    # 続行すると最後まで進む
    r = alma.run(stdin="\n" * 7 + "y\n", FAKE_CHECK_ENV="NG")
    assert r.returncode == 0 and (alma.install / ".env").exists(), r.stdout + r.stderr
    assert_safe(alma)


def test_first_install_stops_when_old_database_volume_remains(box):
    """.env が無いのに DB のボリュームが残っているときは、.env を作らず・消さずに止まる"""
    box.preinstall(*BASE_PKGS, *(UBUNTU_EXTRA if box.os == "ubuntu" else []))
    r = box.run(stdin="\n" * 8, FAKE_VOLUME_EXISTS="1")
    assert r.returncode == 1 and "既存のデータベース" in r.stdout
    assert "netconfig-manager_postgres_data" in r.stdout
    assert not (box.install / ".env").exists()
    assert box.count("podman-compose") == 0
    assert_safe(box)  # down -v は案内の文字として出るだけで、実行されない


def test_first_install_from_outside_the_repo_clones_it(alma):
    """リポジトリの外に置いた setup.sh の初回: git だけを入れて clone し、そのリポジトリの lib で続ける"""
    shutil.rmtree(alma.install)  # 導入先はまだ無い
    out = alma.tmp / "downloaded"
    out.mkdir()
    shutil.copy(REPO / "scripts" / "setup.sh", out / "setup.sh")
    # clone されるリポジトリには .git が要る（本物の clone は作る）
    (alma.src / ".git").mkdir()
    r = alma.run(stdin=f"{alma.install}\n" + "\n" * 8, script=out / "setup.sh", cwd=out)
    assert r.returncode == 0, r.stdout + r.stderr
    assert_safe(alma)
    calls = alma.calls()
    assert "dnf install -y git" in calls  # lib を読む前に、git だけを先に入れる
    clone = alma.index("git clone --branch master https://github.com/s-michiaki/netconfig-manager.git")
    assert 0 <= alma.index("dnf install -y git") < clone < alma.index("podman-compose -f docker-compose.prod.yml build")
    assert alma.count("git clone") == 1  # 後の「ソース取得」で繰り返さない
    assert (alma.install / ".env").exists()


# ------------------------------------------------------------------ (b) 更新
def test_update_keeps_env_byte_for_byte(box):
    """更新（.env がある）: 質問せず、.env は 1 バイトも変えない。git pull → 取り直し → 再ビルド → コンテナの再作成"""
    all_installed(box)
    env_file = box.env_file()
    before = env_file.read_bytes()
    r = box.run(stdin="")  # 入力は一切無い（聞かれたら EOF で落ちる）
    assert r.returncode == 0, r.stdout + r.stderr
    assert env_file.read_bytes() == before
    assert_safe(box)
    calls = box.calls()
    assert f"git -C {box.install} pull --ff-only" in calls and box.count("git -C") >= 1
    assert box.count("git clone") == 0 and box.count("sudo bash") == 0  # 導入前チェックは初回だけ
    assert not [c for c in calls if c.startswith(("dnf", "apt-get"))]  # 揃っているので何も入れない
    assert pulled_images(box) == expected_images()
    pull = box.index(f"git -C {box.install} pull")
    build = box.index("podman-compose -f docker-compose.prod.yml build")
    up = box.index("podman-compose -f docker-compose.prod.yml up -d --force-recreate")
    assert 0 <= pull < box.index("podman pull") < build < up < box.index("systemctl enable --now podman-restart.service")
    assert "更新しました" in r.stdout and "パスワード:" not in r.stdout
    # .env のバックアップは、更新でも取る（中身は同じ）
    assert [p.read_text() for p in box.backup_dir.glob("env-*")] == [before.decode()]
    assert not (box.install / ".env.new").exists()


def test_update_adds_only_missing_keys_to_an_old_env(box):
    """古い .env（ポート・PUBLIC_URL が無い）への更新は、足りないキーを足すだけで、既存の行は変えない"""
    all_installed(box)
    old = "".join(line for line in OLD_ENV.splitlines(True) if not line.startswith(("HTTP_PORT", "HTTPS_PORT")))
    old = old.replace("PUBLIC_URL=http://192.0.2.10\n", "PUBLIC_URL=\n")
    box.env_file(old)
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    new = (box.install / ".env").read_text().splitlines()
    for line in old.splitlines():
        if not line.startswith("PUBLIC_URL"):
            assert line in new, line
    assert "HTTP_PORT=80" in new and "HTTPS_PORT=443" in new and "PUBLIC_URL=http://192.0.2.10" in new
    assert_safe(box)


def test_update_reruns_itself_when_setup_script_changed(box):
    """git pull で setup.sh 自身が変わったら、新しい内容で最初からやり直す（pull は 1 回、ビルドも 1 回）"""
    all_installed(box)
    box.env_file()
    r = box.run(FAKE_PULL_CHANGES_SELF="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "setup.sh が更新されました。新しい内容でやり直します" in r.stdout
    assert_safe(box)
    assert box.count("git -C") == 2 and box.count(f"git -C {box.install} pull") == 1  # もう 1 回は log
    assert box.count("podman-compose -f docker-compose.prod.yml build") == 1
    assert box.count("podman-compose -f docker-compose.prod.yml up -d --force-recreate") == 1
    assert r.stdout.count("Updating source") == 1


def test_update_stops_when_git_pull_fails(box):
    all_installed(box)
    env_file = box.env_file()
    before = env_file.read_bytes()
    r = box.run(FAKE_FAIL_ON="git -C")
    assert r.returncode == 1 and "git pull に失敗" in r.stdout
    assert env_file.read_bytes() == before
    assert box.count("podman") == 0 and box.count("sudo podman") == 0
    assert_safe(box)


def test_update_without_git_stops(alma):
    alma.preinstall("podman", "podman-compose", "curl")
    alma.env_file()
    r = alma.run()
    assert r.returncode == 1 and "git が見つかりません" in r.stdout
    assert alma.count("dnf") == 0 and alma.count("podman") == 0


def test_update_reconfigure_asks_again_and_applies_ports(alma):
    all_installed(alma)
    alma.env_file()
    r = alma.run(args=["--reconfigure"], stdin="\n\n9090\n9443\n")
    assert r.returncode == 0, r.stdout + r.stderr
    env = (alma.install / ".env").read_text().splitlines()
    assert "HTTP_PORT=9090" in env and "HTTPS_PORT=9443" in env
    assert "DEVICE_ENCRYPTION_KEY=Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo=" in env  # キーは変えない
    assert "firewall-cmd" not in " ".join(alma.calls())  # firewalld が動いていないので何もしない
    assert_safe(alma)


def test_update_image_pull_failure_only_warns(box):
    all_installed(box)
    box.env_file()
    img = expected_images()[0]
    r = box.run(FAKE_FAIL_ON=f"podman pull -q {img}")
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"{img} を取り直せませんでした" in r.stdout
    assert any(c.startswith("podman exec backendct python -m app.tools.image_report") and f"--pull-failed {img}" in c
               for c in box.calls())
    assert box.count("podman-compose -f docker-compose.prod.yml up -d --force-recreate") == 1
    assert_safe(box)


# ------------------------------------------------------------------ (c) 途中の失敗
@pytest.mark.parametrize("fail_on,stopped_before", [
    ("podman-compose -f docker-compose.prod.yml build", ["podman-compose -f docker-compose.prod.yml up", "systemctl enable",
                                                         "curl", "podman exec"]),
    ("podman-compose -f docker-compose.prod.yml up", ["systemctl enable", "curl", "podman exec"]),
])
def test_failure_stops_the_flow(box, fail_on, stopped_before):
    """ビルド・起動・自動起動の失敗は、0 以外で終わり、そのあとの手順を呼ばない"""
    all_installed(box)
    env_file = box.env_file()
    before = env_file.read_bytes()
    r = box.run(FAKE_FAIL_ON=fail_on)
    assert r.returncode != 0, r.stdout
    assert "✅ 完了" not in r.stdout
    for later in stopped_before:
        assert box.index(later) == -1, f"{later} が呼ばれました"
    assert env_file.read_bytes() == before  # 失敗しても .env は無事
    assert not [c for c in box.calls() if re.search(r"\bdown\b|\bstop\b", c)]  # 動いているコンテナを止めない
    assert_safe(box)


def test_autostart_failure_on_almalinux_stops(alma):
    all_installed(alma)
    alma.env_file()
    r = alma.run(FAKE_FAIL_ON="systemctl enable --now podman-restart.service")
    assert r.returncode != 0 and "✅ 完了" not in r.stdout
    for later in ("systemctl enable --now netconfig-backup", "curl", "podman exec"):
        assert alma.index(later) == -1, later
    assert_safe(alma)


def test_autostart_failure_on_ubuntu_only_warns(ubuntu):
    all_installed(ubuntu)
    ubuntu.env_file()
    r = ubuntu.run(FAKE_FAIL_ON="systemctl enable --now podman-restart.service")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "[WARN] podman-restart.service を有効にできませんでした" in r.stdout
    assert ubuntu.index("podman exec backendct python -m app.tools.selfcheck") >= 0


def test_failed_health_check_exits_nonzero_and_shows_logs(box):
    all_installed(box)
    box.env_file()
    r = box.run(FAKE_CURL_FAIL="1")
    assert r.returncode == 1 and "起動を確認できませんでした" in r.stdout
    assert box.count("curl ") == 60  # 3 秒待ちを 60 回（sleep は偽物なので待たない）
    assert box.index("podman-compose -f docker-compose.prod.yml logs --tail 30 backend") >= 0
    assert box.index("podman exec") == -1  # 画面が応答しないうちは、動作確認も報告もしない
    assert_safe(box)


def test_failed_background_check_exits_nonzero(box):
    all_installed(box)
    box.env_file()
    r = box.run(FAKE_SELFCHECK_RC="1")
    assert r.returncode == 1 and "バックグラウンド処理が動いていません" in r.stdout
    assert box.index("podman exec backendct python -m app.tools.image_report") == -1
    assert_safe(box)


# ------------------------------------------------------------------ (d) 対象外の OS
UNSUPPORTED = ['ID=arch\nPRETTY_NAME="Arch Linux"\n', 'ID=opensuse-leap\nID_LIKE="suse opensuse"\nPRETTY_NAME="openSUSE Leap"\n', ""]


@pytest.mark.parametrize("text", UNSUPPORTED)
def test_unsupported_os_stops_without_package_manager(tmp_path, text):
    b = Box(tmp_path, "alma")
    for n in OS_COMMANDS["alma"]:
        (b.stubs / n).unlink()  # dnf も apt-get も無い OS
    b.release_file.write_text(text)
    b.preinstall(*BASE_PKGS)
    r = b.run(stdin="\n" * 8)
    assert r.returncode == 1 and "対象外の OS です" in r.stdout, r.stdout + r.stderr
    assert not (b.install / ".env").exists() and b.count("podman") == 0
    assert_safe(b)


@pytest.mark.parametrize("text", UNSUPPORTED[:2])
def test_unsupported_os_stops_even_when_dnf_exists(alma, text):
    """リポジトリの中の setup.sh も、対象外の OS では（dnf があっても）パッケージを入れる前に止まる"""
    alma.release_file.write_text(text)
    r = alma.run(stdin="\n" * 8)
    assert r.returncode == 1 and "対象外の OS です: " in r.stdout and "対応しているのは" in r.stdout, r.stdout
    assert not [c for c in alma.calls() if c.startswith(("dnf", "apt-get", "git", "podman"))]
    assert not (alma.install / ".env").exists()


@pytest.mark.parametrize("text", UNSUPPORTED[:2])
def test_unsupported_os_first_run_outside_repo_stops_before_clone(tmp_path, text):
    b = Box(tmp_path, "alma")
    shutil.rmtree(b.install)
    out = tmp_path / "downloaded"
    out.mkdir()
    shutil.copy(REPO / "scripts" / "setup.sh", out / "setup.sh")
    b.release_file.write_text(text)
    r = b.run(stdin=f"{b.install}\n" + "\n" * 8, script=out / "setup.sh", cwd=out)
    assert r.returncode == 1 and "対象外の OS です" in r.stdout
    assert not [c for c in b.calls() if c.startswith(("git", "dnf", "apt-get"))]
    assert not b.install.exists()


def test_unconfirmed_os_runs_with_warning(tmp_path):
    """未確認の OS（Rocky 9）は警告を出して、AlmaLinux と同じ手順で最後まで進む"""
    b = Box(tmp_path, "alma")
    b.release_file.write_text('ID="rocky"\nVERSION_ID="9.5"\nPRETTY_NAME="Rocky Linux 9.5"\n')
    b.preinstall(*BASE_PKGS)
    r = b.run(stdin="\n" * 8)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "[WARN] docs/setup.md の手順は RHEL 10 前提です" in r.stdout
    assert_safe(b)


# ------------------------------------------------------------------ (e)(f) 触ってはいけないもの・消す操作
def test_fake_sudo_refuses_real_paths(alma):
    """テスト自体の安全装置: 本物のパス（/opt・/etc・/root・/var）に触れる sudo は実行されず、記録に残る"""
    cases = [["mkdir", "-p", "/opt/netconfig-manager/x"], ["mkdir", "-p", "/etc/systemd/system/x"], ["mkdir", "/root/x"],
             ["mkdir", "-p", "/var/backups/x"], ["mkdir", "/run/x"], ["mkdir", "/sys/x"], ["mkdir", "/usr/local/x"],
             ["mkdir", "/home/someone/x"], ["mkdir", "--opt=/etc/x"],                                  # 引数の途中に本物のパス
             ["sh", "-c", "echo x >> /etc/crontab"]]                     # 文字列の中に本物のパス
    for args in cases:
        r = subprocess.run([str(alma.stubs / "sudo"), *args], env=alma.env(), capture_output=True, text=True)
        assert r.returncode == 99, args
    assert len([c for c in alma.calls() if c.startswith("VIOLATION")]) == len(cases)
    # 一時ディレクトリの中は通る
    ok = subprocess.run([str(alma.stubs / "sudo"), "mkdir", "-p", str(alma.tmp / "inside")], env=alma.env())
    assert ok.returncode == 0 and (alma.tmp / "inside").is_dir()
    for target in ("/opt/netconfig-manager/x", "/etc/systemd/system/x", "/var/backups/x"):
        assert not os.path.lexists(target), target  # /root は root でないと調べられないので、sudo の記録だけで確かめる


def test_flow_never_calls_destructive_or_forbidden_commands(box):
    """初回 → 更新 → 設定を聞き直す更新の全部の記録に、消す操作・触れてはいけないものが 1 つも無い"""
    box.run(stdin="\n" * 8)
    box.run()
    box.run(args=["--reconfigure"], stdin="\n" * 6)
    assert box.count("podman-compose -f docker-compose.prod.yml up -d --force-recreate") == 3
    assert_safe(box)
    text = "\n".join(box.calls())
    for word in ("endfield", "crontab", "python3-pip", "rm -rf", "system prune", "volume rm", "down -v"):
        assert word not in text, word


def test_setup_script_text_has_no_forbidden_operations():
    """記録に出ない分岐のための、スクリプトの文面の確認（コメント・案内文の行は除く）"""
    code = [line for line in (REPO / "scripts" / "setup.sh").read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith(("#", "echo"))]
    text = "\n".join(code)
    for word in ("endfield", "crontab", "python3-pip", "rm -rf", "system prune", "volume rm", "volume prune", "down -v"):
        assert word not in text, word
    # 本番で固定している既定値が、環境変数の差し替えを入れても変わっていない
    assert 'ENV_BACKUP_DIR="${NCM_ENV_BACKUP_DIR:-/root/netconfig-manager-backup}"' in text
    assert 'SYSTEMD_UNIT_DIR="${NCM_SYSTEMD_UNIT_DIR:-/etc/systemd/system}"' in text
    assert 'INSTALL_DIR="/opt/netconfig-manager"' in text


# ------------------------------------------------------------------ .env の書き方いろいろ（更新で 1 バイトも変えない）
def _env_variants():
    base = OLD_ENV
    tricky = (base.replace("SECRET_KEY=secretkey", "SECRET_KEY=a=b#c$d e\"f'g")
                  .replace("ADMIN_PASSWORD=admin-password-1", "ADMIN_PASSWORD='p#ss $word = \"x\"'")
                  .replace("ALLOWED_ORIGINS=", "ALLOWED_ORIGINS=https://a.example,https://b.example:8443,http://10.0.0.1"))
    quoted = base.replace("HTTP_PORT=80", 'HTTP_PORT="80"').replace("HTTPS_PORT=443", "HTTPS_PORT='443'")
    return {
        "plain": base,
        "tricky-values": tricky,
        "no-final-newline": base.rstrip("\n"),
        "crlf": base.replace("\n", "\r\n"),
        "quoted-ports": quoted,
        "crlf-and-quoted-ports": quoted.replace("\n", "\r\n"),
        "crlf-no-final-newline": base.replace("\n", "\r\n").rstrip("\r\n"),
        "comments-and-blank-lines": "# memo\n\n" + base + "\n# end\n",
    }


@pytest.mark.parametrize("name", list(_env_variants()))
def test_update_leaves_any_env_byte_for_byte(box, name):
    all_installed(box)
    text = _env_variants()[name]
    env_file = box.install / ".env"
    env_file.write_bytes(text.encode())  # 改行を変換せずに書く
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert env_file.read_bytes() == text.encode()
    assert [p.read_bytes() for p in box.backup_dir.glob("env-*")] == [text.encode()]
    assert box.count("sed -i") == 0 and not [c for c in box.calls() if "tee -a" in c]  # 書き換える操作そのものが無い
    assert_safe(box)


def test_update_with_invalid_quoted_port_still_stops_without_touching_env(alma):
    all_installed(alma)
    text = OLD_ENV.replace("HTTP_PORT=80", 'HTTP_PORT="abc"').replace("\n", "\r\n")
    alma.install.joinpath(".env").write_bytes(text.encode())
    r = alma.run()
    assert r.returncode == 1 and "HTTP_PORT が不正です: abc" in r.stdout
    assert (alma.install / ".env").read_bytes() == text.encode()
    assert alma.count("podman-compose") == 0


def test_update_env_without_final_newline_gets_missing_keys_on_new_lines(box):
    """末尾に改行が無い古い .env（最後の行が DEVICE_ENCRYPTION_KEY）: 既存の行はそのまま、足りないキーは別の行になる"""
    all_installed(box)
    lines = [line for line in OLD_ENV.splitlines() if not line.startswith(("HTTP_PORT", "HTTPS_PORT", "PUBLIC_URL", "DEVICE_ENC"))]
    key = "DEVICE_ENCRYPTION_KEY=Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo="
    original = ("\n".join([*lines, key])).encode()  # 末尾の改行なし
    (box.install / ".env").write_bytes(original)
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    after = (box.install / ".env").read_bytes()
    assert after.startswith(original + b"\n")  # 既存の内容は 1 バイトも変わらない
    new_lines = after.decode().splitlines()
    assert key in new_lines  # 暗号化キーの行が無傷
    assert new_lines[-3:] == ["HTTP_PORT=80", "HTTPS_PORT=443", "PUBLIC_URL=http://192.0.2.10"]
    assert not any(line.split("=", 1)[1].startswith(("HTTP_PORT", "PUBLIC_URL")) for line in new_lines if "=" in line)
    # 追記の前に取ったバックアップは、元の内容のまま（壊れる前の内容が残る）
    assert [p.read_bytes() for p in box.backup_dir.glob("env-*")] == [original]
    assert (box.backup_dir.stat().st_mode & 0o777) == 0o700
    assert all((p.stat().st_mode & 0o777) == 0o600 for p in box.backup_dir.glob("env-*"))
    assert_safe(box)


def test_update_backup_is_taken_before_the_first_change(alma):
    all_installed(alma)
    alma.env_file(OLD_ENV.replace("HTTPS_PORT=443\n", ""))
    r = alma.run(args=["--reconfigure"], stdin="\n\n9090\n9443\n")
    assert r.returncode == 0, r.stdout + r.stderr
    calls = alma.calls()
    backup = next(i for i, c in enumerate(calls) if c.startswith("sudo install -m 600 ") and "/env-" in c)
    first_change = next(i for i, c in enumerate(calls) if c.startswith(("sudo sed -i", "sudo tee -a")))
    assert backup < first_change


def test_update_empty_env_gets_no_blank_line(alma):
    all_installed(alma)
    (alma.install / ".env").write_bytes(b"")
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert (alma.install / ".env").read_text().splitlines()[0] == "HTTP_PORT=80"


def test_import_cert_style_append_adds_newline(alma):
    """lib の ncm_env_append（import_cert.sh も使う）: 末尾の改行を補う・空のファイルには補わない・既存の行は変えない"""
    f = alma.tmp / "e"
    for original, expect in [(b"A=1\nB=2", b"A=1\nB=2\nC=3\n"), (b"A=1\n", b"A=1\nC=3\n"), (b"", b"C=3\n")]:
        f.write_bytes(original)
        r = subprocess.run(["bash", "-c", f'set -euo pipefail; . "{LIB}"; ncm_env_append "{f}" C=3'], env=alma.env(),
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert f.read_bytes() == expect


def test_env_append_writes_dash_lines_and_never_creates_the_file(alma):
    f = alma.tmp / "e"
    f.write_bytes(b"A=1\n")
    for line in ("-n", "-e foo", "-n x=1"):
        r = subprocess.run(["bash", "-c", f'set -euo pipefail; . "{LIB}"; ncm_env_append "{f}" "$1"', "bash", line],
                           env=alma.env(), capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
    assert f.read_bytes() == b"A=1\n-n\n-e foo\n-n x=1\n"
    missing = alma.tmp / "missing"
    r = subprocess.run(["bash", "-c", f'. "{LIB}"; ncm_env_append "{missing}" C=3'], env=alma.env(), capture_output=True, text=True)
    assert r.returncode != 0 and not missing.exists()


def test_fake_sudo_allows_temp_dir_even_when_it_lives_under_home(alma):
    """一時ディレクトリ自体が /home の下（CI のランナー）でも、その中の呼び出しは通り、外の /home は落ちる"""
    root = "/home/runner/work/_temp/pytest"  # 実在しなくてよい（true は引数を使わない）
    env = alma.env(FAKE_ROOT=root)
    ok = subprocess.run([str(alma.stubs / "sudo"), "true", f"{root}/opt/netconfig-manager/.env", f"{root}/etc/x", root],
                        env=env, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr
    ng = subprocess.run([str(alma.stubs / "sudo"), "true", "/home/runner/other/x"], env=env, capture_output=True, text=True)
    assert ng.returncode == 99


# ------------------------------------------------------------------ テスト用の差し替えの警告
def test_warns_when_test_overrides_are_set(alma):
    all_installed(alma)
    alma.env_file()
    r = alma.run()
    for v in ("NCM_ENV_BACKUP_DIR", "NCM_SYSTEMD_UNIT_DIR", "NCM_LIBEXEC_DIR", "NCM_OS_RELEASE_FILE", "NCM_SYSTEMD_DROPIN_DIR"):
        assert f"[WARN] テスト用の差し替え（{v}）が設定されています" in r.stdout
    assert r.stdout.index("[WARN] テスト用の差し替え") < r.stdout.index("=== EXECUTE sudo -v")


def test_no_override_warning_without_overrides(alma):
    """差し替えが無いときは警告しない（本番）。本物の /root・/etc に書く前に、sudo -v の失敗で止める"""
    all_installed(alma)
    alma.env_file()
    r = alma.run(NCM_SYSTEMD_UNIT_DIR=None, NCM_SYSTEMD_DROPIN_DIR=None, NCM_OS_RELEASE_FILE=None, NCM_ENV_BACKUP_DIR=None,
                 NCM_LIBEXEC_DIR=None, FAKE_SUDO_V_FAIL="1")
    assert r.returncode != 0 and "テスト用の差し替え" not in r.stdout
    assert alma.calls() == ["sudo -v"]  # sudo -v の先へは進んでいない（実際の /root・/etc には触れていない）


# ------------------------------------------------------------------ import_cert.sh（証明書の取り込み）
# 証明書の中身の検査は偽の openssl が返す決まった値で通す（ここで確かめるのは、スクリプトの流れと .env の扱い）
OPENSSL = r"""#!/bin/bash
printf 'openssl %s\n' "$*" >> "$FAKE_LOG"
case "$1" in
  x509)
    case "$*" in
      *-pubkey*) echo PUBKEY ;;
      *-checkend*) [ -n "${FAKE_CERT_EXPIRED:-}" ] && exit 1; exit 0 ;;
      *-subject*) echo "subject= CN=example.test" ;;
      *-issuer*) echo "issuer= CN=Example CA" ;;
      *-enddate*) echo "notAfter=Dec 31 00:00:00 2099 GMT" ;;
      *-ext*) printf 'X509v3 Subject Alternative Name: \n    IP Address:192.0.2.10, DNS:example.test\n' ;;
      *-fingerprint*) echo "sha256 Fingerprint=AA:BB:CC" ;;
      *) [ -z "${FAKE_CERT_BAD:-}" ] || exit 1 ;;
    esac ;;
  pkey) if [[ "$*" == *-pubin* ]]; then cat >/dev/null; fi; [[ "$*" != *-noout* ]] || [[ "$*" == *-pubout* ]] || exit 0; echo DER ;;
  verify) exit 0 ;;
esac
exit 0
"""
# 偽の sudo に足す: ルート CA の探索（/etc/step-ca は本物のパスなので、記録に VIOLATION を残さず「無い」と答える）
IMPORT_SUDO = SUDO.replace('[ $# -gt 0 ] || exit 0\n', '[ $# -gt 0 ] || exit 0\n'
                           '[ "$1 $2 $3" = "test -f /etc/step-ca/certs/root_ca.crt" ] && exit 1\n', 1)
assert IMPORT_SUDO != SUDO
CERT_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
KEY_PEM = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
HTTPS_ENV = OLD_ENV.replace("PUBLIC_URL=http://192.0.2.10", "PUBLIC_URL=https://192.0.2.10")


def import_box(tmp, os_name="alma", env=OLD_ENV):
    """import_cert.sh を通せる導入先（証明書・鍵は $HOME/certs。.env が揃っていて導入済みの状態）"""
    b = Box(tmp, os_name)
    all_installed(b)
    b.preinstall("openssl", "podman-compose")
    stub(b.installed / "openssl", OPENSSL)
    stub(b.stubs / "sudo", IMPORT_SUDO)
    (b.stubs / "logname").write_text("#!/bin/bash\necho nosuchuser\n")  # 実在しないユーザー（本物のホームを探しに行かない）
    (b.stubs / "logname").chmod(0o755)
    certs = tmp / "home" / "certs"
    certs.mkdir(parents=True)
    (certs / "example.test.crt").write_text(CERT_PEM)
    (certs / "example.test.key").write_text(KEY_PEM)
    if env is not None:
        b.env_file(env)
    return b


def run_import(b, stdin="\n" * 6, script=None, **extra):
    extra.setdefault("FAKE_PS_NAME", "ncm_frontend_1")
    return b.run(stdin=stdin, script=script or b.install / "scripts" / "import_cert.sh", **extra)


def import_calls(b):
    """import_cert.sh が呼んだコマンドの記録（実行のたびに変わる時刻・一時ディレクトリを伏せる）"""
    out = []
    for c in b.calls():
        c = c.replace(str(b.tmp), "<TMP>")
        c = re.sub(r"env-\d{8}-\d{6}", "env-<TS>", c)
        c = re.sub(r"certs-\d{8}-\d{6}", "certs-<TS>", c)
        out.append(re.sub(r"/tmp\.\w+", "/tmp.<X>", c))
    return out


def test_import_cert_backs_up_env_before_changing_it(alma_import):
    b = alma_import
    r = run_import(b)
    assert r.returncode == 0, r.stdout + r.stderr
    env_after = (b.install / ".env").read_text()
    assert "PUBLIC_URL=https://192.0.2.10" in env_after  # http のままだった PUBLIC_URL は HTTPS に変わる
    backups = list(b.backup_dir.glob("env-*"))
    assert [p.read_bytes() for p in backups] == [OLD_ENV.encode()]  # 変える前の内容がそのまま残る
    assert (b.backup_dir.stat().st_mode & 0o777) == 0o700 and (backups[0].stat().st_mode & 0o777) == 0o600
    calls = b.calls()
    backup = next(i for i, c in enumerate(calls) if c.startswith("sudo install -m 600 ") and "/env-" in c)
    first_change = next(i for i, c in enumerate(calls) if c.startswith(("sudo sed -i", "sudo tee -a")))
    assert backup < first_change
    assert not [c for c in calls if c.startswith("VIOLATION")]


def test_import_cert_normal_run_commands_are_only_the_backup_beyond_before(alma_import):
    """.env が揃っている通常の実行（証明書の更新）。実行されるコマンドは、控え（mkdir・chmod・install）以外は変わらない"""
    b = alma_import
    b.env_file(HTTPS_ENV)
    r = run_import(b, FAKE_PODMAN_MOUNTS="/etc/nginx/certs ", FAKE_PODMAN_PORT="443/tcp -> 0.0.0.0:443")
    assert r.returncode == 0, r.stdout + r.stderr
    calls = import_calls(b)
    assert "sudo podman restart ncm_frontend_1" in calls  # PUBLIC_URL が変わらなければ、再起動だけで済む
    assert not [c for c in calls if "podman-compose" in c]
    assert (b.install / ".env").read_text() == HTTPS_ENV  # 同じ値なので .env は変わらない（控えは取る）
    backup_calls = [c for c in calls if "netconfig-manager-backup" in c or "rootbackup" in c]
    # 控え（mkdir・chmod・install）と、古い控えの一覧（find。10 個以下なので消すものは無い）だけ
    # public-url-auto の読み取り（sudo cat）は、何も変えないので除く
    assert [c.split()[1] for c in backup_calls if c.startswith("sudo") and not c.startswith("sudo cat ")] == ["mkdir", "chmod", "install", "find"]


def test_import_cert_reloads_podman_network_after_firewalld_reload_before_restart(alma_import):
    """HTTPS ポートが未許可なら、firewalld の再読み込みのあとに podman network reload --all を呼び、そのあとで frontend を作り直す。
    すでに開いていれば、どちらもしない"""
    b = alma_import
    b.env_file(HTTPS_ENV)
    r = run_import(b, FAKE_FIREWALLD_RC="0", FAKE_PODMAN_MOUNTS="/etc/nginx/certs ", FAKE_PODMAN_PORT="443/tcp -> 0.0.0.0:443")
    assert r.returncode == 0, r.stdout + r.stderr
    calls = b.calls()
    fw = calls.index("sudo firewall-cmd --reload")
    net = calls.index("sudo podman network reload --all")
    restart = calls.index("sudo podman restart ncm_frontend_1")
    assert fw < net < restart
    b.log.write_text("")
    r = run_import(b, FAKE_FIREWALLD_RC="0", FAKE_FW_ALLOWED="run:service:https perm:service:https",
                   FAKE_PODMAN_MOUNTS="/etc/nginx/certs ", FAKE_PODMAN_PORT="443/tcp -> 0.0.0.0:443")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "already open in firewalld (not reloaded)" in r.stdout
    assert not [c for c in b.calls() if "--reload" in c or "network reload" in c]
    assert "sudo podman restart ncm_frontend_1" in b.calls()


@pytest.mark.parametrize("name", ["HTTP_PORT", "HTTPS_PORT", "PUBLIC_URL"])
@pytest.mark.parametrize("bad", ['"{v}', "{v}'", "{v}\"", "'{v}\""])
def test_import_cert_stops_on_half_quoted_env_value(alma_import, name, bad):
    """片方だけの引用符（HTTP_PORT="80 など）は不正として、何も変えずに止まる（.env・証明書・控えに触れない）"""
    b = alma_import
    cur = {"HTTP_PORT": "80", "HTTPS_PORT": "443", "PUBLIC_URL": "http://192.0.2.10"}[name]
    text = OLD_ENV.replace(f"{name}={cur}", f"{name}={bad.format(v=cur)}")
    b.env_file(text)
    r = run_import(b)
    assert r.returncode == 1 and f"{name} の引用符が片方だけです" in r.stdout
    assert (b.install / ".env").read_bytes() == text.encode()
    assert not (b.install / "certs").exists() and not b.backup_dir.exists()
    assert b.count("sudo install") == 0 and b.count("sudo podman") == 0


@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize("crlf", [False, True])
def test_import_cert_reads_quoted_and_crlf_env_like_setup(alma_import, quote, crlf):
    """引用符で囲んだ値・CRLF の .env は、setup.sh と同じ読み方（前後の引用符と CR を除く）で、HTTP_PORT・HTTPS_PORT・PUBLIC_URL を読む"""
    b = alma_import
    text = (OLD_ENV.replace("HTTP_PORT=80", f"HTTP_PORT={quote}8080{quote}").replace("HTTPS_PORT=443", f"HTTPS_PORT={quote}8443{quote}")
            .replace("PUBLIC_URL=http://192.0.2.10", f"PUBLIC_URL={quote}https://192.0.2.10:8443{quote}"))
    if crlf:
        text = text.replace("\n", "\r\n")
    b.env_file(text)
    r = run_import(b, stdin="\n" * 5 + "\n")  # HTTPS_PORT の既定値は .env の 8443
    assert r.returncode == 0, r.stdout + r.stderr
    # 既定値（Enter だけ）で .env の HTTPS_PORT・HTTP_PORT を使う（プロンプトは端末でないと表示されないので、完了の案内で確かめる）
    assert "https://192.0.2.10:8443/" in r.stdout and "http://192.0.2.10:8080/ は HTTPS へ転送されます" in r.stdout
    # PUBLIC_URL はすでに https なので変わらない。HTTPS_PORT の行だけは、従来どおり sed で書き直される（値は同じ）
    expect = re.sub(rb"^HTTPS_PORT=.*$", b"HTTPS_PORT=8443", text.encode(), flags=re.M)
    assert (b.install / ".env").read_bytes() == expect
    assert not [c for c in b.calls() if c.startswith("VIOLATION")]


def test_import_cert_stops_before_touching_env_when_lib_is_old(alma_import):
    """スクリプトだけが新しく lib が古い組み合わせ: .env・証明書に触れる前に止まる"""
    b = alma_import
    lib = b.install / "scripts" / "lib" / "os.sh"
    text = (b.install / ".env").read_bytes()
    lib.write_text(LIB.read_text().replace("ncm_backup_env()", "ncm_backup_env_old()"))
    r = run_import(b)
    assert r.returncode == 1 and "が古く、ncm_backup_env がありません" in r.stdout and ".env には触れていません" in r.stdout
    assert (b.install / ".env").read_bytes() == text
    assert not b.backup_dir.exists() and not (b.install / "certs").exists()
    assert b.count("sudo sed") == 0 and b.count("sudo install") == 0 and b.count("sudo podman") == 0


def test_import_cert_stops_when_lib_has_no_env_get(alma_import):
    b = alma_import
    text = (b.install / ".env").read_bytes()
    lib = b.install / "scripts" / "lib" / "os.sh"
    lib.write_text(LIB.read_text().replace("ncm_env_get()", "ncm_env_get_old()"))
    r = run_import(b)
    assert r.returncode == 1 and "ncm_env_get がありません" in r.stdout
    assert (b.install / ".env").read_bytes() == text and not b.backup_dir.exists()


def test_import_cert_without_env_changes_nothing_in_env(alma_import):
    """.env が無い導入先: 控えも取らず、.env も作らない"""
    b = alma_import
    (b.install / ".env").unlink()
    r = run_import(b)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (b.install / ".env").exists() and not b.backup_dir.exists()


def test_import_cert_rejects_expired_cert_before_touching_env(alma_import):
    b = alma_import
    r = run_import(b, FAKE_CERT_EXPIRED="1")
    assert r.returncode == 1 and "有効期限が切れています" in r.stdout
    assert (b.install / ".env").read_text() == OLD_ENV and not b.backup_dir.exists()


def test_env_get_in_lib_matches_setup_env_get(alma):
    """lib の ncm_env_get は setup.sh の env_get と同じ値を返す（引用符で囲んだ値・CR・末尾の改行なし・同じキーが複数）"""
    setup_text = (REPO / "scripts" / "setup.sh").read_text(encoding="utf-8")
    m = re.search(r"^env_get\(\) \{.*?^\}", setup_text, re.M | re.S)
    assert m, "setup.sh の env_get が見つかりません"
    cases = {**_env_variants(), "dup-keys": "HTTP_PORT=1\nHTTP_PORT=2\n", "empty": "", "empty-value": "HTTP_PORT=\n",
             "quoted-empty": 'HTTP_PORT=""\n', "url": "PUBLIC_URL='http://192.0.2.10:8080'\r\n"}
    f = alma.tmp / "e"
    for name, text in cases.items():
        f.write_bytes(text.encode())
        for key in ("HTTP_PORT", "HTTPS_PORT", "PUBLIC_URL", "ADMIN_PASSWORD", "NOPE"):
            script = f'set -euo pipefail; . "{LIB}"; {m.group(0)}\nsudo() {{ "$@"; }}\nprintf "%s|%s" "$(env_get {key} "{f}")" "$(ncm_env_get {key} "{f}")"'
            r = subprocess.run(["bash", "-c", script], env=alma.env(), capture_output=True, text=True)
            if r.returncode != 0:  # 引用符が片方だけ（ADMIN_PASSWORD の例など）は、lib だけが不正として 1 を返す
                continue
            a, b = r.stdout.split("|", 1)
            assert a == b, (name, key, r.stdout)


@pytest.mark.parametrize("raw,ok", [
    ("80", True), ('"80"', True), ("'80'", True), ('""', True), ("", True), ('"80', False), ('80"', False),
    ("'80", False), ("80'", False), ("\"80'", False), ("'80\"", False), ('"', False),
])
def test_lib_env_get_rejects_only_half_quoted_values(alma, raw, ok):
    f = alma.tmp / "e"
    f.write_bytes(f"HTTP_PORT={raw}\r\n".encode())
    r = subprocess.run(["bash", "-c", f'. "{LIB}"; sudo() {{ "$@"; }}; ncm_env_get HTTP_PORT "{f}"'], env=alma.env(),
                       capture_output=True, text=True)
    assert (r.returncode == 0) == ok, (raw, r.returncode, r.stdout)
    if ok:
        assert r.stdout.strip() == raw.strip("\"'")


@pytest.fixture
def alma_import(tmp_path):
    return import_box(tmp_path, "alma")


def test_first_install_backs_up_env_even_when_lib_has_no_ncm_backup_env(alma):
    """リポジトリの外の新しい setup.sh を、古い lib（ncm_backup_env なし）のチェックアウトに対して実行しても、従来の手順で控えを取る"""
    lib = alma.install / "scripts" / "lib" / "os.sh"
    lib.write_text(lib.read_text().replace("ncm_backup_env()", "ncm_backup_env_old()"))
    r = alma.run(stdin="\n" * 8)
    assert r.returncode == 0, r.stdout + r.stderr
    backups = list(alma.backup_dir.glob("env-*"))
    assert len(backups) == 1 and "DEVICE_ENCRYPTION_KEY=" in backups[0].read_text()  # 作った直後の .env（PUBLIC_URL は後で入る）
    assert (alma.backup_dir.stat().st_mode & 0o777) == 0o700 and (backups[0].stat().st_mode & 0o777) == 0o600


# ------------------------------------------------------------------ 11/27 のレビュー（フロー図の突き合わせ）で見つかった点
# grep の偽物: root だけが読める .env（600）を、sudo なしで読もうとすると失敗する（本物の一般ユーザー + sudo の実行と同じ）
GREP_DENY = r"""#!/bin/bash
if [ -z "${FAKE_IN_SUDO:-}" ]; then
  for a in "$@"; do [ "$a" = "$FAKE_DENY_FILE" ] && { echo "grep: $a: Permission denied" >&2; exit 2; }; done
fi
exec "$FAKE_REAL_GREP" "$@"
"""


def test_backup_on_calendar_is_read_with_sudo(box):
    """一般ユーザー + sudo の実行: .env（root の 600）を sudo なしの grep で読んで、いつも既定の 03:15 になっていた"""
    all_installed(box)
    env_file = box.env_file(OLD_ENV + 'BACKUP_ON_CALENDAR="*-*-* 01:30:00"\r\n')
    stub(box.stubs / "grep", GREP_DENY)
    r = box.run(FAKE_DENY_FILE=str(env_file), FAKE_REAL_GREP=real_command("grep"))
    assert r.returncode == 0, r.stdout + r.stderr
    timer = (box.units / "netconfig-backup.timer").read_text()
    assert "OnCalendar=*-*-* 01:30:00\n" in timer, timer
    assert "Enabling scheduled backup (*-*-* 01:30:00)" in r.stdout
    assert_safe(box)


def test_missing_backend_container_after_start_is_an_error(box):
    """画面は応答したのに backend のコンテナが見つからない（プロジェクト名のずれなど）ときは、確かめられないので異常終了する（#38）"""
    all_installed(box)
    box.env_file()
    r = box.run(FAKE_NO_BACKEND="1")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "❌ 画面は応答していますが、backend のコンテナが見つかりません" in r.stdout
    assert "COMPOSE_PROJECT_NAME" in r.stdout and "✅ 完了" not in r.stdout
    assert box.index("podman exec backendct") == -1 and box.count("podman exec") == 0


def test_up_failure_shows_where_it_stopped_and_how_to_retry(box):
    all_installed(box)
    box.env_file()
    r = box.run(FAKE_FAIL_ON="podman-compose -f docker-compose.prod.yml up")
    assert r.returncode != 0
    assert "「コンテナの作り直し（up -d --force-recreate）」で止まりました" in r.stdout
    assert "logs --tail 50 backend" in r.stdout and f"bash {box.install}/scripts/setup.sh" in r.stdout
    assert "collect_logs.sh" in r.stdout
    for later in ("systemctl enable", "curl", "podman exec"):
        assert box.index(later) == -1, later  # 案内は表示だけ（コマンドは実行しない）
    assert_safe(box)


def test_env_backups_keep_only_the_newest_ten(alma):
    """.env の控えは更新のたびに増える。新しい 10 個を残し、setup.sh / import_cert.sh が作った名前の形のものだけを消す"""
    all_installed(alma)
    alma.env_file()
    d = alma.backup_dir
    d.mkdir(mode=0o700)
    old = [f"env-202601{i:02d}-000000" for i in range(1, 13)]   # 12 個（今回の 1 個と合わせて 13 個 → 古い 3 個が消える）
    for n in old:
        (d / n).write_text("OLD\n")
        (d / n).chmod(0o600)
    keep_others = ["env-before-restore-20260101-000000", "env-20260101-000000.bak", "env-2026010-000000", "memo.txt"]
    for n in keep_others:
        (d / n).write_text("x")
    (d / "certs-20260101-000000").mkdir()
    outside = alma.tmp / "outside-secret"
    outside.write_text("keep")
    (d / "env-20200101-000000").symlink_to(outside)   # シンボリックリンクは、名前が合っても消さない
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    left = sorted(p.name for p in d.iterdir() if re.fullmatch(r"env-\d{8}-\d{6}", p.name) and not p.is_symlink())
    assert len(left) == 10 and left[:9] == old[3:], left
    for n in old[:3]:
        assert not (d / n).exists(), n
    for n in keep_others:
        assert (d / n).exists(), n
    assert (d / "certs-20260101-000000").is_dir() and (d / "env-20200101-000000").is_symlink() and outside.read_text() == "keep"
    assert all((d / n).stat().st_mode & 0o777 == 0o600 for n in left)
    assert "古い控えを 3 個消しました" in r.stdout
    assert_safe(alma)
    # 残す数は .env の ENV_BACKUP_KEEP で変えられる（0 は消さない）
    alma.env_file(OLD_ENV + "ENV_BACKUP_KEEP=0\n")
    r = alma.run()
    assert r.returncode == 0 and len([p for p in d.iterdir() if re.fullmatch(r"env-\d{8}-\d{6}", p.name)]) >= 11


@pytest.mark.skipif(os.geteuid() != 0, reason="所有者を変えるには root が要る（root 以外では、もともと root 以外の所有になる）")
def test_warns_when_backup_script_can_be_changed_by_non_root(alma):
    """#39: 定期バックアップは root でリポジトリの backup.sh を動かす。root 以外が書き換えられるなら知らせる（止めない）"""
    all_installed(alma)
    alma.env_file()
    r = alma.run()
    assert r.returncode == 0 and "root 以外が書き換えられます" not in r.stdout  # root の所有・755 / 644 なら出ない
    os.chown(alma.install / "scripts" / "backup.sh", 65534, 65534)
    (alma.install / "scripts" / "lib").chmod(0o775)
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "root 以外が書き換えられます" in r.stdout
    assert f"{alma.install}/scripts/backup.sh（所有者" in r.stdout and f"{alma.install}/scripts/lib（権限 775" in r.stdout
    assert "netconfig-backup.timer" in " ".join(alma.calls())  # タイマーの登録は続ける


def test_warns_when_https_does_not_answer_with_certificates(alma):
    """#39: 証明書を読み込めないと frontend は黙って HTTP で起動する。証明書があるのに HTTPS が応答しなければ知らせる"""
    all_installed(alma)
    alma.env_file()
    (alma.install / "certs").mkdir()
    (alma.install / "certs" / "server.crt").write_text("crt")
    (alma.install / "certs" / "server.key").write_text("key")
    r = alma.run(FAKE_FAIL_ON="curl --noproxy * -fsSk -m 5 https://localhost:443/api/health")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "HTTPS（443 番）で応答がありません" in r.stdout
    r = alma.run()
    assert "HTTPS（443 番）で応答がありません" not in r.stdout


@pytest.mark.parametrize("ip", ["192.0.2.10|e", "x&y", "a b", "$(id)"])
def test_first_install_rejects_ip_address_with_special_characters(alma, ip):
    """IP アドレスは URL と .env の sed の置き換えに入るので、ホスト名・IP の文字だけを許す"""
    r = alma.run(stdin=f"\n{ip}\n" + "\n" * 6)
    assert r.returncode == 1 and "IP Address が不正です" in r.stdout
    assert not (alma.install / ".env").exists()


@pytest.mark.parametrize("value,kept,warn", [("010", 10, False), ("08", 8, False), ("-1", 10, True), ("x", 10, True), ("", 10, False)])
def test_env_backup_keep_is_read_as_decimal(alma, value, kept, warn):
    """ENV_BACKUP_KEEP の先頭のゼロ（010 は 8 進・08 は算術エラーになっていた）は 10 進として読む。数字以外・負の値は既定の 10"""
    all_installed(alma)
    alma.env_file(OLD_ENV + f"ENV_BACKUP_KEEP={value}\n")
    d = alma.backup_dir
    d.mkdir(mode=0o700)
    for i in range(1, 16):
        (d / f"env-202601{i:02d}-000000").write_text("OLD\n")
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert len([p for p in d.iterdir() if re.fullmatch(r"env-\d{8}-\d{6}", p.name)]) == kept
    assert ("ENV_BACKUP_KEEP は 0 以上の整数で指定してください" in r.stdout) == warn


# ------------------------------------------------------------------ #39 の残り（v1.71.0）
def test_backup_unit_copy_is_refreshed_and_replaces_old_unit(alma):
    """既存のユニット（リポジトリの中の backup.sh を呼ぶもの）は、setup.sh の再実行で写しを呼ぶものに置き換わる。
    写しは実行のたびに作り直す（更新で backup.sh が変われば反映）。手で実行するリポジトリの中の backup.sh はそのまま"""
    all_installed(alma)
    alma.env_file()
    alma.units.mkdir(exist_ok=True)
    (alma.units / "netconfig-backup.service").write_text(
        f"[Service]\nType=oneshot\nExecStart=/bin/bash {alma.install}/scripts/backup.sh\n")
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    unit = (alma.units / "netconfig-backup.service").read_text()
    assert f"{alma.install}/scripts/backup.sh" not in unit and f"ExecStart=/bin/bash {alma.libexec}/backup.sh" in unit
    assert (alma.libexec / "backup.sh").stat().st_mode & 0o777 == 0o755
    assert (alma.libexec / "lib" / "os.sh").stat().st_mode & 0o777 == 0o644
    # 更新で backup.sh が変わる → 次の setup.sh で写しも変わる
    with open(alma.install / "scripts" / "backup.sh", "a") as f:
        f.write("# 更新された\n")
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert (alma.libexec / "backup.sh").read_text().endswith("# 更新された\n")
    assert_safe(alma)


def test_backup_copy_is_skipped_when_backup_is_off(alma):
    all_installed(alma)
    alma.env_file(OLD_ENV + "BACKUP_ON_CALENDAR=off\n")
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert not alma.libexec.exists() and "定期バックアップは無効です" in r.stdout


def test_update_does_not_add_redis_password_and_shows_notices(box):
    """既存の環境: REDIS_PASSWORD は勝手に足さない（.env は今までどおり変えない）。残っている ADMIN_PASSWORD は案内だけ"""
    all_installed(box)
    env_file = box.env_file()
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert env_file.read_text() == OLD_ENV
    assert "Redis の認証は未設定です（今までどおり認証なし）" in r.stdout and "--reconfigure" in r.stdout
    assert ".env に ADMIN_PASSWORD（初期管理者の最初のパスワード）が残っています" in r.stdout
    assert "新しいパスワードを控えてから" in r.stdout
    assert "admin-password-1" not in r.stdout
    assert_safe(box)
    # ADMIN_PASSWORD が空・REDIS_PASSWORD があれば、どちらの案内も出さない
    box.env_file(OLD_ENV.replace("ADMIN_PASSWORD=admin-password-1", "ADMIN_PASSWORD=") + "REDIS_PASSWORD=abc123\n")
    r = box.run()
    assert r.returncode == 0 and "Redis の認証は未設定" not in r.stdout and "ADMIN_PASSWORD（初期管理者" not in r.stdout


@pytest.mark.parametrize("bad", ["p@ss", '"pa ss"', "pa:ss"])
def test_update_stops_before_changes_with_bad_redis_password(alma, bad):
    """REDIS_PASSWORD に使えない文字（手で書いた値）: コンテナを作り直す前（.env・パッケージ・コンテナを変える前）に止める。値は出さない"""
    all_installed(alma)
    env_file = alma.env_file(OLD_ENV + f"REDIS_PASSWORD={bad}\n")
    before = env_file.read_bytes()
    r = alma.run()
    assert r.returncode == 1 and "REDIS_PASSWORD に使えない文字があります" in r.stdout
    assert bad.strip('"') not in r.stdout + r.stderr
    assert env_file.read_bytes() == before and alma.count("podman") == 0 and alma.count("sudo podman") == 0
    assert not list(alma.backup_dir.glob("env-*")) if alma.backup_dir.exists() else True
    assert_safe(alma)


def test_reconfigure_replaces_empty_crlf_redis_line(alma):
    """CRLF の .env の空の REDIS_PASSWORD=\\r の行も、空の行として除いてから足す（行が 2 つにならない。ほかの行は変えない）"""
    all_installed(alma)
    env_file = alma.env_file(OLD_ENV.replace("\n", "\r\n") + "REDIS_PASSWORD=\r\n")
    r = alma.run(["--reconfigure"], stdin="\n\n\n\ny\n")
    assert r.returncode == 0, r.stdout + r.stderr
    text = env_file.read_bytes().decode()
    assert len(re.findall(r"^REDIS_PASSWORD=", text, re.M)) == 1
    assert re.search(r"^REDIS_PASSWORD=[A-Za-z0-9]{32}$", text, re.M)
    assert "POSTGRES_PASSWORD=pgpass\r\n" in text  # 既存の行（CRLF）はそのまま


@pytest.mark.parametrize("answer, added", [("y", True), ("n", False), ("", False)])
def test_reconfigure_asks_to_enable_redis_auth(alma, answer, added):
    all_installed(alma)
    env_file = alma.env_file(OLD_ENV + "REDIS_PASSWORD=\n")
    # INSTALL_DIR・IP・HTTP_PORT・HTTPS_PORT は Enter、最後に Redis の質問
    r = alma.run(["--reconfigure"], stdin="\n\n\n\n" + answer + "\n")
    assert r.returncode == 0, r.stdout + r.stderr
    text = env_file.read_text()
    vals = re.findall(r"^REDIS_PASSWORD=(.*)$", text, re.M)
    if added:
        assert len(vals) == 1 and re.fullmatch(r"[A-Za-z0-9]{32}", vals[0]) and vals[0] not in r.stdout
        assert "Redis の認証を有効にします" in r.stdout
        assert not [c for c in alma.calls() if vals[0] in c]  # sudo のコマンドラインに値を出さない
        assert alma.index("podman-compose -f docker-compose.prod.yml up -d --force-recreate") >= 0
    else:
        assert vals == [""] and "Redis の認証は未設定です" in r.stdout
    assert_safe(alma)


def test_https_required_hint(alma):
    """HTTPS で動いているのに HTTPS_REQUIRED が true でなければ、勧める（.env は書き換えない）"""
    all_installed(alma)
    env_file = alma.env_file()
    (alma.install / "certs").mkdir()
    (alma.install / "certs" / "server.crt").write_text("crt")
    (alma.install / "certs" / "server.key").write_text("key")
    r = alma.run()
    assert r.returncode == 0 and "HTTPS_REQUIRED=true を書いて" in r.stdout
    assert "HTTPS_REQUIRED" not in env_file.read_text()
    alma.env_file(OLD_ENV + 'HTTPS_REQUIRED="TRUE"\n')
    r = alma.run()
    assert r.returncode == 0 and "HTTPS_REQUIRED=true を書いて" not in r.stdout
    # 証明書が無い（HTTP で動かしている）なら勧めない
    (alma.install / "certs" / "server.crt").unlink()
    r = alma.run()
    assert r.returncode == 0 and "HTTPS_REQUIRED" not in r.stdout


# ------------------------------------------------------------------ #38 アプリを root 以外で動かす（ボリュームの所有者の移行）
APP_VOLUMES = ("config_repo", "ssh_data", "terminal_logs")


def volumes(b, owner=None, project="netconfig-manager"):
    """アプリのボリューム（FAKE_VOLUME_ROOT の下）を作る。owner が無ければ root の持ち物（以前の版のまま）"""
    root = b.tmp / "volumes"
    for v in APP_VOLUMES:
        d = root / f"{project}_{v}" / "_data"
        d.mkdir(parents=True, exist_ok=True)
        if owner:
            (d / ".fake-owner").write_text(owner)
    return root


def owners(root):
    f = {v: root / f"netconfig-manager_{v}" / "_data" / ".fake-owner" for v in APP_VOLUMES}
    return {v: p.read_text() if p.exists() else "0:0" for v, p in f.items()}


def test_update_moves_volume_owner_before_recreating(box):
    """root の持ち物のボリュームがある更新: ビルド → アプリのコンテナを止める → 所有者を 10001 に → 作り直す。2 回目は何もしない"""
    all_installed(box)
    env_file = box.env_file()
    before = env_file.read_bytes()
    root = volumes(box)
    r = box.run(FAKE_VOLUME_ROOT=str(root))
    assert r.returncode == 0, r.stdout + r.stderr
    assert_safe(box)
    assert env_file.read_bytes() == before  # .env は変えない
    assert owners(root) == dict.fromkeys(APP_VOLUMES, "10001:10001")
    build = box.index("podman-compose -f docker-compose.prod.yml build")
    stop = box.index("podman stop backendct workerct beatct")
    chowns = [i for i, c in enumerate(box.calls()) if c.startswith("chown -R -h 10001:10001 ")]
    up = box.index("podman-compose -f docker-compose.prod.yml up -d --force-recreate")
    assert len(chowns) == 3 and 0 <= build < stop < min(chowns) and max(chowns) < up
    assert box.count("podman-compose -f docker-compose.prod.yml up") == 1  # 作り直しは 1 回だけ
    assert "ボリュームの所有者を、アプリを動かす利用者（uid 10001・gid 10001）に合わせます" in r.stdout
    assert "[INFO] アプリのコンテナは root 以外で動いています: backend（uid 10001） worker（uid 10001） beat（uid 10001）" in r.stdout
    assert "✅ 完了" in r.stdout
    # もう一度（移行済み）: 止めない・変えない
    box.log.write_text("")
    r = box.run(FAKE_VOLUME_ROOT=str(root))
    assert r.returncode == 0, r.stdout + r.stderr
    assert box.count("podman stop") == 0 and box.count("chown") == 0 and box.count("sudo chown") == 0
    assert box.count("find ") == 6  # 確かめるだけ（作り直しの前と後で 3 つずつ）
    assert "所有者を、アプリを動かす利用者" not in r.stdout
    assert_safe(box)


def test_update_with_only_some_volumes_left_root_owned(alma):
    """途中まで済んでいる（前の実行が途中で止まった）: 残りだけを合わせる"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    (root / "netconfig-manager_config_repo" / "_data" / ".fake-owner").write_text("10001:10001")
    r = alma.run(FAKE_VOLUME_ROOT=str(root))
    assert r.returncode == 0, r.stdout + r.stderr
    chowned = [c.split()[-1].split("/")[-2] for c in alma.calls() if c.startswith("chown ")]
    assert sorted(chowned) == ["netconfig-manager_ssh_data", "netconfig-manager_terminal_logs"]
    assert owners(root) == dict.fromkeys(APP_VOLUMES, "10001:10001")
    assert_safe(alma)


@pytest.mark.parametrize("fail,stopped", [
    ({"FAKE_FAIL_ON": "chown -R -h 10001:10001"}, True),   # chown に失敗
    ({"FAKE_CHOWN_NOOP": "1"}, True),                      # chown は成功したのに、合っていないものが残る
    ({"FAKE_FIND_RC": "2"}, False),                        # 所有者を調べられない（何も変えない）
    ({"FAKE_FAIL_ON": "podman stop"}, False),              # アプリのコンテナを止められない（所有者は変えない）
])
def test_owner_migration_failure_stops_without_recreating(box, fail, stopped):
    """所有者の移行に失敗したら、作り直さずに止まり、いまの状態と再実行の方法を出す（中途半端なまま新しいコンテナを動かさない）"""
    all_installed(box)
    box.env_file()
    root = volumes(box)
    r = box.run(FAKE_VOLUME_ROOT=str(root), **fail)
    assert r.returncode == 1, r.stdout + r.stderr
    assert box.count("podman-compose -f docker-compose.prod.yml up") == 0
    assert box.index("podman-compose -f docker-compose.prod.yml build") >= 0  # ビルドは済んでいる
    assert "「ボリュームの所有者の移行（root → uid 10001）」で止まりました" in r.stdout
    assert f"bash {box.install}/scripts/setup.sh" in r.stdout and "前の版へ戻す" in r.stdout
    if stopped:
        assert "アプリのコンテナ（backend・worker・beat）は止めたままです" in r.stdout
    elif "FAKE_FIND_RC" in fail:
        assert "何も変えていません" in r.stdout and box.count("podman stop") == 0
    if not stopped:
        assert box.count("chown") == 0
    assert "✅ 完了" not in r.stdout
    assert_safe(box)


def test_first_install_checks_new_volumes_after_up(alma):
    """初回（ボリュームが無い）: 作り直しの前は何もしない。起動で作られたボリュームが root の持ち物なら、合わせてからもう一度作り直す"""
    alma.preinstall(*BASE_PKGS)
    root = alma.tmp / "volumes"
    root.mkdir()
    r = alma.run(stdin="\n" * 8, FAKE_VOLUME_ROOT=str(root), FAKE_UP_CREATES_VOLUMES="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert_safe(alma)
    ups = [i for i, c in enumerate(alma.calls()) if c.startswith("podman-compose -f docker-compose.prod.yml up")]
    chowns = [i for i, c in enumerate(alma.calls()) if c.startswith("chown ")]
    assert len(ups) == 2 and len(chowns) == 3 and ups[0] < min(chowns) and max(chowns) < ups[1]
    assert owners(root) == dict.fromkeys(APP_VOLUMES, "10001:10001")


def test_first_install_new_volumes_already_owned_are_left_alone(alma):
    """起動で作られたボリュームが、イメージの置き場所の所有者（10001）を引き継いでいれば、止めも作り直しもしない"""
    alma.preinstall(*BASE_PKGS)
    root = alma.tmp / "volumes"
    root.mkdir()
    r = alma.run(stdin="\n" * 8, FAKE_VOLUME_ROOT=str(root))
    assert r.returncode == 0, r.stdout + r.stderr
    assert alma.count("podman-compose -f docker-compose.prod.yml up") == 1 and alma.count("chown") == 0
    assert alma.count("podman stop") == 0


def test_root_containers_are_reported(box):
    """backend・worker・beat が root で動いていれば、止めずに知らせる（イメージが古い・compose を変えている）"""
    all_installed(box)
    box.env_file()
    r = box.run(FAKE_CT_UID="0")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "[WARN] アプリのコンテナが root 以外（uid 10001）で動いていることを確かめられませんでした:" in r.stdout
    assert "backend（root で動いています） worker（root で動いています） beat（root で動いています）" in r.stdout
    assert_safe(box)


def test_outbound_ca_is_made_readable_for_the_app(alma):
    """certs-outbound/ の CA（root だけが読める）は、root 以外のアプリが読めるようにする。秘密鍵らしいものは変えずに知らせる"""
    all_installed(alma)
    alma.env_file()
    d = alma.install / "certs-outbound"
    d.mkdir()
    d.chmod(0o700)
    ca = d / "corp-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    ca.chmod(0o600)
    key = d / "mistake.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n")
    key.chmod(0o600)
    ok = d / "ok.crt"
    ok.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    ok.chmod(0o644)
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert d.stat().st_mode & 0o005 == 0o005
    assert ca.stat().st_mode & 0o777 == 0o604 and key.stat().st_mode & 0o777 == 0o600 and ok.stat().st_mode & 0o777 == 0o644
    assert "certs-outbound/corp-ca.pem をアプリ（root 以外）が読めるようにしました" in r.stdout
    assert "certs-outbound/mistake.pem はアプリ（root 以外）が読めませんが、秘密鍵を含むようなので権限を変えません" in r.stdout
    assert "ok.crt" not in r.stdout
    assert_safe(alma)


def test_outbound_ca_cer_and_named_file_are_made_readable(alma):
    """.cer も対象。.env の OUTBOUND_CA_FILE が指すファイルは拡張子を問わず直す（コンテナ内のパスの書き方も可）。
    certs-outbound/ の外・/ を含む値・シンボリックリンクは変えない"""
    all_installed(alma)
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    d = alma.install / "certs-outbound"
    d.mkdir()
    d.chmod(0o755)
    cer = d / "corp-ca.cer"
    named = d / "corp-ca.der-pem"
    other = d / "unused.txt"
    for f in (cer, named, other):
        f.write_text(pem)
        f.chmod(0o600)
    outside = alma.tmp / "outside-ca.pem"
    outside.write_text(pem)
    outside.chmod(0o600)
    (d / "link.pem").symlink_to(outside)
    alma.env_file(OLD_ENV + "OUTBOUND_CA_FILE=/etc/netconfig/outbound/corp-ca.der-pem\n")
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert cer.stat().st_mode & 0o777 == 0o604 and named.stat().st_mode & 0o777 == 0o604
    assert other.stat().st_mode & 0o777 == 0o600 and outside.stat().st_mode & 0o777 == 0o600
    assert r.stdout.count("certs-outbound/corp-ca.der-pem をアプリ") == 1  # 重複して処理しない
    # アプリの名前の規則（先頭が英数字）に合わない値は対象にしない（前後の空白の除去は、proxy.sh が先に拒否するため確かめない）
    named.chmod(0o600)
    odd = d / "-odd.txt"
    odd.write_text(pem)
    odd.chmod(0o600)
    alma.env_file(OLD_ENV + "OUTBOUND_CA_FILE=-odd.txt\n")
    assert alma.run().returncode == 0 and odd.stat().st_mode & 0o777 == 0o600 and named.stat().st_mode & 0o777 == 0o600
    # / を含む値（certs-outbound/ の外を指す）は対象にしない
    named.chmod(0o600)
    alma.env_file(OLD_ENV + f"OUTBOUND_CA_FILE=../{outside.name}\n")
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert named.stat().st_mode & 0o777 == 0o600 and outside.stat().st_mode & 0o777 == 0o600
    assert_safe(alma)


def test_compose_runs_app_as_non_root_without_capabilities():
    """本番の構成: backend・worker・beat はケーパビリティを外し、権限を増やせない。NET_RAW は使わない（非特権の ICMP）。
    Dockerfile は uid・gid 10001 の利用者で動かし、その番号は scripts/lib/compose.sh と同じ"""
    prod = yaml.safe_load((REPO / "docker-compose.prod.yml").read_text(encoding="utf-8"))["services"]
    for svc in ("backend", "worker", "beat"):
        assert prod[svc]["cap_drop"] == ["ALL"], svc
        assert "cap_add" not in prod[svc], svc
        assert prod[svc]["security_opt"] == ["no-new-privileges:true"], svc
        assert "user" not in prod[svc], svc  # イメージの USER（10001）のまま
    for svc in ("backend", "worker"):
        # gid 10001 を含む範囲。一覧（KEY=値）の形で書く（podman-compose 1.0.6 は辞書の形を値なしの --sysctl KEY で渡すため）
        assert prod[svc]["sysctls"] == ["net.ipv4.ping_group_range=0 2147483647"], svc
    for svc in ("db", "redis", "frontend"):  # 公式のイメージの動かし方のまま。権限を増やせなくするだけ
        assert prod[svc]["security_opt"] == ["no-new-privileges:true"] and "cap_drop" not in prod[svc], svc
    # 開発用は root のまま（./backend をマウントするため）
    dev = yaml.safe_load((REPO / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    for svc in ("backend", "worker", "beat"):
        assert dev[svc]["user"] == "0:0", svc
    for svc in ("backend", "worker"):
        assert dev[svc]["sysctls"] == ["net.ipv4.ping_group_range=0 2147483647"], svc
    docker = (REPO / "backend" / "Dockerfile").read_text(encoding="utf-8")
    lib = (REPO / "scripts" / "lib" / "compose.sh").read_text(encoding="utf-8")
    assert re.search(r"^USER 10001:10001$", docker, re.M) and docker.rstrip().splitlines()[-1].startswith("CMD")
    assert docker.index("USER 10001:10001") > docker.index("apt-get upgrade")  # パッケージの更新は root のうちに
    assert "useradd --uid 10001 --gid 10001" in docker and "chown 10001:10001 /app/configs /data/ssh /data/terminal-logs" in docker
    assert "NCM_APP_UID=10001" in lib and "NCM_APP_GID=10001" in lib
    vols = {v.split(":")[0] for svc in ("backend", "worker") for v in prod[svc]["volumes"] if not v.startswith(".")}
    assert vols == set(APP_VOLUMES)  # 所有者を合わせるボリュームの一覧（lib の NCM_APP_VOLUMES）と同じ
    assert re.search(r"^NCM_APP_VOLUMES=\(config_repo ssh_data terminal_logs\)", lib, re.M)


@pytest.mark.parametrize("mp", ["/", "/etc", "", "volumes/netconfig-manager_config_repo/_data", "{root}/netconfig-manager_config_repo",
                                "{root}/netconfig-manager_other/_data", "{root}/netconfig-manager_config_repo/_data/.."])
def test_bad_volume_location_is_never_chowned(alma, mp):
    """ボリュームの場所が想定の形（…/volumes/<名前>/_data の実在するディレクトリ）でなければ、止めず・chown せず・作り直さずに止まる"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_VOLUME_MP_SET="1", FAKE_VOLUME_MP=mp.format(root=root))
    assert r.returncode == 1, r.stdout + r.stderr
    assert "想定の形ではないため、所有者・中身に触れません" in r.stdout + r.stderr
    assert "何も変えていません" in r.stdout
    assert alma.count("chown") == 0 and alma.count("sudo chown") == 0 and alma.count("podman stop") == 0
    assert alma.count("podman-compose -f docker-compose.prod.yml up") == 0
    assert_safe(alma)


def test_stopped_app_containers_are_also_stopped_before_chown(alma):
    """再起動を繰り返していて、ちょうど止まっているコンテナも拾って止める（podman ps -a）"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    r = alma.run(FAKE_VOLUME_ROOT=str(root))
    assert r.returncode == 0, r.stdout + r.stderr
    for svc in ("backend", "worker", "beat"):
        assert alma.index(f"podman ps -aq --filter label=com.docker.compose.project=netconfig-manager "
                          f"--filter label=com.docker.compose.service={svc}") >= 0
    assert alma.index("podman ps -aq") < alma.index("podman stop backendct workerct beatct") < alma.index("chown ")


def test_container_lookup_failure_for_any_service_stops_before_chown(alma):
    """backend・worker・beat のどれか（最後でなくても）の podman ps に失敗したら、止めず・chown せずに止まる"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_FAIL_ON="ps -aq --filter label=com.docker.compose.project=netconfig-manager "
                                                         "--filter label=com.docker.compose.service=worker")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "アプリのコンテナを調べられませんでした" in r.stdout
    assert alma.count("chown") == 0 and alma.count("podman stop") == 0
    assert alma.count("podman-compose -f docker-compose.prod.yml up") == 0


def test_unwritable_app_directories_stop_with_how_to_fix(box):
    """起動のあと、backend・worker から置き場所に書けなければ（ボリュームの名前のずれなど）、直し方を出して異常終了する"""
    all_installed(box)
    box.env_file()
    r = box.run(FAKE_WRITABLE_RC="1")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "❌ backend のコンテナ（uid 10001）から、コンフィグ履歴・known_hosts・ターミナルの記録の置き場所" in r.stdout
    assert "ボリュームの名前が、このスクリプトが見た名前（netconfig-manager_config_repo など）と違う" in r.stdout
    assert "podman volume ls" in r.stdout and "sudo chown -R -h 10001:10001" in r.stdout
    assert box.index("podman exec backendct python -m app.tools.selfcheck") == -1 and "✅ 完了" not in r.stdout
    assert_safe(box)


def test_writability_check_runs_on_backend_and_worker(box):
    all_installed(box)
    box.env_file()
    r = box.run()
    assert r.returncode == 0, r.stdout + r.stderr
    execs = [c for c in box.calls() if c.startswith("podman exec") and "test -w" in c]
    assert [c.split()[2] for c in execs] == ["backendct", "workerct"]
    assert all("/app/configs /data/ssh /data/terminal-logs" in c for c in execs)
    # 確かめられない（コンテナが動いていないなど。終了コード 1 以外）ときは警告して続ける
    box.log.write_text("")
    r = box.run(FAKE_WRITABLE_RC="125")
    assert r.returncode == 0 and "置き場所に書き込めるかを確かめられませんでした（podman exec の終了コード 125）" in r.stdout


def test_outbound_ca_chmod_failure_is_a_warning(alma):
    all_installed(alma)
    alma.env_file()
    d = alma.install / "certs-outbound"
    d.mkdir()
    ca = d / "corp-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    ca.chmod(0o600)
    r = alma.run(FAKE_CHMOD_FAIL="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "certs-outbound/corp-ca.pem に読む権限を付けられませんでした" in r.stdout and "✅ 完了" in r.stdout


def test_project_name_from_container_label_is_used_for_volumes(alma):
    """podman-compose のプロジェクト名が設置場所の名前と違う（COMPOSE_PROJECT_NAME など）既存の環境: コンテナの label の名前の
    ボリュームの所有者を合わせ、知らせる。コンテナは working_dir の label で見つける"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma, project="ncm-other")
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_CT_PROJECT="ncm-other")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "podman-compose のプロジェクト名（ncm-other）が、設置場所の名前（netconfig-manager）と違います" in r.stdout
    chowns = [c.split()[-1].split("/")[-2] for c in alma.calls() if c.startswith("chown ")]
    assert sorted(chowns) == [f"ncm-other_{v}" for v in APP_VOLUMES]
    assert alma.index("podman stop backendct workerct beatct") < alma.index("chown ")
    assert "[INFO] アプリのコンテナは root 以外で動いています" in r.stdout and "✅ 完了" in r.stdout
    assert_safe(alma)


def test_project_label_mismatch_without_workdir_label_is_an_error(alma):
    """working_dir の label も無く、プロジェクト名がずれてコンテナを探せないときは、起動のあとの確認で異常終了する"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma, project="ncm-other")
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_CT_PROJECT="ncm-other", FAKE_CT_WORKDIR="/elsewhere/netconfig")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "❌ 画面は応答していますが、backend のコンテナが見つかりません" in r.stdout
    assert alma.count("chown") == 0 and "✅ 完了" not in r.stdout
    assert_safe(alma)


def test_podman_unusable_is_not_treated_as_no_volumes(alma):
    """podman volume ls に失敗（sudo・podman の失敗）したら、「ボリュームが無い」とみなさずに止まる（作り直さない）"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_VOLUME_LS_RC="125")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "podman を使えません" in r.stdout + r.stderr and "何も変えていません" in r.stdout
    assert alma.count("podman-compose -f docker-compose.prod.yml up") == 0 and alma.count("chown") == 0


def test_found_by_project_label_when_workdir_differs(alma):
    """(a) working_dir の label が一致しない（別の書き方）が、プロジェクト名の label で見つかれば、そのまま進む"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_CT_WORKDIR="/elsewhere/netconfig")
    assert r.returncode == 0, r.stdout + r.stderr
    assert owners(root) == dict.fromkeys(APP_VOLUMES, "10001:10001")
    assert "[INFO] アプリのコンテナは root 以外で動いています" in r.stdout and "✅ 完了" in r.stdout
    assert alma.index("podman ps -q --filter label=com.docker.compose.service=backend "
                      "--filter label=com.docker.compose.project=netconfig-manager") >= 0
    assert_safe(alma)


@pytest.mark.parametrize("svc", ["worker", "backend"])
def test_stopped_app_container_after_start_is_left_to_selfcheck(alma, svc):
    """(b) 起動直後に落ちて再起動を待っている（止まっている）コンテナは、label のずれとは扱わず、WARN で続けて自己診断に任せる"""
    all_installed(alma)
    alma.env_file()
    r = alma.run(FAKE_STOPPED_SERVICES=svc)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"[WARN] {svc} のコンテナが動いていません（再起動中・停止）" in r.stdout
    assert "コンテナが見つかりません" not in r.stdout
    if svc == "worker":
        assert alma.index("podman exec backendct python -m app.tools.selfcheck") >= 0 and "✅ 完了" in r.stdout
    else:  # backend が止まっていれば、自己診断は未実施と分かる形で終える（ほかの設置場所のコンテナは使わない）
        assert "⚠ 完了（自己診断は未実施" in r.stdout and alma.count("podman exec backendct") == 0
    assert_safe(alma)


@pytest.mark.parametrize("label", ["ncm-x\nevil", "", "bad name;rm"])
def test_bad_project_label_falls_back_to_install_dir_name(alma, label):
    """(c) label の値が異常（複数行・空・使えない文字）なら、その値は使わず設置場所の名前に戻す"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_CT_PROJECT=label)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "podman-compose のプロジェクト名" not in r.stdout
    chowned = sorted(c.split()[-1].split("/")[-2] for c in alma.calls() if c.startswith("chown "))
    assert chowned == [f"netconfig-manager_{v}" for v in APP_VOLUMES]
    assert_safe(alma)


def test_no_app_container_at_all_after_start_is_an_error(alma):
    """(d) 止まっているものも含めて 1 つも見つからないときは、2 秒おいて 3 回まで探し直してから、label のずれの案内で異常終了する"""
    all_installed(alma)
    alma.env_file()
    r = alma.run(FAKE_NO_BACKEND="1")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "❌ 画面は応答していますが、backend のコンテナが見つかりません（止まっているものも含めて" in r.stdout
    running = [c for c in alma.calls() if c.startswith("podman ps -q --filter label=com.docker.compose.service=backend "
                                                        "--filter label=com.docker.compose.project.working_dir=")]
    assert len(running) >= 3 and alma.count("sleep 2") == 2
    assert alma.index("podman ps -aq --filter label=com.docker.compose.service=backend") >= 0


def test_symlinked_install_dir_is_found_by_real_path(alma):
    """設置場所がリンク（/opt/netconfig-manager → /data/ncm）: podman-compose は実際の場所から working_dir・プロジェクト名を決めるので、
    実際の場所でも探す（毎回 exit 1 にならない）。ボリュームの名前も、その label から決める"""
    all_installed(alma)
    real = alma.tmp / "data" / "ncm"
    real.parent.mkdir()
    shutil.move(str(alma.install), str(real))
    alma.install.symlink_to(real)
    alma.env_file()
    root = volumes(alma, project="ncm")
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_CT_WORKDIR=str(real), FAKE_CT_PROJECT="ncm")
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"--filter label=com.docker.compose.project.working_dir={real}" in "\n".join(alma.calls())
    chowned = sorted(c.split()[-1].split("/")[-2] for c in alma.calls() if c.startswith("chown "))
    assert chowned == [f"ncm_{v}" for v in APP_VOLUMES]
    assert "✅ 完了" in r.stdout
    # working_dir の label が無い（合わない）ときも、実際の場所の名前の付け方（ncm）のプロジェクト名で見つかる
    alma.log.write_text("")
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_CT_WORKDIR="/elsewhere", FAKE_CT_PROJECT="ncm")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "✅ 完了" in r.stdout


@pytest.mark.parametrize("old_project,expect", [("ncm-old", "netconfig-manager"), ("netconfig-manager", "netconfig-manager")])
def test_running_container_name_wins_over_stale_stopped_one(alma, old_project, expect):
    """同じ設置場所に別のプロジェクト名の止まった backend が残っていても、動いているものの名前を使う"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_OLD_BACKEND="1", FAKE_OLD_PROJECT=old_project)
    assert r.returncode == 0, r.stdout + r.stderr
    chowned = sorted(c.split()[-1].split("/")[-2] for c in alma.calls() if c.startswith("chown "))
    assert chowned == [f"{expect}_{v}" for v in APP_VOLUMES]
    assert "違うプロジェクト名が複数あります" not in r.stdout + r.stderr


def test_ambiguous_project_names_fall_back_with_warning(alma):
    """動いているものが無く、止まったものの名前が複数あって 1 つに決まらないときは、設置場所の名前に戻して WARN を出す"""
    all_installed(alma)
    alma.env_file()
    root = volumes(alma)
    r = alma.run(FAKE_VOLUME_ROOT=str(root), FAKE_OLD_BACKEND="1", FAKE_OLD_PROJECT="ncm-old", FAKE_STOPPED_SERVICES="backend")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "[WARN] この設置場所の backend のコンテナに、違うプロジェクト名が複数あります（netconfig-manager ncm-old）" in r.stdout + r.stderr
    chowned = sorted(c.split()[-1].split("/")[-2] for c in alma.calls() if c.startswith("chown "))
    assert chowned == [f"netconfig-manager_{v}" for v in APP_VOLUMES]


# ------------------------------------------------------------------ .env の export 付きの行
@pytest.mark.parametrize("line", ["export OUTBOUND_PROXY=http://proxy.example.test:3128", "  export   OUTBOUND_PROXY=not-a-url"])
def test_update_stops_when_env_has_export_lines(box, line):
    """.env に export 付きの行があれば、どのキーかを示して止める（検査をすり抜けさせない）。.env は書き換えず、コンテナも作り直さない"""
    all_installed(box)
    text = OLD_ENV + line + "\nexport HTTP_PORT=8080\n# export COMMENTED=1\n"
    env_file = box.env_file(text)
    r = box.run(stdin="")
    assert r.returncode != 0, r.stdout + r.stderr
    assert ".env に export 付きの行があります（キー: OUTBOUND_PROXY, HTTP_PORT）" in r.stdout
    assert "COMMENTED" not in r.stdout and "http://proxy.example.test:3128" not in r.stdout  # 値は出さない
    assert env_file.read_bytes() == text.encode()
    assert box.count("podman-compose -f docker-compose.prod.yml up") == 0
    assert box.count("podman-compose -f docker-compose.prod.yml build") == 0


# ------------------------------------------------------------------ IPv6 のアドレス・最後の案内（セキュリティチェック #13）
def test_first_install_ipv6_address_is_bracketed_in_public_url(alma):
    """IPv6 のアドレスは URL で [ ] で囲む（囲まないと :ポート と区別できず、PUBLIC_URL が壊れる）"""
    alma.preinstall(*BASE_PKGS)
    answers = ["", "2001:db8::10", "8080", "8443", "", "", ""]
    r = alma.run(stdin="\n".join(answers) + "\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PUBLIC_URL=http://[2001:db8::10]:8080" in (alma.install / ".env").read_text().splitlines()
    assert "http://[2001:db8::10]:8080/" in r.stdout


def test_final_notice_follows_backup_schedule(alma):
    all_installed(alma)
    alma.env_file(OLD_ENV + "BACKUP_ON_CALENDAR=off\n")
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "■ バックアップ（定期バックアップは無効" in r.stdout and "毎日" not in r.stdout.split("■ バックアップ")[1].splitlines()[0]
    assert "list-timers" not in r.stdout
    alma.env_file(OLD_ENV)
    r = alma.run()
    assert r.returncode == 0 and "■ バックアップ（毎日 3:15 に自動" in r.stdout and "list-timers" in r.stdout
    alma.env_file(OLD_ENV + "BACKUP_ON_CALENDAR=*-*-* 01:30:00\n")
    r = alma.run()
    assert r.returncode == 0 and "■ バックアップ（自動（BACKUP_ON_CALENDAR=*-*-* 01:30:00）" in r.stdout


def test_import_cert_ipv6_address_is_bracketed_in_public_url(alma_import):
    b = alma_import
    r = run_import(b, stdin="\n\n\n\n2001:db8::10\n\ny\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PUBLIC_URL=https://[2001:db8::10]" in (b.install / ".env").read_text().splitlines()
    assert "https://[2001:db8::10]/" in r.stdout
    assert any(" -g " in c and "https://[2001:db8::10]/api/health" in c for c in b.calls() if c.startswith("curl"))


def test_update_reruns_itself_when_only_lib_changed(box):
    """proxy.sh などだけが変わった更新も、読み込み済みの古い内容で進めず、最初からやり直す"""
    all_installed(box)
    box.env_file()
    r = box.run(FAKE_PULL_CHANGES_LIB="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "scripts/lib が更新されました。新しい内容でやり直します" in r.stdout
    assert box.count(f"git -C {box.install} pull") == 1
    assert box.count("podman-compose -f docker-compose.prod.yml build") == 1


def _rename_install(box, name):
    new = box.install.parent / name
    box.install.rename(new)
    box.install = new


def test_backup_unit_gets_actual_project_name(alma):
    """設置場所の名前と compose のプロジェクト名が違っても、定期バックアップがコンテナを探せる"""
    all_installed(alma)
    _rename_install(alma, "NetConfig")
    alma.env_file()
    r = alma.run(FAKE_CT_PROJECT="netconfig")
    assert r.returncode == 0, r.stdout + r.stderr
    unit = (alma.units / "netconfig-backup.service").read_text()
    assert 'Environment="PROJECT_NAME=netconfig"' in unit


def test_old_database_volume_is_found_by_normalized_name(alma):
    all_installed(alma)
    _rename_install(alma, "NetConfig")
    root = alma.tmp / "vols"
    (root / "netconfig_postgres_data").mkdir(parents=True)
    r = alma.run(stdin="\n" * 8, FAKE_VOLUME_ROOT=str(root))
    assert r.returncode == 1 and "netconfig_postgres_data" in r.stdout and "既存のデータベース" in r.stdout
    assert not (alma.install / ".env").exists() and alma.count("podman-compose") == 0


def test_rerun_after_failed_first_install_tells_how_to_read_password(alma):
    all_installed(alma)
    r = alma.run(stdin="\n" * 8, FAKE_FAIL_ON="podman-compose -f docker-compose.prod.yml build")
    assert r.returncode != 0 and (alma.install / ".env").exists()
    password = re.search(r"^ADMIN_PASSWORD=(.+)$", (alma.install / ".env").read_text(), re.M).group(1)
    r = alma.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "パスワードはまだ表示していません" in r.stdout and "sudo grep -E '^ADMIN_(USERNAME|PASSWORD)='" in r.stdout
    assert password not in r.stdout
    # 一度最後まで進めば、次の更新では出さない
    r = alma.run()
    assert r.returncode == 0 and "パスワードはまだ表示していません" not in r.stdout


def test_successful_first_install_leaves_no_pending_mark(alma):
    all_installed(alma)
    assert alma.run(stdin="\n" * 8).returncode == 0
    assert not (alma.backup_dir / "first-install-pending").exists()
    assert "まだ表示していません" not in alma.run().stdout


@pytest.mark.parametrize("registered", [True, False])
def test_invalid_backup_calendar_message(alma, registered):
    all_installed(alma)
    alma.env_file(OLD_ENV + "BACKUP_ON_CALENDAR=bad\n")
    if registered:
        (alma.units / "netconfig-backup.timer").write_text("[Timer]\n")
    r = alma.run(FAKE_ANALYZE_RC="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert ("定期バックアップは以前の設定のまま" in r.stdout) is registered
    assert ("定期バックアップは登録していません" in r.stdout) is not registered


def test_first_install_continues_when_pending_mark_cannot_be_written(alma):
    all_installed(alma)
    (alma.backup_dir / "first-install-pending").mkdir(parents=True)  # 同じ名前のディレクトリがあると書けない
    r = alma.run(stdin="\n" * 8)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "印（" in r.stdout and "作れませんでした" in r.stdout and "✅ 完了" in r.stdout


def test_first_install_continues_when_pending_mark_cannot_be_removed(alma):
    all_installed(alma)
    r = alma.run(stdin="\n" * 8, FAKE_RM_MARK_FAIL="1")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "消せませんでした" in r.stdout and "■ 停止" in r.stdout


# ------------------------------------------------------------------ PUBLIC_URL の追従・手入力の値
def reconfigure(b, ip="", http="", https=""):
    """--reconfigure: INSTALL_DIR・IP・HTTP_PORT・HTTPS_PORT・Redis の順に入力する"""
    r = b.run(["--reconfigure"], stdin=f"\n{ip}\n{http}\n{https}\nn\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert_safe(b)
    return r, (b.install / ".env").read_text()


def test_reconfigure_updates_automatic_public_url(alma):
    all_installed(alma)
    alma.env_file()  # PUBLIC_URL=http://192.0.2.10（自動の値。控えは無い）
    _, env = reconfigure(alma, http="8080")
    assert "PUBLIC_URL=http://192.0.2.10:8080\n" in env
    # IP アドレスを変えても、控えがあるので自動の値と分かる
    _, env = reconfigure(alma, ip="192.0.2.20")
    assert "PUBLIC_URL=http://192.0.2.20:8080\n" in env
    r, env = reconfigure(alma, ip="192.0.2.30", http="80")
    assert "PUBLIC_URL=http://192.0.2.30\n" in env and "PUBLIC_URL を http://192.0.2.30 に更新しました" in r.stdout


def test_reconfigure_continues_when_public_url_record_cannot_be_written(alma):
    """控え（public-url-auto）を書けなくても、警告だけで続ける"""
    all_installed(alma)
    alma.env_file()
    (alma.backup_dir / "public-url-auto").mkdir(parents=True)  # ディレクトリがあると書けない（root でも）
    r, env = reconfigure(alma, http="8080")
    assert "PUBLIC_URL=http://192.0.2.10:8080\n" in env and "public-url-auto を書けませんでした" in r.stdout


def test_public_url_record_holds_only_the_url(alma):
    all_installed(alma)
    alma.env_file()
    reconfigure(alma, http="8080")
    assert (alma.backup_dir / "public-url-auto").read_text() == "http://192.0.2.10:8080\n"


def test_reconfigure_keeps_manual_public_url_and_warns(alma):
    all_installed(alma)
    alma.env_file(OLD_ENV.replace("PUBLIC_URL=http://192.0.2.10", "PUBLIC_URL=http://ncm.example.test"))
    r, env = reconfigure(alma, http="8080")
    assert "PUBLIC_URL=http://ncm.example.test\n" in env
    assert "[WARN] PUBLIC_URL（http://ncm.example.test）は自動で設定した値と違うため、変えません" in r.stdout


@pytest.mark.parametrize("old, changed", [("https://192.0.2.10", True), ("https://ncm.example.test", False)])
def test_import_cert_follows_https_port_only_for_automatic_url(tmp_path, old, changed):
    b = import_box(tmp_path, env=OLD_ENV.replace("PUBLIC_URL=http://192.0.2.10", f"PUBLIC_URL={old}"))
    put_certs(b)  # 前から HTTPS が有効
    r = run_import(b, stdin="\n\n\n\n\n8443\n")  # 6 番目が HTTPS_PORT
    assert r.returncode == 0, r.stdout + r.stderr
    env = (b.install / ".env").read_text()
    assert "HTTPS_PORT=8443\n" in env
    assert f"PUBLIC_URL={'https://192.0.2.10:8443' if changed else old}\n" in env
    assert ("自動で設定した値と違うため、変えません" in r.stdout) is not changed


@pytest.mark.parametrize("bad", ["Passw0rd #12345", "abc${HOME}123", '"quoted-password', "back\\slash-pass", " lead-space-pass"])
def test_first_install_asks_again_for_password_that_env_would_change(alma, bad):
    from dotenv import dotenv_values

    good = "Passw0rd#12345!"
    # INSTALL_DIR・IP・HTTP・HTTPS・ADMIN_USERNAME（1 回目は空白入り）・ADMIN_PASSWORD（1 回目は使えない値）・POLICY
    r = alma.run(stdin=f"\n\n\n\nnet admin\nnetadmin\n{bad}\n{good}\n\n")
    assert r.returncode == 0, r.stdout + r.stderr
    values = dotenv_values(alma.install / ".env")
    assert values["ADMIN_PASSWORD"] == good and values["ADMIN_USERNAME"] == "netadmin"
    assert "ADMIN_PASSWORD は使えません" in r.stdout and "ADMIN_USERNAME は使えません" in r.stdout
    assert bad not in r.stdout + r.stderr


def test_first_install_checks_chosen_ports(alma):
    r = alma.run(stdin="\n\n8080\n8443\n\n\n\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert any("check_env.sh -m prod -p 8080 -s 8443" in c for c in alma.calls())


def put_certs(b):
    (b.install / "certs").mkdir(exist_ok=True)
    (b.install / "certs" / "server.crt").write_text("crt")
    (b.install / "certs" / "server.key").write_text("key")


def test_typed_hostname_survives_next_reconfigure(alma):
    """IP 欄に入れたホスト名の PUBLIC_URL は、次の --reconfigure（全部 Enter）で IP の URL に戻らない"""
    all_installed(alma)
    alma.env_file()
    _, env = reconfigure(alma, ip="ncm.example.test")
    assert "PUBLIC_URL=http://ncm.example.test\n" in env
    r, env = reconfigure(alma)
    assert "PUBLIC_URL=http://ncm.example.test\n" in env and "[WARN] PUBLIC_URL" not in r.stdout
    _, env = reconfigure(alma, http="8080")  # ポートだけ変えたときは、ホスト名を保ったまま更新
    assert "PUBLIC_URL=http://ncm.example.test:8080\n" in env


def test_import_cert_twice_keeps_typed_hostname(tmp_path):
    b = import_box(tmp_path)
    # SAN にホスト名が無いので、警告の確認（y）にも答える
    for stdin in ("\n\n\n\nncm.example.test\n\ny\n", "\n" * 6 + "y\n"):
        r = run_import(b, stdin=stdin)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "PUBLIC_URL=https://ncm.example.test\n" in (b.install / ".env").read_text()


def test_reconfigure_keeps_handwritten_https_url_without_https(alma):
    """控えが無く HTTPS が無効: 手で書いた https://<IP>（前段で TLS を終端）は、ポートを変えても http に下げない"""
    all_installed(alma)
    alma.env_file(OLD_ENV.replace("PUBLIC_URL=http://192.0.2.10", "PUBLIC_URL=https://192.0.2.10"))
    r, env = reconfigure(alma, http="8080")
    assert "PUBLIC_URL=https://192.0.2.10\n" in env and "変えません" in r.stdout


def test_import_cert_keeps_handwritten_https_url_without_certificate(tmp_path):
    b = import_box(tmp_path, env=HTTPS_ENV)
    r = run_import(b, stdin="\n\n\n\n\n8443\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PUBLIC_URL=https://192.0.2.10\n" in (b.install / ".env").read_text() and "変えません" in r.stdout


IP_NOTICE = "今の設定のホスト: 192.0.2.99 ／ 検出した IP: 192.0.2.10。IP アドレスが変わった場合は 192.0.2.10 を入力してください"


@pytest.mark.parametrize("recorded", [True, False])
def test_reconfigure_shows_detected_ip_when_it_differs(alma, recorded):
    all_installed(alma)
    alma.env_file(OLD_ENV.replace("192.0.2.10", "192.0.2.99"))
    if recorded:
        alma.backup_dir.mkdir(parents=True)
        (alma.backup_dir / "public-url-auto").write_text("http://192.0.2.99\n")
    r, env = reconfigure(alma)
    assert IP_NOTICE in r.stdout and "PUBLIC_URL=http://192.0.2.99\n" in env
    # 控えが無いと最後のアクセス URL は検出した IP になるので、通知のリンク先との違いを知らせる
    assert ("[INFO] 通知のリンクは .env の PUBLIC_URL（http://192.0.2.99）を使います" in r.stdout) is not recorded


def test_import_cert_shows_detected_ip_when_it_differs(tmp_path):
    b = import_box(tmp_path, env=HTTPS_ENV.replace("192.0.2.10", "192.0.2.99"))
    r = run_import(b)
    assert r.returncode == 0, r.stdout + r.stderr
    assert IP_NOTICE in r.stdout


def test_reconfigure_all_enter_keeps_env_bytes(alma):
    all_installed(alma)
    alma.env_file()
    reconfigure(alma, ip="ncm.example.test")
    before = (alma.install / ".env").read_bytes()
    reconfigure(alma)
    assert (alma.install / ".env").read_bytes() == before


def test_import_cert_second_run_keeps_env_bytes(tmp_path):
    b = import_box(tmp_path)
    r = run_import(b, stdin="\n\n\n\nncm.example.test\n\ny\n")
    assert r.returncode == 0, r.stdout + r.stderr
    before = (b.install / ".env").read_bytes()
    r = run_import(b, stdin="\n" * 6 + "y\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (b.install / ".env").read_bytes() == before
