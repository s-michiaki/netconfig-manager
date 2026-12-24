#!/bin/bash
# =============================================================================
# NetConfig Manager 自動セットアップ（AlmaLinux / RHEL 10 系・Ubuntu 24.04 LTS・Podman）
#   ※ Ubuntu 24.04 LTS は実機での導入を未確認（OS ごとの違いは scripts/lib/os.sh）
#
# 使い方（一般ユーザー + sudo、または root で実行）:
#   bash setup.sh                 # 初回: 対話形式でセットアップ（[ ] 内は Enter でそのまま採用）
#                                 # 2回目以降: 何も聞かずに更新する
#   bash setup.sh --reconfigure   # 2回目以降でも設定（ポート・IP アドレスなど）を聞き直す
#
# 2回目以降に実行すると「更新」として動作する:
#   - ソースを git pull し、コンテナを再ビルドして再起動
#   - 既存の .env（暗号化キー等）はそのまま使う（再生成しない）。ポートも .env の値を使う
#   - git pull でこのスクリプト自身か scripts/lib/*.sh が変わったときは、新しい内容で最初からやり直す
# =============================================================================
set -euo pipefail

# 全体を関数に入れてあるのは、bash がスクリプトを最後まで読み込んでから実行するようにするため
# （実行中に git pull でこのファイルが書き換わっても、読み込み済みの内容で動く）。
# 行数の差分を増やさないよう、中は字下げしていない
main() {
RECONFIGURE=0
for arg in "$@"; do
  case "$arg" in
    --reconfigure|-r) RECONFIGURE=1 ;;
    -h|--help)
      echo "使い方: bash setup.sh [--reconfigure]"
      echo "  初回は対話形式でセットアップし、2回目以降は .env の設定のまま更新します。"
      echo "  --reconfigure  2回目以降でも設定（ポート・IP アドレスなど）を聞き直す"
      echo "  プロキシが必要な環境: export https_proxy=http://ホスト:ポート してから実行（docs/setup.md「プロキシ環境での導入」）"
      exit 0 ;;
    *) echo "不明なオプションです: $arg（--help で使い方を表示）"; exit 1 ;;
  esac
done

# テスト用の差し替えが設定されていれば知らせる（本番では設定しない。設定すると、バックアップ先の差し替えには
# chmod 700 をかけ、systemd が読まない場所にユニットを書いて enable に失敗する）
for v in NCM_ENV_BACKUP_DIR NCM_SYSTEMD_UNIT_DIR NCM_LIBEXEC_DIR NCM_OS_RELEASE_FILE NCM_SYSTEMD_DROPIN_DIR NCM_OS_CA_BUNDLE; do
  [ -z "${!v:-}" ] || echo "[WARN] テスト用の差し替え（$v）が設定されています"
done

# ===========================
# sudo Password Enter Please
# ===========================
echo "=== EXECUTE sudo -v ==="
sudo -v

# =========================
# Get IP Address
# =========================
IPADD=$(ip -4 -o addr show scope global 2>/dev/null | awk 'NR==1 {split($4,a,"/"); print a[1]}' || true)
[ -n "$IPADD" ] || IPADD=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
IPADD="${IPADD:-localhost}"
if [[ "$IPADD" == *:* ]]; then DETECTED_HOST="[$IPADD]"; else DETECTED_HOST="$IPADD"; fi

# =========================
# Random PASSWORD Generated
# =========================
gen_secret() { # $1 = 文字数（英数字のみ）
  head -c 300 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | cut -c 1-"$1"
}
gen_fernet_key() { # Fernet 鍵 = 32バイト乱数の URL-safe Base64
  head -c 32 /dev/urandom | base64 | tr '+/' '-_'
}
ADMIN_PASSWORD=$(gen_secret 20)

echo "=== NetConfig Manager Setup Start ==="
# =========================
# 設定
# =========================
# このスクリプトがリポジトリ内（scripts/）にあれば、そのリポジトリを使う
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SCRIPT_DIR/../docker-compose.prod.yml" ]; then
  INSTALL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
else
  INSTALL_DIR="/opt/netconfig-manager"
fi
REPO_URL="https://github.com/s-michiaki/netconfig-manager.git"
BRANCH="master"
HTTP_PORT="80"
HTTPS_PORT="443"
ADMIN_USERNAME="admin"
SSH_HOST_KEY_POLICY="tofu"
COMPOSE_FILE="docker-compose.prod.yml"

# リポジトリの所有者として git pull する（root 以外が所有するリポジトリを sudo git で
# 操作すると "dubious ownership" エラーになるため）
PULLED_DIR=""
pull_source() { # $1 = リポジトリ
  local owner
  owner=$(stat -c %U "$1")
  # 「pull_source ... || 対処」の形で呼ぶと関数の中では set -e が効かないため、失敗は明示的に返す
  if [ "$owner" = "$(id -un)" ]; then
    git -C "$1" pull --ff-only || return 1
  else
    ncm_sudo_out -u "$owner" git -C "$1" pull --ff-only || return 1
  fi
  PULLED_DIR="$1"
}
# .env の値を 1 つ読む（前後の引用符と CR は取り除く。.env 自体は書き換えない）
# lib/os.sh の ncm_env_get（import_cert.sh が使う）と同じ出力。lib を読む前にも使うので、ここにも置いている
env_get() { # $1 = キー, $2 = .env
  sudo sed -n "s/^$1=//p" "$2" | tail -1 | tr -d '\r' | sed -e "s/^[\"']//" -e "s/[\"']\$//"
}
# URL のホスト（引数: URL。引用符・CR・IPv6 の [ ] は外す）
url_host() {
  local v="${1//[$'\r'\"\']/}"
  v="${v#*://}"; v="${v%%/*}"
  if [[ "$v" == \[* ]]; then v="${v#\[}"; v="${v%%]*}"; else v="${v%%:*}"; fi
  printf '%s' "$v"
}
file_hash() { sha256sum "$1" 2>/dev/null | cut -d" " -f1 || true; }
# scripts/lib/*.sh をまとめたハッシュ（引数: 設置場所）
libs_hash() { sha256sum "$1"/scripts/lib/*.sh 2>/dev/null | sha256sum | cut -d" " -f1 || true; }

# =========================
# 外部への通信のプロキシ・追加で信頼する CA（scripts/lib/proxy.sh）
# =========================
# git pull より前に読む（更新の pull もプロキシを通すため）。設定は .env の OUTBOUND_PROXY・OUTBOUND_NO_PROXY・
# OUTBOUND_CA_FILE、.env に無ければ実行時の環境変数（初回: export https_proxy=... してから実行）。
# 外へ出るコマンド（git・dnf / apt-get・podman pull・podman-compose build）は ncm_sudo_out で実行し、プロキシの環境変数を
# 名前で引き継ぐ（sudo は環境変数を落とすため。値はコマンドラインに出さない）。設定が無ければ sudo と同じ
#
# lib が無いあいだ（setup.sh だけをダウンロードした初回の、ソースの取得まで）は、環境変数のプロキシを名前で引き継ぐだけ
# （sudo の設定で名前の引き継ぎが許されないときは、値を自分だけが読める一時ファイルに書いて root の bash に読ませる。
#   sudo のログ・コマンドラインにはファイルのパスしか出ない。この間に使うのは sudo の引数の無い呼び出しだけ）
BOOT_PX_FILE=""
ncm_sudo_out() {
  local -; set +x
  local v keep=""
  for v in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY; do [ -z "${!v:-}" ] || keep="${keep:+$keep,}$v"; done
  if [ -z "$keep" ]; then sudo "$@"
  elif sudo -n --preserve-env="$keep" true >/dev/null 2>&1; then sudo --preserve-env="$keep" "$@"
  else
    if [ -z "$BOOT_PX_FILE" ]; then
      BOOT_PX_FILE=$(umask 077; mktemp)
      for v in ${keep//,/ }; do printf 'export %s=%q\n' "$v" "${!v}"; done > "$BOOT_PX_FILE"
    fi
    # shellcheck disable=SC2016  # $1 などは root の bash の中で展開する
    sudo bash -c '. "$1"; shift; exec "$@"' _ "$BOOT_PX_FILE" "$@"
  fi
}
# 一時ファイル（git 用の CA の束・sudo に渡すプロキシの設定）を消す
cleanup_tmp() {
  px cleanup
  if [ -n "$BOOT_PX_FILE" ]; then rm -f "$BOOT_PX_FILE"; BOOT_PX_FILE=""; fi
}
# podman-compose の出力の秘密（podman run の -e キー=値・URL の認証情報）を伏せる（lib が無ければそのまま）
redact_out() { if declare -F ncm_redact_output >/dev/null; then ncm_redact_output; else cat; fi; }
# lib/proxy.sh の関数を呼ぶ（lib が無い・古いときは何もしない）。px load → ncm_proxy_load
px() { local f="ncm_proxy_$1"; shift; if declare -F "$f" >/dev/null; then "$f" "$@"; fi; }
load_proxy_lib() { # $1 = lib/proxy.sh
  [ -n "$1" ] || return 0
  declare -F ncm_proxy_load >/dev/null && return 0
  # shellcheck source=lib/proxy.sh
  if [ -r "$1" ]; then . "$1"; elif sudo test -r "$1" 2>/dev/null; then . <(sudo cat "$1"); fi
  return 0
}
PROXY_DIR=""
setup_proxy() { # $1 = 設置場所。設定を読み、以後のコマンドに渡す（設置場所が変わったときだけ読み直す）。形式が正しくなければ止める
  declare -F ncm_proxy_load >/dev/null || return 0
  [ "$PROXY_DIR" != "$1" ] || return 0
  PROXY_DIR="$1"
  # .env の export 付きの行（OUTBOUND_PROXY などを含む）は、読み込みの検査をすり抜けるため、先に止める
  if declare -F ncm_env_export_keys >/dev/null; then
    local export_keys
    export_keys=$(ncm_env_export_keys "$1/.env")
    if [ -n "$export_keys" ]; then
      echo "❌ $(ncm_env_export_message "$export_keys")"
      exit 1
    fi
  fi
  if ! ncm_proxy_load "$1"; then
    echo "❌ $(ncm_proxy_error)"
    echo "   値は表示していません。docs/setup.md「プロキシ環境での導入」の書き方（http://[ユーザー:パスワード@]ホスト:ポート）を確かめてください"
    exit 1
  fi
  ncm_proxy_apply
  ncm_proxy_describe
}
if [ -f "$SCRIPT_DIR/../docker-compose.prod.yml" ]; then PROXY_LIB="$SCRIPT_DIR/lib/proxy.sh"; else PROXY_LIB="$INSTALL_DIR/scripts/lib/proxy.sh"; fi
[ -f "$PROXY_LIB" ] || PROXY_LIB=""
load_proxy_lib "$PROXY_LIB"
# 終了時に一時ファイル（git 用の CA の束・sudo に渡すプロキシの設定）を消す
trap 'cleanup_tmp' EXIT
setup_proxy "$INSTALL_DIR"

# =========================
# 更新時: 先にソースを更新し、このスクリプト（と lib）が変わっていたら新しい内容でやり直す
# =========================
# .env があれば導入済み（更新）。更新では質問をせず、.env の設定をそのまま使う
ASK=1
if [ -f "$INSTALL_DIR/.env" ] && [ -d "$INSTALL_DIR/.git" ] && [ "$RECONFIGURE" -eq 0 ]; then ASK=0; fi

REPO_SCRIPT="$INSTALL_DIR/scripts/setup.sh"
if [ -d "$INSTALL_DIR/.git" ] && [ -f "$INSTALL_DIR/.env" ] && [ "${NETCONFIG_SETUP_REEXEC:-0}" != "1" ]; then
  command -v git >/dev/null || { echo "git が見つかりません"; exit 1; }
  SELF="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
  BEFORE=$(file_hash "$SELF")
  # lib（proxy.sh は pull の前に読み込み済み）だけが変わる更新もあるので、pull の前後で比べる
  BEFORE_LIBS=$(libs_hash "$INSTALL_DIR")
  echo "[INFO] Updating source ($INSTALL_DIR)..."
  pull_source "$INSTALL_DIR" || {
    echo ""
    echo "❌ ソースを更新できませんでした（git pull に失敗）。ネットワークと、$INSTALL_DIR に手で変更したファイルが無いかを確認してください"
    px fail_hint "ソースの更新（git pull）"
    exit 1
  }
  # 実行中のスクリプトと、更新後のリポジトリのスクリプトが違えば、新しいほうで最初からやり直す
  # （リポジトリの外に置いた setup.sh から実行した場合も、リポジトリのものに切り替わる）
  CHANGED_SCRIPT=""
  if [ -f "$REPO_SCRIPT" ]; then
    if [ "$BEFORE" != "$(file_hash "$REPO_SCRIPT")" ]; then CHANGED_SCRIPT="setup.sh"
    elif [ "$BEFORE_LIBS" != "$(libs_hash "$INSTALL_DIR")" ]; then CHANGED_SCRIPT="scripts/lib"
    fi
  fi
  if [ -n "$CHANGED_SCRIPT" ]; then
    echo "[INFO] $CHANGED_SCRIPT が更新されました。新しい内容でやり直します"
    echo ""
    # exec では終了時の処理（trap）が動かないので、一時ファイルを先に消す。プロキシの環境変数はそのまま引き継がれる
    cleanup_tmp
    NETCONFIG_SETUP_REEXEC=1 exec bash "$REPO_SCRIPT" "$@"
  fi
elif [ "${NETCONFIG_SETUP_REEXEC:-0}" = "1" ]; then
  PULLED_DIR="$INSTALL_DIR"  # やり直す前に更新済み
fi

# =========================
# 設定値入力（初回と --reconfigure のときだけ）
# =========================
# ASK=0 のときは read の代わりに既定値をそのまま採用する
ask() { # $1 = 表示する文言, $2 = 結果を入れる変数名
  if [ "$ASK" -eq 1 ]; then
    read -r -p "$1" "$2"
  else
    printf -v "$2" '%s' ""
  fi
}

ask "INSTALL_DIR Please Enter [${INSTALL_DIR}]: " Red_INSTALL_DIR
if [ -n "${Red_INSTALL_DIR}" ]; then INSTALL_DIR="${Red_INSTALL_DIR}" ; fi

if [ ! -d "$INSTALL_DIR/.git" ]; then
  read -r -p "REPO_URL Please Enter [${REPO_URL}]: " Red_REPO_URL
  if [ -n "${Red_REPO_URL}" ]; then REPO_URL="${Red_REPO_URL}" ; fi

  read -r -p "BRANCH Please Enter [${BRANCH}]: " Red_BRANCH
  if [ -n "${Red_BRANCH}" ]; then BRANCH="${Red_BRANCH}" ; fi
fi

# 設置場所を変えたときは、そこの .env のプロキシの設定を読み直す
setup_proxy "$INSTALL_DIR"

# 聞き直すとき、今の PUBLIC_URL が自動で設定したもの（控えと一致）なら、そのホスト（入力したホスト名など）を IP 欄の既定にする
if [ "$ASK" -eq 1 ] && [ -f "$INSTALL_DIR/.env" ]; then
  v=$(env_get PUBLIC_URL "$INSTALL_DIR/.env")
  cur_host=$(url_host "$v")
  # 今の設定が IP アドレスで、検出したものと違うときは、質問の前に両方を示す（IP アドレスが変わったことに気づけるように）
  if { [[ "$cur_host" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || [[ "$cur_host" == *:* ]]; } && [ "$cur_host" != "$IPADD" ] && [ "$IPADD" != localhost ]; then
    echo "今の設定のホスト: ${cur_host} ／ 検出した IP: ${IPADD}。IP アドレスが変わった場合は ${IPADD} を入力してください"
  fi
  if [ -n "$v" ] && [ "$v" = "$(sudo cat "${NCM_ENV_BACKUP_DIR:-/root/netconfig-manager-backup}/public-url-auto" 2>/dev/null || true)" ]; then
    [[ ! "$cur_host" =~ ^[A-Za-z0-9.:-]+$ ]] || IPADD="$cur_host"
  fi
fi
if [[ "$IPADD" == *:* ]]; then DEFAULT_URL_HOST="[$IPADD]"; else DEFAULT_URL_HOST="$IPADD"; fi

ask "IP Address Please Enter [${IPADD}]: " Red_IPADD
if [ -n "${Red_IPADD}" ]; then IPADD="${Red_IPADD}" ; fi
# URL と .env（sed の置き換え）に入れるので、ホスト名・IPv4・IPv6 の文字だけを許す
[[ "$IPADD" =~ ^[A-Za-z0-9.:-]+$ ]] || { echo "IP Address が不正です（英数字と . : - だけ）: $IPADD"; exit 1; }
# URL に入れるときのホストの書き方（IPv6 のアドレスは [ ] で囲む。囲まないと :ポート と区別できず、URL が壊れる）
if [[ "$IPADD" == *:* ]]; then URL_HOST="[$IPADD]"; else URL_HOST="$IPADD"; fi

# 2回目以降は .env の値を既定にする（Enter だけで今のポートを維持）
if [ -f "$INSTALL_DIR/.env" ]; then
  v=$(env_get HTTP_PORT "$INSTALL_DIR/.env"); [ -n "$v" ] && HTTP_PORT="$v"
  v=$(env_get HTTPS_PORT "$INSTALL_DIR/.env"); [ -n "$v" ] && HTTPS_PORT="$v"
fi

OLD_HTTP_PORT="$HTTP_PORT"   # 変更前のポート（PUBLIC_URL が自動で作った値かを調べる）
OLD_HTTPS_PORT="$HTTPS_PORT"

ask "HTTP_PORT Please Enter [${HTTP_PORT}]: " Red_HTTP_PORT
if [ -n "${Red_HTTP_PORT}" ]; then HTTP_PORT="${Red_HTTP_PORT}" ; fi
[[ "$HTTP_PORT" =~ ^[0-9]+$ ]] && [ "$HTTP_PORT" -ge 1 ] && [ "$HTTP_PORT" -le 65535 ] \
  || { echo "HTTP_PORT が不正です: $HTTP_PORT"; exit 1; }

# HTTPS は certs/ に証明書を置いたときだけ有効（scripts/import_cert.sh）。ポートは先に決めておく
ask "HTTPS_PORT Please Enter [${HTTPS_PORT}]: " Red_HTTPS_PORT
if [ -n "${Red_HTTPS_PORT}" ]; then HTTPS_PORT="${Red_HTTPS_PORT}" ; fi
[[ "$HTTPS_PORT" =~ ^[0-9]+$ ]] && [ "$HTTPS_PORT" -ge 1 ] && [ "$HTTPS_PORT" -le 65535 ] \
  || { echo "HTTPS_PORT が不正です: $HTTPS_PORT"; exit 1; }
[ "$HTTPS_PORT" != "$HTTP_PORT" ] || { echo "HTTPS_PORT と HTTP_PORT が同じです"; exit 1; }

# .env に引用符なしで書くと別の値として読まれる入力の理由を出す（問題が無ければ何も出さない。値は出さない）
env_input_problem() {
  case "$1" in
    *[[:cntrl:]]*) echo "改行・タブなどの制御文字があります" ;;
    *[[:space:]]*) echo "空白があります（前後の空白は消え、空白の後ろの # から先はコメントになります）" ;;
    *'$'*) echo "\$ があります（変数として展開されます）" ;;
    *\"*|*\'*) echo "引用符（\" '）があります（値の囲みとして扱われます）" ;;
    *\\*) echo "バックスラッシュ（\\）があります" ;;
  esac
}

FIRST_INSTALL=1
[ -f "$INSTALL_DIR/.env" ] && FIRST_INSTALL=0
if [ "$FIRST_INSTALL" -eq 1 ]; then
  while :; do
    read -r -p "ADMIN_USERNAME Please Enter [${ADMIN_USERNAME}]: " Red_ADMIN_USERNAME
    why=$(env_input_problem "$Red_ADMIN_USERNAME")
    [ -n "$why" ] || break
    echo "ADMIN_USERNAME は使えません: ${why}。入力し直してください"
  done
  if [ -n "${Red_ADMIN_USERNAME}" ]; then ADMIN_USERNAME="${Red_ADMIN_USERNAME}" ; fi

  # 初期のパスワードは、最後の案内で 1 回だけ表示する（ここ・途中のログには出さない。入力も画面に出さない）
  while :; do
    # IFS= : 前後の空白も受け取って、下の検査で知らせる（黙って取り除かない）
    IFS= read -r -s -p "ADMIN_PASSWORD Please Enter [Enter で自動生成]: " Red_ADMIN_PASSWORD
    echo
    why=$(env_input_problem "$Red_ADMIN_PASSWORD")
    [ -n "$why" ] || break
    echo "ADMIN_PASSWORD は使えません: ${why}。入力し直してください"
  done
  if [ -n "${Red_ADMIN_PASSWORD}" ]; then ADMIN_PASSWORD="${Red_ADMIN_PASSWORD}" ; fi
  [ "${#ADMIN_PASSWORD}" -ge 10 ] || { echo "ADMIN_PASSWORD は10文字以上にしてください"; exit 1; }

  read -r -p "SSH_HOST_KEY_POLICY Please Enter (tofu/strict) [${SSH_HOST_KEY_POLICY}]: " Red_POLICY
  if [ -n "${Red_POLICY}" ]; then SSH_HOST_KEY_POLICY="${Red_POLICY}" ; fi
  case "$SSH_HOST_KEY_POLICY" in tofu|strict) ;; *) echo "tofu か strict を指定してください"; exit 1 ;; esac
else
  echo "[INFO] 既存の $INSTALL_DIR/.env を使用します（暗号化キー・パスワードは変更しません）"
  # 既存の .env の Redis の認証（REDIS_PASSWORD）の文字を、何かを変える前に確かめる（使えない文字だと backend・worker・beat が
  # 設定のエラーで起動を繰り返す）。値は表示しない
  REDIS_PW_CUR=$(env_get REDIS_PASSWORD "$INSTALL_DIR/.env")
  if [ -n "$REDIS_PW_CUR" ] && ! [[ "$REDIS_PW_CUR" =~ ^[A-Za-z0-9._~-]+$ ]]; then
    echo "❌ .env の REDIS_PASSWORD に使えない文字があります（英数字と - . _ ~ だけ。値は表示していません）。"
    echo "   直してから、もう一度実行してください（パッケージ・.env・コンテナは何も変えていません）: bash $INSTALL_DIR/scripts/setup.sh"
    exit 1
  fi
  unset REDIS_PW_CUR
  if [ "$ASK" -eq 0 ]; then
    echo "[INFO] 更新モード: HTTP_PORT=${HTTP_PORT} / HTTPS_PORT=${HTTPS_PORT}（.env の設定のまま更新します）"
    echo "       ポートなどを変えるときは: bash $INSTALL_DIR/scripts/setup.sh --reconfigure"
  fi
fi

# テスト用の差し替え（本番では設定しない。tests/test_setup_script.py が、実際の /root・/etc に触れずに通すために使う）
#   NCM_ENV_BACKUP_DIR      .env のバックアップ先（既定 /root/netconfig-manager-backup）
#   NCM_SYSTEMD_UNIT_DIR    定期バックアップの systemd ユニットの置き場（既定 /etc/systemd/system）
#   NCM_LIBEXEC_DIR         定期バックアップが実行する backup.sh の root 所有の写しの置き場（既定 /usr/local/libexec/netconfig-manager）
ENV_BACKUP_DIR="${NCM_ENV_BACKUP_DIR:-/root/netconfig-manager-backup}"
SYSTEMD_UNIT_DIR="${NCM_SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
LIBEXEC_DIR="${NCM_LIBEXEC_DIR:-/usr/local/libexec/netconfig-manager}"
TS=$(date +%Y%m%d-%H%M%S)
FIRST_PENDING="$ENV_BACKUP_DIR/first-install-pending"

# =========================
# 依存チェック
# =========================
command -v sudo >/dev/null || { echo "sudo required"; exit 1; }

# OS ごとの違い（パッケージ・ファイアウォールなど）は scripts/lib/os.sh にまとめてある。
# setup.sh だけをダウンロードして実行した初回は、まだリポジトリが無く lib も無いので、
# git だけを先に入れてリポジトリを取得してから読み込む（OS の判定は lib の 1 か所だけにしている）
OS_LIB=""
# リポジトリの中の setup.sh（上の階層に docker-compose.prod.yml がある）はすぐ隣の lib を、
# リポジトリの外に置いた setup.sh は $INSTALL_DIR の lib だけを見る（無関係な場所の lib を読まないため）
if [ -f "$SCRIPT_DIR/../docker-compose.prod.yml" ]; then LIB_CAND="$SCRIPT_DIR/lib/os.sh"; else LIB_CAND="$INSTALL_DIR/scripts/lib/os.sh"; fi
if [ -f "$LIB_CAND" ]; then OS_LIB="$LIB_CAND"; fi
if [ -z "$OS_LIB" ]; then
  # 初回（lib もリポジトリも無い）: clone の前に、明らかに対象外の OS なら止める
  # （この時点では lib が読めないので、ID・ID_LIKE を軽く見るだけ。詳しい判定は lib が行う）
  BOOT_REL="${NCM_OS_RELEASE_FILE:-/etc/os-release}"
  BOOT_IDS=$( (sed -n -e 's/^ID=//p' -e 's/^ID_LIKE=//p' "$BOOT_REL" 2>/dev/null || true) | tr -d '"\r' | tr '[:upper:]' '[:lower:]' | tr '\n' ' ')
  case " $BOOT_IDS " in
    *" rhel "*|*" rocky "*|*" almalinux "*|*" centos "*|*" fedora "*|*" ubuntu "*|*" debian "*) ;;
    *) echo "対象外の OS です（${BOOT_IDS:-判定できません}）。対応しているのは AlmaLinux / RHEL 10 系と Ubuntu 24.04 LTS です"; exit 1 ;;
  esac
  echo "[INFO] OS の共通部品（scripts/lib/os.sh）が無いため、先に git を入れてソースを取得します"
  if ! command -v git >/dev/null; then
    if command -v apt-get >/dev/null; then
      ncm_sudo_out apt-get update
      ncm_sudo_out env DEBIAN_FRONTEND=noninteractive apt-get install -y git
    elif command -v dnf >/dev/null; then
      ncm_sudo_out dnf install -y git
    else
      echo "git が見つかりません。git を入れてから再実行してください"; exit 1
    fi
  fi
  if [ -d "$INSTALL_DIR/.git" ]; then
    pull_source "$INSTALL_DIR"
  else
    echo "[INFO] Cloning $REPO_URL ($BRANCH) into $INSTALL_DIR..."
    echo "       （プライベートリポジトリの場合、Password には GitHub の Personal Access Token を入力）"
    sudo mkdir -p "$(dirname "$INSTALL_DIR")"
    ncm_sudo_out git clone --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
  fi
  PULLED_DIR="$INSTALL_DIR"  # 取得済み（後の「ソース取得」では繰り返さない）
  # 取得したリポジトリのプロキシの部品を読み、以後は .env の設定・形式の検査・追加の CA も使う
  load_proxy_lib "$INSTALL_DIR/scripts/lib/proxy.sh"
  setup_proxy "$INSTALL_DIR"
  OS_LIB="$INSTALL_DIR/scripts/lib/os.sh"
  [ -r "$OS_LIB" ] || sudo test -r "$OS_LIB" || { echo "$OS_LIB が見つかりません"; exit 1; }
fi
# shellcheck source=lib/os.sh
if [ -r "$OS_LIB" ]; then . "$OS_LIB"; else . <(sudo cat "$OS_LIB"); fi
# コンテナのビルドと作り直し（import_cert.sh・restore.sh と共通。無い＝古いチェックアウトなら、下の compose_build・compose_up が従来の手順で行う）
COMPOSE_LIB="$(dirname "$OS_LIB")/compose.sh"
# shellcheck source=lib/compose.sh
if [ -r "$COMPOSE_LIB" ]; then . "$COMPOSE_LIB"; elif sudo test -r "$COMPOSE_LIB" 2>/dev/null; then . <(sudo cat "$COMPOSE_LIB"); fi

echo "[INFO] OS: ${NCM_OS_PRETTY:-不明}（${NCM_OS_FAMILY}）"
if [ "$NCM_OS_LEVEL" = "unsupported" ]; then echo "対象外の OS です: $NCM_OS_NOTE"; exit 1; fi
[ -z "$NCM_OS_NOTE" ] || echo "[WARN] $NCM_OS_NOTE"
ncm_require_pkg_manager || exit 1
# 追加で信頼する CA が OS に登録されていなさそうなら、登録の手順を表示する（OS の信頼の設定は変えない）
px ca_check

# =========================
# 必要パッケージのインストール（git / podman / podman-compose）
# =========================
echo "[INFO] Checking packages..."
PKGS=()
command -v git            >/dev/null || PKGS+=(git)
command -v podman         >/dev/null || PKGS+=(podman)
command -v podman-compose >/dev/null || PKGS+=(podman-compose)
command -v curl           >/dev/null || PKGS+=(curl)
# Ubuntu は、コンテナ同士が名前で引けるようにするためのもの（netavark など）も確かめる
EXTRA_PKGS=()
mapfile -t EXTRA_PKGS < <(ncm_extra_packages)
PKGS+=("${EXTRA_PKGS[@]}")
if [ ${#PKGS[@]} -gt 0 ]; then
  echo "[INFO] Installing ${PKGS[*]}..."
  ncm_install_packages "${PKGS[@]}" || { px fail_hint "パッケージの導入"; exit 1; }
else
  echo "[INFO] git / podman / podman-compose are already installed"
fi

# =========================
# ソース取得（初回: clone / 2回目以降: pull）
# =========================
if [ "$PULLED_DIR" = "$INSTALL_DIR" ]; then
  echo "[INFO] Source is up to date ($(git -C "$INSTALL_DIR" log -1 --format='%h %s' 2>/dev/null || sudo git -C "$INSTALL_DIR" log -1 --format='%h %s' 2>/dev/null || echo "$INSTALL_DIR"))"
elif [ -d "$INSTALL_DIR/.git" ]; then
  echo "[INFO] Updating source ($INSTALL_DIR)..."
  pull_source "$INSTALL_DIR" || { px fail_hint "ソースの更新（git pull）"; exit 1; }
else
  echo "[INFO] Cloning $REPO_URL ($BRANCH) into $INSTALL_DIR..."
  echo "       （プライベートリポジトリの場合、Password には GitHub の Personal Access Token を入力）"
  sudo mkdir -p "$(dirname "$INSTALL_DIR")"
  ncm_sudo_out git clone --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR" || { px fail_hint "ソースの取得（git clone）"; exit 1; }
fi
cd "$INSTALL_DIR"
[ -f "$COMPOSE_FILE" ] || { echo "$INSTALL_DIR/$COMPOSE_FILE が見つかりません"; exit 1; }
# 環境変数 OUTBOUND_CA_FILE でホスト上の CA を渡されたときは、certs-outbound/ へ写す（アプリも使う置き場所）
px import_ca || exit 1

# =========================
# 導入前チェック（check_env.sh があれば実行）
# =========================
# 更新時は自分のコンテナがポートを使用中で NG と誤判定されるため、初回のみ実行する
if [ "$FIRST_INSTALL" -eq 0 ]; then
  echo "[INFO] Update mode: skipping pre-install check"
elif [ -f scripts/check_env.sh ]; then
  echo "[INFO] Running pre-install check..."
  CHECK_ARGS=(-m prod)
  CHECK_CA=$(px ca_path || true)
  [ -z "$CHECK_CA" ] || CHECK_ARGS+=(-c "$CHECK_CA")  # 追加の CA（まだ .env が無いので引数で渡す）
  CHECK_ARGS+=(-p "$HTTP_PORT" -s "$HTTPS_PORT")  # 実際に使うポートの衝突を調べる
  if ! ncm_sudo_out bash scripts/check_env.sh "${CHECK_ARGS[@]}" | sed 's/^/       /'; then
    read -r -p "チェックで NG がありました。続行しますか？ [y/N]: " Red_CONT
    [ "${Red_CONT}" = "y" ] || [ "${Red_CONT}" = "Y" ] || { echo "中止しました"; exit 1; }
  fi
fi

# =========================
# .env 作成（初回のみ。既存の .env は絶対に上書きしない）
# =========================
# .env が無いのに DB データ（ボリューム）が残っている場合、新しいパスワードでは
# 既存DBに接続できず、機器パスワードも復号できないため、ここで止める
PROJECT_NAME=$(basename "$INSTALL_DIR")
# .env のバックアップ（root のみ読める場所へ）。.env を作った直後、または更新で最初に変える前に取る
backup_env() {
  if declare -F ncm_backup_env >/dev/null; then
    ncm_backup_env "$INSTALL_DIR/.env" "$ENV_BACKUP_DIR" "$TS"  # lib/os.sh（import_cert.sh と共通）
  else
    # lib が古い（リポジトリの外に置いた新しい setup.sh を、古いチェックアウトに対して実行した場合）: 従来の手順
    echo "[INFO] Backing up .env..."
    sudo mkdir -p "$ENV_BACKUP_DIR"
    sudo chmod 700 "$ENV_BACKUP_DIR"
    sudo install -m 600 "$INSTALL_DIR/.env" "$ENV_BACKUP_DIR/env-$TS"
  fi
}
# コンテナのビルドと作り直し（scripts/lib/compose.sh。lib が古いときだけ従来の手順をここで行う。実行するコマンドは同じ）
compose_build() {
  if declare -F ncm_compose_build >/dev/null; then ncm_compose_build "$INSTALL_DIR" "$COMPOSE_FILE"; return; fi
  px stage_build_ca "$INSTALL_DIR" || return 1
  ncm_sudo_out env OS_UPGRADE="$(date +%Y%m%d)" podman-compose -f "$COMPOSE_FILE" build 2>&1 | redact_out
}
compose_up() {
  if declare -F ncm_compose_up >/dev/null; then ncm_compose_up "$INSTALL_DIR" "$COMPOSE_FILE"; return; fi
  local up_env=()
  if declare -F ncm_proxy_is_set >/dev/null && ncm_proxy_is_set; then
    up_env=(-u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u no_proxy -u NO_PROXY)
  fi
  sudo env "${up_env[@]}" OS_UPGRADE="$(date +%Y%m%d)" podman-compose -f "$COMPOSE_FILE" up -d --force-recreate 2>&1 | redact_out
}
compose_fail_hint() { # $1 = 段階 $2 = いまの状態
  if declare -F ncm_compose_fail_hint >/dev/null; then
    ncm_compose_fail_hint "$1" "$INSTALL_DIR" "$COMPOSE_FILE" "bash $INSTALL_DIR/scripts/setup.sh" "$2"
  else
    echo "❌ 「$1」で止まりました。ログ: cd $INSTALL_DIR && sudo podman-compose -f $COMPOSE_FILE logs --tail 50 backend / 再実行: bash $INSTALL_DIR/scripts/setup.sh"
  fi
}
# アプリのボリュームの所有者を、アプリを動かす利用者（uid 10001。#38）に合わせる（scripts/lib/compose.sh。lib が古ければ何もしない）
#   以前の版は backend・worker・beat が root で動いていたので、既存のボリュームの中身は root の持ち物。合っていれば何もしない
#   （何度実行しても同じ結果）。合わせるときは、その間に古いコンテナが root の持ち物のファイルを作らないよう、先にアプリの
#   コンテナを止める（DB・Redis・画面は止めない）。失敗したら、アプリのコンテナを止めたまま 1 を返す（中途半端な所有者のまま
#   動かさない）。OWNER_STOPPED=1: この関数がアプリのコンテナを止めた
# アプリのコンテナを探す（#38）。podman-compose は、label の com.docker.compose.project.working_dir（compose ファイルのある場所）と
# com.docker.compose.project（プロジェクト名。既定は場所の名前を小文字にして [^-_a-z0-9] を除いたもの）を、リンクをたどった
# 実際の場所（realpath）から決める。設置場所がリンクのこともあるので、書いたままの場所と実際の場所の両方で探す
#   1. サービスの label と working_dir の label（設置場所・その実際の場所）
#   2. 1 で見つからなければ（label が無い版など）、サービスの label とプロジェクト名の label（設置場所の名前・その podman-compose の
#      付け方・実際の場所の名前の付け方）
#   名前がずれた環境（COMPOSE_PROJECT_NAME・compose の name:）では 2 では見つからないので、1 を先に使う
ncm_norm_project() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -cd -- '-_a-z0-9'; }
APP_DIR_REAL=$(cd "$INSTALL_DIR" 2>/dev/null && pwd -P || true)
APP_WORKDIRS=("$INSTALL_DIR")
[ -z "$APP_DIR_REAL" ] || [ "$APP_DIR_REAL" = "$INSTALL_DIR" ] || APP_WORKDIRS+=("$APP_DIR_REAL")
APP_PROJECTS=("$PROJECT_NAME")
for _p in "$(ncm_norm_project "$PROJECT_NAME")" "$(ncm_norm_project "$(basename "${APP_DIR_REAL:-$INSTALL_DIR}")")"; do
  [ -z "$_p" ] || [[ " ${APP_PROJECTS[*]} " == *" $_p "* ]] || APP_PROJECTS+=("$_p")
done
unset _p
# 見つかったコンテナの ID をすべて出す（引数: [-a] サービス名。-a: 止まっているものも）
app_ct_ids() {
  local q=-q w p ids=""
  [ "${1:-}" != -a ] || { q=-aq; shift; }
  for w in "${APP_WORKDIRS[@]}"; do
    ids+=$(sudo podman ps $q --filter "label=com.docker.compose.service=$1" \
             --filter "label=com.docker.compose.project.working_dir=$w" 2>/dev/null || true)$'\n'
  done
  if [ -z "${ids//[[:space:]]/}" ]; then
    for p in "${APP_PROJECTS[@]}"; do
      ids+=$(sudo podman ps $q --filter "label=com.docker.compose.service=$1" \
               --filter "label=com.docker.compose.project=$p" 2>/dev/null || true)$'\n'
    done
  fi
  printf '%s' "$ids" | sed '/^[[:space:]]*$/d' | awk '!seen[$0]++'
}
# 1 つ（引数: [-a] サービス名。見つからなければ空）
find_app_ct() { app_ct_ids "$@" | head -1; }
# podman-compose が実際に使っているプロジェクト名（ボリュームの名前の前半）。この設置場所の backend のコンテナ（止まっているものも）の
# label から読む。動いているものを優先し、名前が 1 つに決まらない（違う名前が複数・値が異常・複数行）ときは、設置場所の名前に戻す
# （コンテナが無い新規の導入も、設置場所の名前＝ backup.sh・restore.sh と同じ決め方）
app_project_name() {
  local ct v running names_run=() names_all=() bad=0 n
  while IFS= read -r ct; do
    [ -n "$ct" ] || continue
    v=$(sudo podman inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$ct" 2>/dev/null | tr -d '\r' || true)
    if [ "$(printf '%s\n' "$v" | wc -l)" -ne 1 ] || ! [[ "$v" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then bad=1; continue; fi
    running=$(sudo podman inspect -f '{{.State.Running}}' "$ct" 2>/dev/null | head -1 || true)
    [[ " ${names_all[*]} " == *" $v "* ]] || names_all+=("$v")
    [ "$running" != true ] || [[ " ${names_run[*]} " == *" $v "* ]] || names_run+=("$v")
  done < <(app_ct_ids -a backend)
  if [ "$bad" -eq 1 ]; then printf '%s' "$PROJECT_NAME"; return 0; fi
  [ ${#names_run[@]} -eq 0 ] || names_all=("${names_run[@]}")
  n=${#names_all[@]}
  if [ "$n" -eq 1 ]; then printf '%s' "${names_all[0]}"; return 0; fi
  if [ "$n" -gt 1 ]; then
    echo "[WARN] この設置場所の backend のコンテナに、違うプロジェクト名が複数あります（${names_all[*]}）。設置場所の名前（$PROJECT_NAME）を使います" >&2
  fi
  printf '%s' "$PROJECT_NAME"
}
OWNER_STOPPED=0
OWNER_PROJECT=""
migrate_owner() {
  declare -F ncm_app_owner_pending >/dev/null || return 0
  local pending ids vol mp state="何も変えていません（動いているコンテナはそのまま）"
  # ボリュームの名前は、既存のコンテナの label のプロジェクト名から決める（設置場所の名前とずれた環境でも、実際のボリュームを見る）
  OWNER_PROJECT=$(app_project_name)
  if [ "$OWNER_PROJECT" != "$PROJECT_NAME" ]; then
    echo "[WARN] podman-compose のプロジェクト名（$OWNER_PROJECT）が、設置場所の名前（$PROJECT_NAME）と違います。ボリュームは ${OWNER_PROJECT}_config_repo などを使います"
    echo "       （backup.sh はコンテナの label から名前を求めます。restore.sh・collect_logs.sh は設置場所の名前で探すので、手で実行するときは PROJECT_NAME=$OWNER_PROJECT を付けてください）"
  fi
  if ! pending=$(ncm_app_owner_pending "$OWNER_PROJECT"); then
    owner_fail_hint "$state"; return 1
  fi
  [ -n "$pending" ] || return 0
  echo "[INFO] ボリュームの所有者を、アプリを動かす利用者（uid ${NCM_APP_UID}・gid ${NCM_APP_GID}）に合わせます（root で動いていた版からの更新で 1 回だけ）"
  if ! ids=$(ncm_app_containers "$OWNER_PROJECT"); then
    echo "❌ アプリのコンテナを調べられませんでした（podman ps）"; owner_fail_hint "$state"; return 1
  fi
  ids=$(printf '%s\n' "$ids" | sed '/^$/d' | tr '\n' ' ')
  if [ -n "${ids// /}" ]; then
    echo "[INFO]   合わせている間、アプリのコンテナ（backend・worker・beat。止まっているものも）を止めます（DB・Redis・画面は動いたまま）"
    # shellcheck disable=SC2086  # ID は空白区切りで渡す
    if ! sudo podman stop $ids >/dev/null; then
      echo "❌ アプリのコンテナを止められませんでした"
      owner_fail_hint "アプリのコンテナの一部が止まっている可能性があります（所有者はまだ変えていません）"; return 1
    fi
    OWNER_STOPPED=1
  fi
  state="アプリのコンテナ（backend・worker・beat）は止めたままです（DB・Redis・画面は動いています。データは消していません）"
  while IFS=$'\t' read -r vol mp; do
    [ -n "$vol" ] || continue
    echo "[INFO]   $vol"
    if ! ncm_app_owner_fix "$vol" "$mp"; then
      echo "❌ ボリューム $vol（$mp）の所有者を合わせられませんでした"
      owner_fail_hint "$state。$vol の所有者は途中まで変わっている可能性があります（もう一度実行すれば続きから合わせます）"
      return 1
    fi
  done <<< "$pending"
  echo "[INFO] ボリュームの所有者を合わせました"
}
owner_fail_hint() { # $1 = いまの状態
  echo ""
  echo "❌ 「ボリュームの所有者の移行（root → uid ${NCM_APP_UID:-10001}）」で止まりました"
  echo "   いまの状態: $1"
  echo "   確かめ方: sudo podman volume ls / sudo podman volume inspect -f '{{.Mountpoint}}' ${OWNER_PROJECT:-$PROJECT_NAME}_config_repo（ほかに ssh_data・terminal_logs）"
  echo "             ディスクの空き・読み取り専用でないか（df -h / mount）"
  echo "   原因を直したら、もう一度実行してください（済んだボリュームは飛ばします）: bash $INSTALL_DIR/scripts/setup.sh"
  echo "   前の版へ戻すときは: docs/operations.md「前の版へ戻す」（所有者を root へ戻す手順があります）"
}
# 外部への接続で追加で信頼する CA（certs-outbound/。コンテナへ読み取り専用で渡す）を、root 以外で動くアプリが読めるようにする（#38）
#   CA の証明書は秘密ではないので、ほかの人が読めない .pem・.crt・.cer と、.env の OUTBOUND_CA_FILE が指すファイルには読む権限を足す。秘密鍵らしいもの（PRIVATE KEY を含む）は変えずに知らせる
outbound_ca_readable() {
  local d="$INSTALL_DIR/certs-outbound" f mode
  sudo test -d "$d" || return 0
  mode=$(sudo stat -c %a "$d" 2>/dev/null || true)
  if [[ "$mode" =~ ^[0-7]+$ ]] && [ $(( 8#$mode & 8#005 )) -ne 5 ]; then
    if sudo chmod o+rx "$d"; then echo "[INFO] certs-outbound/ をアプリ（root 以外）がたどれるようにしました（権限 $mode → o+rx）"
    else echo "[WARN] certs-outbound/ にたどる権限を付けられませんでした。手で直してください: sudo chmod o+rx $d"; fi
  fi
  # 対象: certs-outbound/ の直下の .pem・.crt・.cer ＋ .env の OUTBOUND_CA_FILE が指すファイル（拡張子は問わない）。重複は 1 回だけ
  local named="" seen=$'\n' v
  v=$(env_get OUTBOUND_CA_FILE "$INSTALL_DIR/.env" 2>/dev/null || true)
  v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"   # 前後の空白を取り除く（アプリの strip と同じ）
  v="${v#/etc/netconfig/outbound/}"   # コンテナの中のパスの書き方（アプリの resolve_ca_path と同じ読み替え）
  # 名前だけ（アプリの _CA_NAME と同じ形。/ を含む値・. ・.. は、アプリ・proxy.sh と同じく対象にしない）。シンボリックリンクは権限を変えない
  if [[ "$v" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] && sudo test -f "$d/$v" && ! sudo test -L "$d/$v"; then
    named="$d/$v"
  fi
  while IFS= read -r -d '' f; do
    case "$seen" in *$'\n'"$f"$'\n'*) continue ;; esac
    seen+="$f"$'\n'
    mode=$(sudo stat -c %a "$f" 2>/dev/null || true)
    [[ "$mode" =~ ^[0-7]+$ ]] || continue
    [ $(( 8#$mode & 8#004 )) -eq 0 ] || continue
    if sudo grep -q "PRIVATE KEY" "$f"; then
      echo "[WARN] certs-outbound/$(basename "$f") はアプリ（root 以外）が読めませんが、秘密鍵を含むようなので権限を変えません。"
      echo "       CA の証明書だけを置いてください（docs/configuration.md の OUTBOUND_CA_FILE）"
      continue
    fi
    # 確かめてから chmod するまでの間に、シンボリックリンクへ差し替えられていないかをもう一度確かめる
    if sudo test -L "$f" || ! sudo test -f "$f"; then
      echo "[WARN] certs-outbound/$(basename "$f") がシンボリックリンクに変わったようなので、権限を変えません。"
      continue
    fi
    if sudo chmod o+r "$f"; then
      echo "[INFO] certs-outbound/$(basename "$f") をアプリ（root 以外）が読めるようにしました（CA の証明書は秘密ではないため。権限 $mode → o+r）"
    else
      echo "[WARN] certs-outbound/$(basename "$f") に読む権限を付けられませんでした（アプリが読めず、外部への HTTPS の接続が失敗します）。"
      echo "       手で直してください: sudo chmod o+r $f"
    fi
  done < <({ sudo find "$d" -maxdepth 1 -type f \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' \) -print0
           [ -z "$named" ] || printf '%s\0' "$named"; })
  return 0
}
# ボリュームの名前は podman-compose が正規化した名前になるので、考えられる名前（APP_PROJECTS）の全部で調べる
OLD_DB_VOLUME=""
if [ "$FIRST_INSTALL" -eq 1 ]; then
  for p in "${APP_PROJECTS[@]}"; do
    if sudo podman volume exists "${p}_postgres_data" 2>/dev/null; then OLD_DB_VOLUME="${p}_postgres_data"; break; fi
  done
fi
if [ -n "$OLD_DB_VOLUME" ]; then
  echo ""
  echo "⚠ .env がありませんが、既存のデータベース（ボリューム ${OLD_DB_VOLUME}）が残っています。"
  echo "  バックアップした .env があれば $INSTALL_DIR/.env に戻してから再実行してください。"
  echo "  （バックアップ: $ENV_BACKUP_DIR/ ）"
  echo "  データを捨てて作り直す場合: sudo podman-compose -f $COMPOSE_FILE down -v を実行してから再実行"
  exit 1
fi
if [ "$FIRST_INSTALL" -eq 1 ]; then
  echo "[INFO] Creating .env..."
  POSTGRES_PASSWORD=$(gen_secret 32)
  SECRET_KEY=$(gen_secret 64)
  DEVICE_ENCRYPTION_KEY=$(gen_fernet_key)
  # Redis の認証（新規の導入だけ。英数字だけ＝ URL にそのまま入れられる）。既存の環境には足さない（docs/security.md「Redis の認証」）
  REDIS_PASSWORD=$(gen_secret 32)

  TMP_ENV=$(mktemp)
  chmod 600 "$TMP_ENV"
  cat > "$TMP_ENV" <<EOF
# NetConfig Manager 設定（setup.sh が $TS に生成）
# ※ DEVICE_ENCRYPTION_KEY を失うと登録済みの機器・踏み台・認証情報プロファイルのパスワードを復号できなくなります
POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
SECRET_KEY=${SECRET_KEY}
DEVICE_ENCRYPTION_KEY=${DEVICE_ENCRYPTION_KEY}
# 初期管理者（最初のログインでパスワードの変更を求める）。作成後は使われないので、ADMIN_PASSWORD の行は消してかまわない
ADMIN_USERNAME=${ADMIN_USERNAME}
ADMIN_PASSWORD=${ADMIN_PASSWORD}
# Redis の認証（英数字と - . _ ~ だけ）
REDIS_PASSWORD=${REDIS_PASSWORD}
SSH_HOST_KEY_POLICY=${SSH_HOST_KEY_POLICY}
ALLOWED_ORIGINS=
HTTP_PORT=${HTTP_PORT}
HTTPS_PORT=${HTTPS_PORT}
PUBLIC_URL=
EOF
  # 環境変数で渡されたプロキシ・追加の CA（空の値は書かない）
  px env_lines >> "$TMP_ENV"
  # 初回の完了の印: 最後まで進むまで残す（途中で失敗した再実行で、初期管理者のパスワードの確かめ方を案内する）。
  # .env より先に作る（.env だけができて印が無い、を避ける）。案内のためだけのものなので、失敗しても止めない
  { sudo mkdir -p "$ENV_BACKUP_DIR" && sudo chmod 700 "$ENV_BACKUP_DIR" \
      && printf '%s\n' "$INSTALL_DIR" | sudo tee "$FIRST_PENDING" >/dev/null; } \
    || echo "[WARN] 初回の完了の印（$FIRST_PENDING）を作れませんでした（導入は続けます）"
  sudo install -m 600 -o root -g root "$TMP_ENV" "$INSTALL_DIR/.env"
  rm -f "$TMP_ENV"
  backup_env
  px saved_notice
else
  # .env を変える前に、まずバックアップを取る（壊れる前の内容を必ず残すため）
  backup_env
  # HTTP_PORT・HTTPS_PORT だけは入力値を反映する（値が同じなら .env は書き換えない）
  for kv in "HTTP_PORT=${HTTP_PORT}" "HTTPS_PORT=${HTTPS_PORT}"; do
    k="${kv%%=*}"
    if sudo grep -q "^${k}=" .env; then
      [ "$(env_get "$k" .env)" = "${kv#*=}" ] || sudo sed -i "s/^${k}=.*/${kv}/" .env
    else
      ncm_env_append .env "$kv"
    fi
  done
  # 環境変数で渡されたプロキシ・追加の CA で、.env にキーが無いものだけを足す（既存の行は変えない）
  px save_missing .env
  # Redis の認証（REDIS_PASSWORD）: 既存の環境には勝手に足さない（手で podman-compose up している環境で、redis とアプリの
  # 設定が食い違わないように）。--reconfigure のときだけ聞いて足す（この後、redis とアプリのコンテナを一緒に作り直す）
  if [ -z "$(env_get REDIS_PASSWORD .env)" ]; then
    Red_REDIS=""
    if [ "$ASK" -eq 1 ]; then
      read -r -p "Redis の認証を有効にしますか？（REDIS_PASSWORD を作って .env に足します） [y/N]: " Red_REDIS || true
    fi
    if [ "$Red_REDIS" = "y" ] || [ "$Red_REDIS" = "Y" ]; then
      # 空の行（REDIS_PASSWORD=）があれば除いてから足す。値は標準入力で渡す（sudo のコマンドライン・ログに出さない）
      # CRLF の .env（REDIS_PASSWORD=\r）も空の行として扱う。値のある行には触れない（既存の値は変えない）
      ! sudo grep -qE $'^REDIS_PASSWORD=\r?$' .env || sudo sed -i $'/^REDIS_PASSWORD=\r\\{0,1\\}$/d' .env
      ncm_env_append .env "REDIS_PASSWORD=$(gen_secret 32)"
      echo "[INFO] Redis の認証を有効にします（.env に REDIS_PASSWORD を足しました。redis とアプリのコンテナを作り直します）"
    else
      echo "[INFO] Redis の認証は未設定です（今までどおり認証なし）。有効にするには: bash $INSTALL_DIR/scripts/setup.sh --reconfigure で y を選ぶ"
      echo "       （docs/security.md「Redis の認証」）"
    fi
  fi
  # 初期管理者の作成が済んだあとも .env に ADMIN_PASSWORD が残っている（setup.sh は .env の既存の値を変えない）
  if [ -n "$(env_get ADMIN_PASSWORD .env)" ]; then
    # 残っていること自体の害は小さい（利用者がいる DB では使われない）。危ないのは、初期管理者がまだそのパスワードのときだけ
    echo "[INFO] .env に ADMIN_PASSWORD（初期管理者の最初のパスワード）が残っています（利用者がいる DB では使われません）。"
    echo "       消すのは、初期管理者が最初のパスワードの変更を済ませ、新しいパスワードを控えてから（ほかにも管理者がいれば、なお安心）。"
    echo "       まだ変えていなければ、画面の「システム状態」の「通信の設定の注意」が注意を出します"
  fi
fi

# =========================
# ファイアウォールのポート開放（RHEL 系: firewalld / Ubuntu: ufw が有効なときだけ）
# =========================
echo "[INFO] Configuring firewall..."
ncm_firewall_open "$HTTP_PORT" "$HTTPS_PORT"

# =========================
# コンテナのビルド・起動
# =========================
# HTTPS の証明書置き場（コンテナにマウントするため、無ければ作る）
sudo install -d -m 755 "$INSTALL_DIR/certs"
HTTPS_ENABLED=0
sudo test -s "$INSTALL_DIR/certs/server.crt" && sudo test -s "$INSTALL_DIR/certs/server.key" && HTTPS_ENABLED=1

# 通知に付ける画面へのリンク（PUBLIC_URL）。未設定のときは IP アドレスとポートから設定する。設定を聞き直して（--reconfigure）
# IP アドレスかポートを実際に変えたときは、変更前の設定から自動で作った値なら新しい値にする。手で変えた値は変えずに知らせる。
# 変えていなければ（全部 Enter）触れない
if [ "$HTTPS_ENABLED" -eq 1 ]; then
  if [ "$HTTPS_PORT" = "443" ]; then AUTO_URL="https://${URL_HOST}"; else AUTO_URL="https://${URL_HOST}:${HTTPS_PORT}"; fi
else
  if [ "$HTTP_PORT" = "80" ]; then AUTO_URL="http://${URL_HOST}"; else AUTO_URL="http://${URL_HOST}:${HTTP_PORT}"; fi
fi
remember_url() { ! declare -F ncm_public_url_remember >/dev/null || ncm_public_url_remember "$ENV_BACKUP_DIR" "$AUTO_URL"; }
set_public_url() {
  if sudo grep -q '^PUBLIC_URL=' "$INSTALL_DIR/.env"; then
    sudo sed -i "s|^PUBLIC_URL=.*|PUBLIC_URL=${AUTO_URL}|" "$INSTALL_DIR/.env"
  else
    ncm_env_append "$INSTALL_DIR/.env" "PUBLIC_URL=${AUTO_URL}"
  fi
  remember_url
}
CUR_URL=$(sudo sed -n 's/^PUBLIC_URL=//p' "$INSTALL_DIR/.env" | tail -1)
if [ -z "$CUR_URL" ]; then
  set_public_url
  echo "[INFO] PUBLIC_URL=${AUTO_URL}（通知のリンク先。変更する場合は .env を編集）"
elif [ "$ASK" -eq 1 ] && declare -F ncm_public_url_is_auto >/dev/null; then
  CUR_URL=$(env_get PUBLIC_URL "$INSTALL_DIR/.env")
  URL_INPUT_CHANGED=0
  if [ "$URL_HOST" != "$DEFAULT_URL_HOST" ] || [ "$HTTP_PORT" != "$OLD_HTTP_PORT" ] || [ "$HTTPS_PORT" != "$OLD_HTTPS_PORT" ]; then
    URL_INPUT_CHANGED=1
  fi
  OLD_AUTO_HTTPS=""   # HTTPS が有効なときだけ、https の URL も自動の値の候補にする
  [ "$HTTPS_ENABLED" -eq 0 ] || OLD_AUTO_HTTPS="$OLD_HTTPS_PORT"
  if [ "$CUR_URL" = "$AUTO_URL" ]; then
    remember_url
  elif [ "$URL_INPUT_CHANGED" -eq 0 ] || [ -z "$CUR_URL" ]; then
    :
  elif ncm_public_url_is_auto "$CUR_URL" "$ENV_BACKUP_DIR" "$OLD_HTTP_PORT" "$OLD_AUTO_HTTPS" "$DEFAULT_URL_HOST" "$DETECTED_HOST"; then
    set_public_url
    echo "[INFO] PUBLIC_URL を ${AUTO_URL} に更新しました（通知のリンク先。前の値は自動で設定したもの）"
  else
    echo "[WARN] PUBLIC_URL（${CUR_URL}）は自動で設定した値と違うため、変えません（通知のリンク先）。"
    echo "       今の設定の URL は ${AUTO_URL} です。合わせるときは $INSTALL_DIR/.env を編集して setup.sh を実行してください"
  fi
fi

echo "[INFO] Building and starting containers (初回は数分かかります)..."
# podman-compose は compose ファイルが変わらない限り既存コンテナを作り直さない
# （イメージだけ更新しても古いコンテナが動き続ける）ため、ビルド後に必ず再作成する。
# ボリューム（DB・コンフィグ履歴）は保持される
#
# イメージを取り直す（#18）: 一度ダウンロードしたイメージは、タグ（postgres:16-alpine など）の中身が新しくなっても
# 自動では取り直されない。DB・Redis のイメージと、ビルドの土台（python・node・nginx）を毎回取り直し、
# セキュリティ修正を取り込む。取り直せなくても（インターネットに出られない等）手元のイメージで続ける
IMAGES=$( { sed -n 's#^[[:space:]]*image:[[:space:]]*\([^[:space:]]*\).*#\1#p' "$INSTALL_DIR/$COMPOSE_FILE"
            sed -n 's#^FROM[[:space:]]\{1,\}\([^[:space:]]*\).*#\1#p' "$INSTALL_DIR/backend/Dockerfile" "$INSTALL_DIR/frontend/Dockerfile"
          } | grep '/' | sort -u )
PULL_FAILED=()
for img in $IMAGES; do
  echo "[INFO] Pulling $img ..."
  if ! ncm_sudo_out podman pull -q "$img" >/dev/null; then
    echo "[WARN] $img を取り直せませんでした（手元のイメージで続けます）"
    PULL_FAILED+=("$img")
  fi
done
[ ${#PULL_FAILED[@]} -eq 0 ] || px fail_hint "イメージの取得（podman pull）"
# ビルド（追加の CA の build-ca/ への配置・OS_UPGRADE・プロキシの引き継ぎ・出力の伏せ字）は scripts/lib/compose.sh（import_cert.sh・restore.sh と共通）
# 出力は伏せ字のフィルタに通す（終了コードは podman-compose のもの。pipefail）
compose_build || { rc=$?; px fail_hint "コンテナのビルド"; compose_fail_hint "コンテナのビルド" "ビルドの前と同じ（動いているコンテナはそのまま）"; exit "$rc"; }
# アプリ（backend・worker・beat）は root 以外（uid 10001）で動く（#38）。作り直す前に、既存のボリュームの所有者を合わせる。
# 失敗したら作り直さずに止める（root の持ち物のまま新しいコンテナを動かさない）
outbound_ca_readable
migrate_owner || exit 1
# 起動には渡さない（podman は既定で、起動したプロセスのプロキシの環境変数をコンテナにも渡すため。認証情報が
# podman inspect に残り、内向きの通信までプロキシへ向かう）。アプリは .env の OUTBOUND_PROXY だけを使う
compose_up || { rc=$?; compose_fail_hint "コンテナの作り直し（up -d --force-recreate）" "イメージは新しくなったが、コンテナの一部が古いまま、または止まっている可能性があります"; exit "$rc"; }
# 初回の起動で新しく作られたボリュームも確かめる（新しいボリュームは、イメージの置き場所の所有者＝ uid 10001 を引き継ぐはずだが、
# そうならない環境でも動くように。合わせたときは、止めたアプリのコンテナをもう一度作り直す）
OWNER_STOPPED=0
migrate_owner || exit 1
if [ "$OWNER_STOPPED" -eq 1 ]; then
  compose_up || { rc=$?; compose_fail_hint "コンテナの作り直し（所有者を合わせたあと）" "アプリのコンテナが止まっている可能性があります"; exit "$rc"; }
fi
# 取り直し・作り直しで使われなくなった古いイメージ（名前の無いもの）を消す（ディスクの圧迫を防ぐ）
sudo podman image prune -f >/dev/null 2>&1 || true

# =========================
# 再起動後の自動起動（Podman にはデーモンが無いため）
# =========================
echo "[INFO] Enabling auto start on boot..."
ncm_enable_autostart

# =========================
# 定期バックアップ（DB・コンフィグ履歴・.env など。scripts/backup.sh を systemd タイマーで実行）
# =========================
# 実行時刻は .env の BACKUP_ON_CALENDAR（systemd の OnCalendar 形式、既定 毎日 03:15）。off で無効
# .env は root だけが読める（600）ので、sudo で読む（一般ユーザー + sudo で実行したときに、読めずに既定の時刻になっていた）
BACKUP_ON_CALENDAR=$(env_get BACKUP_ON_CALENDAR "$INSTALL_DIR/.env" || true)
BACKUP_ON_CALENDAR="${BACKUP_ON_CALENDAR:-*-*-* 03:15:00}"
BACKUP_TIMER=""  # on / off（最後にアプリへ伝える。画面「システム状態」で、登録したのに動いていないことに気づけるように）
BACKUP_KEPT=0    # 1 = 時刻の指定が誤りで、以前に登録した設定をそのまま残した
if [ "$BACKUP_ON_CALENDAR" = "off" ]; then
  echo "[INFO] 定期バックアップは無効です（BACKUP_ON_CALENDAR=off）"
  sudo systemctl disable --now netconfig-backup.timer 2>/dev/null || true
  BACKUP_TIMER="off"
elif ! systemd-analyze calendar "$BACKUP_ON_CALENDAR" >/dev/null 2>&1; then
  echo "[WARN] BACKUP_ON_CALENDAR の形式が正しくありません（$BACKUP_ON_CALENDAR）。定期バックアップの設定をスキップします"
  if sudo test -f "$SYSTEMD_UNIT_DIR/netconfig-backup.timer"; then BACKUP_KEPT=1; fi
else
  BACKUP_TIMER="on"
  echo "[INFO] Enabling scheduled backup ($BACKUP_ON_CALENDAR)..."
  # タイマーは root で backup.sh を実行する。リポジトリの中のもの（所有者が一般ユーザーのことがある）を直接動かすと、その人が
  # backup.sh を書き換えて root の権限でコマンドを動かせるので、root 所有の場所（$LIBEXEC_DIR）へ写し、ユニットはそちらを呼ぶ。
  # 写しは setup.sh を実行するたびに作り直す（更新で backup.sh が変われば反映される）。手で bash scripts/backup.sh を実行する
  # 今までの使い方はそのまま（その場合はリポジトリの中のものが動く）
  # 写す元（と setup.sh 自身）を root 以外が書き換えられるなら知らせる（止めない。直し方を表示する）
  WEAK=()
  for f in "$INSTALL_DIR" "$INSTALL_DIR/scripts" "$INSTALL_DIR/scripts/lib" "$INSTALL_DIR/scripts/backup.sh" "$INSTALL_DIR/scripts/lib/os.sh"; do
    st=$(stat -c '%u %a %U' "$f" 2>/dev/null || true)   # 所有者と権限はディレクトリをたどれれば読める（sudo は要らない）
    [ -n "$st" ] || continue
    read -r f_uid f_mode f_user <<<"$st"
    if [ "$f_uid" != "0" ]; then WEAK+=("$f（所有者 $f_user）")
    elif [[ "$f_mode" =~ ^[0-7]+$ ]] && [ $(( 8#$f_mode & 8#022 )) -ne 0 ]; then WEAK+=("$f（権限 $f_mode。グループかほかの人が書き込める）")
    fi
  done
  if [ ${#WEAK[@]} -gt 0 ]; then
    echo "[WARN] 定期バックアップは root 所有の写し（$LIBEXEC_DIR）を実行しますが、写す元（setup.sh の実行のたびに写す）と"
    echo "       setup.sh 自身がある $INSTALL_DIR の、次のものを root 以外が書き換えられます:"
    for f in "${WEAK[@]}"; do echo "       - $f"; done
    echo "       書き換えた内容は次の setup.sh の実行で root の権限で動くため、そのアカウントは root と同じように守ってください。"
    echo "       root だけが書き換えられるようにするには（docs/operations.md「バックアップと復元」）: sudo chown -R root:root $INSTALL_DIR && sudo chmod -R go-w $INSTALL_DIR"
  fi
  # root 所有の写し（backup.sh と、それが読む lib/os.sh）。所有者 root・グループとほかの人は書き込めない
  sudo install -d -m 755 -o root -g root "$LIBEXEC_DIR" "$LIBEXEC_DIR/lib"
  sudo install -m 755 -o root -g root "$INSTALL_DIR/scripts/backup.sh" "$LIBEXEC_DIR/backup.sh"
  sudo install -m 644 -o root -g root "$INSTALL_DIR/scripts/lib/os.sh" "$LIBEXEC_DIR/lib/os.sh"
  # 写しは自分の場所から設置場所を決められないので、INSTALL_DIR を渡す（.env をそこから読む）。コンテナを探すプロジェクト名は、
  # 設置場所の名前と違うことがある（大文字・記号・リンク）ので、実際の名前を PROJECT_NAME で渡す
  UNIT_PROJECT=$(app_project_name)
  sudo tee "$SYSTEMD_UNIT_DIR/netconfig-backup.service" >/dev/null <<UNIT
[Unit]
Description=NetConfig Manager backup (DB / config history / .env)
After=podman-restart.service

[Service]
Type=oneshot
Environment="INSTALL_DIR=$INSTALL_DIR"
Environment="PROJECT_NAME=$UNIT_PROJECT"
ExecStart=/bin/bash $LIBEXEC_DIR/backup.sh
UNIT
  sudo tee "$SYSTEMD_UNIT_DIR/netconfig-backup.timer" >/dev/null <<UNIT
[Unit]
Description=NetConfig Manager scheduled backup

[Timer]
OnCalendar=$BACKUP_ON_CALENDAR
Persistent=true
RandomizedDelaySec=300

[Install]
WantedBy=timers.target
UNIT
  sudo systemctl daemon-reload
  sudo systemctl enable --now netconfig-backup.timer
fi

# =========================
# 起動確認（ヘルスチェック）
# =========================
echo "[INFO] Waiting for NetConfig Manager to become ready..."
# HTTPS 有効時は HTTP が HTTPS へ転送されるため -L で追う（自分自身への確認なので証明書の検証は省く）
HEALTH_URL="http://localhost:${HTTP_PORT}/api/health"
READY=0
for _ in $(seq 1 60); do
  if curl --noproxy '*' -fsSkL -m 3 "$HEALTH_URL" 2>/dev/null | grep -q '"ok"'; then READY=1; break; fi
  sleep 3
done

if [ "$READY" -ne 1 ]; then
  echo ""
  echo "❌ 起動を確認できませんでした（3分待機）"
  echo ""
  echo "■ コンテナ状態"
  sudo podman ps -a --format '{{.Names}}\t{{.Status}}' | sed 's/^/  /'
  echo ""
  echo "■ backend のログ（末尾）"
  sudo podman-compose -f "$COMPOSE_FILE" logs --tail 30 backend 2>/dev/null | sed 's/^/  /' || true
  echo ""
  echo "調査用のログをまとめるには: bash $INSTALL_DIR/scripts/collect_logs.sh"
  exit 1
fi

# =========================
# アプリが置き場所に書き込めるか（#38。uid 10001 で動くので、所有者が合っていないと収集・記録の保存がすべて失敗する）
# =========================
# 所有者は、既存のコンテナの label のプロジェクト名から決めたボリュームに合わせている（migrate_owner）。それでも合わせられなかった
# （ボリュームの名前の決め方がさらに違う・ホストから手で置いたファイルなど）ときに備え、コンテナの中から確かめる（書けなければ止める）。
# 起動の確認（画面の応答）が通ったのに backend・worker のコンテナが見つからないときも止める（プロジェクト名のずれなどで、
# このスクリプトがコンテナを探せていない＝確かめられていない）
APP_DIRS="/app/configs /data/ssh /data/terminal-logs"
for svc in backend worker; do
  # podman ps の一時的な失敗に備えて、見つからなければ 2 秒おいて 3 回まで探し直す
  ct=""
  for _try in 1 2 3; do
    ct=$(find_app_ct "$svc")
    [ -z "$ct" ] || break
    [ "$_try" -eq 3 ] || sleep 2
  done
  if [ -z "$ct" ] && [ -n "$(find_app_ct -a "$svc")" ]; then
    # コンテナはあるが動いていない（起動直後に落ちて再起動を待っている・止まっている）。書けるかの確認は飛ばし、
    # このあとの自己診断（worker・beat のログを付けて止める）に任せる
    echo "[WARN] $svc のコンテナが動いていません（再起動中・停止）。置き場所に書き込めるかの確認は飛ばします（このあとの自己診断で確かめます）"
    continue
  fi
  if [ -z "$ct" ]; then
    echo ""
    echo "❌ 画面は応答していますが、$svc のコンテナが見つかりません（止まっているものも含めて。置き場所に書き込めるか・root 以外で動いているかを確かめられません）"
    echo "   原因の候補: コンテナの label（com.docker.compose.project・com.docker.compose.project.working_dir）が、この設置場所（$INSTALL_DIR、"
    echo "              プロジェクト名 $PROJECT_NAME）と違う（COMPOSE_PROJECT_NAME や compose の name: を使っている、別の場所から起動した など）"
    echo "   確かめ方: sudo podman ps -a --format '{{.Names}} {{.Labels}}' | grep $svc"
    echo "   直し方: COMPOSE_PROJECT_NAME・compose の name: を使わずに、cd $INSTALL_DIR で起動し直してから、もう一度実行してください: bash $INSTALL_DIR/scripts/setup.sh"
    exit 1
  fi
  wrc=0
  # shellcheck disable=SC2016  # $d はコンテナの中のシェルで展開する
  sudo podman exec "$ct" sh -c 'for d in "$@"; do test -w "$d" || exit 1; done' _ $APP_DIRS >/dev/null 2>&1 || wrc=$?
  [ "$wrc" -ne 0 ] || continue
  if [ "$wrc" -ne 1 ]; then
    echo "[WARN] $svc のコンテナで、置き場所に書き込めるかを確かめられませんでした（podman exec の終了コード $wrc）"; continue
  fi
  echo ""
  echo "❌ $svc のコンテナ（uid ${NCM_APP_UID:-10001}）から、コンフィグ履歴・known_hosts・ターミナルの記録の置き場所（$APP_DIRS）のどれかに書き込めません"
  echo "   アプリ（画面）は動いていますが、このままでは、収集したコンフィグの保存・ターミナルの記録・ホスト鍵の登録がすべて失敗します"
  echo "   原因の候補: ボリュームの名前が、このスクリプトが見た名前（${OWNER_PROJECT:-$PROJECT_NAME}_config_repo など）と違うため、所有者を合わせられていない"
  echo "              （設置場所の名前に大文字・記号がある、COMPOSE_PROJECT_NAME や compose の name: を使っている など）"
  echo "   確かめ方: sudo podman inspect $ct --format '{{range .Mounts}}{{.Name}} {{.Destination}}{{println}}{{end}}'   （使っているボリュームの名前）"
  echo "             sudo podman volume ls"
  echo "   直し方: アプリのコンテナを止め、上で分かったボリュームごとに所有者を合わせてから、もう一度実行してください"
  echo "     cd $INSTALL_DIR && sudo podman-compose -f $COMPOSE_FILE stop backend worker beat"
  echo "     mp=\$(sudo podman volume inspect -f '{{.Mountpoint}}' <ボリュームの名前>) && sudo chown -R -h ${NCM_APP_UID:-10001}:${NCM_APP_GID:-10001} \"\$mp\""
  echo "     bash $INSTALL_DIR/scripts/setup.sh"
  echo "   前の版へ戻すときは: docs/operations.md「前の版へ戻す」"
  exit 1
done

# =========================
# 動作確認（収集などのバックグラウンド処理が実際に動くか）
# =========================
# API が応答していても、worker が Redis に接続できない・スケジューラーが起動していない状態では収集が動かない
# （依存パッケージの更新で実際に起きた）。タスクを登録して worker が実行するか、スケジューラーからの
# 定期実行が届くかまで確かめる。
echo "[INFO] Checking background workers (worker / scheduler)..."
# compose のサービスと設置場所のラベルでコンテナを探す（find_app_ct。ほかの設置場所のコンテナは使わない）
BACKEND_CT=$(find_app_ct backend)   # 見つからないのは、上で「動いていません」と WARN にしたときだけ
SELFCHECK_DONE=0
if [ -z "$BACKEND_CT" ]; then
  echo "[WARN] backend のコンテナが見つからないため、動作確認（自己診断）を省略しました"
elif ! sudo podman exec "$BACKEND_CT" python -m app.tools.selfcheck 2>&1 | sed 's/^/  /'; then
  echo ""
  echo "❌ 画面は起動しましたが、コンフィグ収集などのバックグラウンド処理が動いていません"
  echo ""
  echo "■ コンテナ状態"
  sudo podman ps -a --format '{{.Names}}\t{{.Status}}' | sed 's/^/  /'
  for svc in worker beat; do
    echo ""
    echo "■ $svc のログ（末尾）"
    sudo podman-compose -f "$COMPOSE_FILE" logs --tail 20 "$svc" 2>/dev/null | sed 's/^/  /' || true
  done
  echo ""
  echo "画面の「システム状態」でも確認できます。原因が分からない場合は、上のログを開発者に伝えてください。"
  echo "調査用のログをまとめるには: bash $INSTALL_DIR/scripts/collect_logs.sh"
  exit 1
else
  SELFCHECK_DONE=1
fi

# backend・worker・beat が root 以外で動いているか（#38。止めはしない。root なら直し方を知らせる）
APP_UID="${NCM_APP_UID:-10001}"
UID_OK=() UID_NG=()
for svc in backend worker beat; do
  ct=$(find_app_ct "$svc")
  ct_uid=""
  [ -z "$ct" ] || ct_uid=$(sudo podman exec "$ct" id -u 2>/dev/null | tr -d '\r' || true)
  if [ -z "$ct_uid" ]; then UID_NG+=("$svc（確かめられません）")
  elif [ "$ct_uid" = "0" ]; then UID_NG+=("$svc（root で動いています）")
  else UID_OK+=("$svc（uid $ct_uid）"); fi
done
if [ ${#UID_NG[@]} -eq 0 ]; then
  echo "[INFO] アプリのコンテナは root 以外で動いています: ${UID_OK[*]}"
else
  echo "[WARN] アプリのコンテナが root 以外（uid $APP_UID）で動いていることを確かめられませんでした: ${UID_NG[*]}"
  echo "       確かめ方: sudo podman ps -a / sudo podman exec <コンテナ> id（画面の「システム状態」の「通信の設定の注意」にも出ます）"
  echo "       イメージが古いままなら、もう一度実行してください: bash $INSTALL_DIR/scripts/setup.sh"
fi

# 証明書を置いているのに HTTPS で応答しないとき（証明書を読み込めないと、frontend は画面に入れなくならないよう HTTP で起動する）は知らせる
HTTPS_REQUIRED_VAL=$(env_get HTTPS_REQUIRED "$INSTALL_DIR/.env" | tr '[:upper:]' '[:lower:]')
if [ "$HTTPS_ENABLED" -eq 1 ] && ! curl --noproxy '*' -fsSk -m 5 "https://localhost:${HTTPS_PORT}/api/health" 2>/dev/null | grep -q '"ok"'; then
  echo "[WARN] certs/ に証明書がありますが、HTTPS（${HTTPS_PORT} 番）で応答がありません。証明書を読み込めず HTTP で動いている可能性があります"
  echo "       確かめ方: cd $INSTALL_DIR && sudo podman-compose -f $COMPOSE_FILE logs --tail 20 frontend（「証明書を読み込めません」の行）"
  echo "       証明書を取り込み直す: bash $INSTALL_DIR/scripts/import_cert.sh"
elif [ "$HTTPS_ENABLED" -eq 1 ]; then
  case "$HTTPS_REQUIRED_VAL" in
    true|1|yes) ;;
    *)
      # 証明書を読めなくなったときに、黙って HTTP で起動しないようにする設定（.env は書き換えない。案内だけ）
      echo "[INFO] HTTPS で動いています。証明書を読み込めないときに HTTP へ切り替えず止めるには、.env に HTTPS_REQUIRED=true を書いて"
      echo "       setup.sh を実行してください（docs/setup.md「HTTPS の必須化」）" ;;
  esac
fi

# 定期バックアップの登録状況をアプリへ伝える（失敗しても更新は続ける）
if [ -n "$BACKEND_CT" ] && [ -n "$BACKUP_TIMER" ]; then
  sudo podman exec "$BACKEND_CT" python -m app.tools.backup_report schedule "$BACKUP_TIMER" --calendar "$BACKUP_ON_CALENDAR" \
    >/dev/null 2>&1 || echo "[WARN] 定期バックアップの登録状況を画面に伝えられませんでした（バックアップ自体は動きます）"
fi

# 使っているイメージの作成日時をアプリへ伝える（画面「システム状態」で、古いイメージのまま動いていることに気づけるように）
if [ -n "$BACKEND_CT" ]; then
  IMG_ARGS=()
  for img in $IMAGES; do
    created=$(sudo podman image inspect --format '{{.Created}}' "$img" 2>/dev/null | head -1 || true)
    [ -n "$created" ] && IMG_ARGS+=(--image "$img=$created")
  done
  for img in "${PULL_FAILED[@]}"; do IMG_ARGS+=(--pull-failed "$img"); done
  sudo podman exec "$BACKEND_CT" python -m app.tools.image_report "${IMG_ARGS[@]}" >/dev/null 2>&1 \
    || echo "[WARN] イメージの情報を画面に伝えられませんでした"
fi

# =========================
# 完了
# =========================
echo ""
if [ "$SELFCHECK_DONE" -eq 1 ]; then
  echo "✅ 完了"
else
  # 画面の応答は確かめたが、収集などのバックグラウンド処理が動くかは確かめていない
  echo "⚠ 完了（自己診断は未実施: backend のコンテナが見つからなかったため、収集などのバックグラウンド処理が動くかを確かめていません）"
  echo "   確かめ方: sudo podman ps -a で backend が動いているかを見て、画面の「システム状態」を開く。"
  echo "   問題があれば: bash $INSTALL_DIR/scripts/collect_logs.sh"
fi
echo ""
echo "■ アクセスURL"
SHOW_URL=$(sudo sed -n 's/^PUBLIC_URL=//p' "$INSTALL_DIR/.env" | tail -1)
if [ "$ASK" -eq 0 ] && [ -n "$SHOW_URL" ]; then
  # 更新では IP アドレスを聞かないので、.env の PUBLIC_URL（通知のリンク先）を表示する
  echo "${SHOW_URL%/}/"
elif [ "$HTTPS_ENABLED" -eq 1 ]; then
  if [ "$HTTPS_PORT" = "443" ]; then echo "https://${URL_HOST}/"; else echo "https://${URL_HOST}:${HTTPS_PORT}/"; fi
  echo "（HTTP は HTTPS へ転送されます）"
else
  if [ "$HTTP_PORT" = "80" ]; then echo "http://${URL_HOST}/"; else echo "http://${URL_HOST}:${HTTP_PORT}/"; fi
  echo "（HTTPS 化: bash $INSTALL_DIR/scripts/import_cert.sh で証明書を取り込む）"
fi
if [ "$ASK" -eq 1 ] && [ -n "$SHOW_URL" ] && [ "$(url_host "$SHOW_URL")" != "$IPADD" ]; then
  echo "[INFO] 通知のリンクは .env の PUBLIC_URL（${SHOW_URL%$'\r'}）を使います。変えるなら .env を直すか、--reconfigure で IP 欄に入力してください"
fi
echo ""
if [ "$FIRST_INSTALL" -eq 1 ]; then
  echo "■ 初期管理者（最初のログインでパスワードの変更を求めます。この表示は 1 回だけです）"
  echo "ユーザー名: ${ADMIN_USERNAME}"
  echo "パスワード: ${ADMIN_PASSWORD}"
  echo "※ 画面への表示はこの 1 回だけですが、パスワードは .env の ADMIN_PASSWORD（と $ENV_BACKUP_DIR の控え）に残っています"
  echo "  （確かめ方: sudo grep '^ADMIN_PASSWORD=' $INSTALL_DIR/.env）。.env の行を消すのは、最初のログインでパスワードを変更し、"
  echo "  新しいパスワードを控えてから（ほかにも管理者を作っておけば、なお安心）にしてください"
  echo ""
else
  echo "■ 更新しました（ログイン情報は変更していません）"
  echo ""
  if [ "$(sudo cat "$FIRST_PENDING" 2>/dev/null || true)" = "$INSTALL_DIR" ]; then
    echo "■ 初期管理者（前回の初回の導入が途中で止まったため、パスワードはまだ表示していません）"
    echo "確かめ方: sudo grep -E '^ADMIN_(USERNAME|PASSWORD)=' $INSTALL_DIR/.env"
    echo "（最初のログインでパスワードの変更を求めます）"
    echo ""
  fi
fi
if [ "$(sudo cat "$FIRST_PENDING" 2>/dev/null || true)" = "$INSTALL_DIR" ]; then
  sudo rm -f "$FIRST_PENDING" || echo "[WARN] 初回の完了の印（$FIRST_PENDING）を消せませんでした（次の更新でも同じ案内が出ます）"
fi
echo "■ 設定ファイル（暗号化キーを含むため、サーバー外にも必ずバックアップ）"
echo "$INSTALL_DIR/.env"
echo "$ENV_BACKUP_DIR/env-$TS"
echo ""
# 定期バックアップの状態に合わせて書く（無効・設定の誤りで登録しなかったときに「自動」と書かない）
case "$BACKUP_TIMER" in
  on)
    if [ "$BACKUP_ON_CALENDAR" = "*-*-* 03:15:00" ]; then BK_WHEN="毎日 3:15 に自動"; else BK_WHEN="自動（BACKUP_ON_CALENDAR=$BACKUP_ON_CALENDAR）"; fi ;;
  off) BK_WHEN="定期バックアップは無効（.env の BACKUP_ON_CALENDAR=off）。手で実行してください" ;;
  *)
    if [ "$BACKUP_KEPT" -eq 1 ]; then BK_WHEN="⚠ 定期バックアップは以前の設定のまま（.env の BACKUP_ON_CALENDAR の形式が正しくないため、変えていません）"
    else BK_WHEN="⚠ 定期バックアップは登録していません（.env の BACKUP_ON_CALENDAR の形式が正しくありません）"; fi ;;
esac
echo "■ バックアップ（${BK_WHEN}。保存先は .env の BACKUP_DIR、既定 /var/backups/netconfig-manager）"
echo "今すぐ実行: sudo bash $INSTALL_DIR/scripts/backup.sh  / 一覧: sudo bash $INSTALL_DIR/scripts/backup.sh --list"
[ "$BACKUP_TIMER" != "on" ] || echo "次回の実行: systemctl list-timers netconfig-backup.timer"
echo "復元: sudo bash $INSTALL_DIR/scripts/restore.sh <バックアップファイル>"
echo "サーバー外への保管: .env の BACKUP_COPY_DIR（NAS などをマウントした場所）・BACKUP_POST_COMMAND（docs/operations.md「バックアップと復元」）"
echo "結果: 画面の「システム状態」（失敗したときは「システムの異常」の通知先へ送ります）"
echo ""
echo "■ コンテナ状態"
echo "sudo podman ps"
echo ""
echo "■ ログ確認"
echo "cd $INSTALL_DIR && sudo podman-compose -f $COMPOSE_FILE logs -f backend"
echo ""
echo "■ 更新（最新ソースで再ビルド）"
echo "bash $INSTALL_DIR/scripts/setup.sh"
echo ""
echo "■ 停止"
echo "cd $INSTALL_DIR && sudo podman-compose -f $COMPOSE_FILE down"
echo ""
echo "■ 動作確認"
echo "curl -kL $HEALTH_URL"
}

main "$@"
