#!/bin/bash
# =============================================================================
# 導入・運用スクリプトの共通部品: OS の判定と、OS ごとに違う操作（パッケージ・ファイアウォール）
#
# scripts/ のスクリプトが source して使う（単独では実行しない）。OS の判定はここ 1 か所だけで行う。
#   AlmaLinux / RHEL 10 系 ... 確認済み（dnf・EPEL・firewalld・SELinux）
#   Ubuntu 24.04 LTS      ... スクリプトは対応済みだが、実機での導入は未確認（apt・ufw・AppArmor）
#   Debian 12 以降        ... 未確認。Ubuntu と同じ手順で試す（警告を出す）
#
# テストでは NCM_OS_RELEASE_FILE に偽の os-release を指定し、PATH の先頭に偽のコマンドを置いて確かめる
# =============================================================================

# 読む os-release（テストで差し替える）
# shellcheck disable=SC2034  # 変数は source した側のスクリプトが使う
NCM_OS_RELEASE_FILE="${NCM_OS_RELEASE_FILE:-/etc/os-release}"

# os-release の値を 1 つ取り出す（source しない。ほかの変数を上書きしないため）
_ncm_osr_get() { # $1 = キー
  [ -r "$NCM_OS_RELEASE_FILE" ] || return 0
  sed -n "s/^$1=//p" "$NCM_OS_RELEASE_FILE" | tr -d '\r' | tail -1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"
}

# OS を判定して、次の変数に入れる
#   NCM_OS_ID        os-release の ID（小文字。読めなければ空）
#   NCM_OS_VERSION   VERSION_ID
#   NCM_OS_PRETTY    表示用の名前
#   NCM_OS_FAMILY    rhel（dnf・firewalld）/ ubuntu（apt・ufw。Debian も同じ）/ unknown
#   NCM_OS_LEVEL     ok（対応）/ warn（未確認だが試せる）/ unsupported（対象外）
#   NCM_OS_NOTE      warn・unsupported の理由、実機未確認の注意（無ければ空）
ncm_detect_os() {
  local id like major
  NCM_OS_ID=$(_ncm_osr_get ID | tr '[:upper:]' '[:lower:]')
  NCM_OS_VERSION=$(_ncm_osr_get VERSION_ID)
  NCM_OS_PRETTY=$(_ncm_osr_get PRETTY_NAME)
  NCM_OS_FAMILY="unknown"; NCM_OS_LEVEL="unsupported"; NCM_OS_NOTE=""
  id="$NCM_OS_ID"
  like=" $(_ncm_osr_get ID_LIKE | tr '[:upper:]' '[:lower:]') "
  major="${NCM_OS_VERSION%%.*}"
  [[ "$major" =~ ^[0-9]+$ ]] || major=""

  case "$id" in
    rhel|rocky|almalinux|centos)
      NCM_OS_FAMILY="rhel"
      if [ "$major" = "10" ]; then NCM_OS_LEVEL="ok"
      else NCM_OS_LEVEL="warn"; NCM_OS_NOTE="docs/setup.md の手順は RHEL 10 前提です。コンテナが動けば利用できます"; fi ;;
    fedora)
      NCM_OS_FAMILY="rhel"; NCM_OS_LEVEL="warn"; NCM_OS_NOTE="Fedora は未確認です（RHEL 系と同じ手順で試します）" ;;
    ubuntu)
      NCM_OS_FAMILY="ubuntu"
      if [ "$NCM_OS_VERSION" = "24.04" ]; then
        NCM_OS_LEVEL="ok"; NCM_OS_NOTE="Ubuntu 24.04 LTS はスクリプトの対応済みですが、実機での導入は未確認です"
      else
        NCM_OS_LEVEL="warn"; NCM_OS_NOTE="Ubuntu は 24.04 LTS を想定しています（この版は未確認。同じ手順で試します）"
      fi ;;
    debian)
      NCM_OS_FAMILY="ubuntu"; NCM_OS_LEVEL="warn"
      if [ -n "$major" ] && [ "$major" -ge 12 ]; then
        NCM_OS_NOTE="Debian は未確認です（Ubuntu と同じ手順で試します）"
      else
        NCM_OS_NOTE="Debian 12 以降を想定しています（この版は未確認。Ubuntu と同じ手順で試します）"
      fi ;;
    *)
      # ID が知らないものでも、ID_LIKE が分かれば近い系統として警告つきで扱う
      if [[ "$like" == *" rhel "* || "$like" == *" fedora "* ]]; then
        NCM_OS_FAMILY="rhel"; NCM_OS_LEVEL="warn"; NCM_OS_NOTE="${NCM_OS_PRETTY:-$id} は未確認です（RHEL 系と同じ手順で試します）"
      elif [[ "$like" == *" ubuntu "* || "$like" == *" debian "* ]]; then
        NCM_OS_FAMILY="ubuntu"; NCM_OS_LEVEL="warn"; NCM_OS_NOTE="${NCM_OS_PRETTY:-$id} は未確認です（Ubuntu と同じ手順で試します）"
      else
        NCM_OS_NOTE="${NCM_OS_PRETTY:-OS を判定できません}（対応しているのは AlmaLinux / RHEL 10 系と Ubuntu 24.04 LTS です）"
      fi ;;
  esac
}
ncm_detect_os

# パッケージ管理のコマンド。判定できない OS は、これまでどおり dnf を前提にする
ncm_pkg_manager() {
  if [ "$NCM_OS_FAMILY" = "ubuntu" ]; then echo "apt-get"; else echo "dnf"; fi
}

# パッケージ管理のコマンドが無ければ、理由を表示して 1 を返す
ncm_require_pkg_manager() {
  local pm
  pm=$(ncm_pkg_manager)
  command -v "$pm" >/dev/null && return 0
  if [ "$pm" = "apt-get" ]; then
    echo "apt-get required (Ubuntu 24.04 LTS で実行してください)"
  else
    echo "dnf required (AlmaLinux / RHEL 10 系、または Ubuntu 24.04 LTS で実行してください)"
  fi
  return 1
}

# 共通の名前（git podman podman-compose curl openssl gpg）を、この OS のパッケージ名に直す
_ncm_pkg_names() {
  local p
  for p in "$@"; do
    case "$p:$NCM_OS_FAMILY" in
      gpg:ubuntu) echo gnupg ;;
      gpg:*) echo gnupg2 ;;
      *) echo "$p" ;;
    esac
  done
}

# Ubuntu で、podman のほかに入れておきたいもの（入っていないものだけを返す。RHEL 系は何も返さない）
#   netavark・aardvark-dns: コンテナ同士が名前（db・redis など）で引けるようにする
#   uidmap: rootless の Podman に必要。podman 本体が推奨するだけで入らないことがあるため
ncm_extra_packages() {
  [ "$NCM_OS_FAMILY" = "ubuntu" ] || return 0
  local p
  for p in netavark aardvark-dns uidmap; do
    dpkg -s "$p" >/dev/null 2>&1 || echo "$p"
  done
}

# 案内文に出す導入コマンド（共通の名前を渡す）
ncm_install_hint() {
  local names
  names=$(_ncm_pkg_names "$@" | tr '\n' ' ')
  if [ "$NCM_OS_FAMILY" = "ubuntu" ]; then echo "sudo apt-get install -y ${names% }"
  else echo "sudo dnf install -y ${names% }"; fi
}

# 外へ出るコマンドの sudo（lib/proxy.sh を読んでいればプロキシ・追加の CA の環境変数を引き継ぐ。無ければ sudo のまま）
_ncm_sudo_out() {
  if declare -F ncm_sudo_out >/dev/null; then ncm_sudo_out "$@"; else sudo "$@"; fi
}

# パッケージを入れる（共通の名前を渡す。ncm_extra_packages の戻り値はそのまま渡してよい）
#   失敗したら、その場で 1 を返す（「ncm_install_packages ... || 対処」の形で呼ぶと関数の中では set -e が効かないため）
ncm_install_packages() {
  local names=()
  mapfile -t names < <(_ncm_pkg_names "$@")
  if [ "$NCM_OS_FAMILY" = "ubuntu" ]; then
    _ncm_sudo_out apt-get update || return 1
    _ncm_sudo_out env DEBIAN_FRONTEND=noninteractive apt-get install -y "${names[@]}" || return 1
  else
    # podman-compose は EPEL にある
    if [[ " $* " == *" podman-compose "* ]] && ! rpm -q epel-release >/dev/null 2>&1; then
      echo "[INFO] Installing epel-release (podman-compose is provided by EPEL)..."
      _ncm_sudo_out dnf install -y epel-release || return 1
    fi
    _ncm_sudo_out dnf install -y "${names[@]}" || return 1
  fi
}

# OS の信頼ストア（CA の束）の場所（lib/proxy.sh が git 用の束を作るとき・登録済みかを確かめるときに使う）
#   RHEL 系: update-ca-trust が作る束 / Ubuntu: update-ca-certificates が作る束 / 判定できない OS: あるほう
ncm_os_ca_bundle() {
  case "$NCM_OS_FAMILY" in
    rhel) echo /etc/pki/tls/certs/ca-bundle.crt ;;
    ubuntu) echo /etc/ssl/certs/ca-certificates.crt ;;
    *)
      local f
      for f in /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt; do
        [ -r "$f" ] && { echo "$f"; return 0; }
      done ;;
  esac
}

# 追加で信頼する CA（HTTPS の中身を検査するプロキシの組織の CA）を OS に登録する手順の案内（引数: CA のファイル）。
#   setup.sh は OS の信頼の設定を自動では変えない（この案内を表示するだけ）
ncm_ca_trust_hint() {
  local ca="${1:-<CA のファイル>}"
  case "$NCM_OS_FAMILY" in
    rhel)
      echo "       sudo cp $ca /etc/pki/ca-trust/source/anchors/netconfig-outbound-ca.pem && sudo update-ca-trust" ;;
    ubuntu)
      echo "       sudo cp $ca /usr/local/share/ca-certificates/netconfig-outbound-ca.crt && sudo update-ca-certificates"
      echo "       （Ubuntu は拡張子が .crt のファイルだけを読みます。1 つのファイルに 1 つの証明書にしてください）" ;;
    *)
      echo "       AlmaLinux / RHEL: sudo cp $ca /etc/pki/ca-trust/source/anchors/netconfig-outbound-ca.pem && sudo update-ca-trust"
      echo "       Ubuntu: sudo cp $ca /usr/local/share/ca-certificates/netconfig-outbound-ca.crt && sudo update-ca-certificates" ;;
  esac
  echo "       （podman pull は OS の信頼ストアを使います。レジストリごとに /etc/containers/certs.d/<レジストリ>/ca.crt に置く方法もあります）"
}

# .env に 1 行を足す（引数: ファイル 行）。共通部品（OS には依存しない）
#   末尾が改行で終わっていなければ、先に改行を 1 つ補う（補わないと最後の行とつながり、暗号化キーなどが壊れる）。
#   空のファイルには補わない。既存の行の中身は変えない
#   ファイルがある前提（無ければ何も作らず 1 を返す。tee -a が 644 の権限で .env を新しく作らないため）
ncm_env_append() {
  sudo test -f "$1" || return 1
  if [ -n "$(sudo tail -c1 "$1")" ]; then echo | sudo tee -a "$1" >/dev/null; fi
  printf '%s\n' "$2" | sudo tee -a "$1" >/dev/null
}

# .env の値を 1 つ読む（引数: キー ファイル）。前後の引用符と CR は取り除く。.env 自体は書き換えない
#   引用符が両方そろっているときは、setup.sh の env_get と同じ出力（setup.sh は lib を読む前にも使うので、同じ処理を
#   setup.sh にも置いている。tests/test_setup_script.py が確かめる）。片方だけの引用符（HTTP_PORT="80 や 80"、"80'）・
#   閉じ引用符のあとに文字が続く値では、env_get は引用符を外して続行し、ncm_env_get は何も出さずに 1 を返す（呼び出し側が止める）
ncm_env_get() {
  local raw
  raw=$(sudo sed -n "s/^$1=//p" "$2" | tail -1 | tr -d '\r')
  case "$raw" in
    \"?*\"|\'?*\'|\"\"|\'\') ;;
    \"*|*\"|\'*|*\') return 1 ;;
  esac
  printf '%s\n' "$raw" | sed -e "s/^[\"']//" -e "s/[\"']\$//"
}

# 通知のリンク先（PUBLIC_URL）の自動の値（引数: http|https URL に入れる形のホスト ポート）
ncm_public_url() {
  if { [ "$1" = http ] && [ "$3" = 80 ]; } || { [ "$1" = https ] && [ "$3" = 443 ]; }; then printf '%s://%s\n' "$1" "$2"
  else printf '%s://%s:%s\n' "$1" "$2" "$3"; fi
}
# 自動で設定した PUBLIC_URL を控える（引数: 控えの置き場 URL）。IP アドレスを変えたあとでも、手で変えた値と区別できるように。
# 失敗しても続ける（控えが無ければ、IP 欄の既定・検出した IP アドレスと変更前のポートから作った値とだけ比べる）
ncm_public_url_remember() {
  printf '%s\n' "$2" | sudo tee "$1/public-url-auto" >/dev/null 2>&1 || echo "[WARN] $1/public-url-auto を書けませんでした"
}
# 今の PUBLIC_URL が自動で作った値か（引数: 今の値 控えの置き場 変更前の HTTP_PORT 変更前の HTTPS_PORT ホスト...）
#   変更前の HTTPS_PORT が空（HTTPS が有効でない）なら https の候補とは比べない（前段で TLS を終端する手書きの https を下げないため）
ncm_public_url_is_auto() {
  local cur="$1" rec="$2/public-url-auto" http="$3" https="$4" h
  shift 4
  [ "$cur" != "$(sudo cat "$rec" 2>/dev/null || true)" ] || return 0
  for h in "$@"; do
    [ "$cur" != "$(ncm_public_url http "$h" "$http")" ] || return 0
    [ -z "$https" ] || [ "$cur" != "$(ncm_public_url https "$h" "$https")" ] || return 0
  done
  return 1
}

# .env のバックアップ（引数: .env 保存先ディレクトリ 名前に付ける時刻）。root のみ読める場所へ（setup.sh と import_cert.sh が共通で使う）
#   控えは更新のたびに 1 つ増えるので、取ったあとに古いものを消す（ncm_prune_env_backups。残す数は .env の ENV_BACKUP_KEEP、既定 10）
ncm_backup_env() {
  local keep
  echo "[INFO] Backing up .env..."
  sudo mkdir -p "$2"
  sudo chmod 700 "$2"
  sudo install -m 600 "$1" "$2/env-$3"
  keep=$(ncm_env_get ENV_BACKUP_KEEP "$1" 2>/dev/null || true)
  ncm_prune_env_backups "$2" "${keep:-10}"
}

# .env の古い控えを消す（引数: 保存先ディレクトリ 残す数）。新しいもの（名前の時刻が新しいもの）から「残す数」だけ残す
#   消すのは ncm_backup_env が作った名前の形（env-YYYYmmdd-HHMMSS）の普通のファイルだけ。restore.sh の env-before-restore-*・
#   証明書の控え（certs-*）・手で置いたファイル・シンボリックリンクには触れない
#   （控えには秘密が入っているが、ディレクトリが root だけの 700・ファイルが 600 なので、上書きはせずに消す）。0 は消さない
ncm_prune_env_backups() {
  local dir="$1" keep="${2:-10}" names=() n i
  # 先頭のゼロ（010・08）も 10 進として読む。数字以外（負の値・空白など）は既定の 10 に戻して知らせる
  if ! [[ "$keep" =~ ^[0-9]+$ ]]; then
    echo "[WARN] ENV_BACKUP_KEEP は 0 以上の整数で指定してください。既定の 10 を使います"
    keep=10
  fi
  keep=$((10#$keep))
  [ "$keep" -gt 0 ] || return 0
  mapfile -t names < <(sudo find "$dir" -maxdepth 1 -type f -regextype posix-extended -regex '.*/env-[0-9]{8}-[0-9]{6}' \
                         -printf '%f\n' 2>/dev/null | LC_ALL=C sort)
  n=${#names[@]}
  [ "$n" -gt "$keep" ] || return 0
  for ((i = 0; i < n - keep; i++)); do
    [[ "${names[$i]}" =~ ^env-[0-9]{8}-[0-9]{6}$ ]] || continue
    sudo rm -f -- "$dir/${names[$i]}" || return 0
  done
  echo "[INFO] .env の古い控えを $((n - keep)) 個消しました（新しい $keep 個を残します。.env の ENV_BACKUP_KEEP で変えられます）"
}

# ポートが firewalld で許可されているか（引数: ポート番号 [--permanent]）。許可されていれば 0
#   追加のときと同じ単位で確かめる。80・443 は service（http・https）か port のどちらかで許可されていればよい。
#   --permanent を付けると永続の設定、付けなければ実行中の設定を見る
_ncm_firewalld_allows() {
  local p="$1" mode="${2:-}" svc=""
  case "$p" in 80) svc=http ;; 443) svc=https ;; esac
  if [ -n "$svc" ] && sudo firewall-cmd ${mode:+"$mode"} --query-service="$svc" >/dev/null 2>&1; then return 0; fi
  sudo firewall-cmd ${mode:+"$mode"} --query-port="${p}/tcp" >/dev/null 2>&1
}

# 動いているコンテナのネットワークの設定（ファイアウォールの規則）を入れ直す。コンテナは再起動しない
#   firewalld を再読み込みすると、rootful の Podman（netavark）がコンテナ用に入れた規則（ポートの公開・マスカレード）が消え、
#   動いているコンテナ（このアプリだけでなく、同じサーバーのほかのコンテナ・別の compose も）が通信できなくなる。
#   podman network reload（Podman 3.1 以降）で規則を入れ直せる。動いているコンテナが無くても問題ない。
#   podman が無い・失敗したときは警告だけで続ける（呼び出し側のスクリプトを止めない）
ncm_podman_network_reload() {
  command -v podman >/dev/null || return 0
  if sudo podman network reload --all >/dev/null; then
    echo "[INFO] コンテナのネットワークの設定を入れ直しました（firewalld の再読み込みで消えた規則。sudo podman network reload --all）"
  else
    echo "[WARN] コンテナのネットワークの設定を入れ直せませんでした。動いているコンテナが通信できないときは、次を手で実行してください: sudo podman network reload --all"
  fi
  return 0
}

# ポートを開ける（引数: ポート番号...）。ファイアウォールが動いていなければ何もしない
#   RHEL 系: firewalld が動いているとき（80・443 は service、それ以外は port で許可）
#     すべてのポートが実行中・永続の両方で許可済みなら何もしない（再読み込みもしない。更新のたびに規則が消えるのを避ける）。
#     足りないポートがあるときだけ、永続の設定に足し、firewalld を再読み込みして、コンテナのネットワークの設定を入れ直す
#   Ubuntu : ufw が有効（ufw status が active）のときだけ ufw allow
ncm_firewall_open() {
  local p list=""
  for p in "$@"; do list="${list:+$list, }${p}/tcp"; done
  if [ "$NCM_OS_FAMILY" = "ubuntu" ]; then
    # LC_ALL=C: 日本語環境でも "Status: active" で判定できるようにする
    # 出力を一度変数に受けてから判定する（パイプの途中で grep が先に終わると、pipefail で失敗扱いになるため）
    local ufw_state=""
    if command -v ufw >/dev/null; then ufw_state=$(sudo env LC_ALL=C ufw status 2>/dev/null || true); fi
    if grep -q '^Status: active' <<<"$ufw_state"; then
      for p in "$@"; do sudo ufw allow "${p}/tcp"; done
      echo "[INFO] Port ${list} opened in ufw"
    else
      echo "[INFO] ufw is not active, skipping"
    fi
    return 0
  fi
  if systemctl is-active --quiet firewalld; then
    local missing=0
    for p in "$@"; do
      if ! { _ncm_firewalld_allows "$p" && _ncm_firewalld_allows "$p" --permanent; }; then missing=1; break; fi
    done
    if [ "$missing" = 0 ]; then
      echo "[INFO] Port ${list} already open in firewalld (not reloaded)"
      return 0
    fi
    for p in "$@"; do
      case "$p" in
        80) sudo firewall-cmd --permanent --add-service=http ;;
        443) sudo firewall-cmd --permanent --add-service=https ;;
        *) sudo firewall-cmd --permanent --add-port="${p}/tcp" ;;
      esac
    done
    sudo firewall-cmd --reload
    echo "[INFO] Port ${list} opened in firewalld"
    ncm_podman_network_reload
  else
    echo "[INFO] firewalld is not running, skipping"
  fi
}

# podman-restart.service が unless-stopped のコンテナも起動するようにする（Ubuntu のときだけ呼ぶ）
#   入っているユニットの ExecStart に unless-stopped が含まれていれば何もしない。
#   無ければドロップイン（NCM_SYSTEMD_DROPIN_DIR。テストで差し替える）を置き、daemon-reload する。同じ内容なら書き直さない
_ncm_autostart_dropin() {
  local dir="${NCM_SYSTEMD_DROPIN_DIR:-/etc/systemd/system/podman-restart.service.d}"
  local file="$dir/10-netconfig-manager.conf" unit exec_line podman_bin content
  unit=$(systemctl cat podman-restart.service 2>/dev/null || true)
  exec_line=$(grep -m1 '^ExecStart=.' <<<"$unit" || true)
  # 含まれていれば足りている（ドロップインを置いたあとの再実行でもここに来る）
  [[ "$exec_line" == *unless-stopped* ]] && return 0
  podman_bin="${exec_line#ExecStart=}"
  podman_bin="${podman_bin#[-@:+!]}"
  podman_bin="${podman_bin%% *}"
  podman_bin="${podman_bin:-/usr/bin/podman}"
  content="[Service]
ExecStart=
ExecStart=${podman_bin} start --all --filter restart-policy=always --filter restart-policy=unless-stopped"
  if [ "$(sudo cat "$file" 2>/dev/null || true)" = "$content" ]; then return 0; fi
  sudo mkdir -p "$dir" || return 1
  printf '%s\n' "$content" | sudo tee "$file" >/dev/null || return 1
  sudo systemctl daemon-reload || return 1
  echo "[INFO] podman-restart.service に unless-stopped のコンテナも起動する設定を置きました（$file）"
}

# 再起動後に Podman のコンテナを自動で起動する設定（Podman にはデーモンが無いため）
#   RHEL 系: これまでどおり。失敗したら止める
#   Ubuntu : podman-restart.service がパッケージに含まれない版もあるため、無い・失敗のときは警告して続ける
ncm_enable_autostart() {
  if [ "$NCM_OS_FAMILY" != "ubuntu" ]; then
    sudo systemctl enable --now podman-restart.service
    return 0
  fi
  local units=""
  units=$(systemctl list-unit-files podman-restart.service 2>/dev/null || true)
  if grep -q '^podman-restart.service' <<<"$units"; then
    # Ubuntu 24.04 の podman-restart.service は restart-policy=always のコンテナしか起動しない。
    # docker-compose.prod.yml は unless-stopped なので、ドロップインで起動の対象に足す
    _ncm_autostart_dropin || echo "[WARN] podman-restart.service に unless-stopped のコンテナを起動する設定を足せませんでした。再起動後に一部のコンテナが起動しない可能性があります"
    sudo systemctl enable --now podman-restart.service \
      || echo "[WARN] podman-restart.service を有効にできませんでした。再起動後にコンテナが自動で起動しない可能性があります"
  else
    echo "[WARN] podman-restart.service が見つかりません。"
    echo "       再起動後にコンテナを自動で起動するには、docs/setup.md「Ubuntu 24.04 LTS で使う」の手順（podman-restart.service を自分で用意する）を行ってください"
  fi
}

# 時刻同期が無いときの案内（check_env.sh）
ncm_timesync_hint() {
  if [ "$NCM_OS_FAMILY" = "ubuntu" ]; then echo "sudo systemctl enable --now systemd-timesyncd（または chrony）"
  else echo "sudo systemctl enable --now chronyd"; fi
}
