#!/bin/bash
# =============================================================================
# NetConfig Manager HTTPS 化（証明書の取り込み）
#
# step-ca などで発行済みのサーバー証明書・秘密鍵を NetConfig Manager に取り込み、HTTPS を有効にする。
#   - 証明書と秘密鍵の組み合わせ・有効期限・ルート CA での検証をチェックしてから配置する
#   - 配置先: <INSTALL_DIR>/certs/server.crt, server.key, ca.crt（Git 管理外）
#   - nginx（frontend コンテナ）を再起動して HTTPS を有効にし、HTTP は HTTPS へ転送する
#   - .env の HTTPS_PORT・PUBLIC_URL を変える前に、/root/netconfig-manager-backup/env-<日時> へ控えを取る（setup.sh と同じ）
#
# 使い方（一般ユーザー + sudo、または root で実行）:
#   bash scripts/import_cert.sh        # [ ] 内は Enter でそのまま採用
#
# 既定値は setup_step-ca.sh の出力に合わせている:
#   証明書   ~/certs/<COMMON_NAME>.crt（中間 CA を含むチェーン。~ は実行ユーザー＝root のホーム）
#   秘密鍵   ~/certs/<COMMON_NAME>.key
#   ルート CA /etc/step-ca/certs/root_ca.crt
# 証明書を更新（再発行）したときも、このスクリプトをもう一度実行すればよい。
# =============================================================================
set -euo pipefail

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

echo "=== NetConfig Manager HTTPS Setup Start ==="
# =========================
# 設定
# =========================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SCRIPT_DIR/../docker-compose.prod.yml" ]; then
  INSTALL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
else
  INSTALL_DIR="/opt/netconfig-manager"
fi
COMPOSE_FILE="docker-compose.prod.yml"
# 証明書を探す場所: 実行しているユーザー（root）のホーム → ログインした元のユーザーのホーム（su した場合）
LOGIN_USER="$(logname 2>/dev/null || id -un)"
SEARCH_HOMES=("$HOME")
# ホームは passwd の情報から引く（eval でユーザー名を展開しない）
LOGIN_HOME=$(getent passwd "$LOGIN_USER" 2>/dev/null | cut -d: -f6 || true)
LOGIN_HOME="${LOGIN_HOME:-$HOME}"
[ "$LOGIN_HOME" != "$HOME" ] && SEARCH_HOMES+=("$LOGIN_HOME")
# テスト用の差し替え（本番では設定しない。tests/test_setup_script.py が実際の /root に触れずに通すために使う）
ENV_BACKUP_DIR="${NCM_ENV_BACKUP_DIR:-/root/netconfig-manager-backup}"
TS=$(date +%Y%m%d-%H%M%S)

# 証明書: ~/certs の .crt のうち一番新しいもの（setup_step-ca.sh が作る短期の server.crt は除く）
CERT_FILE=""
for h in "${SEARCH_HOMES[@]}"; do
  CERT_FILE=$(ls -t "$h"/certs/*.crt 2>/dev/null | grep -v '/server\.crt$' | head -1 || true)
  [ -n "$CERT_FILE" ] && break
done
CERT_FILE="${CERT_FILE:-$HOME/certs/server.crt}"
# ルート CA: step-ca の CA ディレクトリ → step CLI の bootstrap 先 の順に探す
CA_FILE="-"
STEP_ROOTS=(/etc/step-ca/certs/root_ca.crt)
for h in "${SEARCH_HOMES[@]}"; do STEP_ROOTS+=("$h/.step/certs/root_ca.crt"); done
for f in "${STEP_ROOTS[@]}"; do
  if sudo test -f "$f"; then CA_FILE="$f"; break; fi
done

# =========================
# 設定値入力
# =========================
read -r -p "INSTALL_DIR Please Enter [${INSTALL_DIR}]: " Red_INSTALL_DIR
if [ -n "${Red_INSTALL_DIR}" ]; then INSTALL_DIR="${Red_INSTALL_DIR}" ; fi
[ -f "$INSTALL_DIR/$COMPOSE_FILE" ] || { echo "$INSTALL_DIR/$COMPOSE_FILE が見つかりません（先に setup.sh で導入してください）"; exit 1; }

# OS ごとの違い（パッケージ・ファイアウォール）と .env の読み書きは scripts/lib/os.sh にまとめてある。
# .env を読む前に読み込む（スクリプトだけが新しく lib が古い組み合わせなら、.env に触れる前にここで止める）
OS_LIB=""
# リポジトリの外に置いたスクリプトは、$INSTALL_DIR の lib だけを見る
if [ -f "$SCRIPT_DIR/../docker-compose.prod.yml" ]; then LIB_CAND="$SCRIPT_DIR/lib/os.sh"; else LIB_CAND="$INSTALL_DIR/scripts/lib/os.sh"; fi
if [ -f "$LIB_CAND" ]; then OS_LIB="$LIB_CAND"; fi
[ -n "$OS_LIB" ] || { echo "scripts/lib/os.sh が見つかりません（リポジトリの scripts/ ごと配置してください）"; exit 1; }
# shellcheck source=lib/os.sh
. "$OS_LIB"
# コンテナの作り直し（setup.sh と同じ手順: プロキシの引き継ぎ・build-ca・OS_UPGRADE・出力の伏せ字）は lib/compose.sh、
# プロキシ・追加の CA の読み込みは lib/proxy.sh（setup.sh と同じ読み方。.env の OUTBOUND_* → 環境変数）
LIB_DIR="$(dirname "$OS_LIB")"
# shellcheck source=lib/compose.sh
[ -f "$LIB_DIR/compose.sh" ] && . "$LIB_DIR/compose.sh"
# shellcheck source=lib/proxy.sh
[ -f "$LIB_DIR/proxy.sh" ] && . "$LIB_DIR/proxy.sh"
for fn in ncm_env_get ncm_backup_env ncm_env_append ncm_public_url_is_auto ncm_public_url_remember ncm_compose_build ncm_compose_up ncm_proxy_load ncm_env_export_keys ncm_env_export_message; do
  declare -F "$fn" >/dev/null \
    || { echo "❌ $LIB_DIR の部品が古く、$fn がありません（リポジトリを更新して scripts/ ごと同じ版にそろえてください。.env には触れていません）"; exit 1; }
done
# .env に export 付きの行があれば、証明書・.env に触れる前（build・up の前）に止める（setup.sh・check_env.sh と同じ検査。値は表示しない）
EXPORT_KEYS=$(ncm_env_export_keys "$INSTALL_DIR/.env")
if [ -n "$EXPORT_KEYS" ]; then
  echo "❌ $(ncm_env_export_message "$EXPORT_KEYS")"
  exit 1
fi
# プロキシの設定が不正なら、証明書・.env に触れる前に止める（値は表示しない）
if ! ncm_proxy_load "$INSTALL_DIR"; then
  echo "❌ $(ncm_proxy_error)"
  echo "   値は表示していません。docs/setup.md「プロキシ環境での導入」の書き方（http://[ユーザー:パスワード@]ホスト:ポート）を確かめてください"
  exit 1
fi
ncm_proxy_apply
ncm_proxy_describe

HTTPS_PORT="443"
HTTP_PORT="80"
CUR_URL=""
if sudo test -f "$INSTALL_DIR/.env"; then
  # setup.sh と同じ読み方（前後の引用符と CR を除く）。片方だけの引用符は不正として止める（.env は書き換えない）
  v=$(ncm_env_get HTTPS_PORT "$INSTALL_DIR/.env") || { echo "❌ .env の HTTPS_PORT の引用符が片方だけです。直してから再実行してください"; exit 1; }
  [ -n "$v" ] && HTTPS_PORT="$v"
  v=$(ncm_env_get HTTP_PORT "$INSTALL_DIR/.env") || { echo "❌ .env の HTTP_PORT の引用符が片方だけです。直してから再実行してください"; exit 1; }
  [ -n "$v" ] && HTTP_PORT="$v"
  CUR_URL=$(ncm_env_get PUBLIC_URL "$INSTALL_DIR/.env") || { echo "❌ .env の PUBLIC_URL の引用符が片方だけです。直してから再実行してください"; exit 1; }
fi

read -r -p "CERT_FILE (サーバー証明書) Please Enter [${CERT_FILE}]: " Red_CERT_FILE
if [ -n "${Red_CERT_FILE}" ]; then CERT_FILE="${Red_CERT_FILE}" ; fi

KEY_FILE="${CERT_FILE%.crt}.key"
read -r -p "KEY_FILE (秘密鍵) Please Enter [${KEY_FILE}]: " Red_KEY_FILE
if [ -n "${Red_KEY_FILE}" ]; then KEY_FILE="${Red_KEY_FILE}" ; fi

read -r -p "CA_FILE (ルート CA 証明書。無しは -) Please Enter [${CA_FILE}]: " Red_CA_FILE
if [ -n "${Red_CA_FILE}" ]; then CA_FILE="${Red_CA_FILE}" ; fi

# 今の PUBLIC_URL が自動で設定したもの（控えと一致）なら、そのホスト（入力したホスト名など）を IP 欄の既定にする
if [ -n "$CUR_URL" ]; then
  v="${CUR_URL#*://}"; v="${v%%/*}"
  if [[ "$v" == \[* ]]; then v="${v#\[}"; v="${v%%]*}"; else v="${v%%:*}"; fi
  # 今の設定が IP アドレスで、検出したものと違うときは、質問の前に両方を示す（IP アドレスが変わったことに気づけるように）
  if { [[ "$v" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || [[ "$v" == *:* ]]; } && [ "$v" != "$IPADD" ] && [ "$IPADD" != localhost ]; then
    echo "今の設定のホスト: ${v} ／ 検出した IP: ${IPADD}。IP アドレスが変わった場合は ${IPADD} を入力してください"
  fi
  if [ "$CUR_URL" = "$(sudo cat "$ENV_BACKUP_DIR/public-url-auto" 2>/dev/null || true)" ]; then
    [[ ! "$v" =~ ^[A-Za-z0-9.:-]+$ ]] || IPADD="$v"
  fi
fi
if [[ "$IPADD" == *:* ]]; then DEFAULT_URL_HOST="[$IPADD]"; else DEFAULT_URL_HOST="$IPADD"; fi

read -r -p "IP Address Please Enter [${IPADD}]: " Red_IPADD
if [ -n "${Red_IPADD}" ]; then IPADD="${Red_IPADD}" ; fi
# URL と .env（sed の置き換え）に入れるので、ホスト名・IPv4・IPv6 の文字だけを許す
[[ "$IPADD" =~ ^[A-Za-z0-9.:-]+$ ]] || { echo "IP Address が不正です（英数字と . : - だけ）: $IPADD"; exit 1; }
# URL に入れるときのホストの書き方（IPv6 のアドレスは [ ] で囲む。囲まないと :ポート と区別できず、URL が壊れる）
if [[ "$IPADD" == *:* ]]; then URL_HOST="[$IPADD]"; else URL_HOST="$IPADD"; fi

OLD_HTTPS_PORT="$HTTPS_PORT"   # 変更前のポート（PUBLIC_URL が自動で作った値かを調べる）
read -r -p "HTTPS_PORT Please Enter [${HTTPS_PORT}]: " Red_HTTPS_PORT
if [ -n "${Red_HTTPS_PORT}" ]; then HTTPS_PORT="${Red_HTTPS_PORT}" ; fi
[[ "$HTTPS_PORT" =~ ^[0-9]+$ ]] && [ "$HTTPS_PORT" -ge 1 ] && [ "$HTTPS_PORT" -le 65535 ] \
  || { echo "HTTPS_PORT が不正です: $HTTPS_PORT"; exit 1; }
[ "$HTTPS_PORT" != "$HTTP_PORT" ] || { echo "HTTPS_PORT と HTTP_PORT（$HTTP_PORT）が同じです"; exit 1; }

# =========================
# 依存チェック
# =========================
command -v sudo >/dev/null || { echo "sudo required"; exit 1; }
if ! command -v openssl >/dev/null; then
  echo "[INFO] Installing openssl..."
  ncm_require_pkg_manager || exit 1
  ncm_install_packages openssl
fi
command -v podman >/dev/null || { echo "podman が見つかりません（先に setup.sh で導入してください）"; exit 1; }

# =========================
# 証明書の読み込み（root 所有のファイルでも読めるよう sudo で一時ディレクトリへコピー）
# =========================
WORK=$(mktemp -d)
chmod 700 "$WORK"
# 終了時に、作業用のディレクトリと、プロキシの一時ファイル（git 用の CA の束・sudo に渡す設定）を消す
trap 'rm -rf "$WORK"; ncm_proxy_cleanup' EXIT

copy_in() { # $1=元ファイル $2=コピー先 $3=表示名
  sudo test -f "$1" || { echo "❌ $3 が見つかりません: $1"; exit 1; }
  sudo cat "$1" > "$2"
}
copy_in "$CERT_FILE" "$WORK/server.crt" "証明書"
copy_in "$KEY_FILE"  "$WORK/server.key" "秘密鍵"
HAS_CA=0
if [ "$CA_FILE" != "-" ] && [ -n "$CA_FILE" ]; then
  copy_in "$CA_FILE" "$WORK/ca.crt" "ルート CA 証明書"
  HAS_CA=1
fi

WARNINGS=0
warn() { echo "⚠ $*"; WARNINGS=$((WARNINGS + 1)); }

# =========================
# 証明書のチェック
# =========================
echo "[INFO] Checking certificate..."
openssl x509 -in "$WORK/server.crt" -noout 2>/dev/null \
  || { echo "❌ 証明書を読み込めません（PEM 形式の証明書ファイルを指定してください）: $CERT_FILE"; exit 1; }
if grep -q "ENCRYPTED" "$WORK/server.key"; then
  echo "❌ 秘密鍵がパスワードで暗号化されています。nginx は暗号化された鍵を読み込めません"
  echo "   復号してから指定してください: openssl pkey -in 暗号化された鍵 -out 復号した鍵"
  exit 1
fi
openssl pkey -in "$WORK/server.key" -noout 2>/dev/null \
  || { echo "❌ 秘密鍵を読み込めません（PEM 形式の秘密鍵を指定してください）: $KEY_FILE"; exit 1; }

# 証明書と秘密鍵の組み合わせ（公開鍵が一致するか）
CERT_PUB=$(openssl x509 -in "$WORK/server.crt" -noout -pubkey | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum)
KEY_PUB=$(openssl pkey -in "$WORK/server.key" -pubout -outform DER 2>/dev/null | sha256sum)
[ "$CERT_PUB" = "$KEY_PUB" ] \
  || { echo "❌ 証明書と秘密鍵の組み合わせが一致しません（別の証明書の鍵を指定していないか確認してください）"; exit 1; }

# 有効期限
openssl x509 -in "$WORK/server.crt" -noout -checkend 0 >/dev/null \
  || { echo "❌ 証明書の有効期限が切れています（$(openssl x509 -in "$WORK/server.crt" -noout -enddate | cut -d= -f2)）"; exit 1; }
openssl x509 -in "$WORK/server.crt" -noout -checkend $((30 * 86400)) >/dev/null \
  || warn "証明書の有効期限が30日以内です（setup_step-ca.sh が作る server.crt は既定24時間です。長期の証明書を指定してください）"

SUBJECT=$(openssl x509 -in "$WORK/server.crt" -noout -subject | sed 's/^subject= *//')
ISSUER=$(openssl x509 -in "$WORK/server.crt" -noout -issuer | sed 's/^issuer= *//')
NOT_AFTER=$(openssl x509 -in "$WORK/server.crt" -noout -enddate | cut -d= -f2)
SAN=$(openssl x509 -in "$WORK/server.crt" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | sed 's/^ *//' || true)
CHAIN=$(grep -c "BEGIN CERTIFICATE" "$WORK/server.crt")

echo "       サブジェクト : $SUBJECT"
echo "       発行者       : $ISSUER"
echo "       有効期限     : $NOT_AFTER"
echo "       SAN          : ${SAN:-（なし）}"
echo "       チェーン     : ${CHAIN} 枚（サーバー証明書＋中間 CA）"

# アクセスするアドレスが SAN に含まれるか（含まれないとブラウザが警告を出す）
if [[ "$IPADD" =~ ^[0-9.]+$ ]]; then
  echo "$SAN" | grep -qE "IP Address:${IPADD//./\\.}(,|$)" \
    || warn "SAN に IP アドレス $IPADD が含まれていません（https://$IPADD/ で開くと証明書エラーになります。ホスト名で開く場合は問題ありません）"
else
  echo "$SAN" | grep -qE "DNS:${IPADD//./\\.}(,|$)" \
    || warn "SAN に $IPADD が含まれていません（https://$IPADD/ で開くと証明書エラーになります）"
fi

# ルート CA で検証できるか（チェーンに中間 CA が含まれているか）
if [ "$HAS_CA" -eq 1 ]; then
  openssl x509 -in "$WORK/ca.crt" -noout 2>/dev/null \
    || { echo "❌ ルート CA 証明書を読み込めません: $CA_FILE"; exit 1; }
  if openssl verify -CAfile "$WORK/ca.crt" -untrusted "$WORK/server.crt" "$WORK/server.crt" >/dev/null 2>&1; then
    echo "       ルート CA    : 検証 OK（$(openssl x509 -in "$WORK/ca.crt" -noout -subject | sed 's/^subject= *//')）"
  else
    warn "ルート CA で証明書を検証できません（別の CA の証明書か、中間 CA がチェーンに含まれていない可能性があります）"
  fi
  CA_FP=$(openssl x509 -in "$WORK/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)
fi

if [ "$WARNINGS" -gt 0 ]; then
  read -r -p "警告があります。このまま取り込みますか？ [y/N]: " Red_CONT
  [ "${Red_CONT}" = "y" ] || [ "${Red_CONT}" = "Y" ] || { echo "中止しました"; exit 1; }
fi

# =========================
# 既存の証明書をバックアップ（root のみ読める場所へ）
# =========================
CERT_DIR="$INSTALL_DIR/certs"
HAD_CERT=0   # 1 = この実行の前から証明書があった（HTTPS が有効だった）
sudo install -d -m 755 "$CERT_DIR"
if sudo test -f "$CERT_DIR/server.crt" || sudo test -f "$CERT_DIR/server.key"; then
  HAD_CERT=1
  echo "[INFO] Backing up current certificate..."
  sudo install -d -m 700 "$ENV_BACKUP_DIR" "$ENV_BACKUP_DIR/certs-$TS"
  for f in server.crt server.key ca.crt; do
    if sudo test -f "$CERT_DIR/$f"; then sudo cp -p "$CERT_DIR/$f" "$ENV_BACKUP_DIR/certs-$TS/"; fi
  done
  echo "       → $ENV_BACKUP_DIR/certs-$TS/"
fi

# =========================
# 証明書の配置
# =========================
echo "[INFO] Installing certificate into $CERT_DIR ..."
sudo install -m 644 -o root -g root "$WORK/server.crt" "$CERT_DIR/server.crt"
sudo install -m 600 -o root -g root "$WORK/server.key" "$CERT_DIR/server.key"
if [ "$HAS_CA" -eq 1 ]; then
  sudo install -m 644 -o root -g root "$WORK/ca.crt" "$CERT_DIR/ca.crt"
else
  sudo rm -f "$CERT_DIR/ca.crt"   # 古い CA を配布し続けないように
fi

# =========================
# .env に HTTPS_PORT を反映（変える前に、まずバックアップを取る。setup.sh と同じ保存先）
# =========================
if sudo test -f "$INSTALL_DIR/.env"; then
  ncm_backup_env "$INSTALL_DIR/.env" "$ENV_BACKUP_DIR" "$TS"
  echo "       → $ENV_BACKUP_DIR/env-$TS"
  if sudo grep -q '^HTTPS_PORT=' "$INSTALL_DIR/.env"; then
    sudo sed -i "s/^HTTPS_PORT=.*/HTTPS_PORT=${HTTPS_PORT}/" "$INSTALL_DIR/.env"
  else
    ncm_env_append "$INSTALL_DIR/.env" "HTTPS_PORT=${HTTPS_PORT}"
  fi
fi

# 通知のリンク先（PUBLIC_URL）が未設定、または http のままなら HTTPS の URL にする。すでに https なら、IP アドレスか
# HTTPS_PORT を実際に変えたときだけ扱う（変更前の設定から自動で作った値なら新しい値に。手で変えた値は変えずに知らせる）
PUBLIC_URL_CHANGED=0
if sudo test -f "$INSTALL_DIR/.env"; then
  if [ "$HTTPS_PORT" = "443" ]; then NEW_URL="https://${URL_HOST}"; else NEW_URL="https://${URL_HOST}:${HTTPS_PORT}"; fi
  URL_UPDATE=0
  OLD_AUTO_HTTPS=""   # 前から証明書があったときだけ、https の URL を自動の値の候補にする
  [ "$HAD_CERT" -eq 0 ] || OLD_AUTO_HTTPS="$OLD_HTTPS_PORT"
  if [ "$CUR_URL" = "$NEW_URL" ]; then
    :  # 今の値のまま
  elif [ -z "$CUR_URL" ] || [[ "$CUR_URL" == http://* ]]; then
    URL_UPDATE=1
  elif [ "$URL_HOST" != "$DEFAULT_URL_HOST" ] || [ "$HTTPS_PORT" != "$OLD_HTTPS_PORT" ]; then
    if ncm_public_url_is_auto "$CUR_URL" "$ENV_BACKUP_DIR" "$HTTP_PORT" "$OLD_AUTO_HTTPS" "$DEFAULT_URL_HOST" "$DETECTED_HOST"; then
      URL_UPDATE=1
    else
      echo "[WARN] PUBLIC_URL（${CUR_URL}）は自動で設定した値と違うため、変えません（通知のリンク先）。"
      echo "       今の設定の URL は ${NEW_URL} です。合わせるときは $INSTALL_DIR/.env を編集して setup.sh を実行してください"
    fi
  fi
  if [ "$URL_UPDATE" -eq 1 ]; then
    if sudo grep -q '^PUBLIC_URL=' "$INSTALL_DIR/.env"; then
      sudo sed -i "s|^PUBLIC_URL=.*|PUBLIC_URL=${NEW_URL}|" "$INSTALL_DIR/.env"
    else
      ncm_env_append "$INSTALL_DIR/.env" "PUBLIC_URL=${NEW_URL}"
    fi
    ncm_public_url_remember "$ENV_BACKUP_DIR" "$NEW_URL"
    PUBLIC_URL_CHANGED=1
  fi
fi

# =========================
# ファイアウォールのポート開放（RHEL 系: firewalld / Ubuntu: ufw が有効なときだけ）
# =========================
echo "[INFO] Configuring firewall..."
ncm_firewall_open "$HTTPS_PORT"

# =========================
# nginx（frontend コンテナ）へ反映
# =========================
PROJECT_NAME=$(basename "$INSTALL_DIR")
FRONT=$(sudo podman ps -a --filter "label=com.docker.compose.project=${PROJECT_NAME}" \
          --filter "label=com.docker.compose.service=frontend" --format '{{.Names}}' 2>/dev/null | head -1 || true)
CAN_RESTART=0
if [ -n "$FRONT" ]; then
  MOUNTS=$(sudo podman inspect "$FRONT" --format '{{range .Mounts}}{{.Destination}} {{end}}' 2>/dev/null || true)
  PORTS=$(sudo podman port "$FRONT" 2>/dev/null || true)
  if [[ "$MOUNTS" == *"/etc/nginx/certs"* ]] && echo "$PORTS" | grep -q "^443/tcp -> .*:${HTTPS_PORT}$"; then
    CAN_RESTART=1
  fi
fi
# PUBLIC_URL を変えた場合は backend・worker に反映するためコンテナを作り直す（再起動では .env を読み直さない）
[ "$PUBLIC_URL_CHANGED" -eq 1 ] && CAN_RESTART=0

if [ "$CAN_RESTART" -eq 1 ]; then
  echo "[INFO] Restarting $FRONT ..."
  sudo podman restart "$FRONT" >/dev/null
else
  # HTTPS 対応前の構成で動いている・ポートを変えた場合は、コンテナを作り直す必要がある
  echo "[INFO] コンテナの作り直しが必要です（HTTPS 対応前の構成、HTTPS_PORT・PUBLIC_URL の変更）"
  echo "[INFO] Recreating containers..."
  # setup.sh と同じ手順（scripts/lib/compose.sh。ボリューム＝DB・コンフィグ履歴は保持される）。失敗したら、どこで止まったかと直し方を出す
  RECREATE_STATE="証明書の配置と .env の変更は済んでいますが、コンテナは古いままです（以前の証明書・設定で動いているか、止まっています）"
  RERUN="bash $INSTALL_DIR/scripts/setup.sh（証明書と .env は配置済みなので、作り直せば反映されます。import_cert.sh をもう一度実行してもかまいません）"
  if ! ncm_compose_build "$INSTALL_DIR" "$COMPOSE_FILE"; then
    ncm_proxy_fail_hint "コンテナのビルド"
    ncm_compose_fail_hint "コンテナのビルド" "$INSTALL_DIR" "$COMPOSE_FILE" "$RERUN" "$RECREATE_STATE"
    exit 1
  fi
  if ! ncm_compose_up "$INSTALL_DIR" "$COMPOSE_FILE"; then
    ncm_compose_fail_hint "コンテナの作り直し（up -d --force-recreate）" "$INSTALL_DIR" "$COMPOSE_FILE" "$RERUN" "$RECREATE_STATE"
    exit 1
  fi
  FRONT=$(sudo podman ps -a --filter "label=com.docker.compose.project=${PROJECT_NAME}" \
            --filter "label=com.docker.compose.service=frontend" --format '{{.Names}}' 2>/dev/null | head -1 || true)
fi

# =========================
# 起動確認
# =========================
echo "[INFO] Waiting for HTTPS to become ready..."
if [ "$HTTPS_PORT" = "443" ]; then BASE="https://${URL_HOST}"; else BASE="https://${URL_HOST}:${HTTPS_PORT}"; fi
if [ "$HTTP_PORT" = "80" ]; then HTTP_BASE="http://${URL_HOST}"; else HTTP_BASE="http://${URL_HOST}:${HTTP_PORT}"; fi
CURL_TRUST=()
[ "$HAS_CA" -eq 1 ] && CURL_TRUST=(--cacert "$WORK/ca.crt")
READY=0
for _ in $(seq 1 40); do
  if curl --noproxy '*' -fsS -m 3 -k "https://localhost:${HTTPS_PORT}/api/health" 2>/dev/null | grep -q '"ok"'; then READY=1; break; fi
  sleep 3
done

if [ "$READY" -ne 1 ]; then
  echo ""
  echo "❌ HTTPS で応答がありません（2分待機）"
  echo ""
  echo "■ nginx のログ（末尾）"
  [ -n "$FRONT" ] && sudo podman logs --tail 20 "$FRONT" 2>&1 | sed 's/^/  /'
  exit 1
fi

VERIFIED=0
# サーバー自身への確認なので、プロキシ（ncm_proxy_apply が export したもの）を通さない
if curl --noproxy '*' -g -fsS -m 5 "${CURL_TRUST[@]}" "${BASE}/api/health" 2>/dev/null | grep -q '"ok"'; then VERIFIED=1; fi

# =========================
# 完了
# =========================
echo ""
echo "✅ 完了"
echo ""
echo "■ アクセスURL"
echo "${BASE}/"
echo "（${HTTP_BASE}/ は HTTPS へ転送されます）"
echo ""
if [ "$VERIFIED" -eq 1 ]; then
  echo "■ 証明書の検証: OK（${BASE} で信頼できる証明書が返っています）"
else
  echo "■ 証明書の検証: ⚠ ${BASE} では検証できませんでした（SAN にこのアドレスが無い、またはルート CA 未指定）"
fi
echo ""
if [ "$HAS_CA" -eq 1 ]; then
  echo "■ 利用者の PC にルート CA を登録（初回のみ。登録しないとブラウザが警告を出します）"
  echo "  ダウンロード: ${HTTP_BASE}/ca.crt"
  echo "  SHA256 指紋 : ${CA_FP}"
  echo "  Windows（管理者の PowerShell）:"
  echo "    Import-Certificate -FilePath .\\netconfig-root-ca.crt -CertStoreLocation Cert:\\LocalMachine\\Root"
  echo "  （またはファイルをダブルクリック →「証明書のインストール」→ ローカルコンピューター →"
  echo "    「信頼されたルート証明機関」に配置）"
  echo ""
fi
echo "■ 配置した証明書"
echo "$CERT_DIR/server.crt"
echo "$CERT_DIR/server.key"
[ "$HAS_CA" -eq 1 ] && echo "$CERT_DIR/ca.crt"
echo ""
echo "■ 証明書を更新したとき"
echo "bash $INSTALL_DIR/scripts/import_cert.sh"
echo ""
# 証明書を読めなくなったときに、黙って HTTP で起動しないようにする設定（.env は書き換えない。案内だけ）
REQ=$(ncm_env_get HTTPS_REQUIRED "$INSTALL_DIR/.env" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)
case "$REQ" in
  true|1|yes)
    echo "■ HTTPS の必須化: 有効（.env の HTTPS_REQUIRED=true。証明書を読み込めないときは frontend が起動しません）"
    echo "" ;;
  *)
    echo "■ HTTPS の必須化（推奨）"
    echo "  証明書を読み込めないとき、今は HTTP に切り替えて起動します。切り替えずに止めるには、.env に"
    echo "  HTTPS_REQUIRED=true を書いて bash $INSTALL_DIR/scripts/setup.sh を実行してください（docs/setup.md「HTTPS の必須化」）"
    echo "" ;;
esac
echo "■ HTTP に戻す"
echo "（.env の HTTPS_REQUIRED=true にしているなら、先に false に戻して setup.sh を実行してから）"
echo "sudo rm $CERT_DIR/server.crt $CERT_DIR/server.key && sudo podman restart $FRONT"
echo "（HTTPS で開いたことのあるブラウザは、HSTS により最後に開いてから 1 日は HTTP で開けません。"
echo "  期間を待つか、ブラウザの設定で消してください（Chrome / Edge: chrome://net-internals/#hsts）。"
echo "  証明書の期限切れの前に、上の手順で更新してください）"
