#!/bin/sh
# nginx 起動時に HTTP / HTTPS の設定を選ぶ（nginx 公式イメージの /docker-entrypoint.d から実行される）
#   /etc/nginx/certs に server.crt と server.key がある → HTTPS（HTTP は HTTPS へ転送）
#   無い                                               → HTTP のみ
# 証明書が壊れていて nginx の設定チェックに失敗した場合は、画面に入れなくならないよう HTTP で起動する。
# ただし HTTPS_REQUIRED=true（.env）のときは、証明書が無い・読めない・鍵と合わないなら、エラーの文を出して起動に失敗する
# （黙って HTTP に切り替えない。終了コード 1 で、nginx のイメージの docker-entrypoint.sh が止まる）
set -eu

# テスト（backend/tests/test_nginx_tls_script.py）だけが場所を差し替える。コンテナの中では設定しない
CERT_DIR="${NCM_NGINX_CERT_DIR:-/etc/nginx/certs}"
SRC="${NCM_NGINX_SRC:-/etc/nginx/netconfig}"
DEST="${NCM_NGINX_DEST:-/etc/nginx/conf.d/default.conf}"
TEST_LOG="${NCM_NGINX_TEST_LOG:-/tmp/nginx-test.log}"

use_http() {
    cp "$SRC/http.conf" "$DEST"
}

# HTTPS_REQUIRED: true / false（既定 false＝今までどおり）。ほかの値は警告して false として扱う
case "$(printf '%s' "${HTTPS_REQUIRED:-false}" | tr '[:upper:]' '[:lower:]')" in
    true|1|yes) required=1 ;;
    false|0|no|'') required=0 ;;
    *) echo "netconfig: HTTPS_REQUIRED の値が不正です（${HTTPS_REQUIRED}）。false として扱います（true か false を書いてください）" >&2
       required=0 ;;
esac

fail_required() { # $1 = 理由
    echo "netconfig: ❌ HTTPS_REQUIRED=true ですが、$1。HTTP では起動しません（起動を止めます）" >&2
    echo "netconfig:    証明書を取り込み直してください: bash scripts/import_cert.sh" >&2
    echo "netconfig:    一時的に HTTP で起動するには、.env の HTTPS_REQUIRED=false にして setup.sh を実行します" >&2
    exit 1
}

if [ -s "$CERT_DIR/server.crt" ] && [ -s "$CERT_DIR/server.key" ]; then
    port="${HTTPS_PORT:-443}"
    case "$port" in
        ''|*[!0-9]*) echo "netconfig: HTTPS_PORT が不正です（$port）。443 として扱います" >&2; port=443 ;;
    esac
    if [ "$port" = "443" ]; then suffix=""; else suffix=":$port"; fi
    sed "s|__HTTPS_SUFFIX__|$suffix|g" "$SRC/https.conf" > "$DEST"
    if nginx -t -q 2>"$TEST_LOG"; then
        echo "netconfig: HTTPS で起動します（証明書: $CERT_DIR/server.crt、HTTPS ポート: $port）"
    else
        cat "$TEST_LOG" >&2
        [ "$required" -eq 0 ] || fail_required "証明書を読み込めません（壊れている・鍵と合わない・読み取りの権限が無い）"
        echo "netconfig: 証明書を読み込めないため HTTP で起動します。scripts/import_cert.sh で配置し直してください" >&2
        use_http
    fi
else
    [ "$required" -eq 0 ] || fail_required "証明書（$CERT_DIR の server.crt・server.key）がありません"
    echo "netconfig: 証明書が無いため HTTP で起動します（HTTPS 化: scripts/import_cert.sh）"
    use_http
fi
