#!/bin/bash
# =============================================================================
# 導入・運用スクリプトの共通部品: コンテナのビルドと作り直し（podman-compose build / up -d --force-recreate）
#
# setup.sh・import_cert.sh・restore.sh が source して使う（単独では実行しない）。os.sh・proxy.sh と同じ置き場所に置く。
# 3 つのスクリプトで、次の扱いをそろえるためのもの（以前は setup.sh にだけあった）:
#   - ビルドにはプロキシの環境変数を引き継ぐ（ncm_sudo_out。sudo は環境変数を落とすため。proxy.sh を読んでいれば使う）
#   - 追加で信頼する CA を、各ビルドコンテキストの build-ca/ に写す（ncm_proxy_stage_build_ca）
#   - OS_UPGRADE（Dockerfile の OS のパッケージの更新を、日に 1 回はやり直す目印）を渡す。同じ日の 2 回目以降は
#     ビルドのキャッシュが使われ、外へは出ない
#   - 起動（up）にはプロキシの環境変数を渡さない（podman は起動したプロセスのプロキシの環境変数をコンテナにも渡すため。
#     認証情報が podman inspect に残り、内向きの通信までプロキシへ向かう）。アプリは .env の OUTBOUND_PROXY だけを使う
#   - podman-compose の出力（podman run の -e キー=値 など）を伏せ字のフィルタ（ncm_redact_output）に通す
# 終了コードは podman-compose のもの（呼び出し側で set -o pipefail にしておくこと）。失敗したときの案内は
# ncm_compose_fail_hint で出す（どこで止まったか・ログの見方・再実行の方法）
# =============================================================================

NCM_COMPOSE_PROXY_VARS=(http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY)

# 伏せ字のフィルタ（proxy.sh が無ければそのまま。標準入力 → 標準出力）
_ncm_compose_redact() { if declare -F ncm_redact_output >/dev/null; then ncm_redact_output; else cat; fi; }

# root の権限で実行する。sudo が無く、すでに root なら、そのまま実行する（restore.sh を root で実行した場合など）
_ncm_compose_sudo() {
  if ! command -v sudo >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}
# 外へ出るコマンド（ビルド）: proxy.sh の ncm_sudo_out があれば使い、プロキシの環境変数を名前で引き継ぐ
_ncm_compose_sudo_out() {
  if declare -F ncm_sudo_out >/dev/null && command -v sudo >/dev/null 2>&1; then ncm_sudo_out "$@"; else _ncm_compose_sudo "$@"; fi
}

# プロキシの設定を読み込んでいる、または環境変数にプロキシがあるか（up のときに外すかどうか。値には触れない）
_ncm_compose_has_proxy() {
  local -; set +x
  local v
  if declare -F ncm_proxy_is_set >/dev/null && ncm_proxy_is_set; then return 0; fi
  for v in "${NCM_COMPOSE_PROXY_VARS[@]}"; do [ -z "${!v:-}" ] || return 0; done
  return 1
}

# ビルド（引数: 設置場所 compose ファイル）
ncm_compose_build() {
  local dir="$1" file="$2"
  # 追加で信頼する CA を、ビルドの中の apt-get・pip・npm・apk に渡す（各ビルドコンテキストの build-ca/。無ければ消す）
  if declare -F ncm_proxy_stage_build_ca >/dev/null; then ncm_proxy_stage_build_ca "$dir" || return 1; fi
  # OS_UPGRADE: Dockerfile の OS のパッケージの更新（apt-get upgrade / apk upgrade）を、キャッシュがあっても日に 1 回はやり直す
  # ビルドにはプロキシの環境変数を引き継ぐ（podman build は既定で RUN に渡すが、イメージには保存しない。docs/setup.md「確かめ方」）
  ( cd "$dir" && _ncm_compose_sudo_out env OS_UPGRADE="$(date +%Y%m%d)" podman-compose -f "$file" build 2>&1 ) | _ncm_compose_redact
}

# コンテナの作り直し（引数: 設置場所 compose ファイル）。ボリューム（DB・コンフィグ履歴）は保持される
#   podman-compose は compose ファイルが変わらない限り既存コンテナを作り直さないため、必ず --force-recreate を付ける
ncm_compose_up() {
  local dir="$1" file="$2" up_env=() v
  if _ncm_compose_has_proxy; then
    for v in "${NCM_COMPOSE_PROXY_VARS[@]}"; do up_env+=(-u "$v"); done
  fi
  # podman-compose 1.0.6 は、実行する podman run の引数（-e SECRET_KEY=… -e OUTBOUND_PROXY=… など）を画面に出すので、伏せ字のフィルタに通す
  ( cd "$dir" && _ncm_compose_sudo env "${up_env[@]}" OS_UPGRADE="$(date +%Y%m%d)" podman-compose -f "$file" up -d --force-recreate 2>&1 ) \
    | _ncm_compose_redact
}

# ビルド・作り直しが失敗したときの案内（引数: 段階の名前 設置場所 compose ファイル 再実行のコマンド [いまの状態の説明]）
#   コマンドは実行せず、表示するだけ（失敗した直後に、さらにコンテナを操作しない）
ncm_compose_fail_hint() {
  local step="$1" dir="$2" file="$3" rerun="$4" state="${5:-}"
  echo ""
  echo "❌ 「${step}」で止まりました"
  [ -z "$state" ] || echo "   いまの状態: $state"
  echo "   確かめ方:"
  echo "     コンテナの状態   : sudo podman ps -a"
  echo "     ログ（末尾）     : cd $dir && sudo podman-compose -f $file logs --tail 50 backend   （frontend・worker・beat・db も同じ）"
  echo "     まとめて集める   : bash $dir/scripts/collect_logs.sh"
  echo "   原因を直したら、もう一度実行してください: $rerun"
  echo "   （手で作り直す場合: cd $dir && sudo podman-compose -f $file up -d --force-recreate。DB・コンフィグ履歴のボリュームは消えません）"
}

# ---------------------------------------------------------------------------------------------------------------------
# アプリ（backend・worker・beat）を動かす利用者と、その利用者が書き込むボリューム（#38）
#   backend/Dockerfile の USER と同じ番号。以前の版は root で動いていたので、既存のボリュームの中身は root の持ち物になっている。
#   setup.sh（更新）・restore.sh（戻したあと）が、ボリュームの所有者をこの番号に合わせる。
#   rootful の Podman（sudo podman）で userns を使わない前提: コンテナの中の uid 10001 は、ホストの uid 10001 と同じ。
#   そのためホスト側（ボリュームの場所）で chown する（一時のコンテナを動かさない。SELinux のラベルは chown では変わらない）
# ---------------------------------------------------------------------------------------------------------------------
NCM_APP_UID=10001
NCM_APP_GID=10001
NCM_APP_VOLUMES=(config_repo ssh_data terminal_logs)   # docker-compose.prod.yml の backend・worker の名前付きボリューム
NCM_APP_SERVICES=(backend worker beat)

# ボリュームの場所（podman volume inspect の Mountpoint）が、chown・中身の入れ替えをしてよい形かを確かめる（引数: ボリューム名 場所）
#   受け付けるのは「絶対パス・/ ではない・.. などを含まない・…/volumes/<ボリューム名>/_data の形・実在するディレクトリ（リンクではない）」
#   だけ（podman・docker の名前付きボリュームの場所の形）。違えば理由を標準エラーに出して 1（chown -R / などを決して走らせない）
ncm_volume_dir_ok() {
  local vol="$1" mp="$2" why=""
  case "$mp" in
    "") why="空です" ;;
    /) why="/（ルート）です" ;;
    /*) ;;
    *) why="絶対パスではありません" ;;
  esac
  if [ -z "$why" ]; then
    case "$mp" in
      *//*|*/./*|*/../*|*/.|*/..) why="// や . .. を含みます" ;;
      */volumes/"$vol"/_data) ;;
      *) why="…/volumes/$vol/_data の形ではありません" ;;
    esac
  fi
  if [ -z "$why" ] && { ! _ncm_compose_sudo test -d "$mp" || _ncm_compose_sudo test -L "$mp"; }; then
    why="ディレクトリではありません（またはリンクです）"
  fi
  [ -n "$why" ] || return 0
  echo "ボリューム $vol の場所（${mp:-空}）が想定の形ではないため、所有者・中身に触れません: $why" >&2
  return 1
}

# 所有者を合わせる必要のあるボリュームを「ボリューム名<TAB>ホストのパス」で 1 行ずつ出す（引数: プロジェクト名）
#   まだ無いボリュームは飛ばす（初回の起動で作られる）。中身を 1 つずつ見て、uid・gid のどちらかが違うものが 1 つでもあれば出す
#   （見つけた時点で止めるので、移行が済んでいれば全部を見るだけで、書き換えはしない）。調べられないときは 1（理由は標準エラー）
#   ボリューム名は「プロジェクト名_名前」（podman-compose の付け方）。setup.sh は、既存のコンテナの label のプロジェクト名を渡す
#   （コンテナが無ければ設置場所の名前）。それでも名前がずれて「無い」と見なした場合は、setup.sh が起動のあとの書き込みの確認で止まる
#   「無い」（podman volume exists の終了コード 1）は、sudo の失敗・podman が無いときにも返るので、先に podman を使えることを確かめる
ncm_app_owner_pending() {
  local project="$1" v vol rc mp bad
  if ! _ncm_compose_sudo podman volume ls -q >/dev/null 2>&1; then
    echo "podman を使えません（sudo podman volume ls に失敗）。ボリュームの所有者を確かめられません" >&2; return 1
  fi
  for v in "${NCM_APP_VOLUMES[@]}"; do
    vol="${project}_$v"
    rc=0
    _ncm_compose_sudo podman volume exists "$vol" >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 1 ] || continue   # 1 = 無い
    if [ "$rc" -ne 0 ]; then echo "ボリューム $vol があるかを確かめられません（podman volume exists の終了コード $rc）" >&2; return 1; fi
    mp=$(_ncm_compose_sudo podman volume inspect -f '{{.Mountpoint}}' "$vol" 2>/dev/null) \
      || { echo "ボリューム $vol の場所を調べられません（podman volume inspect）" >&2; return 1; }
    ncm_volume_dir_ok "$vol" "$mp" || return 1
    bad=$(_ncm_compose_sudo find "$mp" \( ! -uid "$NCM_APP_UID" -o ! -gid "$NCM_APP_GID" \) -print -quit) \
      || { echo "ボリューム $vol（$mp）の所有者を調べられません（find）" >&2; return 1; }
    [ -z "$bad" ] || printf '%s\t%s\n' "$vol" "$mp"
  done
}

# 1 つのボリュームの中身の所有者を合わせ、残りが無いことを確かめる（引数: ボリューム名 ホストのパス）。失敗で 1
#   -h: シンボリックリンクはリンク自体を変える（リンク先＝ボリュームの外には触れない。-R は既定でリンクのディレクトリをたどらない）
ncm_app_owner_fix() {
  local vol="$1" mp="$2" left
  ncm_volume_dir_ok "$vol" "$mp" || return 1
  _ncm_compose_sudo chown -R -h "$NCM_APP_UID:$NCM_APP_GID" "$mp" || return 1
  left=$(_ncm_compose_sudo find "$mp" \( ! -uid "$NCM_APP_UID" -o ! -gid "$NCM_APP_GID" \) -print -quit) || return 1
  [ -z "$left" ]
}

# アプリのコンテナ（backend・worker・beat）の ID（引数: プロジェクト名。1 行に 1 つ）。止まっているもの（再起動を繰り返していて、
# ちょうど止まっているものを含む）も拾う（-a。所有者を合わせている最中に root で起動し直さないよう、まとめて止めるため）。
# どれか 1 つでも podman ps に失敗したら 1
ncm_app_containers() {
  local s rc=0
  for s in "${NCM_APP_SERVICES[@]}"; do
    _ncm_compose_sudo podman ps -aq --filter "label=com.docker.compose.project=$1" --filter "label=com.docker.compose.service=$s" || rc=1
  done
  return "$rc"
}

# この設置場所の backend のコンテナの ID（引数: 設置場所 ps の引数 -q（動いているものだけ）か -aq（止まっているものも））。
#   working_dir の label（設置場所・その実際の場所）で探し、無ければプロジェクト名の label（設置場所の名前とその付け方）で探す。
#   CONTAINER_CMD は「sudo podman」のような引数つきでもよい（ほかの呼び出しと同じく、囲まずに展開する）
ncm_backend_ids() {
  local dir="$1" q="$2" cmd="${CONTAINER_CMD:-podman}" def real ids="" w p dirs
  def=$(basename "$dir")
  real=$(cd "$dir" 2>/dev/null && pwd -P || true)
  dirs=("$dir")
  [ -z "$real" ] || [ "$real" = "$dir" ] || dirs+=("$real")
  for w in "${dirs[@]}"; do
    ids+=$($cmd ps "$q" --filter "label=com.docker.compose.service=backend" \
             --filter "label=com.docker.compose.project.working_dir=$w" 2>/dev/null || true)$'\n'
  done
  if [ -z "${ids//[[:space:]]/}" ]; then
    for p in "$def" "$(printf '%s' "$def" | tr '[:upper:]' '[:lower:]' | tr -cd -- '-_a-z0-9')" \
             "$(basename "${real:-$dir}" | tr '[:upper:]' '[:lower:]' | tr -cd -- '-_a-z0-9')"; do
      [ -n "$p" ] || continue
      ids=$($cmd ps "$q" --filter "label=com.docker.compose.service=backend" \
              --filter "label=com.docker.compose.project=$p" 2>/dev/null || true)
      [ -z "$ids" ] || break
    done
  fi
  printf '%s\n' "$ids"
}
# コンテナの label のプロジェクト名（引数: ID。読めない・異常な値なら何も出さない）
ncm_container_project() {
  local cmd="${CONTAINER_CMD:-podman}" v
  v=$($cmd inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$1" 2>/dev/null | tr -d '\r' || true)
  [[ ! "$v" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || printf '%s' "$v"
}
# この設置場所の backend のコンテナのプロジェクト名をすべて、空白区切りで出す（引数: 設置場所 [running: 動いているものだけ]）。
#   restore.sh が、設置場所の名前と違わないかを確かめるのに使う。無ければ空
ncm_project_names() {
  local q=-aq ct v all=""
  [ "${2:-}" != running ] || q=-q
  for ct in $(ncm_backend_ids "$1" "$q"); do
    v=$(ncm_container_project "$ct")
    [ -z "$v" ] || [[ " $all " == *" $v "* ]] || all="${all:+$all }$v"
  done
  printf '%s\n' "$all"
}
# この設置場所のコンテナが実際に使っている compose のプロジェクト名を出す（引数: 設置場所。backup.sh 用）。
#   setup.sh の app_project_name と同じ決め方: backend のコンテナ（止まっているものも）の label を読み、動いているものを優先する。
#   取れない・名前が 1 つに決まらないときは設置場所の名前
ncm_running_project_name() {
  local cmd="${CONTAINER_CMD:-podman}" def ct v running bad=0 run="" all=""
  def=$(basename "$1")
  for ct in $(ncm_backend_ids "$1" -aq); do
    v=$(ncm_container_project "$ct")
    if [ -z "$v" ]; then bad=1; continue; fi
    running=$($cmd inspect -f '{{.State.Running}}' "$ct" 2>/dev/null | head -1 || true)
    [[ " $all " == *" $v "* ]] || all="${all:+$all }$v"
    [ "$running" != true ] || [[ " $run " == *" $v "* ]] || run="${run:+$run }$v"
  done
  [ -z "$run" ] || all="$run"
  if [ "$bad" -eq 0 ] && [[ "$all" == *" "* ]]; then
    echo "[WARN] この設置場所の backend のコンテナに、違うプロジェクト名が複数あります（$all）。設置場所の名前（$def）を使います" >&2
  fi
  if [ "$bad" -ne 0 ] || [ -z "$all" ] || [[ "$all" == *" "* ]]; then all="$def"; fi
  printf '%s\n' "$all"
}
