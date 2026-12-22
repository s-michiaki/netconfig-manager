#!/usr/bin/env bash
# NetConfig Manager の調査用ログを集める
#
#   起動しない・動きがおかしいときに、原因を調べるための情報を 1 つのファイル
#   （netconfig-logs-YYYYmmdd-HHMMSS.tar.gz）にまとめる。コンテナが止まっていても、
#   podman 自体が動いていなくても、集められるものだけを集めて最後まで進む。
#
# 使い方（root、または sudo が使えるユーザーで実行）:
#   bash scripts/collect_logs.sh                # 直近 3 日分・コンテナごとに最大 5000 行
#   bash scripts/collect_logs.sh --days 7       # さかのぼる日数を変える
#   bash scripts/collect_logs.sh --lines 20000  # コンテナごとの行数の上限を変える
#   bash scripts/collect_logs.sh --full         # 行数の上限なし（期間の指定は有効。大きくなることがある）
#   bash scripts/collect_logs.sh --out /root/netconfig-logs  # 保存先を変える（既定: /var/tmp/netconfig-logs。自分か root だけが書ける場所）
#   bash scripts/collect_logs.sh --keep 5       # 保存先に残す数（既定 5。古いものから消す）
#
# 集めるもの:
#   - アプリの版・Git の状態、OS・podman の版、ディスク・メモリの空き
#   - コンテナの一覧と状態（終了コード・再起動の回数・メモリ不足で止まったか）、コンテナごとのログ
#   - 設定（.env）。パスワード・暗号化キー・Webhook の URL などの値は伏せる
#   - 起動確認（/api/health、自己診断）、DB のマイグレーションの版、Redis・DB の応答
#   - アプリが記録した直近の警告・エラー（アクティビティ）
#   - systemd（自動起動・バックアップのタイマー）の状態とログ、ファイアウォール、待ち受けポート、
#     SELinux の拒否、メモリ不足（OOM）の記録、証明書の期限、最後のバックアップの結果
#
# 集めないもの（機密のため）:
#   - 機器のコンフィグ、DB の中身（ダンプ）、ターミナルの記録、.env の秘密の値、証明書の秘密鍵
#
# ※ ログには機器名・IP アドレス・ユーザー名が含まれる。Webhook の URL やトークンらしい文字列は伏せるが、
#   外部へ渡す前に中身を確かめること（中身は tar -xzf で展開して読めるテキスト）。
set -uo pipefail   # 途中の失敗で止めない（-e は付けない）。集められるものだけ集める

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${INSTALL_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
PROJECT_NAME="${PROJECT_NAME:-$(basename "$INSTALL_DIR")}"
CONTAINER_CMD="${CONTAINER_CMD:-podman}"
# root でなければ sudo を付ける（SUDO を空にすると付けない。動作確認用）
if [ -z "${SUDO+x}" ]; then
  if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; else SUDO=""; fi
fi

DAYS=3
LINES=5000
FULL=0
OUT_DIR="${COLLECT_OUT_DIR:-/var/tmp/netconfig-logs}"
KEEP=5
SELFCHECK_TIMEOUT=240   # 自己診断だけの制限時間（秒。selfcheck の beat 待ち 150 + worker 待ち 60 に余裕）
unset SAVE_TIMEOUT SAVE_OK_RC   # 外の環境変数を拾わない（save を呼ぶときの頭の変数だけが効く）
CMD_TIMEOUT=30          # 1 つのコマンドの制限時間（秒）。応答しないコマンドで止まらないように
WARN_MB=50              # これを超えたら、絞り込みを案内する

usage() { sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
# 7 桁まで（大きすぎる数は $(( )) であふれて負の数になるため）
need_number() { [[ "${2:-}" =~ ^[0-9]{1,7}$ ]] || { echo "$1 には数（7 桁までの整数）を指定してください"; exit 1; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --days)  need_number "$1" "${2:-}"; DAYS="$2"; shift 2 ;;
    --lines) need_number "$1" "${2:-}"; LINES="$2"; shift 2 ;;
    --keep)  need_number "$1" "${2:-}"; KEEP="$2"; shift 2 ;;
    --out)   [ -n "${2:-}" ] || { echo "--out には保存先を指定してください"; exit 1; }; OUT_DIR="$2"; shift 2 ;;
    --full)  FULL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "不明なオプションです: $1（--help で使い方を表示）"; exit 1 ;;
  esac
done
# 0 で始まる数（08 など）を 8 進数として読まないよう、10 進数に直す
DAYS=$((10#$DAYS)); LINES=$((10#$LINES)); KEEP=$((10#$KEEP))
[ "$DAYS" -ge 1 ] || DAYS=1
HOURS=$((DAYS * 24))   # podman logs --since は「時間」で指定する（日の単位は使えない）

# 保存先のフォルダーを確かめる（root で書き込み・古いものの削除をするため、ほかの人が手を入れられる場所には書かない）
#   - 書き方をそろえる: 相対パスは今のフォルダーからの絶対パスにし、末尾の / と /. を取り除く（「x/」と書くと test -L が
#     リンクをたどってしまい、リンクの確認をすり抜けるため）。途中に . や .. を含むパスは使わない
#   - 無ければ 700 で作る（sudo で動くなら root の持ち物の 711）。mkdir -p は既にあるものの権限を変えない
#     （install -d は既にあるパスの権限を、リンクをたどって変えるため使わない）
#   - 最後の部分がリンクなら止める。作ったあと realpath -e で実際の場所に直し、以降はその場所を使う
#   - 保存先そのもの: 所有者が自分か root で、グループ・ほかの人が書けないこと。違えば止める（先回りして作られたフォルダーに書かない）
#   - 上の階層（/ まで）: どれも所有者が自分か root で、グループ・ほかの人が書けないか、sticky ビットつき（/tmp の形）であること
#     （ほかの人が書き換えられる階層があると、確かめたあとで途中をすり替えられるため）。違えば止める
#   - /tmp のような「誰でも書けて sticky ビットつき」の場所そのものを指定されたら、その下の netconfig-logs/ を使う
#     （--out /tmp の以前の使い方のまま動くように。そのフォルダーにも同じ確かめをする）
#   引数: 何回目か（内部用）。決まった場所は OUT_DIR に入れる。だめなら理由を出して終了する
out_dir_stop() {
  echo "❌ 保存先 $OUT_DIR は使えません: $1"
  [ -z "${2:-}" ] || echo "   $2"
  echo "   自分（または root）だけが書けるフォルダーを --out で指定してください（例: --out /root/netconfig-logs。既定は /var/tmp/netconfig-logs）"
  exit 1
}
# 所有者と権限を DS_UID・DS_MODE（8 進数）に入れる。読めなければ止める（$( ) の中で止めても終わらないため、変数で返す）
dir_stat() {
  local st
  st=$($SUDO stat -c '%u %a' -- "$1" 2>/dev/null) || out_dir_stop "状態を読めません: $1"
  [[ "$st" =~ ^([0-9]+)\ ([0-7]+)$ ]] || out_dir_stop "状態を読めません: $1"
  DS_UID="${BASH_REMATCH[1]}"; DS_MODE="${BASH_REMATCH[2]}"
}
# 上の階層の確認（引数: 実際の場所。その場所自身は含めず、上から / まで）。どれも所有者が自分か root で、グループ・ほかの人が
# 書けないか、sticky ビットつきであること（ほかの人が書き換えられる階層があると、確かめたあとで途中をすり替えられるため）
check_parents() {
  local p="$1" uid mode
  while [ "$p" != / ]; do
    p=$(dirname -- "$p")
    dir_stat "$p"; uid="$DS_UID"; mode="$DS_MODE"
    if [ "$uid" != 0 ] && [ "$uid" != "$(id -u)" ]; then
      out_dir_stop "上の階層 $p の所有者が自分でも root でもありません（uid $uid。確かめたあとで途中をすり替えられるため）。" \
        "sudo で実行しているなら、sudo を付けずに実行するか、root の場所（例 --out /root/netconfig-logs）を指定してください"
    fi
    if [ $(( 8#$mode & 8#022 )) -ne 0 ] && [ $(( 8#$mode & 8#1000 )) -eq 0 ]; then
      out_dir_stop "上の階層 $p をほかの人が書き換えられます（権限 $mode。確かめたあとで途中をすり替えられるため）"
    fi
  done
}
check_out_dir() {
  local uid mode real p asked
  case "$OUT_DIR" in /*) ;; *) OUT_DIR="$PWD/$OUT_DIR" ;; esac
  while :; do
    case "$OUT_DIR" in
      /) break ;;
      */) OUT_DIR="${OUT_DIR%/}" ;;
      */.) OUT_DIR="${OUT_DIR%/.}" ;;
      *) break ;;
    esac
  done
  case "$OUT_DIR/" in */./*|*/../*) out_dir_stop "途中に . や .. を含むパスは使えません" ;; esac
  [ "$OUT_DIR" != / ] || out_dir_stop "/ そのものには置けません"
  if $SUDO test -L "$OUT_DIR"; then out_dir_stop "シンボリックリンクです"; fi
  if ! $SUDO test -e "$OUT_DIR"; then
    # 作る前に、既にある上の階層を確かめる（止まったときに空のフォルダーを残さないように）
    p="$OUT_DIR"
    while [ "$p" != / ] && ! $SUDO test -e "$p"; do p=$(dirname -- "$p"); done
    if [ "$p" != / ]; then
      real=$($SUDO realpath -e -- "$p" 2>/dev/null) && [ -n "$real" ] || out_dir_stop "実際の場所を確かめられません: $p"
      check_parents "$real/x"   # $real 自身とその上
    fi
    # sudo で動くときは 711（root の持ち物。実行した人は、自分の持ち物にしたファイルを名前で取り出せるが、一覧は見えない）
    local newmode=700
    [ -z "$SUDO" ] || newmode=711
    $SUDO mkdir -p -m "$newmode" -- "$OUT_DIR" 2>/dev/null || out_dir_stop "フォルダーを作れません"
  fi
  # 作った直後に差し替えられていないかも含めて、ここで確かめる
  if $SUDO test -L "$OUT_DIR"; then out_dir_stop "シンボリックリンクです"; fi
  $SUDO test -d "$OUT_DIR" || out_dir_stop "フォルダーではありません"
  real=$($SUDO realpath -e -- "$OUT_DIR" 2>/dev/null) && [ -n "$real" ] || out_dir_stop "実際の場所を確かめられません"
  asked="$OUT_DIR"
  OUT_DIR="$real"
  # 途中にリンクがあれば、実際の場所に置く（その場所も下で確かめる）。どこに置くかを知らせる
  [ "$OUT_DIR" = "$asked" ] || log "実際の保存先: $OUT_DIR（指定: $asked）"
  dir_stat "$OUT_DIR"; uid="$DS_UID"; mode="$DS_MODE"
  if [ $(( 8#$mode & 8#022 )) -ne 0 ]; then
    # 誰でも書けて sticky ビットつき（/tmp・/var/tmp の形）: その下に自分だけのフォルダーを使う（1 回だけ）
    if [ "${1:-0}" -eq 0 ] && [ $(( 8#$mode & 8#1002 )) -eq $(( 8#1002 )) ]; then
      OUT_DIR="${OUT_DIR%/}/netconfig-logs"
      log "指定の保存先は誰でも書ける場所のため、その下の $OUT_DIR に保存します"
      check_out_dir 1
      return
    fi
    out_dir_stop "ほかの人が書き込めます（権限 $mode）"
  fi
  if [ "$uid" != 0 ] && [ "$uid" != "$(id -u)" ]; then
    out_dir_stop "所有者が自分でも root でもありません（uid $uid）"
  fi
  # 上の階層（実際の場所なので、途中にリンクは無い）。作ったあとにもう一度確かめる
  check_parents "$OUT_DIR"
  $SUDO test -w "$OUT_DIR" || out_dir_stop "書き込めません"
  return 0
}

STAMP=$(date +%Y%m%d-%H%M%S)
NAME="netconfig-logs-$STAMP"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/netconfig-logs.XXXXXX") || { echo "作業用のフォルダを作れません"; exit 1; }
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/$NAME"
mkdir -p "$ROOT/containers" "$ROOT/system" "$ROOT/app"
ERRORS="$ROOT/collect-errors.txt"   # 集められなかったものの記録

log() { echo "$(date '+%T') $*"; }
check_out_dir   # 集め始める前に確かめる（長い収集のあとで止まらないように）

# 秘密らしい文字列を伏せる（Webhook の URL、URL に埋め込んだパスワード、トークン、鍵）
#   規則は 2 つのロケールで 2 回通す: (1) 今のロケール（以前と同じ） (2) LC_ALL=C（UTF-8 として正しくないバイトを
#   含む行も、バイトとして一致させて伏せる）。(2) は (1) の結果をさらに伏せるだけなので、(1) より漏れることはない。
#   (1) の前後で、UTF-8 として正しくないバイトの所で行を一時的に分けてつなぎ直す（下の split・join。結果は (1) を 1 行のまま通したときと同じ）。
#   引数には sed の規則の文字列だけを渡す（関数の中で -e を付ける。空の引数は無視）。以前からの規則の後ろ・最後の規則の前に足す（.env の一覧用）
#   どの sed（分ける・つなぐ段、下の more を通す段も。全部で 6 段）が失敗したときも、出力が途中で切れる（平文は出ない）。0 以外（1）を返す
#   （呼び出し側が redact_note で記録する。伏せ字に失敗したとき、平文を出す側には倒さない）
redact() {
  local extra=() a ps
  for a in "$@"; do [ -z "$a" ] || extra+=(-e "$a"); done
  local rules=(
    -e 's#(https://(discord(app)?\.com/api/webhooks|hooks\.slack\.com/services)/)[A-Za-z0-9/_.-]+#\1***#g'
    -e 's#(https://[A-Za-z0-9.-]+\.environment\.api\.powerplatform\.com)(:[0-9]+)?/[^[:space:]"'"'"']+#\1/***#Ig'
    -e 's#(://[^/:@[:space:]]*:)[^@/[:space:]]+@#\1***@#g'
    -e 's#eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}#***TOKEN***#g'
    -e 's#gAAAA[A-Za-z0-9_=-]{40,}#***ENCRYPTED***#g'
    -e 's#(-----BEGIN [A-Z ]*PRIVATE KEY-----).*#\1 ***#g'
    -e 's#(^|[^A-Za-z0-9_])(([Hh][Tt][Tt][Pp][Ss]?|[Aa][Ll][Ll])_[Pp][Rr][Oo][Xx][Yy]=[A-Za-z][A-Za-z0-9+.-]*://)[^/@[:space:]"'"'"']*@#\1\2***@#g'
    -e 's#(([Pp]assword|[Pp]asswd|[Ss]ecret|[Tt]oken|[Aa]pi[_-]?[Kk]ey)["'"'"']?[=:] ?["'"'"']?)[^"'"'"' ,;&]+#\1***#g'
    ${extra[@]+"${extra[@]}"}
    # URL の認証情報を最後の @ まで伏せる（パスワードに生の @ があっても後ろを残さない）。ほかの規則の後ろに置き、
    # それらの結果をさらに伏せるだけにする（前に置くと、クエリの password= などをのみ込んで、その規則が働かなくなる）。
    # 引用符・<>・クエリ（?）・フラグメント（#）の手前で止まる（パスの無い URL のクエリの @ でホスト名まで消さない）
    -e 's#([A-Za-z][A-Za-z0-9+.-]*://)[^/[:space:]"'"'"'<>?\#]*@#\1***@#g'
  )
  # さらに伏せるだけの規則（v1.82.0）。上の規則（今のロケール → LC_ALL=C）を全部通した「あと」に、別の sed で通す。
  #   上の規則の結果を伏せ字に置き換えるだけなので、上の規則で伏せていたものが伏せられなくなることはない
  #   （同じ sed の中で混ぜると、目印の password= などを先に消して上の規則が働かなくなる。v1.80.0・v1.81.0 の退行の原因）。
  #   キー名（kc）: *password*・*passwd*・*passphrase*・*secret*・*token*・api[_-]key・*authorization*・*cookie*・
  #   private[_-]key・sessionid・pwd（大文字・小文字を問わない。I より速いので [Pp] の形で書く）。pass・session_id は足さない
  #   （pass は passed・bypass などの誤りが多い。session_id はこのアプリでは端末の記録を見分ける番号で、秘密ではない）。
  #   キー名は「語」（英数字・_・- の並び）の頭から読む（$b: 直前が語の文字でない）。語の途中から読み始めないので、
  #   secret_secret_… のような長い語でも 1 つの語を 1 回しか読まない（LC_ALL=C では時間が行の長さに比例する）。
  #   引用符の無い値の規則では、キー名の後ろは _・- でつながる語だけ（InvalidTokenError: などの例外の名前は対象にしない）。
  #   空白（$bl）は、空白・タブに加えて全角の空白（U+3000）・NBSP（U+00A0）・U+2000〜U+200A・U+205F・U+1680 のバイト列も含む
  #   （1 文字ずつ並べて書く。バイトの範囲 [\x80-\x8a] は UTF-8 の段で意図どおりに働かない）。LC_ALL=C の段でも
  #   今のロケール（UTF-8）の段と同じように、これらを区切りとして読む（今のロケールの段を飛ばした行もほぼ同じ結果になる。
  #   U+2007・U+202F・U+2028・U+0085 などは区切りとして読まない）。
  #   後方参照の番号: \1 は $b、\2 はキー名（と区切り）。秘密でない値の印のあとの番号は、括弧の数から数えたもの
  local b='(^|[^A-Za-z0-9_-])'                     # 語の頭
  local bt='(^|[^A-Za-z0-9_-]|%[0-9A-Fa-f]{2})'   # トークンの形の頭（URL エンコードした文字のすぐ後ろも）
  local w='[A-Za-z0-9_-]*'                         # キー名の前後の部分（db_・X-Auth-・secretKey の Key など）
  local bl='([[:blank:]]|\xe3\x80\x80|\xc2\xa0|\xe2\x80\x80|\xe2\x80\x81|\xe2\x80\x82|\xe2\x80\x83|\xe2\x80\x84|\xe2\x80\x85|\xe2\x80\x86|\xe2\x80\x87|\xe2\x80\x88|\xe2\x80\x89|\xe2\x80\x8a|\xe2\x81\x9f|\xe1\x9a\x80)'
  local kc='([Pp][Aa][Ss][Ss]([Ww][Oo]?[Rr]?[Dd]|[Pp][Hh][Rr][Aa][Ss][Ee])|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][_-]?[Kk][Ee][Yy]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn][Ii][Dd]|[Pp][Ww][Dd]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]|[Cc][Oo][Oo][Kk][Ii][Ee])'
  local kp='([Pp][Aa][Ss][Ss]([Ww][Oo]?[Rr]?[Dd]|[Pp][Hh][Rr][Aa][Ss][Ee])|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][_-]?[Kk][Ee][Yy]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn][Ii][Dd]|[Pp][Ww][Dd])'
  local pwk='([Pp][Aa][Ss][Ss]([Ww][Oo]?[Rr]?[Dd]|[Pp][Hh][Rr][Aa][Ss][Ee])|[Ss][Ee][Cc][Rr][Ee][Tt]|[Pp][Ww][Dd])'
  local tl='([_-][A-Za-z0-9]+)*'                  # 引用符の無い値の規則: キー名の後ろ（_・- でつながる語）
  local sep=''"$bl"'*(=|%3[Dd]|:'"$bl"'+|\t)'"$bl"'*'
  local q="'"     # 単一引用符（規則の文字列は単一引用符で囲むため、変数で差し込む）
  local meta='([Ll][Ee][Nn][Gg][Tt][Hh]|[Ll][Ee][Nn]|[Mm][Ii][Nn]|[Mm][Aa][Xx]|[Tt][Tt][Ll]|[Mm][Ii][Nn][Uu][Tt][Ee][Ss]|[Ss][Ee][Cc][Oo][Nn][Dd][Ss]|[Ss][Ee][Cc][Ss]|[Hh][Oo][Uu][Rr][Ss]|[Dd][Aa][Yy][Ss]|[Cc][Oo][Uu][Nn][Tt]|[Vv][Ee][Rr][Ss][Ii][Oo][Nn]|[Ee][Xx][Pp][Ii][Rr][Ee][Ss]|[Ee][Xx][Pp][Ii][Rr][Yy]|[Aa][Gg][Ee]|[Ss][Ii][Zz][Ee]|[Ll][Ii][Mm][Ii][Tt]|[Tt][Ii][Mm][Ee][Oo][Uu][Tt]|[Ii][Nn][Tt][Ee][Rr][Vv][Aa][Ll]|[Rr][Ee][Tt][Rr][Ii][Ee][Ss]|[Aa][Tt][Tt][Ee][Mm][Pp][Tt][Ss]|[Hh][Ii][Ss][Tt][Oo][Rr][Yy]|[Rr][Oo][Uu][Nn][Dd][Ss]|[Bb][Ii][Tt][Ss]|[Ee][Nn][Aa][Bb][Ll][Ee][Dd]|[Rr][Ee][Qq][Uu][Ii][Rr][Ee][Dd]|[Cc][Hh][Aa][Nn][Gg][Ee][Dd])'
  local fpd='([Ff][Ii][Ll][Ee]|[Pp][Aa][Tt][Hh]|[Dd][Ii][Rr])'
  local term='($|[,;]([[:space:]]|$)|[])}]([[:space:],;)}]|]|$))'
  local more=(
    # 目印を含まない行は、以下の規則を飛ばす（ログの大半の行。時間を抑えるため）
    -e '/[Pp][Aa][Ss][Ss]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]|[Cc][Oo][Oo][Kk][Ii][Ee]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][_-]?[Kk][Ee][Yy]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn][Ii][Dd]|[Pp][Ww][Dd]|[Bb][Ee][Aa][Rr][Ee][Rr]|ncm_|eyJ|xox[abposr]-|xapp-|gh[pousr]_|github_pat_|[Dd][Ii][Ss][Cc][Oo][Rr][Dd]|[Ss][Ll][Aa][Cc][Kk]|[Oo][Ff][Ff][Ii][Cc][Ee]|[Aa][Zz][Uu][Rr][Ee]|[Pp][Oo][Ww][Ee][Rr][Pp][Ll][Aa][Tt]|[Ss][Ii][Gg]([Nn][Aa][Tt][Uu][Rr][Ee])?=/!b'
    # .env の一覧で値を伏せ済みの行（KEY=***（12 文字）・KEY=（空））はそのまま（長さ・空かどうかは切り分けに使う）
    -e '/^[A-Za-z0-9_]+=(\*\*\*（[0-9]+ (文字|件)）|（空）)$/b'
    # ---- Webhook・署名つきの URL（discord・slack・office・azure・powerplatform・sig を含む行だけ）
    -e '/[Dd][Ii][Ss][Cc][Oo][Rr][Dd]|[Ss][Ll][Aa][Cc][Kk]|[Oo][Ff][Ff][Ii][Cc][Ee]|[Aa][Zz][Uu][Rr][Ee]|[Pp][Oo][Ww][Ee][Rr][Pp][Ll][Aa][Tt]|[Ss][Ii][Gg]([Nn][Aa][Tt][Uu][Rr][Ee])?=/!b ncm_url_end'
    # Webhook の URL（Discord の別のホスト・版つきの API、Slack の services 以外、Teams の旧形式、Power Automate・Logic Apps）
    -e 's#(https?://([A-Za-z0-9-]+\.)?discord(app)?\.com/api/(v[0-9]+/)?webhooks/)[^[:space:]"'"$q"'<>]+#\1***#Ig'
    -e 's#(https?://hooks\.slack\.com/[A-Za-z]+/)[^[:space:]"'"$q"'<>]+#\1***#Ig'
    -e 's#(https?://[A-Za-z0-9.-]*(webhook\.office|outlook\.office(365)?)\.com(:[0-9]+)?/)[^[:space:]"'"$q"'<>]+#\1***#Ig'
    #  Logic Apps・Power Automate はポート番号（:443）を残す
    -e 's#(https?://[A-Za-z0-9.-]+\.(logic\.azure\.com|powerplatform\.com))(:[0-9]+)?/[^[:space:]"'"$q"'<>]+#\1\3/***#Ig'
    # クエリの署名（sig=・signature=。SAS・署名つき URL）
    -e 's#([?&]([A-Za-z0-9_-]*-)?(sig|signature)=)[^&[:space:]"'"$q"'<>\#]+#\1***#Ig'
    -e ':ncm_url_end'
    # ---- トークンの形（語の頭か、URL エンコードした文字（%20 など）のすぐ後ろから始まるもの）
    # このアプリの API トークン（ncm_ ＋ 43 文字）。見分けるための先頭 12 文字（ncm_ ＋ 8 文字。画面・DB と同じ）は残す
    -e 's#'"$bt"'(ncm_[A-Za-z0-9_-]{8})[A-Za-z0-9_-]{32,}#\1\2***#g'
    # Slack のトークン（xoxb-・xoxp-・xapp- など）・GitHub のトークン（ghp_・gho_・ghs_・github_pat_ など）。種類が分かる先頭は残す
    -e 's#'"$bt"'(xox[abposr]-|xapp-)[A-Za-z0-9-]{10,}#\1\2***#g'
    -e 's#'"$bt"'(gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}#\1\2***#g'
    # JWT（上の規則は 3 つの部分がそれぞれ 10 文字以上の形だけ。ヘッダーと本体が eyJ で始まれば、署名が短くても伏せる）。
    #  英数字のすぐ後ろの JWT（abceyJ…）も伏せる（語の頭から読み、eyJ の前の部分は残す）
    -e 's#'"$bt"'([A-Za-z0-9_-]*)eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*#\1\2***TOKEN***#g'
    # ヘッダー名の無い Bearer <値>（16 文字以上。区切りは空白・全角の空白・%20）
    -e 's#'"$bt"'([Bb][Ee][Aa][Rr][Ee][Rr])('"$bl"'+|%20)[A-Za-z0-9_.~+/=-]{16,}#\1\2\3***#g'
    # ---- キー名と値（キー名のあとに : = タブ , %3D がある行だけ）
    -e '/'"$b"''"$w"''"$kc"''"$w"'["'"$q"']?('"$bl"'*([:=]|%3[Dd])|'"$bl"'*\t|,)/!b ncm_kv_end'
    # 秘密でない値は伏せない（伏せすぎを減らす）。キー名と区切りの間に印（\x1f1）を挟んで、以下の規則に当たらないようにし、最後に外す。
    #  元の行の \x1f は \x1f0 にしておき、最後に戻す（元の行の中身は変えない）。
    #  対象のキー名（kp）は kc から Authorization・Cookie を除いたもの（行末まで伏せる規則を必ず働かせる）。
    #  値のあとは「行末」「, か ; と空白（または行末）」「) } ] と空白・区切り（または行末）」だけ（$term）。
    #  値のすぐ後ろに続きがある形（None,abc・true&abc・VARCHAR abc）は秘密でない値とみなさず、今までどおり伏せる。
    #  （, と空白のあとは別の項目。$term が区切りの空白を使うので、次の項目のために同じ規則を 2 回当てる）
    -e 's#\x1f#\x1f0#g'
    #  SQL のプレースホルダー（$1〜$99・%s・%(name)s・?・キー名を含む :password_hash など。後ろに AND・WHERE などの SQL の語が
    #  続いてもよい）・null・true・false・None
    #  （:name は秘密の値と見分けにくいので、キー名を含むものだけ。それぞれ、手がかりの文字列がある行だけに当てる）
    -e '/([=:]|%3[Dd])([[:blank:]]|\xe3\x80\x80|\xc2\xa0)*(\$[0-9]|%s|%\(|\?|:|null|NULL|[Tt]rue|[Ff]alse|TRUE|FALSE|None)/!b ncm_p1'
    -e 's#'"$b"'('"$w"''"$kp"''"$tl"'["'"$q"']?)('"$bl"'*([:=]|%3[Dd])'"$bl"'*(\$[0-9]{1,2}|%s|%\([A-Za-z0-9_]*'"$kc"'[A-Za-z0-9_]*\)s|\?|:[A-Za-z0-9_]*'"$kc"'[A-Za-z0-9_]*)('"$term"'| (AND|OR|WHERE|RETURNING|LIMIT|OFFSET|ORDER|GROUP|FROM|IS)([[:space:]]|$)))#\1\2\x1f1\6#g'
    -e 's#'"$b"'('"$w"''"$kp"''"$tl"'["'"$q"']?)('"$bl"'*([:=]|%3[Dd])'"$bl"'*(\$[0-9]{1,2}|%s|%\([A-Za-z0-9_]*'"$kc"'[A-Za-z0-9_]*\)s|\?|:[A-Za-z0-9_]*'"$kc"'[A-Za-z0-9_]*)('"$term"'| (AND|OR|WHERE|RETURNING|LIMIT|OFFSET|ORDER|GROUP|FROM|IS)([[:space:]]|$)))#\1\2\x1f1\6#g'
    -e 's#'"$b"'('"$w"''"$kp"''"$tl"'["'"$q"']?)('"$bl"'*([:=]|%3[Dd])'"$bl"'*(null|NULL|true|false|True|False|TRUE|FALSE|None)'"$term"')#\1\2\x1f1\6#g'
    -e 's#'"$b"'('"$w"''"$kp"''"$tl"'["'"$q"']?)('"$bl"'*([:=]|%3[Dd])'"$bl"'*(null|NULL|true|false|True|False|TRUE|FALSE|None)'"$term"')#\1\2\x1f1\6#g'
    -e ':ncm_p1'
    #  10 桁以下の数だけの値で、キー名が長さ・期限・回数などを表すもの（token_ttl_minutes: 60・password_min_length: 12。password: 123456 は伏せる）
    -e '/[_-]'"$meta"'["'"$q"']?([[:blank:]]|\xe3\x80\x80|\xc2\xa0)*([:=]|%3[Dd])([[:blank:]]|\xe3\x80\x80|\xc2\xa0)*-?[0-9]/!b ncm_p2'
    -e 's#'"$b"'('"$w"''"$kp"'([_-][A-Za-z0-9]+)*[_-]'"$meta"'["'"$q"']?)('"$bl"'*([:=]|%3[Dd])'"$bl"'*-?[0-9]{1,10}(\.[0-9]+)?'"$term"')#\1\2\x1f1\7#g'
    -e 's#'"$b"'('"$w"''"$kp"'([_-][A-Za-z0-9]+)*[_-]'"$meta"'["'"$q"']?)('"$bl"'*([:=]|%3[Dd])'"$bl"'*-?[0-9]{1,10}(\.[0-9]+)?'"$term"')#\1\2\x1f1\7#g'
    -e ':ncm_p2'
    #  キー名が _FILE・_PATH・_DIR で終わり、値が空か、/・./・../・~・$・ドライブ名（C:\）で始まるもの（ファイルの場所。
    #  BACKUP_ENCRYPT_PASSPHRASE_FILE=/path。SECRET_KEY_PATH=abc のようにパスでない値は伏せる）
    -e '/[_-]'"$fpd"'["'"$q"']?([[:blank:]]|\xe3\x80\x80|\xc2\xa0)*([:=]|%3[Dd])/!b ncm_p3'
    -e 's#'"$b"'('"$w"''"$kp"'([_-][A-Za-z0-9]+)*[_-]'"$fpd"'["'"$q"']?)('"$bl"'*([:=]|%3[Dd])'"$bl"'*(["'"$q"']?(/|\./|\.\./|~|\$|[A-Za-z]:\\)|""|'"$q"''"$q"'|$))#\1\2\x1f1\7#g'
    -e ':ncm_p3'
    #  列の型（password_hash: VARCHAR(255) NOT NULL。後ろは NOT NULL・NULL・PRIMARY KEY・UNIQUE・DEFAULT … だけ）
    -e '/:([[:blank:]]|\xe3\x80\x80|\xc2\xa0)*(VARCHAR|CHAR|TEXT|INTEGER|BIGINT|SMALLINT|BOOLEAN|TIMESTAMP|BYTEA|JSON|UUID|NUMERIC)/!b ncm_p4'
    -e 's#'"$b"'('"$w"''"$kp"''"$tl"'["'"$q"']?)('"$bl"'*:'"$bl"'*(VARCHAR|CHAR|TEXT|INTEGER|BIGINT|SMALLINT|BOOLEAN|TIMESTAMP|BYTEA|JSONB?|UUID|NUMERIC)(\([0-9, ]+\))?( (NOT )?NULL| PRIMARY KEY| UNIQUE| DEFAULT (-?[0-9]+(\.[0-9]+)?|'"$q"'[^'"$q"']*'"$q"'|NULL|TRUE|FALSE|now\(\)|CURRENT_TIMESTAMP))*'"$term"')#\1\2\x1f1\6#g'
    -e ':ncm_p4'
    #  シェルの作業ディレクトリ（PWD=/path・OLDPWD=/path。DB_PWD= は対象外）
    -e 's#'"$b"'((OLD)?PWD)(=(/|~|\$|$))#\1\2\x1f1\4#g'
    # 引用符で囲んだ値（JSON・YAML・Python の dict）: "key": "値"・'key' : '値'・key = "値"。閉じる引用符の手前まで。
    #  \" ・\' は値の中として扱う。上の規則が \ ごと伏せて残った「"続き"」（"***"abc"）・値の中の生の引用符も続けて伏せる
    -e 's#'"$b"'('"$w"''"$kc"''"$w"'["'"$q"']?'"$bl"'*([:=]|%3[Dd])'"$bl"'*b?")([^"\\]|\\.)*("[^]",:}[:space:]]+)*#\1\2***#g'
    -e 's#'"$b"'('"$w"''"$kc"''"$w"'["'"$q"']?'"$bl"'*([:=]|%3[Dd])'"$bl"'*b?'"$q"')([^'"$q"'\\]|\\.)*('"$q"'[^]'"$q"',:}[:space:]]+)*#\1\2***#g'
    #  もう 1 回当てる（1 回目で伏せた「"***"続き"」の続きに、さらに引用符の続きがある形）
    -e 's#'"$b"'('"$w"''"$kc"''"$w"'["'"$q"']?'"$bl"'*([:=]|%3[Dd])'"$bl"'*b?")([^"\\]|\\.)*("[^]",:}[:space:]]+)*#\1\2***#g'
    -e 's#'"$b"'('"$w"''"$kc"''"$w"'["'"$q"']?'"$bl"'*([:=]|%3[Dd])'"$bl"'*b?'"$q"')([^'"$q"'\\]|\\.)*('"$q"'[^]'"$q"',:}[:space:]]+)*#\1\2***#g'
    # 組の形（(b'authorization', b'Bearer …') など。httpx・h11 のヘッダーの表示）。( で始まるものだけ（JSON の配列の要素は対象にしない）
    -e 's#(\(b?["'"$q"']'"$w"''"$kc"''"$w"'["'"$q"'],'"$bl"'*b?["'"$q"'])[^"'"$q"']*#\1***#g'
    # 行末まで伏せる（行末の \r は残す）: Authorization・Proxy-Authorization（スキームのあとの値を丸ごと）、Cookie・Set-Cookie、
    #  パスワード系のキーの「: 値」「 = 値」「<タブ>値」（値に空白・# を含む形）。キーより前（時刻・コンテナ・エラーの種類）は残す
    -e 's#([Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]["'"$q"']?'"$bl"'*[:=]'"$bl"'*)[^"'"$q"'[:space:]](.*[^\r])?#\1***#g'
    -e 's#([Cc][Oo][Oo][Kk][Ii][Ee]'"$bl"'*:'"$bl"'*)[^"'"$q"'[:space:]](.*[^\r])?#\1***#g'
    #  コロンのすぐ後ろ（空白なし）の - + ? = } は値にしない（シェルの ${REDIS_PASSWORD:-} を、記録したコマンドの中で伏せない）
    -e 's#'"$b"'('"$w"''"$pwk"''"$tl"'["'"$q"']?('"$bl"'*:'"$bl"'+|'"$bl"'+='"$bl"'*|='"$bl"'+|'"$bl"'*\t'"$bl"'*))[^"'"$q"'[:space:]](.*[^\r])?#\1\2***#g'
    -e 's#'"$b"'('"$w"''"$pwk"''"$tl"'["'"$q"']?'"$bl"'*:)[^-+?=}"'"$q"'[:space:]](.*[^\r])?#\1\2***#g'
    # 引用符の無い key=値・key: 値・key<タブ>値（大文字の PASSWORD=・TOKEN: など）。パスワード系は空白・&・引用符まで、ほかは , ; <> も区切り
    -e 's#'"$b"'('"$w"''"$pwk"''"$tl"'["'"$q"']?'"$sep"')[^"'"$q"'[:space:]&]+#\1\2***#g'
    -e 's#'"$b"'('"$w"''"$kc"''"$tl"'["'"$q"']?'"$sep"')[^"'"$q"'[:space:],;&<>]+#\1\2***#g'
    -e 's#'"$b"'('"$w"''"$kc"''"$tl"'["'"$q"']?'"$bl"'*:)[^-+?=}"'"$q"'[:space:],;&<>][^"'"$q"'[:space:],;&<>]*#\1\2***#g'
    # 秘密でない値の印を外し、元の行の \x1f を戻す
    -e 's#\x1f1##g'
    -e 's#\x1f0#\x1f#g'
    -e ':ncm_kv_end'
    # コマンドの引数（--password 値・--token 値。- が 2 つの形だけ）。キー名と値の規則のあとに当てる
    #  （先に当てると、--token PASSWORD: 値 の PASSWORD: をのみ込んで、そのあとの値が残る）。
    #  more の 2 回目（LC_ALL=C）だけで当てる（more の 1 回目で当てると、2 回目のキー名と値の規則の前にのみ込んでしまう）。
    #  そのため、この規則は配列の最後に置く（more の 1 回目は "${more[@]:2:${#more[@]}-4}" で最後の 2 つを除く）
    -e 's#'"$b"'(--'"$w"''"$kc"''"$tl"')('"$bl"'+)[^-:="'"$q"'[:space:]][^[:space:]]*#\1\2\6***#g'
  )
  # more の 1 回目（今のロケール）は、次の行を飛ばす（more の 2 回目の LC_ALL=C だけで伏せる。空白の扱いは $bl でほぼ同じ）。
  #   1 回目は --key 値 の規則（配列の最後の 2 つ）を除いて当てる
  #   - ASCII だけの行: どのロケールでも LC_ALL=C と同じ結果になる（二度手間を省く）
  #   - 256 文字以上の行・UTF-8 として正しくないバイトを含む行: UTF-8 のロケールでは、glibc の正規表現が否定の [^…] を含む規則で
  #     語を何度も読み直し、時間が長さの 2 乗になる（不正なバイトで区切られた長い行も同じ）。先頭に固定した .{256} で長さを見る
  #     （.{N} は N が 350 ほどを超えると遅い経路になり、先頭に固定しないと位置ごとに読み直す）
  # rules を今のロケールで通す段（(1)）の前後で、行を分けてつなぎ直す（v1.84.0）。
  #   UTF-8 のロケールでは、glibc の正規表現が正しくないバイトを多く含む長い行で、一致のたびに行を読み直し、
  #   時間が行の長さの 2 乗になる（'あ' + 'a://b:c@ ' * 40 + 0xff の繰り返し 1 MB の 1 行で 20 秒ほど）。
  #   正しくないバイトには、どの規則も一致しない（. も [^…] も一致しない。glibc は正しくないバイトを 1 バイトずつ読み飛ばし、
  #   前後の文字の読み方は変わらない）。そこで、正しくないバイト X の直後で行を分ける:
  #     元の行  P0 X1 P1 X2 P2（P は正しい文字の並び）
  #     分けた行 P0 X1 0xff ／ 0xfe P1 X2 0xff ／ 0xfe P2（0xff・0xfe は目印。どちらも UTF-8 で決して正しくないバイト）
  #   どの P も、前は「行の頭」か「正しくないバイト」、後ろは「正しくないバイト」か「行末」のままなので、どの規則の一致も変わらない
  #   （行の頭 ^ も行末 $ も、元の行と同じ所でだけ一致する）。結果は 1 行のまま通したときとバイト単位で同じ。
  #   - split（LC_ALL=C）: 高いバイト（0x80〜0xff）を含む行だけ。行末に番兵の 0xff を足し、正しい文字（と ASCII）の並びのあとの
  #     最初の正しくないバイトの直後に「0xff 改行 0xfe」を入れ、最後に番兵の分を外す。文字の区切りは glibc と同じ（先頭のバイトで
  #     長さが決まり、続きは 0x80〜0xbf。glibc は 5・6 バイトの形・U+10FFFF を超える 4 バイトの形も 1 文字として読むので、それも
  #     1 文字として扱う。glibc が受け付けない形（冗長な形・サロゲート）を 1 文字として扱っても、そこで分けないだけで結果は同じ）。
  #     最長一致なので、正しい文字の途中で分けることはない（番兵があるので、どの位置からも一致が見つかる）。
  #   - join（LC_ALL=C）: 0xff で終わる行（分けた途中の行。最後の行は「0xfe P」か元の行のままなので、0xff では終わらない）を
  #     ホールドスペースにため、0xff で終わらない行が来たら「0xff 改行 0xfe」を消してつなぐ（行の長さに比例する時間）。
  #     分けていない行はそのまま出す
  local split=(
    -e ':ncm_split'
    -e '/[\x80-\xff]/{'
    -e 's/$/\xff/'
    -e 's/(([^\x80-\xff]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf7][\x80-\xbf]{3}|[\xf8-\xfb][\x80-\xbf]{4}|[\xfc\xfd][\x80-\xbf]{5})*)([\x80-\xff])/\1\3\xff\n\xfe/g'
    -e 's/\xff\xff\n\xfe$//'
    -e '}'
  )
  local join=(
    -e ':ncm_join'
    -e '/\xff$/{' -e 'H' -e 'd' -e '}'
    -e 'x' -e '/^$/{' -e 'x' -e 'b' -e '}'
    -e 'x' -e 'H' -e 's/.*//' -e 'x' -e 's/^\n//' -e 's/\xff\n\xfe//g'
  )
  #   今のロケールが UTF-8 でないとき（C など。どのバイトにも規則が一致する）は分けない（段の数は変えず、そのまま通す）。
  #   UTF-8 かどうかは、sed が 4・3・2 バイトの文字を 1 文字ずつ読むかで見る
  if [ -z "$(printf '\xf0\x9f\x98\x80\xe3\x81\x82\xc3\xa9\n' | sed -nE '/^...$/p')" ]; then
    split=(-e ':ncm_split')
    join=(-e ':ncm_join')
  fi
  LC_ALL=C sed -E "${split[@]}" | sed -E "${rules[@]}" | LC_ALL=C sed "${join[@]}" | LC_ALL=C sed -E "${rules[@]}" \
    | sed -E "${more[@]:0:2}" -e '/[^\t !-~]/!b' -e '/^.{256}/b' -e '/^.*$/!b' "${more[@]:2:${#more[@]}-4}" \
    | LC_ALL=C sed -E "${more[@]}"
  ps=("${PIPESTATUS[@]}")   # どの段が失敗しても分かるように、全部を見る
  [ "${ps[0]}" -eq 0 ] && [ "${ps[1]}" -eq 0 ] && [ "${ps[2]}" -eq 0 ] && [ "${ps[3]}" -eq 0 ] \
    && [ "${ps[4]}" -eq 0 ] && [ "${ps[5]}" -eq 0 ]
}
# redact の終了コードが 0 以外なら、欠けている可能性を記録する（collect-errors.txt・要約）。集めるのは続ける
#   redact_note <redact の終了コード> <ROOT からの相対パス>
redact_note() {
  [ "$1" -eq 0 ] && return 0
  echo "$2: 伏せ字の処理に失敗（中身が欠けている可能性）" >> "$ERRORS"
  printf '\n（伏せ字の処理に失敗したため、ここから先は欠けている可能性があります）\n' >> "$ROOT/$2"   # 先頭の改行: 行の途中で切れていても、注記が前の行につながらない
  return 0
}

# コマンドを実行して出力を保存する。失敗しても続け、失敗したことを記録する
#   save <保存先（ROOT からの相対パス）> <コマンド...>
# 次の変数を頭に付けて呼べる（その 1 回だけ有効）:
#   SAVE_TIMEOUT=<秒>   そのコマンドだけ制限時間を変える（既定は CMD_TIMEOUT）
#   SAVE_OK_RC="3 4"    失敗として記録しない終了コード（出力はそのまま保存する）
save() {
  local rel="$1" out="$ROOT/$1"; shift
  local limit="${SAVE_TIMEOUT:-$CMD_TIMEOUT}" ok_rc=" ${SAVE_OK_RC:-} " cmd_name="$1 ${2:-}"
  {
    echo "\$ $*"
    timeout "$limit" "$@" 2>&1
    local rc=$?
    [ $rc -eq 0 ] || echo "（終了コード $rc$([ $rc -eq 124 ] && echo "。${limit} 秒で打ち切り")）"
  } | redact > "$out"
  redact_note "${PIPESTATUS[-1]}" "$rel"
  local mark rc_seen
  mark=$(grep "^（終了コード " "$out" 2>/dev/null | tail -1)
  if [ -n "$mark" ]; then
    rc_seen=$(printf '%s' "$mark" | sed 's/^（終了コード \([0-9]*\).*/\1/')
    [[ "$ok_rc" == *" $rc_seen "* ]] && return 0   # 正常な終わり方（例: 止まっているユニットの systemctl status は 3）
    if [ "$rc_seen" = 124 ]; then
      echo "$(basename "$out"): 「$cmd_name」が終了コード 124（${limit} 秒で打ち切り）" >> "$ERRORS"
    else
      echo "$(basename "$out"): 「$cmd_name」が終了コード $rc_seen" >> "$ERRORS"
    fi
  fi
  return 0
}
have() { command -v "$1" >/dev/null 2>&1; }
# OS の判定（scripts/lib/os.sh）。無くても収集は続ける（OS の行は os-release の名前だけにする）
# shellcheck source=lib/os.sh
[ -f "$SCRIPT_DIR/lib/os.sh" ] && . "$SCRIPT_DIR/lib/os.sh"
# コンテナのコマンド（podman）。root でなければ sudo を付ける。timeout から呼べるよう配列で持つ
# shellcheck disable=SC2206  # SUDO は空か "sudo" のどちらか
CC=($SUDO "$CONTAINER_CMD")
cc() { "${CC[@]}" "$@"; }

env_value() {
  local v=""
  [ -f "$INSTALL_DIR/.env" ] && v=$( ($SUDO grep -E "^$1=" "$INSTALL_DIR/.env" 2>/dev/null || true) | tail -1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//')
  echo "${v:-$2}"
}

log "ログを集めます（直近 ${DAYS} 日分$([ "$FULL" -eq 1 ] && echo "・行数の上限なし" || echo "・コンテナごとに最大 ${LINES} 行")）"

# ---------------------------------------------------------------- 概要
{
  echo "NetConfig Manager 調査用ログ"
  echo "収集日時     : $(date '+%F %T %Z')"
  echo "ホスト名     : $(hostname 2>/dev/null)"
  echo "設置場所     : $INSTALL_DIR"
  echo "プロジェクト : $PROJECT_NAME"
  echo "対象の期間   : 直近 ${DAYS} 日"
  echo "行数の上限   : $([ "$FULL" -eq 1 ] && echo "なし（--full）" || echo "コンテナごとに ${LINES} 行")"
  echo "アプリの版   : $(grep -oE 'version="[0-9.]+"' "$INSTALL_DIR/backend/app/main.py" 2>/dev/null | head -1 | tr -d '"' | cut -d= -f2)"
  if [ -n "${NCM_OS_FAMILY:-}" ]; then
    echo "OS           : ${NCM_OS_PRETTY:-不明}（系統: ${NCM_OS_FAMILY}、対応: ${NCM_OS_LEVEL}）"
    [ -z "${NCM_OS_NOTE:-}" ] || echo "OS の注意    : $NCM_OS_NOTE"
  else
    echo "OS           : $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-不明}")"
  fi
  echo "カーネル     : $(uname -r 2>/dev/null)"
  echo "稼働時間     : $(uptime 2>/dev/null | sed 's/^ *//')"
} > "$ROOT/summary.txt"

# ---------------------------------------------------------------- アプリ（Git・設定）
if have git && [ -d "$INSTALL_DIR/.git" ]; then
  # リポジトリの所有者として実行する（root 以外が所有するリポジトリを root で読むと「dubious ownership」になるため）
  owner=$(stat -c %U "$INSTALL_DIR" 2>/dev/null || echo "")
  GIT=(git -C "$INSTALL_DIR")
  if [ -n "$owner" ] && [ "$owner" != "$(id -un)" ] && have sudo; then GIT=(sudo -u "$owner" git -C "$INSTALL_DIR"); fi
  save app/git.txt "${GIT[@]}" log -5 --format='%h %ad %s' --date=iso
  { echo; echo "\$ git status --short（手で変更したファイル）"; timeout "$CMD_TIMEOUT" "${GIT[@]}" status --short 2>&1 | head -100; } >> "$ROOT/app/git.txt"
else
  echo "Git リポジトリではありません（$INSTALL_DIR）" > "$ROOT/app/git.txt"
fi

# .env: 秘密の値は伏せる（キーの名前で判断。値が空かどうかは分かるようにする）
#   秘密でないキーの値も redact に通し、URL に書かれた認証情報（https://user:token@host）は伏せる（#14）
#   プロキシ（OUTBOUND_PROXY・廃止した VULN_HTTPS_PROXY）は、認証情報だけを伏せて host:port は残す（http://***@proxy.example.test:3128。
#   起動時のログ・システム状態の画面と同じ。切り分けに使う）。OUTBOUND_NO_PROXY は件数だけ、OUTBOUND_CA_FILE（ファイル名）はそのまま
if $SUDO test -f "$INSTALL_DIR/.env"; then
  $SUDO cat "$INSTALL_DIR/.env" 2>/dev/null | awk '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      eq = index($0, "="); if (eq == 0) { print; next }
      key = substr($0, 1, eq - 1); val = substr($0, eq + 1)
      if (key ~ /PROXY/ && key !~ /NO_PROXY/) {
        v = val; gsub(/^["\047]|["\047]\r?$|\r$/, "", v)
        if (v == "") { print key "=（空）"; next }
        if (v ~ /@/) {   # 認証情報（最後の @ まで）を伏せる。スキームが無い値も同じ
          if (v ~ /:\/\//) { p = index(v, "://"); s = substr(v, 1, p + 2); r = substr(v, p + 3) } else { s = ""; r = v }
          sub(/.*@/, "", r); v = s "***@" r
        }
        print key "=" v; next
      }
      if (key ~ /NO_PROXY/) {
        v = val; gsub(/^["\047]|["\047]\r?$|\r$/, "", v)
        print key "=" (v == "" ? "（空）" : "***（" split(v, _parts, ",") " 件）"); next
      }
      if (key ~ /(PASSWORD|PASSWD|SECRET|KEY|TOKEN|WEBHOOK|DATABASE_URL|REDIS_URL|BROKER|COMMAND)/)
        print key "=" (val == "" ? "（空）" : "***（" length(val) " 文字）")
      else
        print key "=" val
    }' | redact 's#(https?://)[^/@[:space:]]+@#\1***@#g' > "$ROOT/app/env.txt"  # 以前からの .env 用の規則を足す
  redact_note "${PIPESTATUS[-1]}" app/env.txt
else
  echo ".env がありません（$INSTALL_DIR/.env）。setup.sh が途中で止まった可能性があります" > "$ROOT/app/env.txt"
  echo "env.txt: .env がありません" >> "$ERRORS"
fi

# ---------------------------------------------------------------- コンテナ
if have "$CONTAINER_CMD" || [ -x "$CONTAINER_CMD" ]; then
  save containers/version.txt "${CC[@]}" version
  save containers/ps.txt "${CC[@]}" ps -a --filter "label=com.docker.compose.project=$PROJECT_NAME" \
    --format '{{.ID}}  {{.Names}}  {{.Status}}  {{.Image}}'
  save containers/ps-all.txt "${CC[@]}" ps -a
  save containers/images.txt "${CC[@]}" images
  save containers/volumes.txt "${CC[@]}" volume ls
  save containers/disk-usage.txt "${CC[@]}" system df

  IDS=$(cc ps -aq --filter "label=com.docker.compose.project=$PROJECT_NAME" 2>/dev/null)
  if [ -z "$IDS" ]; then
    echo "プロジェクト $PROJECT_NAME のコンテナが 1 つもありません（podman ps -a の結果は ps-all.txt）" >> "$ERRORS"
  fi
  for id in $IDS; do
    name=$(cc inspect --format '{{.Name}}' "$id" 2>/dev/null | sed 's#^/##')
    name="${name:-$id}"
    safe=$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '_')
    # 状態: 環境変数（秘密を含む）は出さず、必要な項目だけを取り出す
    save "containers/$safe.state.txt" "${CC[@]}" inspect --format \
'名前          : {{.Name}}
イメージ      : {{.ImageName}}
状態          : {{.State.Status}}
終了コード    : {{.State.ExitCode}}
エラー        : {{.State.Error}}
メモリ不足    : {{.State.OOMKilled}}
再起動の回数  : {{.RestartCount}}
開始          : {{.State.StartedAt}}
終了          : {{.State.FinishedAt}}' "$id"
    # ログ: 期間と行数で絞る（大きくなりすぎないように）
    if [ "$FULL" -eq 1 ]; then
      { cc logs --timestamps --since "${HOURS}h" "$id" 2>&1 || echo "（ログを取得できませんでした）"; } | redact > "$ROOT/containers/$safe.log"
      redact_note "${PIPESTATUS[-1]}" "containers/$safe.log"
    else
      { cc logs --timestamps --since "${HOURS}h" --tail "$LINES" "$id" 2>&1 || echo "（ログを取得できませんでした）"; } | redact > "$ROOT/containers/$safe.log"
      redact_note "${PIPESTATUS[-1]}" "containers/$safe.log"
    fi
    log "  コンテナ $name: $(wc -l < "$ROOT/containers/$safe.log") 行"
  done

  container_of() {
    cc ps -q --filter "label=com.docker.compose.project=$PROJECT_NAME" --filter "label=com.docker.compose.service=$1" 2>/dev/null | head -1
  }
  BACKEND=$(container_of backend)
  DB=$(container_of db)
  REDIS=$(container_of redis)

  # ---- 動いているコンテナに聞く
  if [ -n "$BACKEND" ]; then
    # 自己診断は beat の定期実行（60 秒ごと）を最大 150 秒、worker を最大 60 秒待つ。余裕を足して 240 秒まで待つ
    log "自己診断は最大 $((SELFCHECK_TIMEOUT / 60)) 分かかります（beat からの定期実行を待ちます）"
    SAVE_TIMEOUT=$SELFCHECK_TIMEOUT save app/selfcheck.txt "${CC[@]}" exec "$BACKEND" python -m app.tools.selfcheck
    # 本番のイメージには asyncpg だけがある（psycopg2 は無い）。アプリと同じ非同期のエンジンで読む（SQLite の開発環境でも動く）
    save app/migration.txt "${CC[@]}" exec "$BACKEND" python -c \
"import asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from app.core.config import settings
async def main():
    engine = create_async_engine(settings.DATABASE_URL)
    try:
        async with engine.connect() as c:
            print('DB のマイグレーションの版:', (await c.execute(text('select version_num from alembic_version'))).scalar())
    finally:
        await engine.dispose()
asyncio.run(main())"
    save app/pip-freeze.txt "${CC[@]}" exec "$BACKEND" pip freeze
  else
    echo "backend コンテナが動いていません（自己診断・マイグレーションの版は取得できません）" > "$ROOT/app/selfcheck.txt"
    echo "selfcheck.txt: backend コンテナが動いていません" >> "$ERRORS"
  fi
  if [ -n "$DB" ]; then
    # SQL は標準入力で渡す（引用符を重ねないため）。接続先はコンテナの環境変数から
    psql_save() {
      local out="$ROOT/$1"
      { echo "\$ psql（$1）"; printf '%s\n' "$2" | timeout "$CMD_TIMEOUT" "${CC[@]}" exec -i "$DB" \
          sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F "  "' 2>&1 || echo "（取得できませんでした）"; } | redact > "$out"
      redact_note "${PIPESTATUS[-1]}" "$1"
      grep -q "^（取得できませんでした）" "$out" && echo "$(basename "$out"): DB から取得できませんでした" >> "$ERRORS"
      return 0
    }
    save app/db-ready.txt "${CC[@]}" exec "$DB" sh -c 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
    psql_save app/db.txt "select 'DB の大きさ: ' || pg_size_pretty(pg_database_size(current_database()));
select 'マイグレーションの版: ' || version_num from alembic_version;
select '機器の数: ' || count(*) from devices;
select '収集の結果（直近 ${DAYS} 日）: ' || status || ' ' || count(*) from collect_logs where started_at > now() - interval '${DAYS} days' group by status;"
    # アプリが記録した直近の警告・エラー（収集の失敗、システムの異常など）
    psql_save app/activity-warnings.txt "select to_char(at, 'YYYY-MM-DD HH24:MI:SS'), level, event, coalesce(device_name, '-'), left(message, 300)
from activity_logs where level <> 'info' and at > now() - interval '${DAYS} days' order by at desc limit 300;"
  else
    echo "db コンテナが動いていません" > "$ROOT/app/db.txt"
    echo "db.txt: db コンテナが動いていません" >> "$ERRORS"
  fi
  if [ -n "$REDIS" ]; then
    # Redis の認証（REDIS_PASSWORD）があれば、コンテナの環境変数から REDISCLI_AUTH で渡す（値はコマンドの引数・この記録に出さない）
    # shellcheck disable=SC2016  # $REDIS_PASSWORD はコンテナの中のシェルで展開する
    save app/redis.txt "${CC[@]}" exec "$REDIS" sh -c '[ -z "${REDIS_PASSWORD:-}" ] || export REDISCLI_AUTH="$REDIS_PASSWORD"; redis-cli ping; redis-cli info server | grep -E "redis_version|uptime_in_seconds"; redis-cli info memory | grep -E "used_memory_human|maxmemory_human"; redis-cli dbsize'
  else
    echo "redis コンテナが動いていません" > "$ROOT/app/redis.txt"
    echo "redis.txt: redis コンテナが動いていません" >> "$ERRORS"
  fi
else
  echo "$CONTAINER_CMD が見つかりません。Podman が入っていない可能性があります" | tee "$ROOT/containers/ps.txt" >> "$ERRORS"
fi

# ---------------------------------------------------------------- 画面の応答
HTTP_PORT=$(env_value HTTP_PORT 80)
HTTPS_PORT=$(env_value HTTPS_PORT 443)
if have curl; then
  save app/health-http.txt curl --noproxy '*' -sS -m 10 -o /dev/null -w 'HTTP %{http_code}  転送先: %{redirect_url}\n' "http://127.0.0.1:${HTTP_PORT}/api/health"
  save app/health-https.txt curl --noproxy '*' -sS -k -m 10 -w '\nHTTP %{http_code}\n' "https://127.0.0.1:${HTTPS_PORT}/api/health"
fi

# ---------------------------------------------------------------- 証明書・バックアップ
if have openssl; then
  for crt in "$INSTALL_DIR"/certs/*.crt; do
    [ -f "$crt" ] || continue
    save "app/cert-$(basename "$crt").txt" $SUDO openssl x509 -in "$crt" -noout -subject -issuer -dates
  done
  # 外部への接続で追加で信頼する CA（certs-outbound/。期限切れ・取り違えの確認用。証明書は秘密ではない）
  for crt in "$INSTALL_DIR"/certs-outbound/*; do
    [ -f "$crt" ] || continue
    case "$crt" in *.pem|*.crt|*.cer) ;; *) continue ;; esac
    save "app/outbound-ca-$(basename "$crt").txt" $SUDO openssl x509 -in "$crt" -noout -subject -issuer -dates
  done
fi
BACKUP_DIR=$(env_value BACKUP_DIR /var/backups/netconfig-manager)
{
  echo "保存先: $BACKUP_DIR"
  $SUDO cat "$BACKUP_DIR/last-result.json" 2>/dev/null || echo "（最後の結果の記録はありません）"
  echo
  $SUDO ls -lh "$BACKUP_DIR" 2>/dev/null | tail -20
} | redact > "$ROOT/app/backup.txt"
redact_note "${PIPESTATUS[-1]}" app/backup.txt

# ---------------------------------------------------------------- システム
save system/df.txt df -h
save system/df-inodes.txt df -i
have free && save system/memory.txt free -m
have ss && save system/ports.txt $SUDO ss -ltnp
have getenforce && save system/selinux.txt getenforce
have firewall-cmd && save system/firewall.txt $SUDO firewall-cmd --list-all
# Ubuntu: ufw と AppArmor（コンテナが不許可で止まる原因の確認用）
have ufw && save system/ufw.txt $SUDO env LC_ALL=C ufw status verbose
have aa-status && save system/apparmor.txt $SUDO aa-status
if have systemctl; then
  for unit in "container-$PROJECT_NAME" "$PROJECT_NAME" netconfig-manager netconfig-backup.timer netconfig-backup.service podman-restart podman; do
    $SUDO systemctl cat "$unit" >/dev/null 2>&1 || continue
    SAVE_OK_RC=3 save "system/systemd-$unit.txt" $SUDO systemctl status --no-pager --full "$unit"
  done
  save system/systemd-failed.txt $SUDO systemctl --failed --no-pager
fi
if have journalctl; then
  JLINES=$([ "$FULL" -eq 1 ] && echo 100000 || echo "$LINES")
  # このアプリに関係するユニットのログ
  save system/journal-units.txt $SUDO journalctl --no-pager --since "${DAYS} days ago" -n "$JLINES" \
    -u netconfig-backup.service -u netconfig-backup.timer -u "$PROJECT_NAME" -u podman -u podman-restart
  # メモリ不足でプロセスが止められた記録（コンテナが突然落ちる原因になる）
  { echo "\$ journalctl -k | grep -i 'out of memory\\|oom'"; $SUDO journalctl -k --no-pager --since "${DAYS} days ago" 2>/dev/null | grep -iE "out of memory|oom-kill|killed process" | tail -100; } > "$ROOT/system/oom.txt"
  # 優先度が「エラー」以上のもの（全体）
  save system/journal-errors.txt $SUDO journalctl --no-pager --since "${DAYS} days ago" -p err -n "$JLINES"
fi
if have journalctl && have aa-status; then
  # AppArmor に拒否された操作（Ubuntu。SELinux の拒否と同じ使い方）
  { echo "\$ journalctl -k | grep 'apparmor=\"DENIED\"'"; $SUDO journalctl -k --no-pager --since "${DAYS} days ago" 2>/dev/null | grep -i 'apparmor="DENIED"' | tail -200; } > "$ROOT/system/apparmor-denials.txt"
fi
if have ausearch; then
  # SELinux に拒否された操作（ボリュームが読めない・ポートを開けない、などの原因になる）
  { echo "\$ ausearch -m avc -ts recent"; $SUDO timeout "$CMD_TIMEOUT" ausearch -m avc,user_avc -ts today 2>&1 | tail -200; } > "$ROOT/system/selinux-denials.txt"
fi

# ---------------------------------------------------------------- まとめる
[ -s "$ERRORS" ] || echo "（集められなかったものはありません）" > "$ERRORS"
REDACT_FAILS=$(grep -c "伏せ字の処理に失敗" "$ERRORS" || true)
{
  echo
  echo "---- 集められなかったもの・気づいた点"
  cat "$ERRORS"
  [ "${REDACT_FAILS:-0}" -eq 0 ] || echo "※ 伏せ字の処理に失敗: ${REDACT_FAILS} 件（平文は出ていませんが、該当のファイルの中身は欠けている可能性があります）"
  echo
  echo "---- 入っているファイル"
  (cd "$ROOT" && find . -type f -printf '%8s バイト  %P\n' | sort -k3)
} >> "$ROOT/summary.txt"

# 収集のあいだに差し替えられていないか、置く直前にもう一度確かめる（書き込めない場所の代わりに /tmp へ置く、はしない。
# 誰でも書ける場所に root で書くことになるため）
check_out_dir 1
OUT="$OUT_DIR/$NAME.tar.gz"
RAW_KB=$(du -sk "$ROOT" | cut -f1)
# テキストなので gzip でよく縮む（最高の圧縮率を使う）。まず自分だけが読める作業用のディレクトリ（mktemp -d の 700）に
# 600 で作り、できあがってから保存先へ 600 のまま置く（保存先に 644 で書いてから chmod する、という読める隙間を作らない）
PACK="$WORK/$NAME.tar.gz"
if ! (umask 077; tar -C "$WORK" -cf - "$NAME" | gzip -9 > "$PACK"); then
  echo "❌ ファイルを作れませんでした: $PACK"
  exit 1
fi
if ! $SUDO install -m 600 "$PACK" "$OUT"; then
  echo "❌ ファイルを作れませんでした: $OUT"
  exit 1
fi
# 実行した人が持ち出せるように。-h: リンクをたどらない（保存先は確かめてあるが、念のため）
[ -n "$SUDO" ] && $SUDO chown -h "$(id -u):$(id -g)" -- "$OUT" 2>/dev/null
SIZE_KB=$($SUDO du -k "$OUT" | cut -f1)

# 古いものを消す（保存先にたまり続けないように）
#   消すのは、このスクリプトが作る名前の形（netconfig-logs-YYYYmmdd-HHMMSS.tar.gz）の普通のファイルだけ（-type f。リンクはたどらず、
#   消しもしない）。名前は NUL で区切って渡す（改行を含む名前のファイルを置かれても、別のファイルを消さない）
if [ "$KEEP" -gt 0 ]; then
  D='[0-9]'
  # shellcheck disable=SC2086  # SUDO が空なら付けない
  $SUDO find "$OUT_DIR" -mindepth 1 -maxdepth 1 -type f -name "netconfig-logs-$D$D$D$D$D$D$D$D-$D$D$D$D$D$D.tar.gz" -printf '%T@ %p\0' 2>/dev/null \
    | sort -z -rn | tail -z -n +"$((KEEP + 1))" | cut -z -d' ' -f2- | xargs -0 -r $SUDO rm -f --
fi

fmt_kb() { awk -v k="$1" 'BEGIN { if (k >= 1024) printf "%.1f MB", k / 1024; else printf "%d KB", k }'; }
echo
echo "✅ ログを集めました"
echo "   ファイル : $OUT"
echo "   大きさ   : $(fmt_kb "$SIZE_KB")（圧縮前 $(fmt_kb "$RAW_KB")）"
if grep -qv "^（集められなかったものはありません）" "$ERRORS"; then
  echo "   集められなかったもの:"
  sed 's/^/     - /' "$ERRORS"
fi
if [ "${REDACT_FAILS:-0}" -ne 0 ]; then
  echo "   ※ 伏せ字の処理に失敗: ${REDACT_FAILS} 件（平文は出ていませんが、該当のファイルの中身は欠けている可能性があります）"
fi
if [ "$SIZE_KB" -gt $((WARN_MB * 1024)) ]; then
  echo "   ※ ${WARN_MB} MB を超えています。--days や --lines を小さくすると減らせます"
fi
echo
echo "   中身を見る   : d=\$(mktemp -d) && tar -xzf $OUT -C \"\$d\" && less \"\$d/$NAME/summary.txt\""
echo "   まず見る場所 : summary.txt（概要と集められなかったもの）→ containers/*.state.txt（止まった理由）→ containers/*.log"
echo "   ※ 機器名・IP アドレス・ユーザー名が含まれます。秘密の値は伏せていますが、外部へ渡す前に中身を確かめてください"
