"""最新コンフィグの一括ダウンロード（ZIP）

機器ごとに 1 ファイル（最新の世代の running-config）を `<グループ名>/<機器名>.cfg` として ZIP にまとめる。
先頭に一覧（_一覧.csv）と注意書き（_注意.txt）を入れる。

- ZIP は一時ファイルに書く（メモリに全部は積まない）。Git の読み出しはブロックするので、呼び出し側がスレッドで動かす
- 展開後の合計の大きさ（CONFIG_EXPORT_MAX_MB）を超えたら ExportTooLarge
- 同時実行の上限（1 人 1 件・全体 CONFIG_EXPORT_MAX_CONCURRENT 件）は acquire_slot で数える（API は 1 プロセスなのでプロセス内）
"""
import csv
import io
import re
import tempfile
import threading
import zipfile
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import IO
from zoneinfo import ZoneInfo

import git

from app.core.config import settings
from app.core.csv_export import csv_cell
from app.services.config_redact import REDACTED, redact_text
from app.services.config_service import CONFIG_FILENAME, PLATFORMS, _open_repo, get_config_version
from app.services.git_export import UNGROUPED, safe_name

LIST_NAME = "_一覧.csv"
NOTICE_NAME = "_注意.txt"
FILE_SUFFIX = ".cfg"
STATUS_OK = "OK"
STATUS_NONE = "コンフィグなし"

NOTICE = (
    "【取り出したファイルの扱いに注意してください】\n"
    "このフォルダーのコンフィグには、パスワードのハッシュ・SNMP のコミュニティ名・事前共有鍵など、\n"
    "機器の認証や通信に使う秘密の情報が含まれていることがあります。\n"
    "共有フォルダーやチャットへ置かない・不要になったら削除する・持ち出すときは暗号化するなど、\n"
    "取り扱いに注意してください。\n"
)

# 閲覧者が保存したとき（パスワードを伏せた内容）に足す
NOTICE_REDACTED = (
    "\n【パスワードは伏せてあります】\n"
    f"閲覧者として保存したため、機器へログインするためのパスワードとそのハッシュは「{REDACTED}」に置き換えてあります。\n"
    "SNMP のコミュニティ名・事前共有鍵・RADIUS / TACACS+ の鍵・ルーティングの認証のパスワードなどは伏せていません。\n"
    "機種や書式によっては伏せきれていない値が残ることがあります。全文はオペレーター以上が保存できます。\n"
)


class ExportTooLarge(Exception):
    """展開後の合計が上限を超えた"""


class ExportCancelled(Exception):
    """接続が切れたので途中でやめた"""


@dataclass
class Target:
    id: str
    name: str
    hostname: str
    platform: str
    group: str | None


@dataclass
class ExportResult:
    file: IO[bytes]  # 書き終えた ZIP（先頭に巻き戻し済み）。使い終わったら close する
    size: int  # ZIP の大きさ
    raw_bytes: int  # 展開後のコンフィグの合計
    files: int  # ZIP に入れたコンフィグの数
    missing: int  # コンフィグなし（一覧にだけ載せた）機器の数
    exported: list[dict]  # ZIP に入れた機器 [{id, name, commit（8 桁）}]（監査ログ用）
    redacted: bool = False  # パスワードを伏せた（閲覧者の保存）


MAX_PATH = 200  # ZIP の中のパス全体の長さ（Windows の展開先の長さの制限に余裕を持たせる）
MAX_GROUP_PART = 80
# CON・PRN・AUX・NUL・COM0〜9・LPT0〜9（上付きの ¹²³ を含む）・CONIN$・CONOUT$。csv_export.py の判定より広い（そちらは変えない）
_WINDOWS_RESERVED = re.compile(
    r"^(con|prn|aux|nul|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3]|conin\$|conout\$)[ ]*(\.|$)", re.I)


def _clean(name: str, limit: int) -> str:
    """外部 Git への push と同じ決め方（git_export.safe_name。そのものは変えない）に、この ZIP 用の処理を足す

    末尾の「.」「空白」（Windows で消える）の除去・Windows の予約名（CON・NUL・COM1 など。拡張子が付いても予約）の先頭に「_」・
    limit 文字までに切り詰め
    """
    s = safe_name(name)[:limit].rstrip(" .")  # 先に末尾の空白・ドットを取る（「NUL .」が NUL になるため）
    if _WINDOWS_RESERVED.match(s):
        s = "_" + s[: limit - 1]
    return s.rstrip(" .") or "_"


def layout(targets: list[Target]) -> dict[str, Target]:
    """機器 → ZIP の中のパス。名前を無害化した結果が重なる（大文字小文字の違いも含む）ときは -2, -3 を付けて避ける。
    パス全体は MAX_PATH 文字以内（グループ名・機器名を切り詰める）"""
    out: dict[str, Target] = {}
    seen: set[str] = set()
    for t in sorted(targets, key=lambda x: (x.group or "", x.name, x.id)):
        folder = _clean(t.group, MAX_GROUP_PART) if t.group else "_" + UNGROUPED
        n = 1
        while True:
            suffix = (f"-{n}" if n > 1 else "") + FILE_SUFFIX
            name = _clean(t.name, max(1, MAX_PATH - len(folder) - 1 - len(suffix)))
            path = f"{folder}/{name}{suffix}"
            if path.lower() not in seen:
                break
            n += 1
        seen.add(path.lower())
        out[path] = t
    return out


def _local(iso: str) -> datetime:
    return datetime.fromisoformat(iso).astimezone(ZoneInfo(settings.TIMEZONE))


def _platform_label(platform: str) -> str:
    spec = PLATFORMS.get(platform)
    return spec.label if spec else platform


def max_bytes() -> int:
    return settings.CONFIG_EXPORT_MAX_MB * 1024 * 1024


def read_meta(device_id: str) -> dict | None:
    """最新の世代の情報（本文は読まない）。リポジトリ・世代が無ければ None"""
    repo = _open_repo(device_id)
    if repo is None:
        return None
    try:
        commit = repo.head.commit
        blob = commit.tree[CONFIG_FILENAME]
    except (KeyError, ValueError, AttributeError, git.BadName, git.BadObject, git.GitCommandError):
        return None
    return {"full_hash": commit.hexsha, "date": datetime.fromtimestamp(commit.committed_date, tz=UTC).isoformat(),
            "size": blob.size}


def read_content(device_id: str, full_hash: str) -> str | None:
    v = get_config_version(device_id, full_hash)
    return v["content"] if v else None


def _list_csv(rows: list[list]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["機器名", "ホスト / IP", "機種", "グループ", "最新の収集日時", "世代", "ファイルのパス", "状態"])
    for r in rows:
        w.writerow([csv_cell(v) for v in r])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")  # Excel で文字化けしないよう BOM 付き


def _info(name: str, when: datetime) -> zipfile.ZipInfo:
    # 取り出したファイルを他のユーザーに読ませない（0600）。日時は 1980 年より前にならないようにする
    zi = zipfile.ZipInfo(name, date_time=max(when.timetuple()[:6], (1980, 1, 1, 0, 0, 0)))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o600 << 16
    return zi


def build_zip(targets: list[Target], cancel: threading.Event | None = None, redact: bool = False) -> ExportResult:
    """ZIP を一時ファイルに作る（ブロックする。スレッドで呼ぶ）。失敗・中止のときは一時ファイルを閉じて消す

    redact: 閲覧者の保存。各機器の機種の規則でパスワードを伏せた本文を入れ、注意書きにそのことを書く
    （伏せる処理に失敗したら RedactionError。一時ファイルは消す）

    一覧を ZIP の先頭に置くため、先に各機器の最新の世代（本文は読まない）を調べて一覧を書き、そのあとで本文を 1 台ずつ書く。
    本文は調べた世代（コミット ID）で読むので、間に収集が入っても一覧と中身が食い違わない
    """
    tmp = tempfile.TemporaryFile(prefix="netconfig-export-", suffix=".zip")  # noqa: SIM115  閉じる（または破棄される）と消える
    try:
        def check() -> None:
            if cancel is not None and cancel.is_set():
                raise ExportCancelled()

        found: list[tuple[str, Target, dict, datetime]] = []
        rows: list[list] = []
        raw = 0
        for path, t in layout(targets).items():
            check()
            meta = read_meta(t.id)
            head = [t.name, t.hostname, _platform_label(t.platform), t.group or ""]
            if meta is None:
                rows.append([*head, "", "", "", STATUS_NONE])
                continue
            raw += meta["size"]
            if raw > max_bytes():
                raise ExportTooLarge()
            when = _local(meta["date"])
            rows.append([*head, when.strftime("%Y-%m-%d %H:%M:%S"), meta["full_hash"][:7], path, STATUS_OK])
            found.append((path, t, meta, when))
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
            now = datetime.now(ZoneInfo(settings.TIMEZONE))
            zf.writestr(_info(LIST_NAME, now), _list_csv(rows))
            zf.writestr(_info(NOTICE_NAME, now), (NOTICE + (NOTICE_REDACTED if redact else "")).encode("utf-8"))
            files = raw = 0
            exported: list[dict] = []
            for path, t, meta, when in found:
                check()
                text = read_content(t.id, meta["full_hash"])
                if text is None:  # 調べてから読むまでの間に消えた（機器の削除など）。一覧は「OK」のままにせず、ここでは失敗にする
                    raise LookupError(t.name)
                if redact:
                    text = redact_text(text, t.platform)
                body = text.encode("utf-8")
                raw += len(body)
                if raw > max_bytes():
                    raise ExportTooLarge()
                zf.writestr(_info(path, when), body)
                files += 1
                exported.append({"id": t.id, "name": t.name, "commit": meta["full_hash"][:8]})
        size = tmp.tell()
        tmp.seek(0)
        return ExportResult(file=tmp, size=size, raw_bytes=raw, files=files, missing=len(rows) - files, exported=exported,
                            redacted=redact)
    except BaseException:
        tmp.close()
        raise


# --- 同時実行の上限（コンフィグ検索の _search_slot と同じ考え方。確認から加算まで await を挟まない） ---
_running: Counter[str] = Counter()


class SlotBusy(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def acquire_slot(user_id: str) -> None:
    """1 人 1 件・全体 CONFIG_EXPORT_MAX_CONCURRENT 件まで。超えたら SlotBusy"""
    if _running[user_id] >= 1:
        raise SlotBusy("前のまとめて保存が終わるまでお待ちください")
    if sum(_running.values()) >= settings.CONFIG_EXPORT_MAX_CONCURRENT:
        raise SlotBusy("ほかの人がまとめて保存を実行中です。しばらくしてからもう一度お試しください")
    _running[user_id] += 1


def release_slot(user_id: str) -> None:
    _running[user_id] -= 1
    if _running[user_id] <= 0:
        del _running[user_id]
