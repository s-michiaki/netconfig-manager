"""機器の CSV 一括登録（取り込むファイルの読み込み・解釈・検証）

画面から送られた CSV をサーバーで解釈し、1 行ずつ DeviceCreate（1 台ずつの登録と同じ規則）で確かめる。
確認（dry-run）と本登録は同じ validate() を通すので、結果は一致する。

パスワードを扱うため、次を守る:
- 結果（RowResult.public()）・エラーメッセージ・ログに、パスワードなど認証情報の値を入れない
- pydantic の ValidationError を文字列にしない（入力値が含まれる）。errors() の種類から日本語の文に置き換える
- ファイルはメモリで処理し、ディスクに保存しない
"""
import csv
import hashlib
import hmac
import io
import json
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.device import CredentialProfile, Device, DeviceGroup, JumpHost
from app.services import device_tags
from app.services.config_service import PLATFORMS

MAX_IMPORT_ROWS = 500  # 1 回に取り込める行数（見出し・空行・コメント行を除く）
MAX_IMPORT_BYTES = 1024 * 1024  # 1MB（nginx の client_max_body_size に合わせる）


class ImportFormatError(ValueError):
    """ファイル全体を読めない（文字コード・見出し・行数など）。文言はそのまま画面に出す"""


# 列の見出し → 項目名。見出しは台帳 CSV（GET /api/devices/export）と同じ綴りにそろえる。
# 先頭がひな形・画面で表示する正式な見出し、続くのは受け付ける別名
COLUMNS: dict[str, tuple[str, ...]] = {
    "name": ("名前", "name"),
    "hostname": ("ホスト / IP", "ホスト", "IP", "hostname", "host"),
    "port": ("ポート", "port"),
    "group": ("グループ", "group"),
    "platform": ("機種", "platform"),
    "jump_host": ("踏み台", "jump_host"),
    "credential_profile": ("認証情報プロファイル", "credential_profile", "profile"),
    "is_active": ("有効", "active", "is_active"),
    "username": ("ユーザー名", "username"),
    "password": ("パスワード", "password"),
    "enable_secret": ("Enable パスワード", "enable_secret", "enable"),
    "read_timeout": ("応答待ち時間（秒）", "応答待ち時間", "read_timeout"),
    "description": ("説明", "description"),
    "location": ("設置場所", "location"),
    "owner": ("担当", "owner"),
    "tags": ("タグ", "tags"),  # ; 区切り（カンマは CSV の区切りと紛れるので使わない）
}
# ユーザー名・パスワードの列は必須（認証情報プロファイルを指定した行だけ、値を空にできる）
REQUIRED = ("name", "hostname", "platform", "username", "password")
LABELS = {k: v[0] for k, v in COLUMNS.items()}  # 項目名 → エラーメッセージに出す列名

TRUE_WORDS = {"はい", "有効", "true", "yes", "y", "1", "on"}
FALSE_WORDS = {"いいえ", "無効", "false", "no", "n", "0", "off"}

# 「外す・空にする」印。セルにこれだけを書くと、更新ではその項目を外す（新規の行では空と同じ）。
# `-` は選ばない: 台帳 CSV は `-` で始まる値に ' を付けて書き出す（`'-`）うえ、説明・設置場所に「-」と書く運用がありうるため。
# 全角・半角の括弧と大文字小文字のゆれは _norm が吸収する。この文字列そのものを値にしたいときは CSV では指定できない
CLEAR_MARKS = {"(なし)", "(none)"}
# 印で外せる列（空にしてよい項目だけ。名前・ホスト・機種・ユーザー名・パスワードなど必須や、ポート・有効・応答待ち時間・
# Enable パスワードは外せない）
CLEARABLE = ("group", "jump_host", "credential_profile", "description", "location", "owner", "tags")


def _norm(text: str) -> str:
    """見出し・機種・グループ名の比較用（全角半角・大文字小文字・空白のゆれを無視）"""
    return "".join(unicodedata.normalize("NFKC", text).casefold().split())


_HEADER_MAP = {_norm(alias): key for key, aliases in COLUMNS.items() for alias in aliases}


def is_clear_mark(text: str) -> bool:
    return _norm(text) in CLEAR_MARKS


def decode(raw: bytes) -> tuple[str, str]:
    """UTF-8（BOM あり・なし）を先に試し、だめなら Shift_JIS（Windows の cp932）として読む"""
    if b"\x00" in raw:
        # UTF-16（Excel の「Unicode テキスト」）やバイナリのファイル
        raise ImportFormatError("文字コードを判別できません。UTF-8 または Shift_JIS の CSV で保存してください")
    try:
        return raw.decode("utf-8-sig"), "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("cp932"), "shift_jis"
    except UnicodeDecodeError as e:
        raise ImportFormatError("文字コードを判別できません。UTF-8 または Shift_JIS の CSV で保存してください") from e


@dataclass
class ParsedCsv:
    columns: dict[str, int]  # 項目名 → 列の位置
    ignored_columns: list[str]
    rows: list[tuple[int, list[str]]]  # (行番号, セル)
    delimiter: str = ","  # "," = CSV / "\t" = TSV（1 行目の見出しで自動判定）


def detect_delimiter(text: str) -> str:
    """1 行目（空行を除く）の見出しにタブがありカンマが無ければ TSV。あいまい（両方ある・どちらも無い）なら CSV"""
    for line in text.splitlines():
        if line.strip():
            return "\t" if "\t" in line and "," not in line else ","
    return ","


def parse(text: str) -> ParsedCsv:
    delimiter = detect_delimiter(text)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    try:
        header = next(reader, None)
        while header is not None and not any(c.strip() for c in header):
            header = next(reader, None)  # 先頭の空行は飛ばす
        if header is None:
            raise ImportFormatError("ファイルが空です。1 行目に列の見出しを書いてください（ひな形を参考にしてください）")
        columns: dict[str, int] = {}
        ignored: list[str] = []
        for i, cell in enumerate(header):
            label = cell.strip()
            key = _HEADER_MAP.get(_norm(label))
            if key is None:
                if label:
                    ignored.append(label)
                continue
            if key in columns:
                raise ImportFormatError(f"列の見出し「{LABELS[key]}」が 2 つあります")
            columns[key] = i
        missing = [LABELS[k] for k in REQUIRED if k not in columns]
        if missing:
            raise ImportFormatError(
                f"必須の列がありません: {'、'.join(missing)}（1 行目は列の見出しです。ひな形を参考にしてください。"
                "台帳 CSV を使う場合は「ユーザー名」「パスワード」の列を足してください）")
        rows: list[tuple[int, list[str]]] = []
        prev = reader.line_num
        for cells in reader:
            line = prev + 1  # 行の始まりの行番号（説明の中の改行があっても物理行に合わせる）
            prev = reader.line_num
            if not any(c.strip() for c in cells):
                continue
            if cells[0].lstrip().startswith("#"):
                continue  # コメント行（ひな形の説明など）
            rows.append((line, cells))
            if len(rows) > MAX_IMPORT_ROWS:
                raise ImportFormatError(
                    f"一度に取り込めるのは {MAX_IMPORT_ROWS} 行までです。ファイルを分けてください")
    except csv.Error as e:
        raise ImportFormatError(f"CSV として読めません（{reader.line_num} 行目）") from e
    if not rows:
        raise ImportFormatError("取り込む行がありません（見出しの次の行から機器を 1 台ずつ書いてください）")
    return ParsedCsv(columns, ignored, rows, delimiter)


@dataclass
class RowResult:
    line: int
    name: str
    hostname: str
    platform: str  # 表示名（分からなければ入力のまま）
    group: str | None
    jump_host: str | None
    credential_profile: str | None = None
    status: str = "ok"  # ok（新規に登録できる） / update（既存の機器を更新する） / error / skip（飛ばす）
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    data: dict | None = None  # 登録・更新に使う値（認証情報を含む。画面には返さない）
    device_id: str | None = None  # update のとき、更新する機器の ID
    new_group: str | None = None  # 無いグループを作る指定（create_groups）のとき、作るグループ名
    changes: list[str] = field(default_factory=list)  # update のとき、変える項目の列名（値は入れない）
    clears: list[str] = field(default_factory=list)  # changes のうち、「外す」印で値を消す項目の列名
    # 以下は画面に返さない内部の値
    tag_keys: set[str] | None = None  # 置き換えたあとのタグの鍵（上限は最後にまとめて検査）
    refs: tuple = (None, None, None)  # 解決したグループ・踏み台・認証情報プロファイルの ID（照合の要約に入れる）

    def public(self) -> dict:
        return {"line": self.line, "name": self.name, "hostname": self.hostname, "platform": self.platform,
                "group": self.group, "jump_host": self.jump_host, "credential_profile": self.credential_profile,
                "status": self.status, "new_group": self.new_group, "changes": self.changes, "clears": self.clears,
                "device_id": self.device_id,
                "errors": self.errors, "warnings": self.warnings}


def plan_digest(results: list[RowResult], csv_sha256: str, on_duplicate: str, create_groups: bool) -> str:
    """確認と本登録で、取り込みの内容と行ごとの扱いが同じかを見るための要約（HMAC-SHA256）

    入れるもの: CSV の中身（生のバイト列の SHA-256）・「同じ名前の扱い」・「グループを作る」の選択、
    行ごとの (行番号, status, 更新対象の機器 ID, 作るグループ名, 変える項目の列名, 解決したグループ・踏み台・
    認証情報プロファイルの ID)。名前の解決（' の規則など）が確認のあとに変わった行も検出する。v2（v1 から形が変わった）。
    確認のあとで同名の機器が増減したり、更新対象が別の経路で編集されたり、別の CSV が付けられたりすると値が変わる。
    パスワードなどの値から推測されないよう、サーバーの秘密（SECRET_KEY から用途つきで導いた鍵）で署名する。
    認証情報の値そのものは入れない（CSV は SHA-256 にしてから入れる）
    """
    key = hmac.new(settings.SECRET_KEY.encode(), b"device-import-plan-v2", hashlib.sha256).digest()
    payload = [csv_sha256, on_duplicate, bool(create_groups),
               [[r.line, r.status, r.device_id or "", r.new_group or "", list(r.changes), list(r.refs)] for r in results]]
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()


def _platform_index() -> dict[str, str]:
    """機種の指定 → ID。ID の完全一致を優先し、次に表示名・ID のゆれ（全角半角・大文字小文字・空白）を無視して引く"""
    index: dict[str, str] = {}
    for pid, spec in PLATFORMS.items():
        index.setdefault(_norm(spec.label), pid)
    for pid in PLATFORMS:
        index[_norm(pid)] = pid  # ID が表示名と重なった場合は ID を優先する
    return index


def resolve_platform(value: str) -> str | None:
    if value in PLATFORMS:
        return value
    return _platform_index().get(_norm(value))


def _unquote(text: str) -> str:
    """台帳 CSV は = + - @ で始まる値の先頭に ' を付けて書き出す（数式にしないため）。取り込むときに外す"""
    if len(text) >= 2 and text[0] == "'" and text[1] in "=+-@":
        return text[1:]
    return text


def _unquote_ref(value: str | None, index: dict[str, list[tuple[str, str]]], create: bool = False) -> str | None:
    """グループ・踏み台・認証情報プロファイルの列で、台帳 CSV が付けた先頭の ' だけを外す

    台帳 CSV（csv_cell）は = + - @ などで始まる値の先頭に ' を付ける。名前が ' で始まる本物のものもあるので、
    次の順で決める: (1) 書かれたとおりの名前が既にあればそのまま（本物の名前を壊さない）
    (2) 無くて、' を外した名前が既にあれば外す (3) どちらも無いときは、グループを作る指定（create）のときだけ外す
    （台帳 CSV を使い回したときの往復を保つ）。外した結果は、エラーの文・確認の表示にもそのまま出る
    """
    if not value:
        return value
    stripped = _unquote(value)
    if stripped == value or index.get(_norm(value)):
        return value
    if index.get(_norm(stripped)) or create:
        return stripped
    return value


def _parse_bool(text: str) -> bool | None:
    t = _norm(text)
    if t in TRUE_WORDS:
        return True
    if t in FALSE_WORDS:
        return False
    return None


async def _name_index(db: AsyncSession, model) -> dict[str, list[tuple[str, str]]]:
    """グループ・踏み台・認証情報プロファイルの、比較用の名前 → [(id, 名前)]（同じになる名前が複数あれば曖昧）"""
    index: dict[str, list[tuple[str, str]]] = {}
    for rid, name in (await db.execute(select(model.id, model.name))).all():
        index.setdefault(_norm(name), []).append((rid, name))
    return index


def _lookup(value: str | None, index: dict[str, list[tuple[str, str]]], label: str, key: str,
            errs: dict[str, str]) -> str | None:
    """グループ・踏み台・認証情報プロファイルの名前 → ID。見つからない・曖昧なら errs に文を足して None"""
    if not value:
        return None
    hits = index.get(_norm(value), [])
    if not hits:
        errs[key] = f"{label}「{value}」は登録されていません（先に{label}を作成してください）"
        return None
    if len(hits) > 1:
        errs[key] = f"{label}「{value}」に当てはまるものが複数あります（名前を正確に書いてください）"
        return None
    return hits[0][0]


def _lookup_group(value: str | None, index: dict[str, list[tuple[str, str]]], create: bool,
                  errs: dict[str, str]) -> tuple[str | None, str | None]:
    """グループ名 → (ID, 作るグループ名)。無い名前は、create のときだけ「作る」（名前の規則は 1 つずつの作成と同じ）"""
    if value and create and not index.get(_norm(value)):
        from app.api.device_groups import GroupIn  # 循環 import を避けてここで読む
        try:
            GroupIn.model_validate({"name": value})
        except ValidationError as e:
            errs["group"] = f"グループ名が正しくありません（{_pydantic_message(e.errors()[0])}）"
            return None, None
        return None, value
    return _lookup(value, index, "グループ", "group", errs), None


def _pydantic_message(err: dict) -> str:
    """pydantic の検証エラーを日本語にする（入力値は含めない）"""
    t, ctx = err.get("type", ""), err.get("ctx") or {}
    if t == "string_too_short":
        return "空です"
    if t == "too_long":
        return f"{ctx.get('max_length')} 個以内にしてください"
    if t == "string_too_long":
        return f"{ctx.get('max_length')} 文字以内で入力してください"
    if t in ("int_parsing", "int_from_float", "int_type"):
        return "数字で入力してください"
    if t == "greater_than_equal":
        return f"{ctx.get('ge')} 以上で入力してください"
    if t == "less_than_equal":
        return f"{ctx.get('le')} 以下で入力してください"
    if t == "value_error":
        return str(err.get("msg", "")).removeprefix("Value error, ")
    return "値が正しくありません"


def _error_key_message(err: dict) -> tuple[str, str]:
    key = str(err["loc"][0]) if err.get("loc") else ""
    if key == "hostname" and err.get("type") == "string_pattern_mismatch":
        return key, "使えない文字があります（英数字と . : - _ のみ。IP アドレスかホスト名を書いてください）"
    return key, _pydantic_message(err)


# 更新の行で、項目名 → 変える項目として画面に出す列名
_CHANGE_LABELS = {"hostname": "hostname", "platform": "platform", "port": "port", "group_id": "group",
                  "jump_host_id": "jump_host", "credential_profile_id": "credential_profile",
                  "is_active": "is_active", "username": "username", "password": "password",
                  "enable_secret": "enable_secret", "read_timeout": "read_timeout", "description": "description",
                  "location": "location", "owner": "owner", "tags": "tags"}


# 「外す」印で値を消せる項目（payload の項目名）。更新の行でその値が None / [] なら、外す変更
_CLEAR_FIELDS = {"group_id", "jump_host_id", "credential_profile_id", "description", "location", "owner", "tags"}


class _TagState:
    """この取り込みで、全体の上限（200 種類）に数えるタグの種類を追う

    数えるのは device_tags.attached_count と同じ「どれかの機器に付いているタグ」だけ（device_tags.tags_by_device が返す
    機器ごとのタグから作る）。設定から参照されているだけのタグは数えず、CSV で機器に付けるときに「増える」側に数える。
    更新で外した分は減らす。本登録の set_device_tags と同じく、種類が増える行だけを検査する（外すだけなら通す）
    """

    def __init__(self, tags_map: dict[str, list[str]]):
        self.by_device = {did: {device_tags.tag_key(n) for n in names} for did, names in tags_map.items()}
        self.counts: Counter[str] = Counter(k for keys in self.by_device.values() for k in keys)

    def accept(self, device_id: str | None, new: set[str]) -> bool:
        """機器（新規は None）のタグを new に置き換えたとき、上限に収まるなら反映して True。収まらなければ何も変えず False"""
        old = self.by_device.get(device_id, set()) if device_id else set()
        added = [k for k in new - old if self.counts.get(k, 0) == 0]
        dropped = [k for k in old - new if self.counts.get(k, 0) == 1]
        if added and len(self.counts) - len(dropped) + len(added) > device_tags.MAX_TAGS_TOTAL:
            return False
        for k in old - new:
            self.counts[k] -= 1
            if self.counts[k] <= 0:
                del self.counts[k]
        for k in new - old:
            self.counts[k] += 1
        if device_id:
            self.by_device[device_id] = set(new)
        return True


def _check_tag_limit(results: list[RowResult], tag_state: _TagState) -> None:
    """タグの全体の上限を、本登録と同じ順（更新の行を先、新規の行をあと。それぞれファイル順）で数える

    本登録は更新を先に適用して外した分を減らしてから、新規を足す。確認も同じ順で数えないと、DB のタグが
    すでに上限を超えているときに、確認で通って本登録が止まることがある。行の表示の順は変えない
    """
    for status in ("update", "ok"):
        for r in results:
            if r.status != status or r.tag_keys is None:
                continue
            if not tag_state.accept(r.device_id if status == "update" else None, r.tag_keys):
                r.status = "error"
                r.errors = [f"{LABELS['tags']}: タグの種類が上限（{device_tags.MAX_TAGS_TOTAL} 種類）を超えます"]
                r.data = None
                r.changes, r.clears = [], []
                if r.new_group:
                    r.warnings = [w for w in r.warnings if "を新しく作ります" not in w]
                    r.new_group = None


def _validate_update_row(line, name, cell, ex, groups, jumps, profiles, usable_profiles, create_groups, tag_state,
                         device_update_model, current_tags, cleared=frozenset(), mark_errs=None) -> RowResult:
    """同じ名前の機器を CSV の値で更新する行。空の欄は「変えない」（パスワードの欄が空でも既存の認証情報は残す）

    cleared: 「外す」印を書いた列（CLEARABLE のうち）。その項目を外す・空にする。mark_errs: 印を書けない列の文
    """
    platform_in = cell("platform").strip()
    group_in = _unquote_ref(cell("group").strip() or None, groups, create_groups)
    jump_in = _unquote_ref(cell("jump_host").strip() or None, jumps)
    profile_in = _unquote_ref(cell("credential_profile").strip() or None, profiles)
    platform_id = resolve_platform(platform_in) if platform_in else None
    hostname = unicodedata.normalize("NFKC", cell("hostname")).strip()
    row = RowResult(line=line, name=name, hostname=hostname or ex.hostname,
                    platform=(PLATFORMS[platform_id].label if platform_id else platform_in)
                    or (PLATFORMS[ex.platform].label if ex.platform in PLATFORMS else ex.platform),
                    group=group_in, jump_host=jump_in, credential_profile=profile_in, device_id=ex.id)
    errs: dict[str, str] = dict(mark_errs or {})
    body: dict = {}
    if platform_in:
        if platform_id:
            body["platform"] = platform_id
        else:
            errs["platform"] = (f"「{platform_in}」は対応する機種にありません（機種の ID か表示名で指定します。"
                                "例: cisco_ios、Cisco IOS）")
    if hostname:
        body["hostname"] = hostname
    for key in ("port", "read_timeout"):
        v = unicodedata.normalize("NFKC", cell(key)).strip()
        if v:
            body[key] = v
    for key in ("description", "location", "owner"):
        v = _unquote(cell(key).strip())
        if v:
            body[key] = v
        elif key in cleared:
            body[key] = None
    active_in = cell("is_active").strip()
    if active_in:
        parsed_bool = _parse_bool(active_in)
        if parsed_bool is None:
            errs["is_active"] = "「はい」か「いいえ」で入力してください"
        else:
            body["is_active"] = parsed_bool
    tags = [t for t in device_tags.split_tags(_unquote(cell("tags"))) if t.strip()]
    if tags:  # 空なら変えない（[] で全部外してしまわない）
        body["tags"] = tags
    elif "tags" in cleared:
        body["tags"] = []  # 印: 全部外す
    group_id, new_group = _lookup_group(group_in, groups, create_groups, errs)
    if group_id:
        body["group_id"] = group_id
    elif "group" in cleared:
        body["group_id"] = None  # 未分類に戻す
    jump_id = _lookup(jump_in, jumps, "踏み台", "jump_host", errs)
    if jump_id:
        body["jump_host_id"] = jump_id
    elif "jump_host" in cleared:
        body["jump_host_id"] = None  # 直接接続に戻す
    profile_id = _lookup(profile_in, profiles, "認証情報プロファイル", "credential_profile", errs)
    row.refs = (group_id, jump_id, profile_id)
    if profile_id == ex.credential_profile_id:
        profile_id = None  # 今と同じプロファイルは変更ではない（使用の権限も確かめない。PUT の assigning と同じ）
        profile_same = bool(profile_in) and not errs.get("credential_profile")
    else:
        profile_same = False
    if profile_id and usable_profiles is not None and profile_id not in usable_profiles:
        errs["credential_profile"] = (f"「{profile_in}」を使用できません（使用できるのは、所有者と、"
                                      "使用を許可されたユーザーグループのメンバーだけです）")
    secrets = {k: cell(k) for k in ("username", "password", "enable_secret")}
    secrets["username"] = secrets["username"].strip()
    clear_profile = "credential_profile" in cleared and bool(ex.credential_profile_id)
    if clear_profile and not profile_id:
        # プロファイルを外す = この機器だけの認証情報に戻す（1 台ずつの編集と同じく、ユーザー名とパスワードが要る）
        body["credential_profile_id"] = None
        if not secrets["username"] or not secrets["password"]:
            errs["credential_profile"] = ("プロファイルを外すには、この行のユーザー名とパスワードも書いてください"
                                          "（外したあとは、この機器だけの認証情報で接続します）")
        else:
            body.update({k: v for k, v in secrets.items() if v})
    elif profile_id:
        body["credential_profile_id"] = profile_id  # 機器側の認証情報は消える（1 台ずつの編集と同じ）
        if not ex.credential_profile_id and (ex.has_password or ex.has_private_key):
            row.warnings.append("この機器だけの認証情報（パスワード・SSH 鍵）は、プロファイルを使うため消えます")
        if any(secrets.values()):
            row.warnings.append("認証情報プロファイルを使うため、この行のユーザー名・パスワード・"
                                "Enable パスワードは使いません")
    elif ex.credential_profile_id or profile_same:
        if any(secrets.values()):
            row.warnings.append("この機器は認証情報プロファイルを使っているため、この行のユーザー名・パスワード・"
                                "Enable パスワードは使いません（プロファイルの列で付け替えられます）")
    else:
        body.update({k: v for k, v in secrets.items() if v})
    try:
        payload = device_update_model.model_validate(body)
    except ValidationError as e:
        payload = None
        for err in e.errors():
            key, msg = _error_key_message(err)
            if key not in errs:
                errs[key] = msg
    if errs:
        row.status = "error"
        row.errors = [f"{LABELS.get(k, k)}: {m}" if k else m for k, m in errs.items()]
        return row
    fields = payload.model_dump(exclude_unset=True) if payload else {}
    # 今の値と同じ項目は変える項目から外す（検証したあとの値で比べる）。
    # パスワード・Enable パスワードは今の値と比べられないので、欄に値があれば「変更」として扱う
    for k in list(fields):
        if k in ("password", "enable_secret"):
            continue
        if k == "tags":
            same = {device_tags.tag_key(t) for t in fields[k]} == {device_tags.tag_key(t) for t in current_tags}
        elif k in ("description", "location", "owner"):
            same = (fields[k] or None) == (getattr(ex, k, None) or None)  # 空文字と未設定は同じ
        else:
            same = fields[k] == getattr(ex, k, None)
        if same:
            del fields[k]
    # 使い続けるプロファイルの機器は、接続先（ホスト・ポート・踏み台）を変えるのにもプロファイルの使用権限がいる
    if (ex.credential_profile_id and "credential_profile_id" not in fields and usable_profiles is not None
            and ex.credential_profile_id not in usable_profiles
            and any(k in fields for k in ("hostname", "port", "jump_host_id"))):
        row.status = "error"
        row.errors = ["認証情報プロファイル: この機器は使用を許可されていない認証情報プロファイルを使っているため、"
                      "接続先（ホスト・ポート・踏み台）は変えられません"]
        return row
    if new_group:
        row.new_group = new_group
        row.warnings.append(f"グループ「{new_group}」を新しく作ります")
    if not fields and not new_group:
        row.status = "skip"
        row.warnings.append("変える項目がありません（空の欄は変えません）")
        return row
    if "tags" in fields:
        row.tag_keys = {device_tags.tag_key(t) for t in fields["tags"] or []}  # 上限は validate の最後で検査する
    row.status = "update"
    row.data = fields
    row.changes = [LABELS[v] for k, v in _CHANGE_LABELS.items() if k in fields] + (
        [LABELS["group"]] if new_group else [])
    row.clears = [LABELS[v] for k, v in _CHANGE_LABELS.items()
                  if k in fields and k in _CLEAR_FIELDS and fields[k] in (None, [])]
    return row


async def validate(db: AsyncSession, parsed: ParsedCsv, on_duplicate: str = "skip",
                   usable_profiles: set[str] | None = None, create_groups: bool = False) -> list[RowResult]:
    """各行を確かめる。DB は読むだけで変更しない

    usable_profiles: 取り込む人が使用できる認証情報プロファイルの ID（None は確かめない）
    on_duplicate: 同じ名前の機器があるとき skip（飛ばす） / error / update（CSV の値で更新。空の欄は変えない）
    create_groups: 無いグループ名を新しく作る（False のときはエラー）
    """
    from app.api.devices import DeviceCreate, DeviceUpdate  # API の入力規則をそのまま使う（循環 import を避ける）

    groups = await _name_index(db, DeviceGroup)
    jumps = await _name_index(db, JumpHost)
    profiles = await _name_index(db, CredentialProfile)
    existing_devices = {d.name: d for d in (await db.execute(select(
        Device.id, Device.name, Device.hostname, Device.port, Device.platform, Device.jump_host_id,
        Device.credential_profile_id, Device.username, Device.description, Device.location, Device.owner,
        Device.is_active, Device.group_id, Device.read_timeout,
        Device.password.is_not(None).label("has_password"),
        Device.private_key.is_not(None).label("has_private_key")))).all()}
    tags_map = await device_tags.tags_by_device(db)  # 機器に付いているタグ（上限の数え方もこれ。更新の比べにも使う）
    tag_state = _TagState(tags_map)
    existing = {n: d.hostname for n, d in existing_devices.items()}
    existing_fold = {n.casefold(): n for n in existing}
    seen: dict[str, int] = {}  # このファイルの名前 → 行番号
    seen_fold: dict[str, str] = {}

    results: list[RowResult] = []
    for line, cells in parsed.rows:
        def cell(key: str, cells=cells) -> str:
            i = parsed.columns.get(key)
            return cells[i] if i is not None and i < len(cells) else ""

        # 「外す」印（(なし) だけのセル）。外せる列は、更新では外す・新規では空と同じ。外せない列に書いたらエラー
        raw_cell = cell
        cleared = {k for k in CLEARABLE if is_clear_mark(raw_cell(k))}
        mark_errs = {k: "「(なし)」の印は、この列では使えません（印で外せるのは、グループ・踏み台・認証情報プロファイル・"
                        "説明・設置場所・担当・タグの列です）"
                     for k in COLUMNS if k not in CLEARABLE and is_clear_mark(raw_cell(k))}

        if "tags" not in cleared and any(is_clear_mark(x) for x in device_tags.split_tags(_unquote(raw_cell("tags")))):
            mark_errs["tags"] = "タグを外す印（(なし)）は、ほかのタグと一緒には書けません"

        def cell(key: str, raw_cell=raw_cell, cleared=cleared) -> str:
            return "" if key in cleared else raw_cell(key)

        name = _unquote(cell("name").strip())
        hostname = unicodedata.normalize("NFKC", cell("hostname")).strip()
        platform_in = cell("platform").strip()
        group_in = _unquote_ref(cell("group").strip() or None, groups, create_groups)
        jump_in = _unquote_ref(cell("jump_host").strip() or None, jumps)
        profile_in = _unquote_ref(cell("credential_profile").strip() or None, profiles)
        platform_id = resolve_platform(platform_in) if platform_in else None
        if on_duplicate == "update" and name in existing_devices and name not in seen:
            row = _validate_update_row(
                line, name, cell, existing_devices[name], groups, jumps, profiles, usable_profiles, create_groups,
                tag_state, DeviceUpdate, tags_map.get(existing_devices[name].id, []), cleared, mark_errs)
            seen.setdefault(name, line)
            seen_fold.setdefault(name.casefold(), name)
            results.append(row)
            continue
        row = RowResult(line=line, name=name, hostname=hostname,
                        platform=PLATFORMS[platform_id].label if platform_id else platform_in,
                        group=group_in, jump_host=jump_in, credential_profile=profile_in)
        errs: dict[str, str] = dict(mark_errs)  # 項目名 → 文（1 列に 1 つ）

        if not platform_in:
            errs["platform"] = "空です"
        elif not platform_id:
            errs["platform"] = (f"「{platform_in}」は対応する機種にありません（機種の ID か表示名で指定します。"
                                "例: cisco_ios、Cisco IOS）")

        password = cell("password")
        if profile_in:
            # 認証情報はプロファイルのものを使う。この行のユーザー名・パスワードは使わない（保存もしない）
            if cell("username").strip() or password or cell("enable_secret"):
                row.warnings.append("認証情報プロファイルを使うため、この行のユーザー名・パスワード・"
                                    "Enable パスワードは使いません")
        elif not password:
            errs["password"] = ("空です（SSH 鍵は CSV では登録できません。パスワードを入力するか、"
                                "認証情報プロファイルを指定するか、機器を 1 台ずつ登録してください）")

        group_id, new_group = _lookup_group(group_in, groups, create_groups, errs)
        jump_id = _lookup(jump_in, jumps, "踏み台", "jump_host", errs)
        profile_id = _lookup(profile_in, profiles, "認証情報プロファイル", "credential_profile", errs)
        row.refs = (group_id, jump_id, profile_id)
        if profile_id and usable_profiles is not None and profile_id not in usable_profiles:
            errs["credential_profile"] = (f"「{profile_in}」を使用できません（使用できるのは、所有者と、"
                                          "使用を許可されたユーザーグループのメンバーだけです）")

        active_in = cell("is_active").strip()
        is_active = True
        if active_in:
            parsed_bool = _parse_bool(active_in)
            if parsed_bool is None:
                errs["is_active"] = "「はい」か「いいえ」で入力してください"
            else:
                is_active = parsed_bool

        body: dict = {
            "name": name, "hostname": hostname, "platform": platform_id or "cisco_ios",
            "username": cell("username").strip(),
            "password": password or "x",  # 空のときのエラーは上で出したので、ほかの列の検証用に仮の値を入れる
            "enable_secret": cell("enable_secret") or None,
            "description": _unquote(cell("description").strip()) or None,
            "is_active": is_active, "group_id": group_id, "jump_host_id": jump_id,
            "location": _unquote(cell("location").strip()) or None,
            "owner": _unquote(cell("owner").strip()) or None,
            "tags": device_tags.split_tags(_unquote(cell("tags"))),
        }
        if profile_in:
            # プロファイルが見つからない行もエラーは上で出したので、仮の ID で検証する（登録はされない）
            body.update(credential_profile_id=profile_id or "-", username=None, password=None, enable_secret=None)
        for key in ("port", "read_timeout"):
            v = unicodedata.normalize("NFKC", cell(key)).strip()
            if v:
                body[key] = v
        try:
            payload = DeviceCreate.model_validate(body)
        except ValidationError as e:
            payload = None
            for err in e.errors():
                key, msg = _error_key_message(err)
                if key not in errs:
                    errs[key] = msg

        # 同じ名前（既存の機器・このファイルの前の行）
        if name:
            if name in seen:
                errs.setdefault("name", f"{seen[name]} 行目と名前が同じです")
            elif name in existing:
                msg = f"同じ名前の機器が既にあります（ホスト / IP: {existing[name]}）"
                if on_duplicate == "error":
                    errs.setdefault("name", msg)
                elif not errs:
                    row.status = "skip"
                    row.warnings.append(msg)
            else:
                other = existing_fold.get(name.casefold()) or seen_fold.get(name.casefold())
                if other:
                    row.warnings.append(f"「{other}」と大文字・小文字だけが違う名前です（別の機器として登録します）")
            seen.setdefault(name, line)
            seen_fold.setdefault(name.casefold(), name)

        if errs:
            row.status = "error"
            row.errors = [f"{LABELS.get(k, k)}: {m}" if k else m for k, m in errs.items()]
        elif row.status == "ok":
            row.tag_keys = {device_tags.tag_key(t) for t in (payload.tags if payload else None) or []}
        if row.status == "ok":
            row.data = payload.model_dump() if payload else None
            if new_group:
                row.new_group = new_group
                row.warnings.append(f"グループ「{new_group}」を新しく作ります")
        results.append(row)
    _check_tag_limit(results, tag_state)
    _warn_same_host(results, existing)
    return results


def _warn_same_host(results: list[RowResult], existing: dict[str, str]) -> None:
    """取り込んだ「あと」のホストの集合で、ほかの機器と同じホスト / IP になる行に警告を付ける

    existing: 既存の機器の名前 → 今のホスト。新規の行（ok）と、ホストを変える更新の行（update で hostname を変える）が
    対象で、ホストを変えない行・エラー・スキップの行には付けない。比べる相手は、取り込みのあとの状態
    （更新の行でホストを変える機器は新しいホスト、新規の行はそのホスト。エラー・スキップの行は数えない）なので、
    ある機器のホストを別の値に変えても、同じホストを持つ別の機器との重複は見落とさず、
    ホストを変えて重複でなくなった機器とは比べない。ファイルの後ろの行とも比べる（取り込めば同じホストになるため）。
    相手が複数あれば、既存の機器を先に、次にファイルの順で最初の 1 台を出す。plan_digest には入らない（警告だけ）
    """
    final: dict[str, str] = dict(existing)  # 名前 → 取り込みのあとのホスト（既存の機器が先。挿入の順）
    targets: list[RowResult] = []
    for r in results:
        # update の data は変える項目だけ（hostname があればホストを変える行）。ok の data は登録する値すべて
        if r.status in ("update", "ok") and r.data and r.data.get("hostname"):
            final[r.name] = r.data["hostname"]
            targets.append(r)
    by_host: dict[str, list[str]] = {}
    for n, h in final.items():
        if h:
            by_host.setdefault(h.lower(), []).append(n)
    for r in targets:
        other = next((n for n in by_host.get(final[r.name].lower(), []) if n != r.name), None)
        if other:
            r.warnings.append(f"「{other}」と同じホスト / IP です")


def template_rows() -> tuple[list[str], list[list]]:
    """ひな形 CSV の見出しと例。例のパスワードは空にして、そのまま取り込んでも登録されないようにする"""
    header = [LABELS[k] for k in ("name", "hostname", "port", "group", "platform", "jump_host",
                                  "credential_profile", "is_active", "username", "password", "enable_secret",
                                  "read_timeout", "description", "location", "owner", "tags")]
    rows = [
        ["# # で始まる行は読み飛ばします。必須: 名前・ホスト / IP・機種・ユーザー名・パスワード"
         "（認証情報プロファイルを指定した行は、ユーザー名・パスワードを空にします）。"
         "機種は ID（cisco_ios など）か表示名（Cisco IOS など）。グループ・踏み台・認証情報プロファイルは登録済みの名前。"
         "設置場所・担当・タグは任意（タグは ; で区切って複数）。"
         "同じ名前の機器を更新するときは、変えない項目の欄を空にします（パスワードも空なら今のまま）。"
         "更新で値を外すときは、グループ・踏み台・認証情報プロファイル・説明・設置場所・担当・タグの欄に (なし) とだけ書きます。"
         "パスワードは平文です。取り込んだらこのファイルを削除してください"] + [""] * (len(header) - 1),
        ["本社-コアSW", "192.0.2.1", 22, "", "Cisco IOS", "", "", "はい", "admin", "", "", "", "例: 本社 1F",
         "本社 3F サーバー室", "ネットワーク担当", "本番;コア"],
        ["支店-RT", "192.0.2.2", "", "", "yamaha", "", "", "はい", "admin", "", "", 60, "", "", "", ""],
    ]
    return header, rows
