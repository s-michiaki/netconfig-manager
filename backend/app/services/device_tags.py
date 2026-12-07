"""機器のタグ（tags・device_tags）の正規化と保存

- 保存する表記（name）: NFC にそろえ、前後の空白を取り、途中の空白（全角を含む・連続）は 1 つの半角空白にまとめる。
  空は捨てる。使えない文字: カンマ・セミコロン（全角を含む。CSV の区切りと紛れるため）・Cc（制御文字・改行）・
  Cf（ゼロ幅・BOM・向きの制御などの書式文字）・Zl・Zp。長さ（30 文字）は、この正規化のあとのコードポイントで数える
- 同一視の鍵（name_key）: NFKC(name).casefold()（全角と半角・大文字と小文字を同じタグとみなす。表示は最初の表記）。
  NFKC で文字が増えることがある（U+FDFA は 18 文字）ので、鍵も 30 文字まで。超えるタグ・鍵に使えない文字が
  出るタグ（U+037E が ; になるなど）はエラー
- 1 台 10 個まで・全体 200 種類まで（1 回の入力の個数は 50 個まで。api/devices.py のスキーマ）
- どの機器にも付いていないタグは、保存のたびに消す。タグの名前の変更・統合（rename_tag）、複数の機器への付け外し
  （bulk_change_tags）、一覧の絞り込み（match_tags）もこのファイルに置く
- 同時に同じ新しいタグを作っても一意制約で 500 にならないよう、INSERT ... ON CONFLICT DO NOTHING で作って引き直す。
  PostgreSQL では、タグを書く操作をアドバイザリロックで直列にする（「付いていないタグを消す」と
  「既存のタグを付ける」が行き違って外部キー違反になるのを防ぐ）
"""
import re
import unicodedata
import uuid

from sqlalchemy import delete, exists, func, select, text, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.device import Device, DeviceTag, Tag

MAX_TAG_LENGTH = 30
MAX_TAGS_PER_DEVICE = 10
MAX_TAGS_TOTAL = 200
TAG_WRITE_LOCK_KEY = 0x4E43_5441  # アドバイザリロックの鍵（他の鍵と重ならない値）


MAX_TAGS_PER_INPUT = 50  # 1 回の入力（API の配列・CSV の 1 セル）で受ける個数。重複を除く前の数
_FORBIDDEN_MSG = "カンマ・セミコロン・改行・制御文字・ゼロ幅などの書式文字は使えません"


def tag_key(name: str) -> str:
    """同一視の鍵（NFKC して小文字化。全角と半角・大文字と小文字を同じとみなす）"""
    return unicodedata.normalize("NFKC", name).casefold()


def _short(name: str) -> str:
    """エラーの文に出す名前。10 文字（コードポイント）を超えるときだけ切って「…」を付ける"""
    return name if len(name) <= 10 else name[:10] + "…"


def _has_forbidden(s: str) -> bool:
    return any(c in ",，;；" or unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in s)


def normalize_tags(raw: list[str]) -> list[str]:
    """入力のタグを正規化する。使えない入力は ValueError（文は画面にそのまま出す）"""
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        name = unicodedata.normalize("NFC", item).strip()
        if not name:
            continue
        if _has_forbidden(name):
            raise ValueError(f"タグ「{name}」に使えない文字があります（{_FORBIDDEN_MSG}）")
        name = re.sub(r"\s+", " ", name)
        if len(name) > MAX_TAG_LENGTH:
            raise ValueError(f"タグ「{name[:10]}…」が長すぎます（{MAX_TAG_LENGTH} 文字まで）")
        key = tag_key(name)
        if _has_forbidden(key):
            raise ValueError(f"タグ「{name}」は使えない文字を含みます")
        if len(key) > MAX_TAG_LENGTH:
            # 大文字小文字・全角半角をそろえた形（ß は ss になるなど）が長くなるタグ
            raise ValueError(f"タグ「{_short(name)}」は、大文字小文字・全角半角をそろえた形が"
                             f"{MAX_TAG_LENGTH} 文字を超えるため使えません（短くしてください）")
        if key in seen:
            continue
        seen.add(key)
        out.append(name)
    if len(out) > MAX_TAGS_PER_DEVICE:
        raise ValueError(f"1 台に付けられるタグは {MAX_TAGS_PER_DEVICE} 個までです")
    return out


def split_tags(text_value: str) -> list[str]:
    """CSV のセル（; 区切り。全角の ； も区切りとして扱う）をタグの一覧にする"""
    return text_value.replace("；", ";").split(";")


def _is_postgres(db: AsyncSession) -> bool:
    return db.get_bind().dialect.name == "postgresql"


async def lock_tag_writes(db: AsyncSession) -> None:
    """タグを書く操作を直列にする（PostgreSQL のみ。トランザクションの終わりで自動的に外れる）。
    機器の行・タグの行を書く前に取る（ロックの順序を揃える）。SQLite（テスト）は書き込みがもともと直列なので何もしない"""
    if _is_postgres(db):
        await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": TAG_WRITE_LOCK_KEY})


class TagLimitError(ValueError):
    pass


async def set_device_tags(db: AsyncSession, device_id: str, names: list[str], max_total: int | None = None) -> None:
    """機器のタグを names（正規化済み）に置き換え、付いていないタグを消す。呼ぶ前に lock_tag_writes を取っておく

    機器の行が未保存なら先に書き出す（外部キーのため）。全体の種類が上限を超えるなら TagLimitError
    （呼び出し側は、この例外のときは commit せずに破棄する）
    """
    limit = MAX_TAGS_TOTAL if max_total is None else max_total
    await db.flush()
    keys = {tag_key(n): n for n in names}
    existing = await _find(db, list(keys))
    wanted = {t.id for t in existing.values()}
    current = set((await db.execute(select(DeviceTag.tag_id).where(DeviceTag.device_id == device_id))).scalars())
    if current - wanted:
        await db.execute(delete(DeviceTag).where(DeviceTag.device_id == device_id,
                                                 DeviceTag.tag_id.in_(current - wanted)))
        await prune_unused(db)  # 外した結果、どこにも付いていないタグを先に消してから、上限を数える
    missing = [k for k in keys if k not in existing]
    if missing:
        total = (await db.execute(select(func.count()).select_from(Tag))).scalar_one()
        if total + len(missing) > limit:
            raise TagLimitError(f"タグの種類が上限（{limit} 種類）を超えます。使っていないタグを機器から外してください")
        ins = pg_insert if _is_postgres(db) else sqlite_insert
        # 同時に同じタグを作る要求があっても一意制約の違反にならないよう、衝突したら何もせず、引き直す
        await db.execute(ins(Tag).values([{"id": str(uuid.uuid4()), "name": keys[k], "name_key": k} for k in missing])
                         .on_conflict_do_nothing())
        existing = await _find(db, list(keys))
        wanted = {t.id for t in existing.values()}
    for tid in wanted - current:
        db.add(DeviceTag(device_id=device_id, tag_id=tid))
    await db.flush()


async def _find(db: AsyncSession, keys: list[str]) -> dict[str, Tag]:
    if not keys:
        return {}
    return {t.name_key: t for t in (await db.execute(select(Tag).where(Tag.name_key.in_(keys)))).scalars().all()}


async def prune_unused(db: AsyncSession) -> None:
    """どの機器にも付いていないタグを消す"""
    await db.execute(delete(Tag).where(~exists().where(DeviceTag.tag_id == Tag.id)))


async def tags_by_device(db: AsyncSession) -> dict[str, list[str]]:
    """機器 id → タグ（名前の昇順。大文字小文字は区別しない）"""
    rows = (await db.execute(
        select(DeviceTag.device_id, Tag.name, Tag.name_key).join(Tag, Tag.id == DeviceTag.tag_id)
        .order_by(Tag.name_key))).all()
    out: dict[str, list[str]] = {}
    for device_id, name, _ in rows:
        out.setdefault(device_id, []).append(name)
    return out


async def tag_counts(db: AsyncSession) -> list[dict]:
    """使われているタグと機器数（入力の候補・タグの管理用）"""
    rows = (await db.execute(
        select(Tag.id, Tag.name, Tag.name_key, func.count(DeviceTag.device_id))
        .join(DeviceTag, DeviceTag.tag_id == Tag.id)
        .group_by(Tag.id, Tag.name, Tag.name_key).order_by(Tag.name_key))).all()
    return [{"id": i, "name": n, "device_count": c} for i, n, _, c in rows]


def query_key(raw: str) -> str:
    """絞り込みの引数（?tag=）を鍵にする。保存と同じ整え方（前後の空白・途中の空白をそろえる）のあと、tag_key にする"""
    return tag_key(re.sub(r"\s+", " ", unicodedata.normalize("NFC", raw).strip()))


def match_tags(device_tag_names: list[str], keys: list[str], mode: str) -> bool:
    """機器のタグが、指定した鍵に合うか。mode=all は全部を持つ（AND）、any はどれかを持つ（OR）。keys が空なら常に合う"""
    if not keys:
        return True
    have = {tag_key(n) for n in device_tag_names}
    return all(k in have for k in keys) if mode == "all" else any(k in have for k in keys)


def contains_text(value: str | None, needle: str) -> bool:
    """部分一致（全角と半角・大文字と小文字を区別しない）。needle が空なら常に合う"""
    n = tag_key(needle.strip())
    return not n or (value is not None and n in tag_key(value))


class BulkTagLimitError(ValueError):
    """まとめての付け外しで、上限を超える機器がある（over: 機器ごとの {id, name, count}）"""

    def __init__(self, message: str, over: list[dict]):
        super().__init__(message)
        self.over = over


class BulkTagNotFound(ValueError):
    def __init__(self, missing: list[str]):
        super().__init__("存在しない機器があります")
        self.missing = missing


async def bulk_change_tags(db: AsyncSession, device_ids: list[str], add: list[str], remove: list[str],
                           max_total: int | None = None) -> dict:
    """複数の機器に、タグをまとめて付け外しする（add・remove は正規化済み。呼ぶ前に lock_tag_writes を取る）

    1 台でも 1 機器の上限（10 個）を超えるなら、何も変えずに BulkTagLimitError。存在しない機器があれば BulkTagNotFound。
    全体の種類の上限を超えるなら TagLimitError（呼び出し側は commit せずに破棄する）。
    返り値: {"devices": 対象の台数, "changed": 実際にタグが変わった台数}
    """
    limit = MAX_TAGS_TOTAL if max_total is None else max_total
    ids = list(dict.fromkeys(device_ids))
    devices = {d.id: d for d in (await db.execute(select(Device).where(Device.id.in_(ids)))).scalars()}
    missing = [i for i in ids if i not in devices]
    if missing:
        raise BulkTagNotFound(missing)
    add_keys = {tag_key(n): n for n in add}
    remove_keys = {tag_key(n) for n in remove} - set(add_keys)
    rows = (await db.execute(
        select(DeviceTag.device_id, Tag.id, Tag.name_key, Tag.name).join(Tag, Tag.id == DeviceTag.tag_id)
        .where(DeviceTag.device_id.in_(ids)))).all()
    have: dict[str, dict[str, str]] = {i: {} for i in ids}  # 機器 id → {鍵: タグ id}
    tag_names: dict[str, str] = {}  # 鍵 → 保存されている表記（監査ログ用）
    for did, tid, key, name in rows:
        have[did][key] = tid
        tag_names[key] = name
    over = []
    for did in ids:
        after = (set(have[did]) - remove_keys) | set(add_keys)
        if len(after) > MAX_TAGS_PER_DEVICE:
            over.append({"id": did, "name": devices[did].name, "count": len(after)})
    if over:
        raise BulkTagLimitError(f"1 台に付けられるタグは {MAX_TAGS_PER_DEVICE} 個までです"
                                f"（上限を超える機器が {len(over)} 台あります）", over)
    existing = await _find(db, list(add_keys))
    new_keys = [k for k in add_keys if k not in existing]
    if new_keys:
        ins = pg_insert if _is_postgres(db) else sqlite_insert
        await db.execute(ins(Tag).values([{"id": str(uuid.uuid4()), "name": add_keys[k], "name_key": k}
                                          for k in new_keys]).on_conflict_do_nothing())
        existing = await _find(db, list(add_keys))
    changed = 0
    pairs: list[tuple[str, str]] = []  # 外す（機器 id, タグ id）。まとめて消す
    removed_keys: set[str] = set()
    for did in ids:
        rm = [(did, tid) for k, tid in have[did].items() if k in remove_keys]
        pairs.extend(rm)
        removed_keys.update(k for k in have[did] if k in remove_keys)
        news = [t.id for k, t in existing.items() if k not in have[did]]
        for tid in news:
            db.add(DeviceTag(device_id=did, tag_id=tid))
        if rm or news:
            changed += 1
    for i in range(0, len(pairs), 400):  # 機器ごとに 1 回ずつ消さず、400 組ずつ 1 回で消す
        await db.execute(delete(DeviceTag).where(tuple_(DeviceTag.device_id, DeviceTag.tag_id).in_(pairs[i:i + 400])))
    await db.flush()
    await prune_unused(db)
    if new_keys:  # 種類が増える操作のときだけ全体の上限を検査する（外すだけなら、既に超えていても通す）
        total = (await db.execute(select(func.count()).select_from(Tag))).scalar_one()
        if total > limit:
            raise TagLimitError(f"タグの種類が上限（{limit} 種類）を超えます。使っていないタグを機器から外してください")
    return {"devices": len(ids), "changed": changed, "removed": [tag_names[k] for k in sorted(removed_keys)],
            "device_names": [devices[i].name for i in ids]}


class TagNotFound(ValueError):
    pass


async def rename_tag(db: AsyncSession, tag_id: str, new_name: str) -> dict:
    """タグの名前（表記）を変える。new_name は正規化済み。呼ぶ前に lock_tag_writes を取る

    - 鍵が変わらない（全角半角・大文字小文字だけの違い）: 表記だけ変える
    - 鍵が別のタグとぶつかる: 統合する。移す先（既存のタグ）の表記は変えない。両方が付いていた機器は 1 つにまとまるので、
      1 機器の個数は増えない（上限は超えない）
    返り値: {"id": 残ったタグの id, "name": 残った表記, "merged": 統合したか, "device_count": 付いている機器の数,
             "from": 元の表記, "moved": 付け替えた機器の数}
    """
    tag = (await db.execute(select(Tag).where(Tag.id == tag_id))).scalar_one_or_none()
    if tag is None:
        raise TagNotFound(tag_id)
    old_name = tag.name
    new_key = tag_key(new_name)
    other = None
    if new_key != tag.name_key:
        other = (await db.execute(select(Tag).where(Tag.name_key == new_key, Tag.id != tag.id))).scalar_one_or_none()
    moved = 0
    if other is None:
        tag.name, tag.name_key = new_name, new_key
        keep = tag
    else:
        src = set((await db.execute(select(DeviceTag.device_id).where(DeviceTag.tag_id == tag.id))).scalars())
        dst = set((await db.execute(select(DeviceTag.device_id).where(DeviceTag.tag_id == other.id))).scalars())
        for did in sorted(src - dst):
            db.add(DeviceTag(device_id=did, tag_id=other.id))
            moved += 1
        await db.execute(delete(DeviceTag).where(DeviceTag.tag_id == tag.id))
        await db.flush()
        await db.delete(tag)
        keep = other
    await db.flush()
    count = (await db.execute(select(func.count()).select_from(DeviceTag).where(DeviceTag.tag_id == keep.id))).scalar_one()
    return {"id": keep.id, "name": keep.name, "merged": other is not None, "device_count": count,
            "from": old_name, "moved": moved}
