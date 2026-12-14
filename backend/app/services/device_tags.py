"""機器のタグ（tags・device_tags）の正規化と保存

- 保存する表記（name）: NFC にそろえ、前後の空白を取り、途中の空白（全角を含む・連続）は 1 つの半角空白にまとめる。
  空は捨てる。使えない文字: カンマ・セミコロン（全角を含む。CSV の区切りと紛れるため）・Cc（制御文字・改行）・
  Cf（ゼロ幅・BOM・向きの制御などの書式文字）・Zl・Zp。長さ（30 文字）は、この正規化のあとのコードポイントで数える
- 同一視の鍵（name_key）: NFKC(name).casefold()（全角と半角・大文字と小文字を同じタグとみなす。表示は最初の表記）。
  NFKC で文字が増えることがある（U+FDFA は 18 文字）ので、鍵も 30 文字まで。超えるタグ・鍵に使えない文字が
  出るタグ（U+037E が ; になるなど）はエラー
- 1 台 10 個まで・全体 200 種類まで（1 回の入力の個数は 50 個まで。api/devices.py のスキーマ）。全体の種類は
  **機器に付いているタグだけ**を数える（設定からの参照だけで残っているタグは数えない。閲覧者も自分の通知設定の対象に
  タグを選べるので、参照だけで上限を埋めて、管理者がタグを足せなくする、をさせない。12/14 のレビュー）
- どの機器にも付いていないタグは、保存のたびに消す。ただし、メンテナンス時間帯・スケジュール・通知設定の対象として
  参照されているタグは消さない（消すと設定が黙って「対象なし」になるため。参照が無くなったときに消える）。
  設定からの参照は ID で持ち、存在するタグだけを選べる（check_tag_ids。設定の側からタグを新しく作ることはない）。
  参照だけで残っているタグは、管理者が「タグの管理」で参照元を見て消せる（delete_unattached_tag。参照している設定から外れる）。
  タグの名前の変更・統合（rename_tag）、複数の機器への付け外し（bulk_change_tags）、一覧の絞り込み（match_tags）もこのファイルに置く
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

from app.models.device import Device, DeviceTag, ScheduleTag, Tag
from app.models.maintenance import MaintenanceWindowTag
from app.models.notification import NotificationSettingTag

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


def _limit_message(limit: int) -> str:
    return (f"タグの種類が上限（{limit} 種類）を超えます。使っていないタグを機器から外してください"
            "（機器に付いているタグの種類を数えます。「タグの管理」で確かめられます）")


async def attached_count(db: AsyncSession) -> int:
    """全体の上限に数えるタグの種類（どれかの機器に付いているタグの数）"""
    return (await db.execute(select(func.count(func.distinct(DeviceTag.tag_id))))).scalar_one()


async def _attached_ids(db: AsyncSession, tag_ids: set[str]) -> set[str]:
    """tag_ids のうち、どれかの機器に付いているもの"""
    if not tag_ids:
        return set()
    return set((await db.execute(select(DeviceTag.tag_id).where(DeviceTag.tag_id.in_(list(tag_ids))).distinct())).scalars())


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
    # 種類が増える = まだ無いタグ（missing）と、あるが機器に付いていないタグ（設定からの参照だけで残っているもの）
    unattached = (wanted - current) - await _attached_ids(db, wanted - current)
    if (missing or unattached) and await attached_count(db) + len(missing) + len(unattached) > limit:
        raise TagLimitError(_limit_message(limit))
    if missing:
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


# 設定の対象としてタグを参照する中間の表: (モデル, 設定の側の列の名前)
SETTING_TAG_REFS = (
    (MaintenanceWindowTag, "window_id"),
    (ScheduleTag, "schedule_id"),
    (NotificationSettingTag, "setting_id"),
)
MAX_TAGS_PER_SETTING = MAX_TAGS_PER_INPUT  # 1 つの設定の対象に選べるタグの数


async def prune_unused(db: AsyncSession) -> None:
    """どの機器にも付いていないタグを消す（設定の対象として参照されているタグは残す）"""
    cond = [~exists().where(DeviceTag.tag_id == Tag.id)]
    cond += [~exists().where(model.tag_id == Tag.id) for model, _ in SETTING_TAG_REFS]
    await db.execute(delete(Tag).where(*cond))


class SettingTagNotFound(ValueError):
    pass


async def check_tag_ids(db: AsyncSession, tag_ids: list[str]) -> list[str]:
    """設定の対象に選んだタグの ID を確かめる（重複を除いた順）。無い ID があれば SettingTagNotFound。
    呼ぶ前に lock_tag_writes を取っておく（確かめてから書くまでに、付いていないタグを消す処理と行き違わないように）"""
    ids = list(dict.fromkeys(tag_ids))
    if len(ids) > MAX_TAGS_PER_SETTING:
        raise SettingTagNotFound(f"対象のタグは {MAX_TAGS_PER_SETTING} 個までです")
    if ids:
        found = set((await db.execute(select(Tag.id).where(Tag.id.in_(ids)))).scalars())
        if found != set(ids):
            raise SettingTagNotFound("選んだタグが見つかりません"
                                     "（名前の変更・統合で無くなったかもしれません。選び直してください）")
    return ids


async def set_setting_tags(db: AsyncSession, model, owner_col: str, owner_id: str, tag_ids: list[str]) -> bool:
    """設定（時間帯・スケジュール・通知設定）の対象のタグを tag_ids に置き換える。外したタグがあれば、
    どこにも使われなくなったタグを消す。返り値: 外したタグがあったか。呼ぶ前に lock_tag_writes を取り、check_tag_ids で確かめる"""
    owner = getattr(model, owner_col)
    await db.flush()
    current = set((await db.execute(select(model.tag_id).where(owner == owner_id))).scalars())
    wanted = set(tag_ids)
    removed = current - wanted
    if removed:
        await db.execute(delete(model).where(owner == owner_id, model.tag_id.in_(removed)))
    for tid in tag_ids:
        if tid not in current:
            db.add(model(**{owner_col: owner_id, "tag_id": tid}))
    await db.flush()
    if removed:
        await prune_unused(db)
    return bool(removed)


async def delete_setting_tags(db: AsyncSession, model, owner_col: str, owner_ids: list[str]) -> None:
    """設定を消すときに、その対象のタグの行を消し、どこにも使われなくなったタグを消す
    （SQLite では外部キーの CASCADE が効かないので明示して消す）。呼ぶ前に lock_tag_writes を取る"""
    if not owner_ids:
        return
    owner = getattr(model, owner_col)
    r = await db.execute(delete(model).where(owner.in_(owner_ids)))
    if r.rowcount:
        await db.flush()
        await prune_unused(db)


async def setting_tags(db: AsyncSession, model, owner_col: str, owner_ids: list[str] | None = None
                       ) -> dict[str, list[tuple[str, str]]]:
    """設定 id → 対象のタグ [(タグ id, 名前)]（名前の昇順）。owner_ids を省略すると全部"""
    owner = getattr(model, owner_col)
    q = select(owner, Tag.id, Tag.name).join(Tag, Tag.id == model.tag_id).order_by(Tag.name_key)
    if owner_ids is not None:
        if not owner_ids:
            return {}
        q = q.where(owner.in_(owner_ids))
    out: dict[str, list[tuple[str, str]]] = {}
    for oid, tid, name in (await db.execute(q)).all():
        out.setdefault(oid, []).append((tid, name))
    return out


async def device_ids_with_tags(db: AsyncSession, tag_ids: list[str] | set[str], active_only: bool = False) -> list[str]:
    """指定したタグのどれか 1 つでも付いている機器（OR）の ID。active_only なら有効な機器だけ。機器名の順"""
    if not tag_ids:
        return []
    q = select(Device.id).where(exists().where(DeviceTag.device_id == Device.id, DeviceTag.tag_id.in_(list(tag_ids))))
    if active_only:
        q = q.where(Device.is_active.is_(True))
    return list((await db.execute(q.order_by(Device.name))).scalars())


async def tag_ids_by_device(db: AsyncSession, device_ids: list[str] | None = None) -> dict[str, frozenset[str]]:
    """機器 id → 付いているタグの ID。device_ids を省略すると全部"""
    q = select(DeviceTag.device_id, DeviceTag.tag_id)
    if device_ids is not None:
        ids = [i for i in dict.fromkeys(device_ids) if i]
        if not ids:
            return {}
        q = q.where(DeviceTag.device_id.in_(ids))
    out: dict[str, set[str]] = {}
    for did, tid in (await db.execute(q)).all():
        out.setdefault(did, set()).add(tid)
    return {k: frozenset(v) for k, v in out.items()}


async def _move_setting_refs(db: AsyncSession, src_id: str, dst_id: str) -> int:
    """統合で消えるタグ（src）を参照している設定を、残るタグ（dst）へ付け替える。両方を参照している設定は 1 つにまとめる。
    返り値: 付け替えた（まとめた）設定の数"""
    n = 0
    for model, owner_col in SETTING_TAG_REFS:
        owner = getattr(model, owner_col)
        src = set((await db.execute(select(owner).where(model.tag_id == src_id))).scalars())
        if not src:
            continue
        dst = set((await db.execute(select(owner).where(model.tag_id == dst_id))).scalars())
        await db.execute(delete(model).where(model.tag_id == src_id))
        for oid in sorted(src - dst):
            db.add(model(**{owner_col: oid, "tag_id": dst_id}))
        n += len(src)
    await db.flush()
    return n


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
    """すべてのタグと、付いている機器の数・設定（メンテナンス時間帯・スケジュール・通知設定）からの参照の数
    （入力の候補・タグの管理用）。機器 0 台のタグ（設定だけが参照している）も返す。
    参照の数は件数だけ（どの設定か・だれの通知設定かは返さない）"""
    def _count(model):
        return select(func.count()).select_from(model).where(model.tag_id == Tag.id).correlate(Tag).scalar_subquery()
    refs = sum((_count(m) for m, _ in SETTING_TAG_REFS[1:]), _count(SETTING_TAG_REFS[0][0]))
    rows = (await db.execute(select(Tag.id, Tag.name, _count(DeviceTag), refs).order_by(Tag.name_key))).all()
    return [{"id": i, "name": n, "device_count": c, "setting_count": r} for i, n, c, r in rows]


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
    # 種類が増える操作か（まだ無いタグ、または機器に付いていないタグを付ける）。増えるときだけ全体の上限を検査する
    grows = bool(new_keys) or bool({t.id for t in existing.values()} - await _attached_ids(db, {t.id for t in existing.values()}))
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
    # 種類が増える操作のときだけ全体の上限を検査する（外すだけなら、既に超えていても通す）
    if grows and await attached_count(db) > limit:
        raise TagLimitError(_limit_message(limit))
    return {"devices": len(ids), "changed": changed, "removed": [tag_names[k] for k in sorted(removed_keys)],
            "device_names": [devices[i].name for i in ids]}


class TagNotFound(ValueError):
    pass


async def rename_tag(db: AsyncSession, tag_id: str, new_name: str) -> dict:
    """タグの名前（表記）を変える。new_name は正規化済み。呼ぶ前に lock_tag_writes を取る

    - 鍵が変わらない（全角半角・大文字小文字だけの違い）: 表記だけ変える
    - 鍵が別のタグとぶつかる: 統合する。移す先（既存のタグ）の表記は変えない。両方が付いていた機器は 1 つにまとまるので、
      1 機器の個数は増えない（上限は超えない）
    - 設定（メンテナンス時間帯・スケジュール・通知設定）の対象のタグは ID で持つので、名前の変更では何もしなくてよい。
      統合では、消えるタグを参照している設定を、残るタグへ付け替える
    返り値: {"id": 残ったタグの id, "name": 残った表記, "merged": 統合したか, "device_count": 付いている機器の数,
             "from": 元の表記, "moved": 付け替えた機器の数, "settings_moved": 付け替えた設定の数}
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
    settings_moved = 0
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
        # 設定（時間帯・スケジュール・通知設定）の対象のタグも、残るタグへ付け替える（消すと外部キーで弾かれる）
        settings_moved = await _move_setting_refs(db, tag.id, other.id)
        await db.flush()
        await db.delete(tag)
        keep = other
    await db.flush()
    count = (await db.execute(select(func.count()).select_from(DeviceTag).where(DeviceTag.tag_id == keep.id))).scalar_one()
    return {"id": keep.id, "name": keep.name, "merged": other is not None, "device_count": count,
            "from": old_name, "moved": moved, "settings_moved": settings_moved}


# ---------------------------------------------------------------- 設定からの参照だけで残っているタグ（管理者）

REF_KINDS = (("maintenance", MaintenanceWindowTag), ("schedule", ScheduleTag), ("notification", NotificationSettingTag))


class TagInUse(ValueError):
    """機器に付いているタグは消せない（機器から外すと自動で消える）"""


async def unattached_tags(db: AsyncSession) -> list[dict]:
    """どの機器にも付いていないが、設定から参照されているタグと、参照元の種類ごとの件数（名前の順）。
    [{"id", "name", "refs": {"maintenance": n, "schedule": n, "notification": n}}]"""
    def _count(model):
        return select(func.count()).select_from(model).where(model.tag_id == Tag.id).correlate(Tag).scalar_subquery()
    q = select(Tag.id, Tag.name, *[_count(m) for _, m in REF_KINDS]).where(
        ~exists().where(DeviceTag.tag_id == Tag.id)).order_by(Tag.name_key)
    return [{"id": row[0], "name": row[1], "refs": {k: n for (k, _), n in zip(REF_KINDS, row[2:], strict=True)}}
            for row in (await db.execute(q)).all()]


async def delete_unattached_tag(db: AsyncSession, tag_id: str) -> dict:
    """設定からの参照だけで残っているタグを消す（参照している設定の対象から外す）。呼ぶ前に lock_tag_writes を取る。
    無ければ TagNotFound、機器に付いていれば TagInUse。返り値: {"name", "refs": {種類: 外した設定の数}}"""
    tag = (await db.execute(select(Tag).where(Tag.id == tag_id))).scalar_one_or_none()
    if tag is None:
        raise TagNotFound(tag_id)
    if (await db.execute(select(DeviceTag.tag_id).where(DeviceTag.tag_id == tag_id).limit(1))).first():
        raise TagInUse(tag.name)
    refs = {}
    for kind, model in REF_KINDS:
        refs[kind] = (await db.execute(delete(model).where(model.tag_id == tag_id))).rowcount or 0
    await db.flush()
    name = tag.name
    await db.delete(tag)
    await db.flush()
    return {"name": name, "refs": refs}
