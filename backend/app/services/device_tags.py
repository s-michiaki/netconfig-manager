"""機器のタグ（tags・device_tags）の正規化と保存

- 保存する表記（name）: NFC にそろえ、前後の空白を取り、途中の空白（全角を含む・連続）は 1 つの半角空白にまとめる。
  空は捨てる。使えない文字: カンマ・セミコロン（全角を含む。CSV の区切りと紛れるため）・Cc（制御文字・改行）・
  Cf（ゼロ幅・BOM・向きの制御などの書式文字）・Zl・Zp。長さ（30 文字）は、この正規化のあとのコードポイントで数える
- 同一視の鍵（name_key）: NFKC(name).casefold()（全角と半角・大文字と小文字を同じタグとみなす。表示は最初の表記）。
  NFKC で文字が増えることがある（U+FDFA は 18 文字）ので、鍵も 30 文字まで。超えるタグ・鍵に使えない文字が
  出るタグ（U+037E が ; になるなど）はエラー
- 1 台 10 個まで・全体 200 種類まで（1 回の入力の個数は 50 個まで。api/devices.py のスキーマ）
- どの機器にも付いていないタグは、保存のたびに消す（タグの管理の画面は無い）
- 同時に同じ新しいタグを作っても一意制約で 500 にならないよう、INSERT ... ON CONFLICT DO NOTHING で作って引き直す。
  PostgreSQL では、タグを書く操作をアドバイザリロックで直列にする（「付いていないタグを消す」と
  「既存のタグを付ける」が行き違って外部キー違反になるのを防ぐ）
"""
import re
import unicodedata
import uuid

from sqlalchemy import delete, exists, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.device import DeviceTag, Tag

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
    """使われているタグと機器数（入力の候補用）"""
    rows = (await db.execute(
        select(Tag.name, Tag.name_key, func.count(DeviceTag.device_id)).join(DeviceTag, DeviceTag.tag_id == Tag.id)
        .group_by(Tag.id, Tag.name, Tag.name_key).order_by(Tag.name_key))).all()
    return [{"name": n, "device_count": c} for n, _, c in rows]
