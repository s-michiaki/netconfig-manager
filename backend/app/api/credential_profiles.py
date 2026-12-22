"""認証情報プロファイルの管理（同じアカウントを使う複数の機器で共有するユーザー名・パスワード・enable・SSH 鍵）

- 一覧は機器を閲覧できるユーザーなら見られる（パスワードや鍵は返さない。有無と鍵の種類・指紋だけ）
- 登録は機器の編集権限（DEVICE_WRITE）が必要。登録した人が所有者になる
- 編集・削除・共有範囲の変更は、所有者と「管理を任せたユーザーグループ」のメンバーだけ（services/profile_access.py）
- 機器への割り当ては、上に加えて「使用を許可したユーザーグループ」のメンバーだけ（api/devices.py で確かめる）
- 所有者が不在のときは、管理者が「引き継ぐ」で所有者になれる（監査ログに残し、前の所有者へ通知する）
- ほかの人が編集・削除・引き継ぎ・割り当てをしたら、所有者へ通知する
- プロファイルを変えると、それを使う全機器の次の接続（収集・ターミナル・FW ヒット数）から反映される
- 使用中のプロファイルは削除できない（409）
- 監査ログに秘密の値は残さない（「（変更）」とだけ記録する）
- 使っている機器の一覧（GET /{id}/devices）は、一覧と同じく機器を閲覧できるユーザーなら見られる（認証情報は返さない）
- 使っている機器を別のプロファイルへまとめて付け替えられる（POST /{id}/reassign。事前確認 → 実行の 2 段）。
  機器ごとに 1 台ずつの編集（PUT /api/devices/{id}）と同じ確かめを通し、加えて付け替え元のプロファイルも
  使用できる人に限る。1 台でも確かめに落ちたら何も変えない
"""
import logging
import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import DBAPIError, IntegrityError, InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.exc import StaleDataError

from app.api.deps import get_current_user, require
from app.core.database import get_db
from app.core.permissions import Perm, has_permission
from app.core.ssh_keys import (
    MAX_PRIVATE_KEY_LENGTH,
    PrivateKeyError,
    key_summary,
    load_private_key,
    normalize_private_key,
)
from app.models.device import CredentialProfile, CredentialProfileAccess, Device, DeviceGroup
from app.models.notification import UserGroup, UserGroupMember
from app.models.user import User
from app.services import profile_access
from app.services.audit import Audit, changed_fields, get_audit
from app.services.notify import notify_profile_owner

logger = logging.getLogger(__name__)
router = APIRouter()

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
Username = Annotated[str, StringConstraints(min_length=1, max_length=128)]


def max_encrypted_bytes(column) -> int:
    """暗号化して保存する列（EncryptedString）に収まる、暗号化前の長さの上限（UTF-8 のバイト数）

    保存する値は "enc:" ＋ Fernet のトークン。トークンは、固定の 57 バイト（版 1・時刻 8・IV 16・HMAC 32）と、
    16 バイト単位に切り上げた暗号文（必ず 1 バイト以上の詰め物が付く）を base64 にしたもの（core/crypto.py）。
    例: VARCHAR(256) は 127 バイト、VARCHAR(1024) は 703 バイト
    """
    raw = (column.type.impl.length - len("enc:")) // 4 * 3
    return (raw - 57) // 16 * 16 - 1


def fits_encrypted(*columns) -> AfterValidator:
    """暗号化後に列へ入る長さかの検証（文字数ではなくバイト数で見る。日本語は 1 文字 3 バイト）。踏み台・機器・メールでも使う"""
    limit = min(max_encrypted_bytes(c) for c in columns)

    def check(v: str) -> str:
        if len(v.encode()) > limit:
            raise ValueError(f"長すぎます（UTF-8 で {limit} バイト以内。日本語は 1 文字 3 バイト）")
        return v
    return AfterValidator(check)


_c = CredentialProfile.__table__.c
Secret = Annotated[str, StringConstraints(max_length=100),
                   fits_encrypted(_c.password, _c.key_passphrase, _c.enable_secret)]
PrivateKey = Annotated[str, StringConstraints(max_length=MAX_PRIVATE_KEY_LENGTH)]
SECRET_FIELDS = {"password", "private_key", "key_passphrase", "enable_secret"}


class ProfileCreate(BaseModel):
    name: Name
    username: Username
    # 認証はパスワード・SSH 秘密鍵のどちらか、または両方
    password: Secret | None = None
    private_key: PrivateKey | None = None
    key_passphrase: Secret | None = None
    enable_secret: Secret | None = None
    description: str | None = Field(default=None, max_length=1000)
    # 共有範囲（ユーザーグループの ID）。未指定なら所有者だけが編集・使用できる
    manage_group_ids: list[str] = Field(default_factory=list, max_length=50)
    use_group_ids: list[str] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _need_auth(self):
        if not self.password and not self.private_key:
            raise ValueError("パスワードとSSH秘密鍵の少なくとも一方を指定してください")
        return self


class ProfileUpdate(BaseModel):
    """部分更新。password / private_key / key_passphrase / enable_secret は空文字または未指定なら変更しない。
    削除したい場合は clear_password / clear_private_key / clear_enable_secret を指定する"""

    name: Name | None = None
    username: Username | None = None
    password: Secret | None = None
    private_key: PrivateKey | None = None
    key_passphrase: Secret | None = None
    enable_secret: Secret | None = None
    clear_password: bool = False
    clear_private_key: bool = False
    clear_enable_secret: bool = False
    description: str | None = Field(default=None, max_length=1000)
    manage_group_ids: list[str] | None = Field(default=None, max_length=50)  # 未指定なら変更しない
    use_group_ids: list[str] | None = Field(default=None, max_length=50)
    owner_id: str | None = None  # 所有者を別の管理者に変える（未指定なら変更しない）


class GroupRef(BaseModel):
    id: str
    name: str


class ProfileResponse(BaseModel):
    id: str
    name: str
    username: str
    description: str | None
    has_password: bool
    has_private_key: bool
    has_enable_secret: bool
    key_info: str | None  # 例: "ssh-ed25519 SHA256:..."（秘密鍵そのものは返さない）
    device_count: int  # このプロファイルを使っている機器の台数
    owner_id: str | None = None
    owner_name: str | None = None  # 所有者がいない（削除された）ときは None
    manage_groups: list[GroupRef] = []  # 管理を任せたユーザーグループ
    use_groups: list[GroupRef] = []  # 使用を許可したユーザーグループ
    can_manage: bool = False  # 自分が編集・削除・共有範囲の変更をできるか
    can_use: bool = False  # 自分が機器へ割り当てられるか


def _validated_key(private_key: str, passphrase: str | None) -> str:
    try:
        load_private_key(private_key, passphrase)
    except PrivateKeyError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    return normalize_private_key(private_key)


def key_info(p) -> str | None:
    """鍵の種類と指紋（読めない鍵は「読み込めない鍵」）。機器の一覧でも使う"""
    if not p.private_key:
        return None
    try:
        return key_summary(load_private_key(p.private_key, p.key_passphrase))
    except PrivateKeyError:
        return "読み込めない鍵"


async def device_counts(db: AsyncSession) -> dict[str, int]:
    rows = await db.execute(
        select(Device.credential_profile_id, func.count())
        .where(Device.credential_profile_id.is_not(None))
        .group_by(Device.credential_profile_id)
    )
    return dict(rows.all())


@dataclass
class _Ctx:
    """応答を作るための材料（自分の権限、ユーザー名・グループ名の対応）"""
    access: profile_access.Access
    writer: bool  # 機器の編集権限（DEVICE_WRITE）があるか。無ければ can_manage / can_use は常に False
    users: dict[str, str]
    groups: dict[str, str]


async def _ctx(db: AsyncSession, me: User) -> _Ctx:
    return _Ctx(
        access=await profile_access.load(db, me),
        writer=has_permission(me.role, Perm.DEVICE_WRITE),
        users=dict((await db.execute(select(User.id, User.username))).all()),
        groups=dict((await db.execute(select(UserGroup.id, UserGroup.name))).all()),
    )


def _to_response(p: CredentialProfile, device_count: int, c: _Ctx) -> ProfileResponse:
    def refs(access: str) -> list[GroupRef]:
        ids = c.access.groups(p.id, access)
        return sorted((GroupRef(id=i, name=c.groups[i]) for i in ids if i in c.groups), key=lambda g: g.name)

    return ProfileResponse(
        owner_id=p.owner_id,
        owner_name=c.users.get(p.owner_id) if p.owner_id else None,
        manage_groups=refs(profile_access.MANAGE),
        use_groups=refs(profile_access.USE),
        can_manage=c.writer and c.access.can_manage(p),
        can_use=c.writer and c.access.can_use(p),
        id=p.id,
        name=p.name,
        username=p.username,
        description=p.description,
        has_password=bool(p.password),
        has_private_key=bool(p.private_key),
        has_enable_secret=bool(p.enable_secret),
        key_info=key_info(p),
        device_count=device_count,
    )


async def _get_or_404(db: AsyncSession, profile_id: str) -> CredentialProfile:
    p = await db.get(CredentialProfile, profile_id)
    if not p:
        raise HTTPException(status_code=404, detail="認証情報プロファイルが見つかりません")
    return p


async def _commit_or_409(db: AsyncSession) -> None:
    try:
        await db.commit()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前の認証情報プロファイルが既に登録されています") from e


async def _set_shares(db: AsyncSession, profile_id: str, manage: list[str] | None, use: list[str] | None,
                      current: profile_access.Access) -> None:
    """共有範囲を置き換える（None の側は変更しない）。同じグループを両方に指定した場合は管理を優先する"""
    new_manage = set(manage) if manage is not None else set(current.groups(profile_id, profile_access.MANAGE))
    new_use = (set(use) if use is not None else set(current.groups(profile_id, profile_access.USE))) - new_manage
    wanted = new_manage | new_use
    if wanted:
        found = set((await db.execute(select(UserGroup.id).where(UserGroup.id.in_(wanted)))).scalars())
        if found != wanted:
            raise HTTPException(status_code=422, detail="存在しないユーザーグループが含まれています")
    await db.execute(delete(CredentialProfileAccess).where(CredentialProfileAccess.profile_id == profile_id))
    for gid in new_manage:
        db.add(CredentialProfileAccess(profile_id=profile_id, group_id=gid, access=profile_access.MANAGE))
    for gid in new_use:
        db.add(CredentialProfileAccess(profile_id=profile_id, group_id=gid, access=profile_access.USE))


def _notify_owner(background: BackgroundTasks, p: CredentialProfile, me: User, what: str,
                  facts: list[tuple[str, str]] | None = None, owner_id: str | None = None) -> None:
    """自分以外が操作したときに、所有者へ知らせる（応答を返したあとに送る）"""
    target = owner_id if owner_id is not None else p.owner_id
    if target and target != me.id:
        background.add_task(
            notify_profile_owner, target, f"認証情報プロファイル「{p.name}」{what}",
            f"{me.username} さんが、あなたが所有する認証情報プロファイル「{p.name}」{what}。",
            [("操作した人", me.username), *(facts or [])])


@router.get("/", response_model=list[ProfileResponse], dependencies=[Depends(require(Perm.DEVICE_READ))])
async def list_profiles(db: AsyncSession = Depends(get_db), me: User = Depends(get_current_user)):
    counts = await device_counts(db)
    c = await _ctx(db, me)
    result = await db.execute(select(CredentialProfile).order_by(CredentialProfile.name))
    return [_to_response(p, counts.get(p.id, 0), c) for p in result.scalars().all()]


class ShareOptions(BaseModel):
    groups: list[dict]  # {id, name, members}
    admins: list[dict]  # 所有者にできるユーザー（有効な管理者）{id, username}


@router.get("/share-options", response_model=ShareOptions, dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def share_options(db: AsyncSession = Depends(get_db)):
    """共有範囲の選択肢（ユーザーグループと人数）と、所有者にできるユーザー"""
    members = dict((await db.execute(
        select(UserGroupMember.group_id, func.count()).group_by(UserGroupMember.group_id))).all())
    groups = (await db.execute(select(UserGroup).order_by(UserGroup.name))).scalars().all()
    admins = (await db.execute(select(User).where(User.is_active.is_(True)).order_by(User.username))).scalars().all()
    return ShareOptions(
        groups=[{"id": g.id, "name": g.name, "members": members.get(g.id, 0)} for g in groups],
        admins=[{"id": u.id, "username": u.username} for u in admins if has_permission(u.role, Perm.DEVICE_WRITE)],
    )


@router.post(
    "/",
    response_model=ProfileResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require(Perm.DEVICE_WRITE))],
)
async def create_profile(
    payload: ProfileCreate,
    db: AsyncSession = Depends(get_db),
    me: User = Depends(get_current_user),
    audit: Audit = Depends(get_audit),
):
    data = payload.model_dump()
    manage_ids, use_ids = data.pop("manage_group_ids"), data.pop("use_group_ids")
    for f in ("password", "enable_secret", "key_passphrase"):
        data[f] = data.get(f) or None
    if data["private_key"]:
        data["private_key"] = _validated_key(data["private_key"], data["key_passphrase"])
    else:
        data["private_key"] = data["key_passphrase"] = None
    p = CredentialProfile(id=str(uuid.uuid4()), owner_id=me.id, **data)  # 登録した人が所有者
    db.add(p)
    try:
        await db.flush()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前の認証情報プロファイルが既に登録されています") from e
    await _set_shares(db, p.id, manage_ids, use_ids, profile_access.Access(user_id=me.id))
    audit("credential_profile.create", target_type="credential_profile", target_id=p.id, target_name=p.name,
          detail={"username": p.username,
                  "auth": [k for k in ("password", "private_key", "enable_secret") if data.get(k)],
                  # 共有した場合だけ、グループの数を残す
                  **({"manage_groups": len(set(manage_ids))} if manage_ids else {}),
                  **({"use_groups": len(set(use_ids) - set(manage_ids))} if use_ids else {})})
    await _commit_or_409(db)
    await db.refresh(p)
    logger.info("認証情報プロファイル登録 by=%s name=%s", me.username, p.name)
    return _to_response(p, 0, await _ctx(db, me))


@router.put("/{profile_id}", response_model=ProfileResponse, dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def update_profile(
    profile_id: str,
    payload: ProfileUpdate,
    background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    me: User = Depends(get_current_user),
    audit: Audit = Depends(get_audit),
):
    p = await _get_or_404(db, profile_id)
    access = await profile_access.load(db, me)
    if not access.can_manage(p):
        raise HTTPException(status_code=403, detail=profile_access.DENY_MANAGE)
    data = payload.model_dump(exclude_unset=True)
    in_use = (await device_counts(db)).get(p.id, 0)
    manage_ids, use_ids = data.pop("manage_group_ids", None), data.pop("use_group_ids", None)
    new_owner = data.pop("owner_id", None)
    previous_owner = p.owner_id
    # 秘密の値は「（変更）」だけ。この変更が何台の機器の次の接続に効くかも残す
    detail = {**changed_fields(data, SECRET_FIELDS), "devices": in_use}
    if manage_ids is not None or use_ids is not None:
        await _set_shares(db, p.id, manage_ids, use_ids, access)
        detail["sharing"] = "（変更）"
    if new_owner and new_owner != p.owner_id:
        target = await db.get(User, new_owner)
        if target is None or not target.is_active or not has_permission(target.role, Perm.DEVICE_WRITE):
            raise HTTPException(status_code=422, detail="所有者にできるのは、有効な管理者だけです")
        detail["owner"] = target.username
        p.owner_id = target.id
    audit("credential_profile.update", target_type="credential_profile", target_id=p.id, target_name=p.name,
          detail=detail)
    clear_password = data.pop("clear_password", False)
    clear_key = data.pop("clear_private_key", False)
    clear_enable = data.pop("clear_enable_secret", False)

    for field in ("name", "username"):
        if data.get(field) is not None:
            setattr(p, field, data[field])
    if "description" in data:
        p.description = data["description"] or None

    if clear_password:
        p.password = None
    elif data.get("password"):
        p.password = data["password"]
    if clear_enable:
        p.enable_secret = None
    elif data.get("enable_secret"):
        p.enable_secret = data["enable_secret"]

    if clear_key:
        p.private_key = None
        p.key_passphrase = None
    elif data.get("private_key"):
        passphrase = data.get("key_passphrase") or None
        p.private_key = _validated_key(data["private_key"], passphrase)
        p.key_passphrase = passphrase
    elif data.get("key_passphrase") and p.private_key:
        _validated_key(p.private_key, data["key_passphrase"])  # 鍵はそのままでパスフレーズだけ変更
        p.key_passphrase = data["key_passphrase"]

    if not p.password and not p.private_key:
        raise HTTPException(status_code=422, detail="パスワードとSSH秘密鍵の両方を削除することはできません")

    await _commit_or_409(db)
    await db.refresh(p)
    logger.info("認証情報プロファイル更新 by=%s name=%s devices=%d", me.username, p.name, in_use)
    changed = "・".join(k for k in detail if k != "devices") or "変更なし"
    _notify_owner(background, p, me, "が変更されました", [("変更した項目", changed), ("使用している機器", f"{in_use} 台")],
                  owner_id=previous_owner)
    return _to_response(p, in_use, await _ctx(db, me))


@router.post("/{profile_id}/takeover", response_model=ProfileResponse,
             dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def take_over_profile(
    profile_id: str,
    background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    me: User = Depends(get_current_user),
    audit: Audit = Depends(get_audit),
):
    """所有者を自分にする（管理者の操作。DEVICE_WRITE は管理者だけが持つ）。

    想定している使い方は、所有者が不在・退職・削除済みなどで誰も編集できないときだが、所有者がいても、
    共有範囲に入っていなくても、管理者ならいつでも引き継げる（所有者の在否は確かめない）。
    悪意のある管理者まで防ぐ仕組みではなく、監査ログ（credential_profile.takeover。前の所有者の名前つき）と
    前の所有者への通知で追跡できるようにしている。共有範囲はそのまま残す。自分がすでに所有者なら 400
    """
    p = await _get_or_404(db, profile_id)
    if p.owner_id == me.id:
        raise HTTPException(status_code=400, detail="すでにあなたが所有者です")
    previous = await db.get(User, p.owner_id) if p.owner_id else None
    audit("credential_profile.takeover", target_type="credential_profile", target_id=p.id, target_name=p.name,
          detail={"previous_owner": previous.username if previous else None})
    _notify_owner(background, p, me, "の所有者が変更されました（引き継ぎ）", [("新しい所有者", me.username)])
    p.owner_id = me.id
    await db.commit()
    await db.refresh(p)
    logger.warning("認証情報プロファイルの引き継ぎ by=%s name=%s previous=%s", me.username, p.name,
                   previous.username if previous else None)
    return _to_response(p, (await device_counts(db)).get(p.id, 0), await _ctx(db, me))


@router.delete(
    "/{profile_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require(Perm.DEVICE_WRITE))]
)
async def delete_profile(
    profile_id: str,
    background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    me: User = Depends(get_current_user),
    audit: Audit = Depends(get_audit),
):
    p = await _get_or_404(db, profile_id)
    if not (await profile_access.load(db, me)).can_manage(p):
        raise HTTPException(status_code=403, detail=profile_access.DENY_MANAGE)
    in_use = (await device_counts(db)).get(p.id, 0)
    if in_use:
        raise HTTPException(
            status_code=409,
            detail=f"{in_use}台のデバイスがこの認証情報プロファイルを使用しているため削除できません"
                   "（先に機器の編集で別のプロファイルか機器ごとの認証情報に切り替えてください）",
        )
    # 共有範囲も消す（SQLite では外部キーの CASCADE が効かないため明示的に）
    await db.execute(delete(CredentialProfileAccess).where(CredentialProfileAccess.profile_id == p.id))
    await db.delete(p)
    audit("credential_profile.delete", target_type="credential_profile", target_id=p.id, target_name=p.name)
    try:
        await db.commit()
    except IntegrityError as e:
        # 件数を確かめた後に、ほかの操作で機器がこのプロファイルを選んだ場合（外部キーで断られる）
        await db.rollback()
        raise HTTPException(
            status_code=409, detail="この認証情報プロファイルを使用しているデバイスがあるため削除できません"
        ) from e
    logger.info("認証情報プロファイル削除 by=%s name=%s", me.username, p.name)
    _notify_owner(background, p, me, "が削除されました")


# ---------------------------------------------------------------- 使っている機器の一覧・まとめての付け替え

MAX_DEVICE_PAGE = 500  # 使っている機器の一覧の 1 ページの上限
MAX_REASSIGN = 500  # 1 回に付け替えられる機器の台数（CSV 取り込みの 1 回の行数の上限と同じ）
REASSIGN_STALE = ("ほかの操作で機器・認証情報プロファイルが変更・削除されました。"
                  "もう一度「事前確認」からやり直してください（何も変更していません）")


class ProfileDevice(BaseModel):
    """プロファイルを使っている機器（認証情報・暗号化された値は含めない）"""
    id: str
    name: str
    hostname: str
    platform: str
    group_id: str | None = None
    group_name: str | None = None
    is_active: bool


class ProfileDevicePage(BaseModel):
    total: int  # このプロファイルを使っている機器の台数（全体）
    limit: int
    offset: int
    items: list[ProfileDevice]


async def _device_rows(db: AsyncSession, devices: list[Device]) -> list[ProfileDevice]:
    group_ids = {d.group_id for d in devices if d.group_id}
    groups = dict((await db.execute(select(DeviceGroup.id, DeviceGroup.name).where(DeviceGroup.id.in_(group_ids)))).all()
                  ) if group_ids else {}
    return [ProfileDevice(id=d.id, name=d.name, hostname=d.hostname, platform=d.platform, group_id=d.group_id,
                          group_name=groups.get(d.group_id) if d.group_id else None, is_active=bool(d.is_active))
            for d in devices]


@router.get("/{profile_id}/devices", response_model=ProfileDevicePage,
            dependencies=[Depends(require(Perm.DEVICE_READ))])
async def list_profile_devices(
    profile_id: str,
    limit: int = Query(100, ge=1, le=MAX_DEVICE_PAGE, description="1 ページの件数（500 まで）"),
    offset: int = Query(0, ge=0, le=100_000, description="先頭から飛ばす件数"),
    db: AsyncSession = Depends(get_db),
):
    """このプロファイルを使っている機器（名前順）。見られる人はプロファイルの一覧と同じ（機器を閲覧できる人）"""
    p = await _get_or_404(db, profile_id)
    total = (await db.execute(
        select(func.count()).select_from(Device).where(Device.credential_profile_id == p.id))).scalar() or 0
    devices = (await db.execute(
        select(Device).where(Device.credential_profile_id == p.id).order_by(Device.name, Device.id)
        .limit(limit).offset(offset))).scalars().all()
    return ProfileDevicePage(total=total, limit=limit, offset=offset, items=await _device_rows(db, list(devices)))


class ReassignRequest(BaseModel):
    """使っている機器を、別のプロファイルへまとめて付け替える。

    to_profile_id は必須（「プロファイルなし（機器ごとの認証情報）」へは付け替えられない。認証情報が無い機器ができるため）。
    device_ids を省くと、実行した時点でこのプロファイルを使っている全部の機器。dry_run は既定で true（確認だけ）。
    expected_count は、device_ids を省いて実行するときの事前確認の台数（任意）。実際と違えば 409。
    device_ids を省いたときだけ見るので、device_ids と一緒には指定できない（422）
    """
    model_config = ConfigDict(extra="forbid")
    to_profile_id: Annotated[str, StringConstraints(min_length=1, max_length=36)]
    device_ids: list[Annotated[str, StringConstraints(max_length=36)]] | None = Field(
        default=None, min_length=1, max_length=MAX_REASSIGN)
    expected_count: Annotated[int, Field(ge=0)] | None = None
    dry_run: bool = True

    @model_validator(mode="after")
    def _expected_only_for_all(self):
        if self.expected_count is not None and self.device_ids is not None:
            raise ValueError("expected_count は device_ids を省いたとき（全部）だけ指定できます")
        return self


class ReassignError(BaseModel):
    device_id: str
    name: str | None  # 機器が見つからないときは None
    reason: str


class ProfileRef(BaseModel):
    id: str
    name: str


class ReassignResult(BaseModel):
    dry_run: bool
    source: ProfileRef  # 付け替え元
    target: ProfileRef  # 付け替え先
    devices: list[ProfileDevice]  # 付け替わる（付け替わった）機器
    errors: list[ReassignError]  # 付け替えられない機器と理由（1 件でもあれば、実行では何も変えない）
    changed: int  # 実際に付け替えた台数（事前確認では 0）


def _reassign_from_denied(name: str) -> str:
    return (f"付け替え元の認証情報プロファイル「{name}」を使用できないため、それを使う機器を付け替えられません"
            "（使用できるのは、所有者と、管理・使用を許可されたユーザーグループのメンバーだけです）")


# ロックの衝突（PostgreSQL の SQLSTATE）: デッドロック・ロックの時間切れ・直列化の失敗。事前確認からやり直してもらう
LOCK_CONFLICT_STATES = frozenset({"40P01", "55P03", "40001"})


def _is_lock_conflict(e: DBAPIError) -> bool:
    """DB のエラーがロックの衝突か（asyncpg は orig.pgcode / 元の例外の sqlstate、psycopg は orig.pgcode / sqlstate）"""
    orig = getattr(e, "orig", None)
    for obj in (orig, getattr(orig, "__cause__", None)):
        code = getattr(obj, "pgcode", None) or getattr(obj, "sqlstate", None)
        if code in LOCK_CONFLICT_STATES:
            return True
    return False


@router.post("/{profile_id}/reassign", response_model=ReassignResult,
             dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def reassign_devices(
    profile_id: str,
    payload: ReassignRequest,
    background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
):
    """使っている機器を別のプロファイルへまとめて付け替える（dry_run=true は確認だけで何も書かない）

    機器ごとに、1 台ずつの編集（PUT /api/devices/{id}）と同じ処理（_apply_device_update。機器の編集の権限・
    付け替え先のプロファイルの使用の確認・監査ログ）を通す。加えて、付け替え元のプロファイルも使用できる人に限る。
    1 台でも確かめに落ちたら、何も変えずに 403（どの機器が・なぜ）。確認のあとで機器・プロファイルが変わっていたら 409。
    監査ログは機器ごとの device.update（via: profile_reassign）と、まとめの credential_profile.reassign。
    付け替え先の所有者への通知は、まとめて 1 通
    """
    try:
        return await _reassign(profile_id, payload, background, db, audit)
    except DBAPIError as e:
        await db.rollback()
        if _is_lock_conflict(e):  # 同時の操作とのデッドロック・ロックの時間切れ
            raise HTTPException(status_code=409, detail=REASSIGN_STALE) from e
        raise
    except HTTPException:
        raise
    except Exception:
        await db.rollback()  # 予期しない失敗でも、途中まで書いたものを残さない
        raise


async def _reassign(profile_id: str, payload: ReassignRequest, background: BackgroundTasks, db: AsyncSession,
                    audit: Audit) -> ReassignResult:
    # 循環 import を避ける（devices は key_info をこのモジュールから読む）
    from app.api import devices as devices_api

    source = await _get_or_404(db, profile_id)
    source_ref = ProfileRef(id=source.id, name=source.name)
    if payload.to_profile_id == source.id:  # 同じプロファイルへの付け替えは何もしない
        return ReassignResult(dry_run=payload.dry_run, source=source_ref, target=source_ref, devices=[], errors=[],
                              changed=0)
    wanted = list(dict.fromkeys(payload.device_ids)) if payload.device_ids is not None else None
    # 上限は、行をロックして読み込む前に件数だけで判定する
    count = len(wanted) if wanted is not None else (await db.execute(
        select(func.count()).select_from(Device).where(Device.credential_profile_id == source.id))).scalar() or 0
    if count > MAX_REASSIGN:
        raise HTTPException(status_code=422, detail=(
            f"1 回に付け替えられるのは {MAX_REASSIGN} 台までです（対象は {count} 台）。"
            "機器を選んで分けて実行してください"))
    if not payload.dry_run:
        # 付け替え元・先のプロファイルの行を押さえる。PostgreSQL では FOR NO KEY UPDATE（削除と、プロファイルの行の
        # 更新＝引き継ぎ・編集を commit まで待たせる。機器の編集の外部キーの確かめ（KEY SHARE）とはぶつからない）。
        # 同じプロファイルに触る付け替え同士・プロファイルの編集とは直列になる。ロックの順序を揃えるため id の順に取る
        # （SQLite では FOR UPDATE は無視されるが、書き込みは 1 つずつなので同じ結果になる）
        await db.execute(select(CredentialProfile.id).where(
            CredentialProfile.id.in_([source.id, payload.to_profile_id]))
            .order_by(CredentialProfile.id).with_for_update(key_share=True))
        try:
            await db.refresh(source)  # ロックのあとで読み直す（同時の引き継ぎ・共有範囲・名前の変更）
        except InvalidRequestError as e:  # 付け替え元が、ほかの操作で削除された
            await db.rollback()
            raise HTTPException(status_code=409, detail=REASSIGN_STALE) from e
        source_ref = ProfileRef(id=source.id, name=source.name)
    target = await db.get(CredentialProfile, payload.to_profile_id)
    if target is None:
        if not payload.dry_run:  # 事前確認のあとで、ほかの操作が付け替え先を削除した
            await db.rollback()
            raise HTTPException(status_code=409, detail=REASSIGN_STALE)
        raise HTTPException(status_code=422, detail="付け替え先の認証情報プロファイルが存在しません")
    target_ref = ProfileRef(id=target.id, name=target.name)
    q = select(Device).where(Device.credential_profile_id == source.id)
    if wanted is not None:
        q = q.where(Device.id.in_(wanted))
    if not payload.dry_run:
        q = q.order_by(Device.id).with_for_update()  # 機器の行のロックも id の順に取る
    using = sorted((await db.execute(q)).scalars().all(), key=lambda d: (d.name, d.id))
    errors: list[ReassignError] = []
    if wanted is None:
        devices = using
        if not payload.dry_run and payload.expected_count is not None and payload.expected_count != len(devices):
            raise HTTPException(status_code=409, detail=REASSIGN_STALE)  # 事前確認のあとで対象が変わった
    else:
        by_id = {d.id: d for d in using}
        devices = [by_id[i] for i in wanted if i in by_id]
        missing = [i for i in wanted if i not in by_id]
        if missing:
            if not payload.dry_run:  # 確認のあとで、ほかの操作が機器を変えた・消した
                await db.rollback()
                raise HTTPException(status_code=409, detail=REASSIGN_STALE)
            names = dict((await db.execute(select(Device.id, Device.name).where(Device.id.in_(missing)))).all())
            errors += [ReassignError(device_id=i, name=names.get(i), reason=(
                "この機器はこのプロファイルを使っていません" if i in names else "機器が見つかりません")) for i in missing]
    if len(devices) > MAX_REASSIGN:  # 数えたあとで増えた場合
        raise HTTPException(status_code=422, detail=(
            f"1 回に付け替えられるのは {MAX_REASSIGN} 台までです（対象は {len(devices)} 台）。"
            "機器を選んで分けて実行してください"))
    # 権限の確かめ（機器ごと）。付け替え先の使用は、1 台ずつの編集と同じ関数で確かめる
    access = await profile_access.load(db, audit.user)
    can_leave = access.can_use(source)
    for d in devices:
        reasons = [] if can_leave else [_reassign_from_denied(source.name)]
        try:
            await devices_api._require_profile_use(db, audit.user, target, access)
        except HTTPException as e:
            reasons.append(str(e.detail))
        if reasons:
            errors.append(ReassignError(device_id=d.id, name=d.name, reason=" / ".join(reasons)))
    rows = await _device_rows(db, devices)
    if payload.dry_run or not devices:
        return ReassignResult(dry_run=payload.dry_run, source=source_ref, target=target_ref, devices=rows,
                              errors=errors, changed=0)
    if errors:
        await db.rollback()
        raise HTTPException(status_code=403, detail={
            "message": f"{len(errors)} 台の機器を付け替えられないため、何も変更していません",
            "errors": [e.model_dump() for e in errors]})

    names = [d.name for d in devices]  # rollback のあとは属性が読めないので、先に控える
    ids = [d.id for d in devices]
    for device_id, name in zip(ids, names, strict=True):
        try:
            # 1 台ずつの編集（PUT）と同じ処理（検証・権限の確認・監査ログ device.update）
            await devices_api._apply_device_update(
                db, device_id, devices_api.DeviceUpdate.model_validate({"credential_profile_id": target.id}), audit,
                extra_audit={"via": "profile_reassign", "from_profile": source_ref.name}, access=access)
            await db.flush()  # 失敗を、この機器の適用の中で受ける
        except (IntegrityError, StaleDataError) as e:
            await db.rollback()
            raise HTTPException(status_code=409, detail=REASSIGN_STALE) from e
        except HTTPException as e:
            await db.rollback()
            if e.status_code in (404, 409):  # 機器が消えた・衝突した
                raise HTTPException(status_code=409, detail=REASSIGN_STALE) from e
            raise HTTPException(status_code=e.status_code, detail={
                "message": f"機器「{name}」を付け替えられないため、何も変更していません",
                "errors": [{"device_id": device_id, "name": name, "reason": str(e.detail)}]}) from e
    audit("credential_profile.reassign", target_type="credential_profile", target_id=source_ref.id,
          target_name=source_ref.name,
          detail={"to": target_ref.name, "to_id": target_ref.id, "devices": len(ids),
                  "mode": "all" if payload.device_ids is None else "selected",
                  "device_names": names[:10], **({"device_more": len(names) - 10} if len(names) > 10 else {})})
    try:
        await db.commit()
    except (IntegrityError, StaleDataError) as e:  # 付け替え先が消えた・機器が消えた
        await db.rollback()
        raise HTTPException(status_code=409, detail=REASSIGN_STALE) from e
    logger.info("認証情報プロファイルの付け替え by=%s from=%s to=%s devices=%d", audit.user.username,
                source_ref.name, target_ref.name, len(ids))
    # 付け替え先の所有者へ、まとめて 1 通（1 台ずつの編集の「割り当てられました」と同じ。自分の操作は送らない）
    devices_api._notify_profile_owner(background, target, audit.user, "が機器に割り当てられました（まとめての付け替え）",
                                      names)
    return ReassignResult(dry_run=False, source=source_ref, target=target_ref, devices=rows, errors=[],
                          changed=len(ids))
