import hashlib
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from types import SimpleNamespace
from typing import Annotated, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Response, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)
from redis.exceptions import RedisError
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError, InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.exc import StaleDataError

from app.api.credential_profiles import fits_encrypted, key_info
from app.api.deps import can_read_secrets, effective_permissions, get_current_user, redact_or_fail, require
from app.api.monitoring import delete_device_monitoring
from app.core.config import settings
from app.core.csv_export import csv_response, export_name
from app.core.database import get_db
from app.core.permissions import Perm
from app.core.ssh_keys import (
    MAX_PRIVATE_KEY_LENGTH,
    PrivateKeyError,
    load_private_key,
    normalize_private_key,
)
from app.models.command_run import CommandResult
from app.models.compliance import ComplianceException, ComplianceResult
from app.models.device import (
    CollectLog,
    ConfigBaseline,
    ConfigComment,
    ConfigReview,
    CredentialProfile,
    Device,
    DeviceGroup,
    DeviceTag,
    JumpHost,
)
from app.models.user import User
from app.models.vuln import VulnMatch
from app.services import (
    collect_state,
    device_import,
    device_tags,
    inventory,
    login_limit,
    profile_access,
    startup_check,
)
from app.services.audit import Audit, changed_fields, get_audit, make_log
from app.services.compliance import lock_result_writes
from app.services.config_redact import REDACTED_HEADER, redact_diff
from app.services.config_service import PLATFORMS
from app.services.connection import effective_credentials
from app.services.notify import notify_profile_owner
from app.services.vuln_service import lock_vuln_writes
from app.worker import collect_all_devices, collect_device_config, mark_collect_queued

router = APIRouter()
logger = logging.getLogger(__name__)

# 機器側の認証情報の項目（認証情報プロファイルを使う機器では、どれも保存しない）
CREDENTIAL_FIELDS = ("username", "password", "private_key", "key_passphrase", "enable_secret")


def _check_platform(v: str) -> str:
    if v not in PLATFORMS:
        raise ValueError("未対応のプラットフォームです")
    return v


# 対応プラットフォームは config_service.PLATFORMS で一元管理する
Platform = Annotated[str, AfterValidator(_check_platform)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
Host = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256, pattern=r"^[A-Za-z0-9.:_\-\[\]%]+$")
]
Username = Annotated[str, StringConstraints(min_length=1, max_length=128)]
# 暗号化後に列へ収まる長さに制限
Secret = Annotated[str, StringConstraints(max_length=100),
                   fits_encrypted(*(Device.__table__.c[f] for f in ("password", "key_passphrase", "enable_secret")))]
Port = Annotated[int, Field(ge=1, le=65535)]
PrivateKey = Annotated[str, StringConstraints(max_length=MAX_PRIVATE_KEY_LENGTH)]
# 応答待ち時間（秒）。worker のタスクの時間の上限（worker.py の MAX_READ_TIMEOUT）はこの上限で計算している
ReadTimeoutSec = Annotated[int, Field(ge=10, le=600)]


def _blank_to_none(v):
    """前後の空白を取り、空なら null にする（設置場所・担当）"""
    if isinstance(v, str):
        v = v.strip()
        return v or None
    return v


def _check_tags(v: list[str] | None) -> list[str] | None:
    return None if v is None else device_tags.normalize_tags(v)


class _AttributeFields(BaseModel):
    """設置場所・担当・タグ（どれも任意）。作成・更新で共通の検証"""

    location: Annotated[str | None, Field(max_length=200)] = None  # 設置場所。例: 本社 3F サーバー室 ラック A-12
    owner: Annotated[str | None, Field(max_length=100)] = None  # 担当（部署・チームなどの自由な文字。利用者とはひもづけない）
    # タグ。更新では、未指定なら変更しない・[] なら全部外す
    tags: Annotated[list[str] | None, Field(max_length=device_tags.MAX_TAGS_PER_INPUT)] = None

    @field_validator("location", "owner", mode="before")
    @classmethod
    def _strip(cls, v):
        return _blank_to_none(v)

    @field_validator("tags", mode="after")
    @classmethod
    def _norm_tags(cls, v):
        return _check_tags(v)


class DeviceCreate(_AttributeFields):
    name: Name
    hostname: Host
    platform: Platform
    port: Port = 22
    # 認証情報プロファイルを使うときは、username・password・private_key・key_passphrase・enable_secret は使わない
    credential_profile_id: str | None = None
    username: Username | None = None
    # 認証はパスワード・SSH秘密鍵のどちらか、または両方
    password: Secret | None = None
    private_key: PrivateKey | None = None
    key_passphrase: Secret | None = None
    enable_secret: Secret | None = None
    description: str | None = Field(default=None, max_length=1000)
    is_active: bool = True
    jump_host_id: str | None = None  # 経由する踏み台（未指定なら直接接続）
    group_id: str | None = None  # 所属グループ（未指定なら未分類）
    read_timeout: ReadTimeoutSec | None = None  # 応答待ち時間（未指定なら既定値）

    @model_validator(mode="after")
    def _need_auth(self):
        if self.credential_profile_id:
            return self  # 認証情報はプロファイルのものを使う
        if not self.username:
            raise ValueError("ユーザー名を入力してください（認証情報プロファイルを使う場合は不要です）")
        if not self.password and not self.private_key:
            raise ValueError("パスワードとSSH秘密鍵の少なくとも一方を指定してください")
        return self


class DeviceUpdate(_AttributeFields):
    """部分更新。password / private_key / key_passphrase / enable_secret は空文字または未指定なら変更しない。
    削除したい場合は clear_password / clear_private_key / clear_enable_secret を指定する。
    credential_profile_id を指定すると機器側の認証情報は消し、null を明示してプロファイルを外すときは
    username と password / private_key の入力が必要"""

    name: Name | None = None
    hostname: Host | None = None
    platform: Platform | None = None
    port: Port | None = None
    username: Username | None = None
    password: Secret | None = None
    private_key: PrivateKey | None = None
    key_passphrase: Secret | None = None
    enable_secret: Secret | None = None
    clear_password: bool = False
    clear_private_key: bool = False
    clear_enable_secret: bool = False
    description: str | None = Field(default=None, max_length=1000)
    is_active: bool | None = None
    jump_host_id: str | None = None  # null を明示すると直接接続に戻す
    group_id: str | None = None  # null を明示すると未分類に戻す
    credential_profile_id: str | None = None  # null を明示するとこの機器だけの認証情報に戻す
    read_timeout: ReadTimeoutSec | None = None  # null を明示すると既定値に戻す


class DeviceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    hostname: str
    platform: str
    port: int
    username: str | None  # 接続に使うユーザー名（プロファイルを使う機器はプロファイルのもの）
    description: str | None
    is_active: bool
    # 以下の has_* と key_info は、接続に実際に使う認証情報（プロファイルを使う機器はプロファイルのもの）を表す
    has_enable_secret: bool = False
    has_password: bool = False
    has_private_key: bool = False
    key_info: str | None = None  # 例: "ssh-ed25519 SHA256:..."（秘密鍵そのものは返さない）
    jump_host_id: str | None = None
    jump_host_name: str | None = None
    credential_profile_id: str | None = None
    credential_profile_name: str | None = None
    read_timeout: int | None = None
    group_id: str | None = None
    group_name: str | None = None
    location: str | None = None
    owner: str | None = None
    tags: list[str] = []
    # 機器台帳（収集のときに自動で読み取る。未取得・対象外の機種は null）
    model: str | None = None
    serial_number: str | None = None
    os_version: str | None = None
    reported_hostname: str | None = None
    inventory_at: datetime | None = None
    # 保存し忘れの検出（startup と running の不一致）。対象外の機種・無効なら null。差分の本文は含めない
    startup_state: Literal["synced", "unsaved", "unknown"] | None = None
    startup_added: int | None = None
    startup_removed: int | None = None
    startup_checked_at: datetime | None = None


@dataclass
class _Refs:
    """一覧の組み立てに使う参照先（機器ごとに DB を引かないよう、まとめて読んでおく）"""

    names: dict[str, str]  # 踏み台・グループ・プロファイルの id → 名前（どれも UUID なので1つの辞書にまとめる）
    profiles: dict[str, CredentialProfile]
    key_infos: dict[str, str | None] = field(default_factory=dict)  # プロファイルごとの鍵の表示（同じ鍵を何度も読まない）
    tags: dict[str, list[str]] = field(default_factory=dict)  # 機器 id → タグ


async def _refs(db: AsyncSession) -> _Refs:
    names = dict((await db.execute(select(JumpHost.id, JumpHost.name))).all())
    names.update(dict((await db.execute(select(DeviceGroup.id, DeviceGroup.name))).all()))
    profiles = {p.id: p for p in (await db.execute(select(CredentialProfile))).scalars().all()}
    names.update({pid: p.name for pid, p in profiles.items()})
    return _Refs(names, profiles, tags=await device_tags.tags_by_device(db))


def _to_response(device: Device, refs: _Refs) -> DeviceResponse:
    resp = DeviceResponse.model_validate(device)
    profile = refs.profiles.get(device.credential_profile_id) if device.credential_profile_id else None
    cred = effective_credentials(device, profile)  # 接続と同じ関数で決める（表示と実際の接続を食い違わせない）
    resp.username = cred.username
    resp.has_enable_secret = bool(cred.enable_secret)
    resp.has_password = bool(cred.password)
    resp.has_private_key = bool(cred.private_key)
    if profile is not None:
        if profile.id not in refs.key_infos:
            refs.key_infos[profile.id] = key_info(profile)
        resp.key_info = refs.key_infos[profile.id]
    else:
        resp.key_info = key_info(cred)
    resp.jump_host_name = refs.names.get(device.jump_host_id) if device.jump_host_id else None
    resp.group_name = refs.names.get(device.group_id) if device.group_id else None
    resp.credential_profile_name = profile.name if profile is not None else None
    resp.tags = refs.tags.get(device.id, [])
    if not startup_check.enabled_for(device.platform):
        # 無効・対象外の機種は、以前の値が残っていても出さない（古い「未保存」を出し続けない）
        resp.startup_state = resp.startup_added = resp.startup_removed = resp.startup_checked_at = None
    return resp


def _validated_key(private_key: str, passphrase: str | None) -> str:
    try:
        load_private_key(private_key, passphrase)
    except PrivateKeyError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    return normalize_private_key(private_key)


async def _check_jump_host(db: AsyncSession, jump_host_id: str | None) -> None:
    if jump_host_id and not await db.get(JumpHost, jump_host_id):
        raise HTTPException(status_code=422, detail="指定された踏み台サーバが存在しません")


async def _check_profile(db: AsyncSession, profile_id: str) -> CredentialProfile:
    profile = await db.get(CredentialProfile, profile_id)
    if not profile:
        raise HTTPException(status_code=422, detail="指定された認証情報プロファイルが存在しません")
    return profile


async def _require_profile_use(db: AsyncSession, user, profile: CredentialProfile, access=None) -> None:
    """このプロファイルを機器に割り当ててよいか（所有者・管理グループ・使用を許可されたグループ）。
    access は読み込み済みの権限（CSV 取り込みが 1 台ごとに全件を読み直さないため）"""
    if not (access or await profile_access.load(db, user)).can_use(profile):
        raise HTTPException(status_code=403, detail=profile_access.deny_use(profile.name))


def _notify_profile_owner(background: BackgroundTasks, profile: CredentialProfile, user, what: str,
                          devices: list[str]) -> None:
    """自分以外がプロファイルを機器に割り当てた・接続先を変えたときに、所有者へ知らせる"""
    if profile.owner_id and profile.owner_id != user.id:
        names = "、".join(devices[:10]) + (f" ほか {len(devices) - 10} 台" if len(devices) > 10 else "")
        background.add_task(
            notify_profile_owner, profile.owner_id, f"認証情報プロファイル「{profile.name}」{what}",
            f"{user.username} さんが、あなたが所有する認証情報プロファイル「{profile.name}」{what}。",
            [("操作した人", user.username), ("機器", names)])


async def _check_group(db: AsyncSession, group_id: str | None) -> None:
    if group_id and not await db.get(DeviceGroup, group_id):
        raise HTTPException(status_code=422, detail="指定されたグループが存在しません")


async def _get_or_404(db: AsyncSession, device_id: str) -> Device:
    device = await db.get(Device, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


async def _flush_or_409(db: AsyncSession) -> None:
    """機器の行を書き出す（同じ名前の機器が既にあれば 409。タグを付ける前に呼ぶ）"""
    try:
        await db.flush()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前のデバイスが既に登録されています") from e
    except StaleDataError as e:  # 更新と削除の行き違い（更新する行がもう無い）
        await db.rollback()
        raise HTTPException(status_code=404, detail="Device not found") from e


async def _refresh_or_404(db: AsyncSession, device: Device) -> None:
    """保存後に読み直す。直後に別の操作で削除されていたら 404（更新自体は保存されたあとに消えたことになる）"""
    device_id = device.id  # 失敗後は属性が期限切れで読めないので、先に控える
    try:
        await db.refresh(device)
    except InvalidRequestError as e:
        # 行が無くなった場合だけ 404。ほかの原因（セッションの状態の誤りなど）は元の例外のまま上げる
        if (await db.execute(select(Device.id).where(Device.id == device_id))).first():
            raise
        raise HTTPException(status_code=404, detail="Device not found") from e


async def _apply_tags(db: AsyncSession, device: Device, tags: list[str]) -> None:
    await _flush_or_409(db)
    try:
        await device_tags.set_device_tags(db, device.id, tags)
    except device_tags.TagLimitError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


async def _commit_or_409(db: AsyncSession) -> None:
    try:
        await db.commit()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前のデバイスが既に登録されています") from e
    except StaleDataError as e:  # 更新と削除の行き違い
        await db.rollback()
        raise HTTPException(status_code=404, detail="Device not found") from e


@dataclass
class DeviceFilter:
    """一覧・台帳 CSV の絞り込みの引数（すべて任意。無ければ全件）"""

    tag: list[str]
    tag_mode: str
    location: str | None
    owner: str | None


def device_filter(
    tag: list[str] = Query([], max_length=device_tags.MAX_TAGS_PER_INPUT,
                           description="タグ（複数可。全角半角・大文字小文字は同一視）"),
    tag_mode: Literal["all", "any"] = Query("all", description="all: すべてのタグを持つ（AND）、any: どれかを持つ（OR）"),
    location: str | None = Query(None, max_length=200, description="設置場所の部分一致"),
    owner: str | None = Query(None, max_length=200, description="担当の部分一致"),
) -> DeviceFilter:
    return DeviceFilter(tag, tag_mode, location, owner)


def _filter_devices(devices: list[Device], refs: _Refs, f: DeviceFilter) -> list[Device]:
    keys = list(dict.fromkeys(k for k in (device_tags.query_key(t) for t in f.tag) if k))
    if not (keys or f.location or f.owner):
        return devices
    return [d for d in devices
            if device_tags.match_tags(refs.tags.get(d.id, []), keys, f.tag_mode)
            and device_tags.contains_text(d.location, f.location or "")
            and device_tags.contains_text(d.owner, f.owner or "")]


@router.get("/", response_model=list[DeviceResponse], dependencies=[Depends(require(Perm.DEVICE_READ))])
async def list_devices(
    response: Response,
    f: DeviceFilter = Depends(device_filter),
    limit: int | None = Query(None, ge=1, le=500, description="返す件数（1〜500）。省略すると offset 以降をすべて返す"),
    offset: int | None = Query(None, ge=0, le=100_000, description="読み飛ばす件数。省略すると先頭から"),
    db: AsyncSession = Depends(get_db),
):
    """機器の一覧（名前順）。tag（複数・既定は AND、tag_mode=any で OR）・location・owner（部分一致）で絞り込める。

    limit・offset を指定すると、絞り込んだあとの並びから切り出す。このときだけ、応答のヘッダー X-Total-Count に
    絞り込み後の全件数を入れる（本文は今までどおり配列）。どちらも省略すると全件（ヘッダーなし）
    """
    # 名前は一意なので、並びは同じ値でぶれない（id を足す必要はない）
    result = await db.execute(select(Device).order_by(Device.name))
    refs = await _refs(db)
    devices = _filter_devices(list(result.scalars().all()), refs, f)
    if limit is not None or offset is not None:
        response.headers["X-Total-Count"] = str(len(devices))
        start = offset or 0
        devices = devices[start:start + limit] if limit is not None else devices[start:]
    return [_to_response(d, refs) for d in devices]


@router.get("/export", dependencies=[Depends(require(Perm.DEVICE_READ))])
async def export_devices(f: DeviceFilter = Depends(device_filter), db: AsyncSession = Depends(get_db),
                         audit: Audit = Depends(get_audit)):
    """機器台帳を CSV で出力する（認証情報は含めない。認証情報プロファイルは名前だけ出す）。一覧と同じ絞り込みができる"""
    refs = await _refs(db)
    devices = _filter_devices(list((await db.execute(select(Device).order_by(Device.name))).scalars().all()), refs, f)
    names, tag_map = refs.names, refs.tags
    audit("device.export", detail={"rows": len(devices)})
    await db.commit()
    header = ["名前", "ホスト / IP", "ポート", "グループ", "機種", "モデル", "シリアル番号", "OS バージョン",
              "機器側のホスト名", f"機器情報の取得日時（{settings.TIMEZONE}）", "踏み台", "認証情報プロファイル",
              "有効", "説明", "設置場所", "担当", "タグ"]
    rows = [[d.name, d.hostname, d.port, names.get(d.group_id), PLATFORMS[d.platform].label if d.platform in PLATFORMS
             else d.platform, d.model, d.serial_number, d.os_version, d.reported_hostname, d.inventory_at,
             names.get(d.jump_host_id), names.get(d.credential_profile_id), d.is_active, d.description,
             d.location, d.owner, ";".join(tag_map.get(d.id, []))]
            for d in devices]
    return csv_response(header, rows, export_name("devices"))


@router.post(
    "/",
    response_model=DeviceResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require(Perm.DEVICE_WRITE))],
)
async def create_device(payload: DeviceCreate, background: BackgroundTasks, db: AsyncSession = Depends(get_db),
                        audit: Audit = Depends(get_audit)):
    data = payload.model_dump()
    tags = data.pop("tags") or []
    if tags:
        await device_tags.lock_tag_writes(db)  # 機器の行を書く前に取る（ロックの順序を揃える）
    data["credential_profile_id"] = data.get("credential_profile_id") or None
    profile = None
    if data["credential_profile_id"]:
        # プロファイルを使う機器は、機器側の認証情報を保存しない（送られてきても捨てる）
        profile = await _check_profile(db, data["credential_profile_id"])
        await _require_profile_use(db, audit.user, profile)
        for f in CREDENTIAL_FIELDS:
            data[f] = None
    else:
        for f in ("password", "enable_secret", "key_passphrase"):
            data[f] = data.get(f) or None
        if data.get("private_key"):
            data["private_key"] = _validated_key(data["private_key"], data["key_passphrase"])
        else:
            data["private_key"] = data["key_passphrase"] = None
    data["jump_host_id"] = data.get("jump_host_id") or None
    await _check_jump_host(db, data["jump_host_id"])
    data["group_id"] = data.get("group_id") or None
    await _check_group(db, data["group_id"])
    device = Device(id=str(uuid.uuid4()), **data)
    db.add(device)
    audit("device.create", target_type="device", target_id=device.id, target_name=device.name,
          detail={"hostname": device.hostname, "platform": device.platform, "port": device.port,
                  "username": device.username, "jump_host_id": device.jump_host_id, "group_id": device.group_id,
                  **{k: v for k, v in (("location", device.location), ("owner", device.owner), ("tags", tags)) if v},
                  **({"credential_profile": profile.name, "auth": ["credential_profile"]} if profile else
                     {"auth": [k for k in ("password", "private_key") if data.get(k)]})})
    if tags:
        await _apply_tags(db, device, tags)
    await _commit_or_409(db)
    await db.refresh(device)
    if profile is not None:
        _notify_profile_owner(background, profile, audit.user, "が機器に割り当てられました", [device.name])
    return _to_response(device, await _refs(db))


class DeviceDefaults(BaseModel):
    read_timeout: int


class PlatformInfo(BaseModel):
    id: str
    label: str
    vendor: str
    icon: str
    supports_enable: bool
    note: str | None = None
    inventory: bool = False  # 機器台帳（モデル・シリアル番号など）の自動取得に対応しているか


# 注意: "/defaults" "/platforms" "/collect/all" "/import" は "/{device_id}" 系より先に定義する
@router.get("/import/template", dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def import_template():
    """CSV 一括登録のひな形（見出しは台帳 CSV とそろえ、認証情報の列を足したもの）"""
    header, rows = device_import.template_rows()
    return csv_response(header, rows, "device_import_template.csv")


@router.post("/import", dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def import_devices(
    background: BackgroundTasks,
    file: UploadFile = File(...),
    dry_run: bool = Form(True),  # 既定は確認だけ（うっかり登録しないように）
    skip_errors: bool = Form(False),  # True: エラーの行を飛ばして正しい行だけ登録する
    # 既にある機器と名前が同じ行の扱い。update は CSV の値で更新する（空の欄は変えない）
    on_duplicate: Literal["skip", "error", "update"] = Form("skip"),
    create_groups: bool = Form(False),  # True: CSV にあって登録されていないグループ名を新しく作る
    # 確認の応答の plan_digest をそのまま返す。本登録で検証し直した結果の行ごとの扱いと 1 行でも違えば 409。
    # 省略すると照合しない（API を直接使う人向け。画面は必ず送る）
    expected_plan: str | None = Form(None, pattern=r"^[0-9a-f]{64}$"),
    db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
):
    """CSV から機器をまとめて登録・更新する。dry_run=true は確認だけで DB を変えない

    本登録でも必ず検証し直す（確認から登録までの間に機器が増えることがあるため）。
    expected_plan（確認の応答の plan_digest）を送ると、検証し直した結果の行ごとの扱い（新規・更新・スキップ・
    エラーと更新対象の機器）が確認時と違えば 409 にして何も登録しない。省略すると照合しない
    全体で 1 つのトランザクション（途中で失敗したら何も変わらない）。
    更新は 1 台ずつの編集（PUT）と同じ検証・権限の確認・監査ログを通す。
    結果・エラー・監査ログにはパスワードなどの認証情報を入れない
    """
    raw = await file.read(device_import.MAX_IMPORT_BYTES + 1)
    if len(raw) > device_import.MAX_IMPORT_BYTES:
        raise HTTPException(status_code=422, detail="ファイルが大きすぎます（1MB まで）。ファイルを分けてください")
    try:
        text, encoding = device_import.decode(raw)
        parsed = device_import.parse(text)
    except device_import.ImportFormatError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    csv_sha256 = hashlib.sha256(raw).hexdigest()
    del raw, text
    # 本登録が止まったときに残す失敗の記録。rollback の前に作る（まだセッションには足さない）
    # （rollback のあとは利用者の属性が読めないので、必要な値を先に取っておく）
    _tok = getattr(audit.user, "api_token", None)
    actor = SimpleNamespace(id=audit.user.id, username=audit.user.username,
                            api_token=SimpleNamespace(name=_tok.name) if _tok is not None else None)
    actor_ip = audit.ip

    async def fail(results_count: int, cause: str, status_code: int) -> None:
        """本登録を止めたことを、失敗として監査ログに 1 件残す（CSV の中身・パスワード・照合の値は入れない）。
        取り込みの途中の変更は破棄してから書く"""
        await db.rollback()
        reason = ("確認のあとで状況が変わった" if cause != "error" else "取り込みの途中で検証に失敗した")
        fail_log = make_log(  # via_token（API トークン経由）も make_log が付ける
            "device.import", user=actor, ip=actor_ip, success=False,
            detail={"reason": reason, "cause": cause, "status": status_code, "rows": results_count,
                    "on_duplicate": on_duplicate, "create_groups": create_groups, "skip_errors": skip_errors,
                    "encoding": encoding})
        try:
            db.add(fail_log)
            await db.commit()
        except Exception:  # 記録できなくても、元のエラー（409 など）をそのまま返す
            await db.rollback()
            logger.warning("CSV 一括登録の失敗の記録を保存できませんでした", exc_info=True)
    access = await profile_access.load(db, audit.user)
    all_profiles = (await db.execute(select(CredentialProfile))).scalars().all()
    usable = {p.id for p in all_profiles if access.can_use(p)}
    results = await device_import.validate(db, parsed, on_duplicate, usable, create_groups)
    counts = {s: sum(r.status == s for r in results) for s in ("ok", "update", "error", "skip")}
    digest = device_import.plan_digest(results, csv_sha256, on_duplicate, create_groups)
    if not dry_run and expected_plan is not None and expected_plan != digest:
        await fail(len(results), "plan_changed", 409)
        raise HTTPException(
            status_code=409,
            detail="確認のあとで機器の登録状況が変わったので、何も登録していません。もう一度「内容を確認」からやり直してください")
    # 作られるグループ名（エラーでない行のものを、表記のゆれをまとめて 1 つずつ）
    new_groups: dict[str, str] = {}
    for r in results:
        if r.new_group and r.status in ("ok", "update"):
            new_groups.setdefault(device_import._norm(r.new_group), r.new_group)
    created: list[Device] = []
    updated: list[Device] = []
    made_groups: dict[str, DeviceGroup] = {}
    tags_to_set: list[tuple[str, list[str]]] = []
    assigned: list[tuple[CredentialProfile, str]] = []  # 通知用（プロファイル, 機器名）
    retargeted: list[tuple[CredentialProfile, str]] = []
    changed_rows = counts["ok"] + counts["update"]
    if not dry_run and changed_rows and (skip_errors or not counts["error"]):
        try:
            if any(r.data and r.data.get("tags") for r in results):
                await device_tags.lock_tag_writes(db)
            if new_groups:
                last = (await db.execute(select(func.max(DeviceGroup.sort_order)))).scalar() or 0
                for i, (key, gname) in enumerate(new_groups.items(), 1):
                    g = DeviceGroup(id=str(uuid.uuid4()), name=gname, description=None, color=None, sort_order=last + i)
                    db.add(g)
                    made_groups[key] = g
                    audit("device_group.create", target_type="device_group", target_id=g.id, target_name=g.name,
                          detail={"via": "csv"})
            for r in results:
                if r.status != "ok" or r.data is None:
                    continue
                data = {**r.data, "private_key": None, "key_passphrase": None}
                if r.new_group:
                    data["group_id"] = made_groups[device_import._norm(r.new_group)].id
                row_tags = data.pop("tags", None) or []
                data["enable_secret"] = data.get("enable_secret") or None
                if data.get("credential_profile_id"):
                    for f in CREDENTIAL_FIELDS:
                        data[f] = None  # プロファイルを使う行は、機器側の認証情報を保存しない
                device = Device(id=str(uuid.uuid4()), **data)
                db.add(device)
                created.append(device)
                if row_tags:
                    tags_to_set.append((device.id, row_tags))
                auth = ({"credential_profile": r.credential_profile, "auth": ["credential_profile"]}
                        if device.credential_profile_id else {"auth": ["password"]})
                audit("device.create", target_type="device", target_id=device.id, target_name=device.name,
                      detail={"hostname": device.hostname, "platform": device.platform, "port": device.port,
                              "username": device.username, "jump_host_id": device.jump_host_id,
                              "group_id": device.group_id, **auth, "via": "csv",
                              **{k: v for k, v in (("location", device.location), ("owner", device.owner),
                                                   ("tags", row_tags)) if v}})
            retry = ("ほかの操作で同じ名前の機器・グループが登録されました。"
                     "もう一度「内容を確認」からやり直してください")
            stale = "ほかの操作で機器が変更・削除されました。もう一度「内容を確認」からやり直してください"
            try:
                await db.flush()  # グループ・新規の機器を先に書く（同時の操作との衝突をここで 409 にする）
            except IntegrityError as e:
                await db.rollback()
                raise HTTPException(status_code=409, detail=retry) from e
            for r in results:
                if r.status != "update" or r.data is None or r.device_id is None:
                    continue
                fields = dict(r.data)
                if r.new_group:
                    fields["group_id"] = made_groups[device_import._norm(r.new_group)].id
                try:
                    # 1 台ずつの編集（PUT）と同じ処理。パスワードが空の行は変えない
                    device, assigned_profile, kept_profile = await _apply_device_update(
                        db, r.device_id, DeviceUpdate.model_validate(fields), audit, extra_audit={"via": "csv"},
                        access=access)
                    await db.flush()  # 失敗を、この行の適用の中で受ける（次の行や最後の commit に持ち越さない）
                except IntegrityError as e:
                    await db.rollback()
                    raise HTTPException(status_code=409, detail=retry) from e
                except StaleDataError as e:  # 更新する機器が、ほかの操作で変更・削除された
                    await db.rollback()
                    raise HTTPException(status_code=409, detail=stale) from e
                except HTTPException as e:
                    await db.rollback()
                    if e.status_code == 409:  # 同時の操作との衝突（_flush_or_409 など）。更新の行のせいではない
                        raise HTTPException(status_code=409, detail=retry) from e
                    if e.status_code == 404:  # 更新する機器が、確認のあとに削除された
                        raise HTTPException(status_code=409, detail=stale) from e
                    raise HTTPException(status_code=e.status_code,
                                        detail=f"{r.line} 行目（{r.name}）: {e.detail}。何も変更していません") from e
                updated.append(device)
                if assigned_profile is not None:
                    assigned.append((assigned_profile, device.name))
                elif kept_profile is not None:
                    retargeted.append((kept_profile, device.name))
            audit("device.import", detail={"rows": len(results), "created": len(created), "updated": len(updated),
                                           "skipped": counts["skip"], "errors": counts["error"],
                                           "skip_errors": skip_errors, "on_duplicate": on_duplicate,
                                           "create_groups": create_groups,
                                           "groups": [g.name for g in made_groups.values()][:30], "encoding": encoding,
                                           "names": [d.name for d in created[:30]],
                                           "updated_names": [d.name for d in updated[:30]]})
            try:
                for device_id, row_tags in tags_to_set:
                    await device_tags.set_device_tags(db, device_id, row_tags)
            except device_tags.TagLimitError as e:
                await db.rollback()
                raise HTTPException(status_code=422, detail=f"{e}。もう一度「内容を確認」からやり直してください") from e
            except IntegrityError as e:
                await db.rollback()
                raise HTTPException(status_code=409, detail=retry) from e
            except StaleDataError as e:
                await db.rollback()
                raise HTTPException(status_code=409, detail=stale) from e
            try:
                await db.commit()
            except IntegrityError as e:
                await db.rollback()
                raise HTTPException(status_code=409, detail=retry) from e
            except StaleDataError as e:
                await db.rollback()
                raise HTTPException(status_code=409, detail=stale) from e
        # try の範囲は commit まで。止まったのが HTTPException（409・422 など）のときだけ、失敗として残してから返す。
        # commit のあとの通知の失敗や、HTTPException 以外の例外（500 系）では、失敗の記録は残さない
        except HTTPException as e:
            await fail(len(results), "conflict" if e.status_code == 409 else "error", e.status_code)
            raise
        for p in all_profiles:  # ほかの人のプロファイルを割り当てたら、所有者へ知らせる
            names = [d.name for d in created if d.credential_profile_id == p.id]
            names += [n for pr, n in assigned if pr.id == p.id]
            if names:
                _notify_profile_owner(background, p, audit.user, "が機器に割り当てられました（CSV 取り込み）", names)
            moved = [n for pr, n in retargeted if pr.id == p.id]
            if moved:
                _notify_profile_owner(background, p, audit.user, "を使う機器の接続先が変更されました（CSV 取り込み）", moved)
    return {
        "dry_run": dry_run, "encoding": encoding, "total": len(results), **counts,
        "created": len(created), "updated": len(updated), "registered": bool(created or updated),
        "groups_to_create": list(new_groups.values()), "groups_created": len(made_groups),
        "ignored_columns": parsed.ignored_columns, "plan_digest": digest,
        "format": "tsv" if parsed.delimiter == "\t" else "csv",
        "rows": [r.public() for r in results],
    }


@router.get("/defaults", response_model=DeviceDefaults, dependencies=[Depends(require(Perm.DEVICE_READ))])
async def device_defaults():
    """画面表示用の既定値（応答待ち時間など）"""
    return DeviceDefaults(read_timeout=settings.SSH_READ_TIMEOUT)


@router.get("/collect-status", dependencies=[Depends(require(Perm.DEVICE_READ))])
async def collect_status(db: AsyncSession = Depends(get_db)):
    """機器ごとの収集の状態。デバイス管理の画面が数秒おきに読む

    active: いま動いている機器だけ（queued=待ち / running=収集中 / retry=再試行待ち）
    last  : 最後の収集の結果（一度も収集していない機器は含まない）
    """
    ids = (await db.execute(select(Device.id))).scalars().all()
    active: dict[str, dict] = {}
    available = True
    if ids:
        try:
            raws = await login_limit.client().mget([collect_state.key(i) for i in ids])
        except RedisError:  # Redis が使えないときは「動いているかは分からない」として、最後の結果だけ返す
            raws, available = [], False
        now = datetime.now().timestamp()
        for device_id, raw in zip(ids, raws, strict=False):
            v = collect_state.parse(raw)
            if v:
                active[device_id] = {"state": v["state"], "seconds": max(0, int(now - float(v.get("since") or now))),
                                     "triggered_by": v.get("triggered_by")}
    latest = select(CollectLog.device_id, func.max(CollectLog.started_at).label("at")).group_by(
        CollectLog.device_id).subquery()
    logs = (await db.execute(select(CollectLog).join(
        latest, (CollectLog.device_id == latest.c.device_id) & (CollectLog.started_at == latest.c.at)))).scalars().all()
    last = {log.device_id: {"status": log.status, "at": log.finished_at or log.started_at,
                            "message": (log.message or "")[:300] or None} for log in logs}
    return {"active": active, "last": last, "available": available}


class TagCount(BaseModel):
    id: str
    name: str
    device_count: int
    # 設定（メンテナンス時間帯・スケジュール・通知設定）から参照されている数。タグの管理（機器の編集の権限）でだけ使うので、
    # その権限が無い人には 0（ほかの利用者の通知設定があることを、件数からも出さない）
    setting_count: int = 0


@router.get("/tags", response_model=list[TagCount], dependencies=[Depends(require(Perm.DEVICE_READ))])
async def list_tags(db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)):
    """タグと機器数・設定からの参照の数（入力の候補・タグの管理用。名前順）。機器 0 台でも、設定が参照していれば返す。
    設定からの参照の数は、機器の編集の権限（タグの管理）を持つ人にだけ返す（ほかの人には 0。行そのものは候補として返す）"""
    rows = await device_tags.tag_counts(db)
    if Perm.DEVICE_WRITE not in effective_permissions(user):
        rows = [{**r, "setting_count": 0} for r in rows]
    return rows


class TagBulkRequest(BaseModel):
    """複数の機器へのタグの付け外し（add を付け、remove を外す。どちらかは必須）"""

    model_config = ConfigDict(extra="forbid")
    device_ids: Annotated[list[str], Field(min_length=1, max_length=1000)]
    add: Annotated[list[str], Field(max_length=device_tags.MAX_TAGS_PER_INPUT)] = []
    remove: Annotated[list[Annotated[str, Field(max_length=100)]], Field(max_length=device_tags.MAX_TAGS_PER_INPUT)] = []

    @model_validator(mode="after")
    def _check(self):
        self.add = device_tags.normalize_tags(self.add)
        # 外すほうは、使えない文字などの検査をしない（今ある名前を指定できればよい）。1 つ 100 文字まで（上の型）
        self.remove = list(dict.fromkeys(r for r in (re.sub(r"\s+", " ", t.strip()) for t in self.remove) if r))
        if not self.add and not self.remove:
            raise ValueError("付けるタグか外すタグを指定してください")
        if {device_tags.tag_key(t) for t in self.add} & {device_tags.tag_key(t) for t in self.remove}:
            raise ValueError("同じタグを付けると同時に外すことはできません")
        return self


@router.post("/tags/bulk", dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def bulk_tags(payload: TagBulkRequest, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    """選んだ機器にタグをまとめて付け外しする。上限を超える機器があれば、何も変えずに 422（どの機器かを返す）"""
    await device_tags.lock_tag_writes(db)
    try:
        result = await device_tags.bulk_change_tags(db, payload.device_ids, payload.add, payload.remove)
    except device_tags.BulkTagNotFound as e:
        await db.rollback()
        raise HTTPException(status_code=404, detail=f"存在しない機器があります（{len(e.missing)} 台）") from e
    except device_tags.BulkTagLimitError as e:
        await db.rollback()
        raise HTTPException(status_code=422, detail={"message": str(e), "over_limit": e.over}) from e
    except device_tags.TagLimitError as e:
        await db.rollback()
        raise HTTPException(status_code=422, detail=str(e)) from e
    names = result["device_names"]
    audit("device.tags_bulk", target_type="device",
          detail={"devices": result["devices"], "changed": result["changed"],
                  "device_names": names[:10], **({"device_more": len(names) - 10} if len(names) > 10 else {}),
                  **{k: v for k, v in (("add", payload.add), ("remove", result["removed"])) if v}})
    await db.commit()
    return {"devices": result["devices"], "changed": result["changed"]}


class TagRename(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str

    @field_validator("name", mode="after")
    @classmethod
    def _norm(cls, v: str) -> str:
        tags = device_tags.normalize_tags([v])
        if not tags:
            raise ValueError("タグの名前を入力してください")
        return tags[0]


@router.patch("/tags/{tag_id}", dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def rename_tag(tag_id: str, payload: TagRename, db: AsyncSession = Depends(get_db),
                     audit: Audit = Depends(get_audit)):
    """タグの名前（表記）を変える。同じとみなされる別のタグがあれば統合する（その表記が残る）"""
    await device_tags.lock_tag_writes(db)
    try:
        result = await device_tags.rename_tag(db, tag_id, payload.name)
    except device_tags.TagNotFound as e:
        await db.rollback()
        raise HTTPException(status_code=404, detail="タグが見つかりません") from e
    audit("device.tag_rename", target_type="tag", target_id=result["id"], target_name=result["name"],
          detail={"from": result["from"], "to": payload.name, "merged": result["merged"],
                  "devices": result["device_count"], "settings": result["settings_moved"]})
    await db.commit()
    return result


@router.get("/platforms", response_model=list[PlatformInfo], dependencies=[Depends(require(Perm.DEVICE_READ))])
async def list_platforms():
    """対応プラットフォームの一覧（画面の選択肢・表示名・構成図の既定アイコンに使う）"""
    return [
        PlatformInfo(id=k, label=v.label, vendor=v.vendor, icon=v.icon, supports_enable=v.supports_enable, note=v.note,
                     inventory=inventory.supported(k))
        for k, v in PLATFORMS.items()
    ]


@router.post("/collect/all", dependencies=[Depends(require(Perm.COLLECT))])
async def trigger_collect_all(db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    """全デバイスのコンフィグ収集をトリガー"""
    task = collect_all_devices.delay("manual", audit.user.username)
    # task_id で、アクティビティログの収集結果（各機器）とつながる
    audit("collect.run", target_type="device", target_name="全機器", detail={"task_id": task.id})
    await db.commit()
    return {"task_id": task.id, "status": "queued"}


@router.get("/{device_id}", response_model=DeviceResponse, dependencies=[Depends(require(Perm.DEVICE_READ))])
async def get_device(device_id: str, db: AsyncSession = Depends(get_db)):
    return _to_response(await _get_or_404(db, device_id), await _refs(db))


@router.get("/{device_id}/startup-diff", dependencies=[Depends(require(Perm.CONFIG_READ))])
async def get_startup_diff(device_id: str, response: Response, db: AsyncSession = Depends(get_db),
                           user: User = Depends(get_current_user)):
    """startup-config → running-config の差分（保存されていない変更）。コンフィグの中身なので閲覧権限が要る

    閲覧者には、保存してある本物の差分の行を伏せて返す（redacted: true）
    """
    device = await _get_or_404(db, device_id)
    response.headers["Cache-Control"] = "no-store"
    if not startup_check.enabled_for(device.platform):
        return {"state": None, "added": None, "removed": None, "diff": None, "checked_at": None}
    await db.refresh(device, ["startup_diff"])  # 差分は一覧では読み込まない（deferred）。ここでだけ読む
    diff = device.startup_diff if device.startup_state == "unsaved" else None
    redact = not can_read_secrets(user)
    if redact and diff:
        diff = await redact_or_fail(redact_diff, diff, device.platform)
    out = {"state": device.startup_state, "added": device.startup_added, "removed": device.startup_removed,
           "diff": diff, "checked_at": device.startup_checked_at}
    if redact:
        out["redacted"] = True
        response.headers[REDACTED_HEADER] = "true"
    return out


@router.put("/{device_id}", response_model=DeviceResponse, dependencies=[Depends(require(Perm.DEVICE_WRITE))])
async def update_device(
    device_id: str, payload: DeviceUpdate, background: BackgroundTasks, db: AsyncSession = Depends(get_db),
    audit: Audit = Depends(get_audit),
):
    device, profile, kept_profile = await _apply_device_update(db, device_id, payload, audit)
    await _commit_or_409(db)
    await _refresh_or_404(db, device)
    if profile is not None:
        _notify_profile_owner(background, profile, audit.user, "が機器に割り当てられました", [device.name])
    elif kept_profile is not None:
        _notify_profile_owner(background, kept_profile, audit.user, "を使う機器の接続先が変更されました", [device.name])
    return _to_response(device, await _refs(db))


async def _apply_device_update(
    db: AsyncSession, device_id: str, payload: DeviceUpdate, audit: Audit, extra_audit: dict | None = None,
    access=None,
) -> tuple[Device, CredentialProfile | None, CredentialProfile | None]:
    """機器 1 台の更新（検証・権限の確認・監査ログ）。コミットはしない（PUT と CSV 取り込みで共通）

    戻り値: (機器, 新しく割り当てたプロファイル, 使い続けるプロファイルで接続先を変えたときのプロファイル)。
    呼び出し側がコミットしたあと、所有者へ知らせる
    """
    device = await _get_or_404(db, device_id)
    data = payload.model_dump(exclude_unset=True)
    new_tags = data.get("tags")  # None（未指定）なら変更しない。[] なら全部外す
    if new_tags is None:
        data.pop("tags", None)
    else:
        await device_tags.lock_tag_writes(db)  # 機器の行を書く前に取る（ロックの順序を揃える）
        # ロックを待つ間に、同じ機器が削除されることがある（更新と削除の行き違い）。取れたあとで確かめ直す
        if not (await db.execute(select(Device.id).where(Device.id == device_id))).first():
            raise HTTPException(status_code=404, detail="Device not found")
    profile = None
    if "credential_profile_id" in data:
        data["credential_profile_id"] = data["credential_profile_id"] or None
        if data["credential_profile_id"]:
            profile = await _check_profile(db, data["credential_profile_id"])
    use_profile = data.get("credential_profile_id", device.credential_profile_id)
    leaving_profile = bool(device.credential_profile_id) and not use_profile
    assigning = bool(profile) and profile.id != device.credential_profile_id
    if assigning:
        await _require_profile_use(db, audit.user, profile, access)
    # プロファイルを使い続ける機器の接続先（ホスト・ポート・踏み台）を変えるのも「使用」に当たる。
    # 接続先を書き換えると、次の接続でプロファイルのパスワードがそこへ送られるため
    retarget = [k for k in ("hostname", "port") if data.get(k) is not None and data[k] != getattr(device, k)]
    if "jump_host_id" in data and (data["jump_host_id"] or None) != device.jump_host_id:
        retarget.append("jump_host_id")  # 踏み台の付け替え・取り外し
    kept_profile = None
    if retarget and use_profile and use_profile == device.credential_profile_id:
        kept_profile = await _check_profile(db, use_profile)
        await _require_profile_use(db, audit.user, kept_profile, access)
    if use_profile:
        # プロファイルを使う機器では、機器側の認証情報の入力は使わない（保存もしない）
        for f in (*CREDENTIAL_FIELDS, "clear_password", "clear_private_key", "clear_enable_secret"):
            data.pop(f, None)
    detail = changed_fields(data, {"password", "private_key", "key_passphrase", "enable_secret"})
    if "credential_profile_id" in data:
        detail["credential_profile"] = profile.name if profile else None  # 付け替えを名前でも残す
    audit("device.update", target_type="device", target_id=device.id, target_name=device.name,
          detail={**detail, **(extra_audit or {})})
    clear_enable = data.pop("clear_enable_secret", False)
    clear_password = data.pop("clear_password", False)
    clear_key = data.pop("clear_private_key", False)
    new_key = data.pop("private_key", None)
    new_passphrase = data.pop("key_passphrase", None)
    for secret_field in ("password", "enable_secret"):
        if not data.get(secret_field):
            data.pop(secret_field, None)
    if "jump_host_id" in data:
        data["jump_host_id"] = data["jump_host_id"] or None
        await _check_jump_host(db, data["jump_host_id"])
    if "group_id" in data:
        data["group_id"] = data["group_id"] or None
        await _check_group(db, data["group_id"])
    data.pop("tags", None)  # タグは中間の表に書く（下）。監査ログの detail には上で入れてある
    for k, v in data.items():
        if v is None and k in ("name", "hostname", "platform", "port", "username", "is_active"):
            continue  # 必須項目に null は入れない
        setattr(device, k, v)
    if clear_enable:
        device.enable_secret = None
    if clear_password:
        device.password = None
    if clear_key:
        device.private_key = None
        device.key_passphrase = None
    elif new_key:
        device.private_key = _validated_key(new_key, new_passphrase or None)
        device.key_passphrase = new_passphrase or None
    elif new_passphrase and device.private_key:
        _validated_key(device.private_key, new_passphrase)  # 鍵はそのままでパスフレーズだけ変更
        device.key_passphrase = new_passphrase
    if use_profile:
        # 古い秘密の値を残さない（プロファイルを外した後に、知らないうちに古い値で接続しないように）
        for f in CREDENTIAL_FIELDS:
            setattr(device, f, None)
    elif leaving_profile and (not device.username or not (device.password or device.private_key)):
        raise HTTPException(status_code=422, detail="認証情報プロファイルを外すときは、この機器のユーザー名と、"
                                                    "パスワードまたはSSH秘密鍵を入力してください")
    elif not device.username:
        raise HTTPException(status_code=422, detail="ユーザー名を入力してください")
    elif not device.password and not device.private_key:
        raise HTTPException(status_code=422, detail="パスワードとSSH秘密鍵の両方を削除することはできません")
    if new_tags is not None:
        await _apply_tags(db, device, new_tags)
    return device, (profile if assigning else None), kept_profile


@router.delete(
    "/{device_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require(Perm.DEVICE_WRITE))]
)
async def delete_device(device_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    """デバイスを削除する（Gitの履歴ディレクトリは監査用に残す）"""
    device = await _get_or_404(db, device_id)
    # 再検査（run_checks）と同じロックを、ほかの書き込みより前に取る（ロックの順序を揃えてデッドロック・外部キー違反を避ける）
    await lock_result_writes(db)
    await db.execute(delete(ComplianceResult).where(ComplianceResult.device_id == device.id))
    await db.execute(delete(ComplianceException).where(ComplianceException.device_id == device.id))
    await delete_device_monitoring(db, device.id)
    # 脆弱性の照合結果（SQLite では外部キーの CASCADE が効かないので明示して消す。照合と同じロックを先に取る）
    await lock_vuln_writes(db)
    await db.execute(delete(VulnMatch).where(VulnMatch.device_id == device.id))
    await db.execute(delete(ConfigComment).where(ConfigComment.device_id == device.id))
    await db.execute(delete(ConfigReview).where(ConfigReview.device_id == device.id))
    await db.execute(delete(ConfigBaseline).where(ConfigBaseline.device_id == device.id))
    # タグの付け外し（SQLite では外部キーの CASCADE が効かないので明示して消し、付いていないタグも消す）
    await device_tags.lock_tag_writes(db)
    await db.execute(delete(DeviceTag).where(DeviceTag.device_id == device.id))
    await device_tags.prune_unused(db)
    # コマンド実行の結果は機器名を残して、機器との結びつきだけ外す（SQLite では外部キーの SET NULL が効かない）
    await db.execute(update(CommandResult).where(CommandResult.device_id == device.id).values(device_id=None))
    await db.delete(device)
    audit("device.delete", target_type="device", target_id=device.id, target_name=device.name,
          detail={"hostname": device.hostname})
    await db.commit()


@router.post("/{device_id}/collect", dependencies=[Depends(require(Perm.COLLECT))])
async def trigger_collect(device_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    """単一デバイスのコンフィグ収集をトリガー（無効な機器は、一括・グループ・スケジュールと同じく収集しない）"""
    device = await _get_or_404(db, device_id)
    if not device.is_active:
        raise HTTPException(status_code=409,
                            detail="無効な機器は収集できません（機器の設定で「有効」にしてから収集してください）")
    owner = await run_in_threadpool(mark_collect_queued, device_id, "manual")
    # owner: スキップされたときに、この依頼が付けた「待ち」だけを消すための印
    task = collect_device_config.delay(device_id, "manual", audit.user.username, queued_token=owner)
    audit("collect.run", target_type="device", target_id=device.id, target_name=device.name,
          detail={"task_id": task.id})
    await db.commit()
    return {"task_id": task.id, "status": "queued"}
