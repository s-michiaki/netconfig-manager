"""構成図（トポロジー）API

構成図は複数作成できる。1つの構成図は「物理構成」（data）と「論理構成」（logical）の2枚のキャンバスを持ち、
それぞれの配置・接続線を TopologyData として丸ごと保存する。
- 機器ノード: 登録済みデバイスを参照（device_id）。収集状態を色で表示するため、状態も返す
- 非管理機器ノード（unmanaged）: 登録していない機器（ISPルーター・ハブ・PC など）。名前・補足は自由入力
- 装飾ノード: 雲（cloud）・テキスト（text）・グループ枠（group）
- 作図ノード（主に論理構成用）: 図形（shape: 四角・角丸・楕円・ひし形）・セグメント（segment: サブネット等の線）・
  中継点（point: 線の折り曲げ・分岐用）
- 保存は楽観ロック（version）。他の人が先に保存していたら 409 を返す（確認と +1 は条件付きの UPDATE で不可分）
"""
import json
import logging
import math
import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, StringConstraints, ValidationError, model_validator
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from app.api.compliance import violation_counts
from app.api.deps import require
from app.core.database import get_db
from app.core.permissions import Perm
from app.models.device import CollectLog, ConfigSnapshot, Device, JumpHost
from app.models.topology import EMPTY_TOPOLOGY, TopologyMap
from app.models.user import User
from app.services.audit import Audit, get_audit
from app.services.config_service import PLATFORMS

router = APIRouter()
logger = logging.getLogger(__name__)

MAX_NODES = 1000
MAX_EDGES = 3000

ElementId = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")]
Coord = Annotated[float, Field(ge=-1_000_000, le=1_000_000)]
Size = Annotated[float, Field(ge=10, le=10_000)]
Color = Annotated[str, StringConstraints(pattern=r"^#[0-9a-fA-F]{6}$")]
Label = Annotated[str, StringConstraints(max_length=500)]
Port = Annotated[str, StringConstraints(max_length=64)]
MapName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class TopologyNode(BaseModel):
    id: ElementId
    type: Literal["device", "unmanaged", "cloud", "text", "group", "shape", "segment", "point"]
    x: Coord
    y: Coord
    w: Size | None = None  # 雲・グループ枠・図形・セグメントの大きさ（機器ノードは固定）
    h: Size | None = None
    device_id: str | None = None  # type=device のときのみ
    label: Label | None = None  # 非管理機器の名前・装飾ノードの文字（機器ノードは登録済みの機器名を表示）
    # 機器・非管理機器の補足（IP・役割など。論理構成で「Lo0 10.0.0.1」等を書く用途）
    note: Annotated[str, StringConstraints(max_length=200)] | None = None
    color: Color | None = None  # 枠線・文字の色
    fill: Color | None = None  # 図形の塗り（半透明で描画）
    shape: Literal["rect", "rounded", "ellipse", "diamond"] | None = None  # 図形の形
    border_style: Literal["solid", "dashed", "dotted"] | None = None  # 図形の枠線
    font_size: Literal["s", "m", "l", "xl"] | None = None  # テキスト用
    # 機器アイコン（未指定なら、機器ノードはプラットフォームから自動: PAN-OS → firewall, JunOS → router,
    # 他 → switch。非管理機器ノードは other）
    icon: Literal[
        "switch", "l3switch", "router", "firewall", "server", "wireless",
        "pc", "printer", "phone", "camera", "storage", "other",
    ] | None = None


class TopologyEdge(BaseModel):
    id: ElementId
    source: ElementId
    target: ElementId
    source_port: Port | None = None
    target_port: Port | None = None
    label: Label | None = None
    color: Color | None = None
    line_style: Literal["solid", "dashed", "dotted"] | None = None
    arrow: Literal["none", "end", "start", "both"] | None = None  # 矢印
    routing: Literal["straight", "step", "curve"] | None = None  # 直線 / カギ線 / 曲線
    width: Literal["thin", "normal", "thick"] | None = None


class Viewport(BaseModel):
    x: Coord = 0
    y: Coord = 0
    zoom: Annotated[float, Field(ge=0.05, le=8)] = 1


class TopologyData(BaseModel):
    nodes: list[TopologyNode] = Field(default_factory=list, max_length=MAX_NODES)
    edges: list[TopologyEdge] = Field(default_factory=list, max_length=MAX_EDGES)
    viewport: Viewport | None = None  # 最後に保存したときの表示位置

    @model_validator(mode="after")
    def _check_refs(self):
        ids = [n.id for n in self.nodes]
        if len(ids) != len(set(ids)):
            raise ValueError("ノードIDが重複しています")
        edge_ids = [e.id for e in self.edges]
        if len(edge_ids) != len(set(edge_ids)):
            raise ValueError("接続線IDが重複しています")
        devices = [n.device_id for n in self.nodes if n.type == "device"]
        if any(not d for d in devices):
            raise ValueError("機器ノードには device_id が必要です")
        if len(devices) != len(set(devices)):
            raise ValueError("同じ機器を1つの構成図に複数配置することはできません")
        known = set(ids)
        for e in self.edges:
            if e.source not in known or e.target not in known:
                raise ValueError("接続線の端が存在しないノードを指しています")
            if e.source == e.target:
                raise ValueError("同じノード同士は接続できません")
        return self


class DeviceStatus(BaseModel):
    id: str
    name: str
    hostname: str
    platform: str
    icon: str = "switch"  # プラットフォームから決まる既定のアイコン
    is_active: bool
    jump_host_name: str | None = None
    # ok: 前回収集成功（変更なし） / changed: 前回収集で変更あり / failed: 前回収集失敗 / never: 未収集
    status: Literal["ok", "changed", "failed", "never"]
    last_collected_at: datetime | None = None
    last_message: str | None = None
    violations: int = 0  # コンプライアンス違反の数
    violation_severity: Literal["high", "medium", "low"] | None = None  # 違反の中で最も重いもの


class MapSummary(BaseModel):
    id: str
    name: str
    description: str | None
    version: int
    node_count: int  # 物理構成の要素数
    logical_node_count: int  # 論理構成の要素数
    device_count: int  # 配置済みの登録機器の数（物理・論理の合計、重複なし）
    updated_at: datetime | None
    updated_by: str | None


class MapDetail(BaseModel):
    id: str
    name: str
    description: str | None
    version: int
    updated_at: datetime | None
    updated_by: str | None
    data: TopologyData  # 物理構成
    logical: TopologyData  # 論理構成
    devices: dict[str, DeviceStatus]  # device_id → 状態（この構成図に置かれた機器のみ）


class MapCreate(BaseModel):
    name: MapName
    description: Annotated[str, StringConstraints(max_length=1000)] | None = None
    copy_from: str | None = None  # 既存の構成図を複製して作る場合、その ID


class MapUpdate(BaseModel):
    version: int  # 読み込んだときの version（楽観ロック）
    name: MapName | None = None
    description: Annotated[str, StringConstraints(max_length=1000)] | None = None
    data: TopologyData | None = None  # 物理構成（指定したときだけ更新）
    logical: TopologyData | None = None  # 論理構成（指定したときだけ更新）

    @model_validator(mode="before")
    @classmethod
    def _reject_non_finite(cls, value):
        """NaN・Infinity は先に 422 で断る。項目の検証に任せると、応答に入力値を載せられず 500 になる

        ValueError だと同じく入力値が応答に載るので、HTTPException を直接送出する
        """
        stack = [value]
        while stack:
            v = stack.pop()
            if isinstance(v, float) and not math.isfinite(v):
                raise HTTPException(status_code=422, detail="数値に NaN・Infinity は使えません")
            if isinstance(v, dict):
                stack.extend(v.values())
            elif isinstance(v, list):
                stack.extend(v)
        return value


# ---------------------------------------------------------------- helpers


def _error_summary(e: Exception) -> str:
    """ログ用の要約。検証の失敗は件数と先頭 5 件の場所・理由だけ（入力の値は出さない。壊れたノードが多くても長くしない）"""
    if not isinstance(e, ValidationError):
        return str(e)
    errors = e.errors(include_url=False, include_context=False, include_input=False)
    head = "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in errors[:5])
    return f"{len(errors)} 件のエラー（先頭: {head}）"


def _parse(m: TopologyMap, raw: str | None, label: str) -> TopologyData:
    """保存データを読む。読めないときは空の図にせずエラーにする（空の図を編集して保存すると元のデータが消えるため）"""
    try:
        return TopologyData.model_validate(json.loads(raw or EMPTY_TOPOLOGY))
    except (ValueError, TypeError) as e:
        logger.error("構成図の保存データを読めません: id=%s %s: %s", m.id, label, _error_summary(e))
        raise HTTPException(
            status_code=500,
            # code: 画面が「読めない構成図」（削除を案内する）と、ほかの 500 を区別するための印
            detail={
                "code": "topology_unreadable",
                "message": f"構成図の{label}の保存データを読めません"
                           "（データは変更していません。サーバーのログを確認してください）",
            },
        ) from e


def _load_data(m: TopologyMap) -> TopologyData:
    return _parse(m, m.data, "物理構成")


def _load_logical(m: TopologyMap) -> TopologyData:
    return _parse(m, m.logical_data, "論理構成")


def _device_ids(*docs: TopologyData) -> set[str]:
    return {n.device_id for d in docs for n in d.nodes if n.type == "device" and n.device_id}


def _prune(data: TopologyData, existing_device_ids: set[str]) -> TopologyData:
    """削除済みの機器のノードと、それにつながる接続線を取り除く"""
    nodes = [n for n in data.nodes if n.type != "device" or n.device_id in existing_device_ids]
    keep = {n.id for n in nodes}
    edges = [e for e in data.edges if e.source in keep and e.target in keep]
    return TopologyData(nodes=nodes, edges=edges, viewport=data.viewport)


async def _existing_devices(db: AsyncSession, ids: set[str]) -> set[str]:
    if not ids:
        return set()
    return set((await db.execute(select(Device.id).where(Device.id.in_(ids)))).scalars().all())


async def device_statuses(db: AsyncSession, ids: set[str]) -> dict[str, DeviceStatus]:
    """機器ごとの最新の収集状態"""
    if not ids:
        return {}
    devices = (await db.execute(select(Device).where(Device.id.in_(ids)))).scalars().all()
    jump_names = dict((await db.execute(select(JumpHost.id, JumpHost.name))).all())

    latest_log_at = (
        select(CollectLog.device_id, func.max(CollectLog.started_at).label("at"))
        .where(CollectLog.device_id.in_(ids))
        .group_by(CollectLog.device_id)
        .subquery()
    )
    logs = (
        await db.execute(
            select(CollectLog).join(
                latest_log_at,
                (CollectLog.device_id == latest_log_at.c.device_id) & (CollectLog.started_at == latest_log_at.c.at),
            )
        )
    ).scalars().all()
    last_log = {log.device_id: log for log in logs}
    last_snapshot = dict(
        (
            await db.execute(
                select(ConfigSnapshot.device_id, func.max(ConfigSnapshot.collected_at))
                .where(ConfigSnapshot.device_id.in_(ids))
                .group_by(ConfigSnapshot.device_id)
            )
        ).all()
    )

    violations = await violation_counts(db, ids)
    result: dict[str, DeviceStatus] = {}
    for d in devices:
        log = last_log.get(d.id)
        if log is None:
            state = "never"
        elif log.status != "success":
            state = "failed"
        else:
            snap = last_snapshot.get(d.id)
            # 最後の収集で新しい世代が作られていれば「変更あり」
            state = "changed" if snap is not None and snap >= log.started_at else "ok"
        result[d.id] = DeviceStatus(
            id=d.id,
            name=d.name,
            hostname=d.hostname,
            platform=d.platform,
            icon=PLATFORMS[d.platform].icon if d.platform in PLATFORMS else "switch",
            is_active=d.is_active,
            jump_host_name=jump_names.get(d.jump_host_id) if d.jump_host_id else None,
            status=state,
            last_collected_at=(log.finished_at or log.started_at) if log else None,
            last_message=log.message if log else None,
            violations=violations.get(d.id, (0, None))[0],
            violation_severity=violations.get(d.id, (0, None))[1],
        )
    return result


async def _detail(db: AsyncSession, m: TopologyMap) -> MapDetail:
    data = _load_data(m)
    logical = _load_logical(m)
    statuses = await device_statuses(db, _device_ids(data, logical))
    data = _prune(data, set(statuses))
    logical = _prune(logical, set(statuses))
    return MapDetail(
        id=m.id,
        name=m.name,
        description=m.description,
        version=m.version,
        updated_at=m.updated_at,
        updated_by=m.updated_by,
        data=data,
        logical=logical,
        devices=statuses,
    )


async def _get_or_404(db: AsyncSession, map_id: str) -> TopologyMap:
    m = await db.get(TopologyMap, map_id)
    if m is None:
        raise HTTPException(status_code=404, detail="構成図が見つかりません")
    return m


async def _commit_or_409(db: AsyncSession) -> None:
    try:
        await db.commit()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前の構成図が既にあります") from e


async def claim_version(db: AsyncSession, map_id: str, version: int) -> bool:
    """version がまだ version のままなら +1 して True。ほかの人が先に保存していれば（または削除済みなら）False

    確認と +1 を 1 つの条件付きの UPDATE で不可分に行う（読んでから比べるだけでは、同じ version から同時に保存した
    2 人が両方通り、後の人が先の人の保存を上書きする）。PostgreSQL（READ COMMITTED）では、後の側の UPDATE は
    先の側の行ロックを commit まで待ち、commit 後の行で条件を評価し直すので 0 件になる。SQLite は書き込みが
    データベース全体で直列になるので同じ結果。行ロックは呼び出し側の commit・rollback まで持つ
    """
    result = await db.execute(
        update(TopologyMap.__table__)
        .where(TopologyMap.__table__.c.id == map_id, TopologyMap.__table__.c.version == version)
        .values(version=version + 1)
    )
    return result.rowcount == 1


def _conflict(m: TopologyMap) -> HTTPException:
    """ほかの人が先に保存していたときの 409（画面はこれを見て再読み込みを促す）"""
    return HTTPException(
        status_code=409,
        detail=f"他のユーザー（{m.updated_by or '不明'}）が先にこの構成図を保存しています。"
        "再読み込みしてから編集し直してください",
    )


# ---------------------------------------------------------------- routes


@router.get("/maps", response_model=list[MapSummary], dependencies=[Depends(require(Perm.TOPOLOGY_READ))])
async def list_maps(db: AsyncSession = Depends(get_db)):
    maps = (await db.execute(select(TopologyMap).order_by(TopologyMap.name))).scalars().all()
    result = []
    for m in maps:
        try:
            data = _load_data(m)
            logical = _load_logical(m)
        except HTTPException:  # 読めない 1 枚のために一覧全体を失敗させない（開くとエラーになる。ログは _parse が残す）
            data = logical = TopologyData()
        result.append(
            MapSummary(
                id=m.id,
                name=m.name,
                description=m.description,
                version=m.version,
                node_count=len(data.nodes),
                logical_node_count=len(logical.nodes),
                device_count=len(_device_ids(data, logical)),
                updated_at=m.updated_at,
                updated_by=m.updated_by,
            )
        )
    return result


@router.post("/maps", response_model=MapDetail, status_code=status.HTTP_201_CREATED)
async def create_map(
    payload: MapCreate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.TOPOLOGY_WRITE)),
    audit: Audit = Depends(get_audit),
):
    data = logical = EMPTY_TOPOLOGY
    if payload.copy_from:
        src = await _get_or_404(db, payload.copy_from)
        _load_data(src)  # 読めないデータは複製しない
        _load_logical(src)
        data, logical = src.data, src.logical_data
    m = TopologyMap(
        id=str(uuid.uuid4()), name=payload.name, description=payload.description or None, data=data,
        logical_data=logical, updated_by=user.username,
    )
    db.add(m)
    audit("topology.create", target_type="topology", target_id=m.id, target_name=m.name,
          detail={"copy_from": payload.copy_from} if payload.copy_from else None)
    await _commit_or_409(db)
    await db.refresh(m)
    return await _detail(db, m)


@router.get("/maps/{map_id}", response_model=MapDetail, dependencies=[Depends(require(Perm.TOPOLOGY_READ))])
async def get_map(map_id: str, db: AsyncSession = Depends(get_db)):
    return await _detail(db, await _get_or_404(db, map_id))


@router.get(
    "/maps/{map_id}/status",
    response_model=dict[str, DeviceStatus],
    dependencies=[Depends(require(Perm.TOPOLOGY_READ))],
)
async def get_map_status(map_id: str, db: AsyncSession = Depends(get_db)):
    """配置済み機器の収集状態だけを返す（編集中の画面を上書きせずに状態を更新するため）"""
    m = await _get_or_404(db, map_id)
    return await device_statuses(db, _device_ids(_load_data(m), _load_logical(m)))


@router.post(
    "/device-status",
    response_model=dict[str, DeviceStatus],
    dependencies=[Depends(require(Perm.TOPOLOGY_READ))],
)
async def get_device_status(device_ids: Annotated[list[str], Field(max_length=MAX_NODES)], db: AsyncSession = Depends(get_db)):
    """指定した機器の収集状態（編集中に追加した、まだ保存していない機器の状態表示用）"""
    return await device_statuses(db, set(device_ids))


@router.put("/maps/{map_id}", response_model=MapDetail)
async def update_map(
    map_id: str,
    payload: MapUpdate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.TOPOLOGY_WRITE)),
    audit: Audit = Depends(get_audit),
):
    m = await _get_or_404(db, map_id)
    _load_data(m)  # 保存データを読めない構成図は上書きしない（名前だけの変更も、何も書かずにエラーにする）
    _load_logical(m)
    if payload.version != m.version:
        raise _conflict(m)
    if not await claim_version(db, map_id, payload.version):
        await db.rollback()
        m = await db.get(TopologyMap, map_id, populate_existing=True)
        if m is None:
            raise HTTPException(status_code=404, detail="構成図が見つかりません")
        raise _conflict(m)
    set_committed_value(m, "version", payload.version + 1)
    fields = payload.model_fields_set
    if "name" in fields and payload.name:
        m.name = payload.name
    if "description" in fields:
        m.description = payload.description or None
    # 編集中に削除された機器は落とす
    if payload.data is not None:
        m.data = _prune(payload.data, await _existing_devices(db, _device_ids(payload.data))).model_dump_json(
            exclude_none=True
        )
    if payload.logical is not None:
        m.logical_data = _prune(
            payload.logical, await _existing_devices(db, _device_ids(payload.logical))
        ).model_dump_json(exclude_none=True)
    changed = [k for k in ("name", "description") if k in fields]
    changed += [label for key, label in (("data", "物理構成"), ("logical", "論理構成")) if getattr(payload, key) is not None]
    audit("topology.update", target_type="topology", target_id=m.id, target_name=m.name,
          detail={"changed": changed, "version": m.version})
    m.updated_by = user.username
    await _commit_or_409(db)
    await db.refresh(m)
    return await _detail(db, m)


@router.delete(
    "/maps/{map_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require(Perm.TOPOLOGY_WRITE))]
)
async def delete_map(map_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    m = await _get_or_404(db, map_id)
    await db.delete(m)
    audit("topology.delete", target_type="topology", target_id=m.id, target_name=m.name)
    await db.commit()
