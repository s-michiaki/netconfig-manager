"""コンプライアンスチェック API"""
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, StringConstraints, model_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import can_read_secrets, get_current_user, redact_or_fail, require
from app.api.devices import Platform
from app.core.database import get_db
from app.core.permissions import Perm
from app.core.safe_regex import PatternUnavailable
from app.core.timeutil import utcnow
from app.models.compliance import ComplianceException, ComplianceResult, ComplianceRule
from app.models.device import Device
from app.models.user import User
from app.services.audit import Audit, get_audit
from app.services.compliance import (
    MAX_PATTERN_LENGTH,
    TEMPLATES,
    RuleSpec,
    applies_to,
    evaluate,
    latest_config,
    load_platforms,
    lock_result_writes,
    pattern_allowed,
    run_checks,
    spec_of,
    validate_ignore_pattern,
    validate_spec,
)
from app.services.config_redact import REDACTED_HEADER, redact_detail

router = APIRouter()

Severity = Literal["high", "medium", "low"]
MAX_REMEDIATION_LENGTH = 4000
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}


class RuleIn(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
    description: Annotated[str, StringConstraints(max_length=1000)] | None = None
    platforms: list[Platform] = Field(default_factory=list, max_length=20)  # 空なら全プラットフォーム
    match_type: Literal["contains", "regex"] = "contains"
    expect: Literal["present", "absent"] = "present"
    pattern: Annotated[str, StringConstraints(min_length=1, max_length=MAX_PATTERN_LENGTH)]
    scope: Literal["config", "section"] = "config"
    section_pattern: Annotated[str, StringConstraints(max_length=500)] | None = None
    severity: Severity = "medium"
    enabled: bool = True
    # 直し方（設定の例）・根拠・分野。画面ではテキストとして表示するだけで、機器へは送らない
    remediation: Annotated[str, StringConstraints(max_length=MAX_REMEDIATION_LENGTH)] | None = None
    reference: Annotated[str, StringConstraints(strip_whitespace=True, max_length=255)] | None = None
    category: Annotated[str, StringConstraints(strip_whitespace=True, max_length=32)] | None = None

    @model_validator(mode="after")
    def _valid(self):
        # 空の欄は未設定（NULL）にそろえる
        self.remediation = self.remediation if self.remediation and self.remediation.strip() else None
        self.reference = self.reference or None
        self.category = self.category or None
        # 正規表現の検証（compile）はここではしない。イベントループを止めないよう、route で _check_rule（スレッド）を通す
        if self.scope != "section":
            self.section_pattern = None
        return self

    def spec(self) -> RuleSpec:
        return RuleSpec(
            match_type=self.match_type, expect=self.expect, pattern=self.pattern, scope=self.scope,
            section_pattern=self.section_pattern, platforms=list(self.platforms),
        )


class RuleOut(BaseModel):
    id: str
    name: str
    description: str | None
    platforms: list[str]
    match_type: str
    expect: str
    pattern: str
    scope: str
    section_pattern: str | None
    severity: str
    enabled: bool
    remediation: str | None = None
    reference: str | None = None
    category: str | None = None
    updated_by: str | None
    updated_at: datetime | None
    pass_count: int = 0
    fail_count: int = 0
    error_count: int = 0
    exempt_count: int = 0
    exception_count: int = 0  # 登録されている例外（期限切れを含む）


class RuleTest(BaseModel):
    rule: RuleIn
    device_id: str


class RuleTestResult(BaseModel):
    applicable: bool
    has_config: bool
    status: str | None = None
    details: list[str] = Field(default_factory=list)
    commit_hash: str | None = None


class ResultItem(BaseModel):
    device_id: str
    device_name: str
    platform: str
    rule_id: str
    rule_name: str
    severity: str
    status: str
    details: list[str]
    commit_hash: str | None
    checked_at: datetime


class DeviceSummary(BaseModel):
    device_id: str
    name: str
    hostname: str
    platform: str
    checked: bool  # 1件以上の検査結果がある
    pass_count: int = 0
    fail_count: int = 0
    error_count: int = 0
    exempt_count: int = 0
    worst_severity: str | None = None  # 違反の中で最も重いもの
    checked_at: datetime | None = None


class Summary(BaseModel):
    rules: int  # 有効なルール数
    devices: list[DeviceSummary]
    fail_by_severity: dict[str, int]


def _rule_out(r: ComplianceRule, counts: dict[str, dict[str, int]] | None = None) -> RuleOut:
    c = (counts or {}).get(r.id, {})
    # 例外の件数は _rule_counts が "_exceptions" に入れる
    return RuleOut(
        id=r.id, name=r.name, description=r.description, platforms=load_platforms(r.platforms),
        match_type=r.match_type, expect=r.expect, pattern=r.pattern, scope=r.scope,
        section_pattern=r.section_pattern, severity=r.severity, enabled=r.enabled,
        remediation=r.remediation, reference=r.reference, category=r.category,
        updated_by=r.updated_by, updated_at=r.updated_at,
        pass_count=c.get("pass", 0), fail_count=c.get("fail", 0), error_count=c.get("error", 0),
        exempt_count=c.get("exempt", 0), exception_count=c.get("_exceptions", 0),
    )


def _apply(r: ComplianceRule, payload: RuleIn, username: str) -> None:
    r.name = payload.name
    r.description = payload.description or None
    r.platforms = json.dumps(list(payload.platforms))
    r.match_type = payload.match_type
    r.expect = payload.expect
    r.pattern = payload.pattern
    r.scope = payload.scope
    r.section_pattern = payload.section_pattern
    r.severity = payload.severity
    r.enabled = payload.enabled
    r.remediation = payload.remediation
    r.reference = payload.reference
    r.category = payload.category
    r.updated_by = username


async def _check_rule(payload: RuleIn) -> None:
    """ルールの正規表現を検証する（繰り返しの上限の検査 → compile）。compile は重くなり得るのでスレッドで行う"""
    try:
        await run_in_threadpool(validate_spec, payload.spec())
    except PatternUnavailable as e:
        raise HTTPException(status_code=503, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


def _rule_detail(payload: RuleIn) -> dict:
    return {k: v for k, v in payload.model_dump().items() if k not in ("name", "description", "remediation")}


async def _rule_counts(db: AsyncSession) -> dict[str, dict[str, int]]:
    rows = (
        await db.execute(
            select(ComplianceResult.rule_id, ComplianceResult.status, func.count()).group_by(
                ComplianceResult.rule_id, ComplianceResult.status
            )
        )
    ).all()
    out: dict[str, dict[str, int]] = {}
    for rule_id, st, n in rows:
        out.setdefault(rule_id, {})[st] = n
    for rule_id, n in (await db.execute(
            select(ComplianceException.rule_id, func.count()).group_by(ComplianceException.rule_id))).all():
        out.setdefault(rule_id, {})["_exceptions"] = n
    return out


async def _get_rule(db: AsyncSession, rule_id: str) -> ComplianceRule:
    r = await db.get(ComplianceRule, rule_id)
    if r is None:
        raise HTTPException(status_code=404, detail="ルールが見つかりません")
    return r


async def _commit_or_409(db: AsyncSession) -> None:
    try:
        await db.commit()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前のルールが既にあります") from e


# ---------------------------------------------------------------- ルール


@router.get("/templates", dependencies=[Depends(require(Perm.COMPLIANCE_READ))])
async def list_templates() -> list[dict]:
    """よく使うルールのひな形"""
    return TEMPLATES


@router.get("/rules", response_model=list[RuleOut], dependencies=[Depends(require(Perm.COMPLIANCE_READ))])
async def list_rules(db: AsyncSession = Depends(get_db)):
    rules = (await db.execute(select(ComplianceRule).order_by(ComplianceRule.name))).scalars().all()
    counts = await _rule_counts(db)
    return [_rule_out(r, counts) for r in rules]


@router.post("/rules", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
async def create_rule(
    payload: RuleIn,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
):
    await _check_rule(payload)
    r = ComplianceRule(id=str(uuid.uuid4()))
    _apply(r, payload, user.username)
    db.add(r)
    audit("compliance.rule_create", target_type="compliance_rule", target_id=r.id, target_name=r.name,
          detail=_rule_detail(payload))
    await _commit_or_409(db)
    # 作成したルールで全機器を検査する
    await run_checks(db, rule_ids=[r.id], actor=user.username)
    await db.commit()
    await db.refresh(r)
    return _rule_out(r, await _rule_counts(db))


@router.put("/rules/{rule_id}", response_model=RuleOut)
async def update_rule(
    rule_id: str,
    payload: RuleIn,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
):
    await _check_rule(payload)
    r = await _get_rule(db, rule_id)
    _apply(r, payload, user.username)
    audit("compliance.rule_update", target_type="compliance_rule", target_id=r.id, target_name=r.name,
          detail=_rule_detail(payload))
    await _commit_or_409(db)
    await run_checks(db, rule_ids=[r.id], actor=user.username)
    await db.commit()
    await db.refresh(r)
    return _rule_out(r, await _rule_counts(db))


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
):
    r = await _get_rule(db, rule_id)
    # 再検査（run_checks）と同じロックを、ほかの書き込みより前に取る（ロックの順序を揃えてデッドロックを避ける）
    await lock_result_writes(db)
    await db.execute(delete(ComplianceResult).where(ComplianceResult.rule_id == r.id))
    await db.execute(delete(ComplianceException).where(ComplianceException.rule_id == r.id))
    await db.delete(r)
    audit("compliance.rule_delete", target_type="compliance_rule", target_id=r.id, target_name=r.name)
    await db.commit()


# ルールを作る人だけが使う（閲覧者が任意の正規表現を何度も評価させられないように）
@router.post("/rules/test", response_model=RuleTestResult, dependencies=[Depends(require(Perm.COMPLIANCE_WRITE))])
async def test_rule(payload: RuleTest, db: AsyncSession = Depends(get_db)):
    """保存せずに、指定した機器の現在のコンフィグでルールを試す"""
    await _check_rule(payload.rule)
    d = await db.get(Device, payload.device_id)
    if d is None:
        raise HTTPException(status_code=404, detail="Device not found")
    spec = payload.rule.spec()
    if not applies_to(spec, d.platform):
        return RuleTestResult(applicable=False, has_config=True)
    loaded = await run_in_threadpool(latest_config, d.id)
    if loaded is None:
        return RuleTestResult(applicable=True, has_config=False)
    text, commit = loaded
    ev = await run_in_threadpool(evaluate, spec, text)
    return RuleTestResult(applicable=True, has_config=True, status=ev.status, details=ev.details, commit_hash=commit)


# ---------------------------------------------------------------- 例外


class ExceptionIn(BaseModel):
    rule_id: str
    device_id: str | None = None  # None なら全機器
    ignore_pattern: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] | None = None
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    expires_at: datetime | None = None  # UTC

    @model_validator(mode="after")
    def _valid(self):
        # 除外する箇所の正規表現の検証（compile）は route でスレッドで行う（イベントループを止めないため）
        self.ignore_pattern = self.ignore_pattern or None
        if not self.ignore_pattern and not self.device_id:
            raise ValueError(
                "全機器を対象にする場合は、除外する箇所（正規表現）を指定してください（ルールを無効にするのと同じになるため）"
            )
        if self.expires_at is not None:
            if self.expires_at.tzinfo is not None:
                self.expires_at = self.expires_at.astimezone(UTC).replace(tzinfo=None)
            if self.expires_at <= utcnow():
                raise ValueError("期限は現在より後の日時を指定してください")
        return self


class ExceptionOut(BaseModel):
    id: str
    rule_id: str
    rule_name: str
    device_id: str | None
    device_name: str | None
    ignore_pattern: str | None
    reason: str
    expires_at: datetime | None
    expired: bool
    created_by: str | None
    created_at: datetime


def _exception_out(e: ComplianceException, rule_names: dict[str, str], device_names: dict[str, str]) -> ExceptionOut:
    return ExceptionOut(
        id=e.id, rule_id=e.rule_id, rule_name=rule_names.get(e.rule_id, "—"), device_id=e.device_id,
        device_name=device_names.get(e.device_id) if e.device_id else None, ignore_pattern=e.ignore_pattern,
        reason=e.reason, expires_at=e.expires_at, expired=e.expires_at is not None and e.expires_at <= utcnow(),
        created_by=e.created_by, created_at=e.created_at,
    )


async def _names(db: AsyncSession) -> tuple[dict[str, str], dict[str, str]]:
    rules = dict((await db.execute(select(ComplianceRule.id, ComplianceRule.name))).all())
    devices = dict((await db.execute(select(Device.id, Device.name))).all())
    return rules, devices


@router.get("/exceptions", response_model=list[ExceptionOut], dependencies=[Depends(require(Perm.COMPLIANCE_READ))])
async def list_exceptions(rule_id: str | None = None, device_id: str | None = None,
                          db: AsyncSession = Depends(get_db)):
    q = select(ComplianceException).order_by(ComplianceException.created_at.desc())
    if rule_id:
        q = q.where(ComplianceException.rule_id == rule_id)
    if device_id:
        q = q.where((ComplianceException.device_id == device_id) | ComplianceException.device_id.is_(None))
    rows = (await db.execute(q)).scalars().all()
    rules, devices = await _names(db)
    return [_exception_out(e, rules, devices) for e in rows]


@router.post("/exceptions", response_model=ExceptionOut, status_code=status.HTTP_201_CREATED)
async def create_exception(
    payload: ExceptionIn,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
):
    if payload.ignore_pattern:
        try:
            await run_in_threadpool(validate_ignore_pattern, payload.ignore_pattern)
        except PatternUnavailable as e:
            raise HTTPException(status_code=503, detail=str(e)) from e
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e)) from e
    rule = await _get_rule(db, payload.rule_id)
    device = None
    if payload.device_id:
        device = await db.get(Device, payload.device_id)
        if device is None:
            raise HTTPException(status_code=404, detail="Device not found")
    if payload.ignore_pattern and not pattern_allowed(spec_of(rule)):
        raise HTTPException(
            status_code=422,
            detail="このルール（コンフィグ全体に必要な行）では箇所の除外は使えません。機器単位で除外してください",
        )
    e = ComplianceException(
        rule_id=rule.id, device_id=payload.device_id, ignore_pattern=payload.ignore_pattern,
        reason=payload.reason, expires_at=payload.expires_at, created_by=user.username,
    )
    db.add(e)
    audit("compliance.exception_create", target_type="compliance_rule", target_id=rule.id, target_name=rule.name,
          detail={"device": device.name if device else "全機器", "ignore_pattern": payload.ignore_pattern,
                  "reason": payload.reason,
                  "expires_at": payload.expires_at.isoformat() if payload.expires_at else None})
    await db.commit()
    await run_checks(db, device_ids=[device.id] if device else None, rule_ids=[rule.id], actor=user.username)
    await db.commit()
    await db.refresh(e)
    rules, devices = await _names(db)
    return _exception_out(e, rules, devices)


@router.delete("/exceptions/{exception_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_exception(
    exception_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
):
    e = await db.get(ComplianceException, exception_id)
    if e is None:
        raise HTTPException(status_code=404, detail="例外が見つかりません")
    rule = await db.get(ComplianceRule, e.rule_id)
    device = await db.get(Device, e.device_id) if e.device_id else None
    await db.delete(e)
    audit("compliance.exception_delete", target_type="compliance_rule", target_id=e.rule_id,
          target_name=rule.name if rule else None,
          detail={"device": device.name if device else "全機器", "ignore_pattern": e.ignore_pattern,
                  "reason": e.reason})
    await db.commit()
    # 例外を外した状態で検査し直す
    await run_checks(db, device_ids=[e.device_id] if e.device_id else None, rule_ids=[e.rule_id],
                     actor=user.username)
    await db.commit()


# ---------------------------------------------------------------- 結果


@router.post("/run", dependencies=[Depends(require(Perm.COMPLIANCE_WRITE))])
async def run_all(db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    """全機器 × 全ルールを再検査する"""
    result = await run_checks(db, actor=audit.user.username)
    audit("compliance.run", detail=result)
    await db.commit()
    return result


@router.get("/results", response_model=list[ResultItem], dependencies=[Depends(require(Perm.COMPLIANCE_READ))])
async def list_results(
    response: Response,
    device_id: str | None = None,
    rule_id: str | None = None,
    status_filter: Literal["pass", "fail", "error", "exempt"] | None = Query(None, alias="status"),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """検査の結果。違反箇所（details）には「行番号: 行の内容」が入るので、閲覧者にはパスワードを伏せて返す
    （ヘッダー X-Config-Redacted: true。保存してある結果は変えない）"""
    q = (
        select(ComplianceResult, Device, ComplianceRule)
        .join(Device, Device.id == ComplianceResult.device_id)
        .join(ComplianceRule, ComplianceRule.id == ComplianceResult.rule_id)
    )
    if device_id:
        q = q.where(ComplianceResult.device_id == device_id)
    if rule_id:
        q = q.where(ComplianceResult.rule_id == rule_id)
    if status_filter:
        q = q.where(ComplianceResult.status == status_filter)
    rows = (await db.execute(q)).all()
    items = [
        ResultItem(
            device_id=d.id, device_name=d.name, platform=d.platform, rule_id=r.id, rule_name=r.name,
            severity=r.severity, status=res.status, details=json.loads(res.detail) if res.detail else [],
            commit_hash=res.commit_hash, checked_at=res.checked_at,
        )
        for res, d, r in rows
    ]
    # 重い違反 → 機器名 → ルール名 の順
    items.sort(key=lambda x: (x.status == "pass", -SEVERITY_ORDER.get(x.severity, 0), x.device_name, x.rule_name))
    response.headers["Cache-Control"] = "no-store"  # 違反箇所に行の内容が入る（configs の応答とそろえる）
    if not can_read_secrets(user):
        await redact_or_fail(_redact_results, items)
        response.headers[REDACTED_HEADER] = "true"
    return items


def _redact_results(items: list[ResultItem]) -> None:
    for it in items:
        it.details = [redact_detail(x, it.platform) for x in it.details]


@router.get("/summary", response_model=Summary, dependencies=[Depends(require(Perm.COMPLIANCE_READ))])
async def summary(db: AsyncSession = Depends(get_db)):
    enabled = (
        await db.execute(select(func.count()).select_from(ComplianceRule).where(ComplianceRule.enabled.is_(True)))
    ).scalar_one()
    devices = (await db.execute(select(Device).order_by(Device.name))).scalars().all()
    rows = (
        await db.execute(
            select(ComplianceResult.device_id, ComplianceResult.status, ComplianceRule.severity,
                   ComplianceResult.checked_at)
            .join(ComplianceRule, ComplianceRule.id == ComplianceResult.rule_id)
        )
    ).all()
    per: dict[str, DeviceSummary] = {
        d.id: DeviceSummary(device_id=d.id, name=d.name, hostname=d.hostname, platform=d.platform, checked=False)
        for d in devices
    }
    fail_by_severity = {"high": 0, "medium": 0, "low": 0}
    for device_id, st, sev, at in rows:
        s = per.get(device_id)
        if s is None:
            continue
        s.checked = True
        s.checked_at = max(filter(None, [s.checked_at, at]), default=None)
        if st == "pass":
            s.pass_count += 1
        elif st == "exempt":
            s.exempt_count += 1
        elif st == "fail":
            s.fail_count += 1
            fail_by_severity[sev] = fail_by_severity.get(sev, 0) + 1
            if s.worst_severity is None or SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(s.worst_severity, 0):
                s.worst_severity = sev
        else:
            s.error_count += 1
    return Summary(rules=enabled, devices=list(per.values()), fail_by_severity=fail_by_severity)


async def violation_counts(db: AsyncSession, device_ids: set[str]) -> dict[str, tuple[int, str | None]]:
    """機器ごとの違反数と最も重い重要度（構成図の表示用）"""
    if not device_ids:
        return {}
    rows = (
        await db.execute(
            select(ComplianceResult.device_id, ComplianceRule.severity)
            .join(ComplianceRule, ComplianceRule.id == ComplianceResult.rule_id)
            .where(ComplianceResult.device_id.in_(device_ids), ComplianceResult.status == "fail")
        )
    ).all()
    out: dict[str, tuple[int, str | None]] = {}
    for device_id, sev in rows:
        n, worst = out.get(device_id, (0, None))
        if worst is None or SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(worst, 0):
            worst = sev
        out[device_id] = (n + 1, worst)
    return out
