"""コンプライアンスチェック API

ルールの作成・変更、例外の登録・削除、「全機器を再検査」は、再検査を予約して応答する（照合の完了は待たない）。
進み具合はルールの check（idle / pending / running と済んだ台数）で返し、画面はそれを見て一覧を読み直す。
?wait=true を付けると、検査が終わるまで（最長 compliance_jobs.WAIT_LIMIT 秒）待ってから応答する（API の利用者の互換用）。
上限を超えたら、検査は続けたまま、check.state が running の状態で応答する（nginx の 60 秒の時間切れより前に）
"""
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

from app.api.deps import can_read_secrets, effective_permissions, get_current_user, redact_or_fail, require
from app.api.devices import Platform
from app.core.database import get_db
from app.core.permissions import Perm
from app.core.safe_regex import PatternUnavailable
from app.core.timeutil import utcnow
from app.models.compliance import ComplianceException, ComplianceResult, ComplianceRule
from app.models.device import Device
from app.models.user import User
from app.services import compliance_jobs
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
    spec_of,
    validate_ignore_pattern,
    validate_spec,
)
from app.services.config_redact import (
    REDACTED,
    REDACTED_HEADER,
    REDACTED_LONG_LINE,
    RedactionError,
    redact_detail,
    redact_line,
    redact_pattern,
    redact_text,
)

router = APIRouter()

Severity = Literal["high", "medium", "low"]
MAX_REMEDIATION_LENGTH = 4000
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}
REDACTED_INPUT = "伏せ字を含むパターンは保存できません。伏せる前の内容で入力してください"


def _check_not_redacted(*patterns: str | None) -> None:
    """ルールの作成・変更で、伏せ字の印を含むパターンを 422 にする（直し方は説明の文なので対象外）"""
    try:
        _reject_redacted(*patterns)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


def _reject_redacted(*patterns: str | None) -> None:
    """伏せて返したパターン（<伏せ字>）をそのまま保存させない（閲覧者に返した応答を編集して送り返した場合など）"""
    if any(p and (REDACTED in p or REDACTED_LONG_LINE in p) for p in patterns):
        raise ValueError(REDACTED_INPUT)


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


class CheckOut(BaseModel):
    """ルールの再検査の状態（app/services/compliance_jobs.py）"""
    state: str  # idle（予約なし）/ pending（予約済み・まだ始まっていない）/ running（検査中）
    done: int = 0  # 検査中: 済んだ機器の台数 / 全台数
    total: int = 0
    requested_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None  # 直前の検査が終わった時刻
    error: str | None = None  # 直前の検査が失敗したときの理由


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
    # 再検査の状態。作成・変更の直後は pending / running で、上の件数は検査が終わるまで以前の結果のまま
    check: CheckOut = Field(default_factory=lambda: CheckOut(state="idle"))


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
    # 例外を作るときの提案用に、details のパスワード・ハッシュの値を伏せたもの（同じ順・同じ数）。
    # 違反を例外にできる利用者（compliance:write）の違反（fail）にだけ付ける。画面は伏せ字の部分を .* にしたパターンを提案する
    # （平文の値をパターンに残さないため。値がどこかは伏せ字の規則（services/config_redact.py）だけが知っている）
    masked_details: list[str] | None = None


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
        check=CheckOut(
            state=r.check_state or compliance_jobs.IDLE, done=r.check_done or 0, total=r.check_total or 0,
            requested_at=r.check_requested_at, started_at=r.check_started_at, finished_at=r.check_finished_at,
            error=r.check_error,
        ),
    )


def _rule_platform(platforms: list[str]) -> str | None:
    """ルールの伏せ字に使う機種。対象の機種が 1 つならその機種、全機種・複数の機種なら None（すべての規則）"""
    return platforms[0] if len(platforms) == 1 else None


def redact_rule_fields(match_type: str, pattern: str, section_pattern: str | None, remediation: str | None,
                       platforms: list[str]) -> tuple[str, str | None, str | None]:
    """ルールの pattern・section_pattern・remediation（直し方）のうち、パスワード・ハッシュに当たる部分を伏せる

    例外のパターンと同じく、保存してあるルールは変えずに返すときだけ伏せる（閲覧者に返すとき）。
    正規表現（regex・セクションの見出し）は redact_pattern、文字列の一致（contains）は 1 行として redact_line、
    直し方（複数行の設定の例）は本文と同じ redact_text で伏せる。失敗したら RedactionError
    """
    platform = _rule_platform(platforms)
    if pattern not in _TEMPLATE_TEXTS:
        pattern = redact_pattern(pattern, platform) if match_type == "regex" else redact_line(pattern, platform)
    if section_pattern not in _TEMPLATE_TEXTS:
        section_pattern = redact_pattern(section_pattern, platform)
    if remediation and remediation not in _TEMPLATE_TEXTS:
        remediation = redact_text(remediation, platform)
    return pattern, section_pattern, remediation


# ひな形（services/compliance_templates/）の pattern・section_pattern・remediation の文字列。コードに書いた値で
# パスワードを含まないので、ひな形のままのルールは伏せない（\b・(?: ) を含むパターンは伏せ字の読める形の外で全体を
# 伏せてしまい、「<パスワード>」のような直し方の書き方も伏せ字になって、閲覧者に不必要に伏せ字だらけになるため）
_TEMPLATE_TEXTS: frozenset[str] = frozenset(
    v for t in TEMPLATES for k in ("pattern", "section_pattern", "remediation") if isinstance(v := t.get(k), str) and v
)


async def _redact_rules(items: list[RuleOut], response: Response) -> None:
    """閲覧者（config:read_secret なし）に返すルールを伏せる（ヘッダー X-Config-Redacted: true）"""

    def run() -> None:
        for it in items:
            it.pattern, it.section_pattern, it.remediation = redact_rule_fields(
                it.match_type, it.pattern, it.section_pattern, it.remediation, it.platforms)

    await redact_or_fail(run)
    response.headers[REDACTED_HEADER] = "true"


async def _rules_response(items: list[RuleOut], user: User, response: Response) -> None:
    """ルールを返す応答の共通の処理（ハッシュの値まで書いたルールがあるので、例外・違反箇所の応答とそろえる）"""
    response.headers["Cache-Control"] = "no-store"
    if not can_read_secrets(user):
        await _redact_rules(items, response)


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


async def _flush_or_409(db: AsyncSession) -> None:
    """同じ名前の確認だけ先に行う（予約と同じトランザクションで確定させるため、commit はまだしない）"""
    try:
        await db.flush()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前のルールが既にあります") from e


async def _schedule(db: AsyncSession, rule_ids: list[str], device_ids: list[str] | None, actor: str,
                    wait: bool = False) -> dict | None:
    """再検査を予約して commit し、この API のプロセスの実行役を起こす

    wait が False なら照合の完了は待たない（None）。True なら最長 WAIT_LIMIT 秒待ち、分かれば結果の件数を返す
    （時間切れ・件数が分からないまま終わったときは None。状態はルールの check で分かる）
    """
    token = await compliance_jobs.request_checks(db, rule_ids, device_ids, actor=actor)
    await db.commit()
    compliance_jobs.kick()
    if not wait:
        return None
    return await compliance_jobs.wait_for(token, rule_ids, compliance_jobs.WAIT_LIMIT)


# 互換用: true なら検査の完了まで（最長 WAIT_LIMIT 秒）待ってから応答する
WaitParam = Annotated[bool, Query(description="true なら検査の完了まで（最長 50 秒）待って応答する（以前の動き）")]


# ---------------------------------------------------------------- ルール


@router.get("/templates", dependencies=[Depends(require(Perm.COMPLIANCE_READ))])
async def list_templates() -> list[dict]:
    """よく使うルールのひな形"""
    return TEMPLATES


@router.get("/rules", response_model=list[RuleOut], dependencies=[Depends(require(Perm.COMPLIANCE_READ))])
async def list_rules(response: Response, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)):
    """ルールの一覧。閲覧者には、パターン・直し方の中のパスワード・ハッシュを伏せて返す（ヘッダー X-Config-Redacted: true）"""
    rules = (await db.execute(select(ComplianceRule).order_by(ComplianceRule.name))).scalars().all()
    counts = await _rule_counts(db)
    items = [_rule_out(r, counts) for r in rules]
    await _rules_response(items, user, response)
    return items


@router.post("/rules", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
async def create_rule(
    payload: RuleIn,
    response: Response,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
    wait: WaitParam = False,
):
    await _check_rule(payload)
    _check_not_redacted(payload.pattern, payload.section_pattern)
    r = ComplianceRule(id=str(uuid.uuid4()))
    _apply(r, payload, user.username)
    db.add(r)
    audit("compliance.rule_create", target_type="compliance_rule", target_id=r.id, target_name=r.name,
          detail=_rule_detail(payload))
    # 作成したルールで全機器を検査する（既定は予約して応答し、応答のあとに検査する）
    await _flush_or_409(db)
    await _schedule(db, [r.id], None, user.username, wait)
    await db.refresh(r)
    out = _rule_out(r, await _rule_counts(db))
    await _rules_response([out], user, response)  # 登録できるロールは伏せない閲覧の権限も持つ（念のため一覧と同じにする）
    return out


@router.put("/rules/{rule_id}", response_model=RuleOut)
async def update_rule(
    rule_id: str,
    payload: RuleIn,
    response: Response,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
    wait: WaitParam = False,
):
    await _check_rule(payload)
    if not payload.enabled:
        # 無効にするときは、結果をこのリクエストの中で消す（全機器の照合は要らない）。再検査・削除と同じロックを、
        # ルールの行の書き換えより前に取る（ロックの順序を揃えてデッドロックを避ける）
        await lock_result_writes(db)
    r = await _get_rule(db, rule_id)
    # 保存してある値と同じものは検査しない（以前に保存した印を含むルールでも、名前・有効／無効だけの変更はできるように）
    _check_not_redacted(payload.pattern if payload.pattern != r.pattern else None,
                        payload.section_pattern if payload.section_pattern != r.section_pattern else None)
    _apply(r, payload, user.username)
    audit("compliance.rule_update", target_type="compliance_rule", target_id=r.id, target_name=r.name,
          detail=_rule_detail(payload))
    if not payload.enabled:
        # 予約・実行中の検査は取り消す（実行中のものは、ルールの版が変わったので結果を書かない）
        r.check_state, r.check_token, r.check_error = compliance_jobs.IDLE, None, None
        r.check_finished_at = utcnow()
        await _flush_or_409(db)
        await db.execute(delete(ComplianceResult).where(ComplianceResult.rule_id == r.id))
        await db.commit()
    else:
        await _flush_or_409(db)
        await _schedule(db, [r.id], None, user.username, wait)
    await db.refresh(r)
    out = _rule_out(r, await _rule_counts(db))
    await _rules_response([out], user, response)
    return out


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
@router.post("/rules/test", response_model=RuleTestResult)
async def test_rule(payload: RuleTest, response: Response, db: AsyncSession = Depends(get_db),
                    user: User = Depends(require(Perm.COMPLIANCE_WRITE))):
    """保存せずに、指定した機器の現在のコンフィグでルールを試す

    違反箇所（details）には行の内容が入る。伏せない閲覧の権限（API トークンの範囲を含めた実効の権限）が無ければ、
    検査の結果の一覧と同じく伏せて返す（いまの割り当てでは、ルールを試せるロールは伏せない閲覧の権限も持つ）"""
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
    out = RuleTestResult(applicable=True, has_config=True, status=ev.status, details=ev.details, commit_hash=commit)
    response.headers["Cache-Control"] = "no-store"
    if not can_read_secrets(user):
        out.details = await redact_or_fail(lambda: [redact_detail(x, d.platform) for x in out.details])
        response.headers[REDACTED_HEADER] = "true"
    return out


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
        _reject_redacted(self.ignore_pattern)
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


async def _redact_exceptions(db: AsyncSession, items: list[ExceptionOut], response: Response) -> None:
    """閲覧者（config:read_secret なし）に返す例外の、パターンの中のパスワード・ハッシュを伏せる

    違反箇所から作った例外は、行がそのまま「^行$」のパターンになる（パスワードの行なら値も入る）。
    違反箇所（_redact_results）と同じく、保存してある例外は変えずに、返すときだけ対象の機器の機種の規則で伏せる
    （全機器の例外・削除済みの機器は機種が分からないので、すべての規則）
    """
    platforms = dict((await db.execute(select(Device.id, Device.platform))).all()) if items else {}

    def run() -> None:
        for it in items:
            it.ignore_pattern = redact_pattern(it.ignore_pattern, platforms.get(it.device_id) if it.device_id else None)

    await redact_or_fail(run)
    response.headers[REDACTED_HEADER] = "true"


@router.get("/exceptions", response_model=list[ExceptionOut], dependencies=[Depends(require(Perm.COMPLIANCE_READ))])
async def list_exceptions(response: Response, rule_id: str | None = None, device_id: str | None = None,
                          db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)):
    """例外の一覧。閲覧者には、パターンの中のパスワード・ハッシュを伏せて返す（ヘッダー X-Config-Redacted: true）"""
    q = select(ComplianceException).order_by(ComplianceException.created_at.desc())
    if rule_id:
        q = q.where(ComplianceException.rule_id == rule_id)
    if device_id:
        q = q.where((ComplianceException.device_id == device_id) | ComplianceException.device_id.is_(None))
    rows = (await db.execute(q)).scalars().all()
    rules, devices = await _names(db)
    items = [_exception_out(e, rules, devices) for e in rows]
    response.headers["Cache-Control"] = "no-store"  # パターンに行の内容が入る（違反箇所の応答とそろえる）
    if not can_read_secrets(user):
        await _redact_exceptions(db, items, response)
    return items


@router.post("/exceptions", response_model=ExceptionOut, status_code=status.HTTP_201_CREATED)
async def create_exception(
    payload: ExceptionIn,
    response: Response,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
    wait: WaitParam = False,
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
    # 再検査の書き込み（run_checks）と同じロックを、書き込みの前に取る。検査は書き込みの前に例外を読み直し、
    # 照合に使った例外と変わった組を書かない。その読み直しから commit までの間に例外が変わらないように
    await lock_result_writes(db)
    e = ComplianceException(
        rule_id=rule.id, device_id=payload.device_id, ignore_pattern=payload.ignore_pattern,
        reason=payload.reason, expires_at=payload.expires_at, created_by=user.username,
    )
    db.add(e)
    audit("compliance.exception_create", target_type="compliance_rule", target_id=rule.id, target_name=rule.name,
          detail={"device": device.name if device else "全機器", "ignore_pattern": payload.ignore_pattern,
                  "reason": payload.reason,
                  "expires_at": payload.expires_at.isoformat() if payload.expires_at else None})
    await db.flush()
    await _schedule(db, [rule.id], [device.id] if device else None, user.username, wait)
    await db.refresh(e)
    rules, devices = await _names(db)
    out = _exception_out(e, rules, devices)
    response.headers["Cache-Control"] = "no-store"
    if not can_read_secrets(user):  # 登録できるロールは伏せない閲覧の権限も持つ（念のため一覧と同じにする）
        await _redact_exceptions(db, [out], response)
    return out


@router.delete("/exceptions/{exception_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_exception(
    exception_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.COMPLIANCE_WRITE)),
    audit: Audit = Depends(get_audit),
    wait: WaitParam = False,
):
    e = await db.get(ComplianceException, exception_id)
    if e is None:
        raise HTTPException(status_code=404, detail="例外が見つかりません")
    rule = await db.get(ComplianceRule, e.rule_id)
    device = await db.get(Device, e.device_id) if e.device_id else None
    await lock_result_writes(db)  # 例外の登録と同じ（再検査の書き込みと直列にする）
    await db.delete(e)
    audit("compliance.exception_delete", target_type="compliance_rule", target_id=e.rule_id,
          target_name=rule.name if rule else None,
          detail={"device": device.name if device else "全機器", "ignore_pattern": e.ignore_pattern,
                  "reason": e.reason})
    # 例外を外した状態で検査し直す
    if rule is not None:
        await _schedule(db, [e.rule_id], [e.device_id] if e.device_id else None, user.username, wait)
    else:
        await db.commit()


# ---------------------------------------------------------------- 結果


@router.post("/run", dependencies=[Depends(require(Perm.COMPLIANCE_WRITE))])
async def run_all(db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit), wait: WaitParam = False):
    """全機器 × 全ルールを再検査する

    応答は以前と同じキー（devices / rules / checked / new_violations / resolved）に、scheduled・finished・error を足したもの。
    既定: 全ルールの再検査を予約して、すぐ応答する（checked / new_violations / resolved は null。finished は false）。
    全ルールは 1 回の検査でまとめて照合する。進み具合は GET /rules の check で見る。
    wait=true: 検査が終わるまで（最長 WAIT_LIMIT 秒）待ち、件数を入れて返す（finished は true）。
    失敗したら error に理由を入れ、件数は null。
    上限を超えたら、件数は null・finished は false のまま応答し、検査は続ける
    """
    rule_ids = list((await db.execute(select(ComplianceRule.id))).scalars())
    devices = (await db.execute(select(func.count()).select_from(Device))).scalar_one()
    result = {"scheduled": bool(rule_ids), "finished": False, "devices": devices, "rules": len(rule_ids),
              "checked": None, "new_violations": None, "resolved": None, "error": None}
    audit("compliance.run", detail={k: result[k] for k in ("devices", "rules")})
    if not rule_ids:
        await db.commit()
        return {**result, "finished": True, "checked": 0, "new_violations": 0, "resolved": 0}
    done = await _schedule(db, rule_ids, None, audit.user.username, wait)
    if done is not None and done["error"]:
        result.update(finished=True, error=done["error"])  # 保存されていないので件数は null のまま
    elif done is not None:
        result.update(finished=True, checked=done["checked"], new_violations=done["new_violations"],
                      resolved=done["resolved"])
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
    elif Perm.COMPLIANCE_WRITE in effective_permissions(user):
        await run_in_threadpool(_mask_for_suggestions, items)
    return items


def _redact_results(items: list[ResultItem]) -> None:
    for it in items:
        it.details = [redact_detail(x, it.platform) for x in it.details]


def _mask_for_suggestions(items: list[ResultItem]) -> None:
    """例外の提案用の masked_details を付ける。伏せる処理が失敗した項目は付けない（画面は提案を出さない）"""
    for it in items:
        if it.status != "fail" or not it.details:
            continue
        try:
            it.masked_details = [redact_detail(x, it.platform) for x in it.details]
        except RedactionError:
            it.masked_details = None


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
