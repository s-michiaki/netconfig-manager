"""コンフィグ変更の通知 API

- 自分の通知設定: /me（閲覧者以上。自分の分だけ）
- ユーザーグループ（メンバー・グループの通知設定）: /groups（管理者のみ）
- 通知先の確認: /preview（管理者のみ。指定した機器グループ・機器の変更で、どこへ送られるか）
- 対象: すべての機器（all_devices）か、機器グループ（device_group_ids・include_ungrouped）とタグ（tag_ids）の和集合。
  タグは送るときに、そのタグがどれか 1 つでも付いている機器（OR）。対象は通知の絞り込みで、見せてよい機器の範囲ではない
  （機器の閲覧は全ロールがすべての機器を見られ、閲覧者も「すべての機器」を選べる）ので、タグで広げても権限は変わらない
- 定期レポート: /report-preview（自分の設定の範囲で、直前の期間のレポートを集計して返す）、/me/report（自分の宛先へ「いま送る」）
  どちらも通知設定と同じ権限（NOTIFY_SELF）で、API トークンでは使えない（token_policy の許可一覧に無い）
- メールの宛先の確認（#30。services/mail_verify.py）: /me/verify-mail/resend（確認のメールを送り直す）、
  /verify-mail（確認のコード・リンクのトークンで確認する。ログインしている本人の宛先だけ）。API トークンでは使えない
- 管理者による確認済み: /users/{user_id}/email-verify（ほかの利用者の宛先の確認の状態）、
  /users/{user_id}/email-verify/approve（確認済みにする。監査ログ notify.verify_admin）。管理者（USER_ADMIN）だけ
"""
import json
import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.credential_profiles import max_encrypted_bytes
from app.api.deps import require
from app.core.database import get_db
from app.core.permissions import Perm
from app.core.timeutil import utcnow
from app.models.device import CredentialProfileAccess, Device, DeviceGroup
from app.models.notification import NotificationSetting, NotificationSettingTag, UserGroup, UserGroupMember
from app.models.user import User
from app.services import device_tags, mail, mail_verify, report
from app.services.audit import Audit, get_audit
from app.services.notify import (
    KINDS,
    has_target,
    mask_webhook,
    normalize_teams_url,
    resolve_destinations,
    send_test,
    setting_targets,
    teams_url_error,
    valid_webhook,
)

router = APIRouter()

USER_MODE_LABELS = {"inherit": "所属グループの設定を使う", "custom": "個別に設定", "off": "通知しない"}
GROUP_MODE_LABELS = {"custom": "有効", "off": "無効", "inherit": "—"}

_c = NotificationSetting.__table__.c
# 長さは pydantic ではなく _apply で検査する（pydantic の長さ違反の応答は入力値を含み、Webhook の URL は秘密の値のため）
WebhookUrl = Annotated[str, StringConstraints(strip_whitespace=True)]
WEBHOOK_MAX_CHARS = 600
WEBHOOK_MAX_BYTES = min(max_encrypted_bytes(_c.discord_webhook), max_encrypted_bytes(_c.slack_webhook))
# Teams は sig などを含み長い。長さの上限は notify.teams_url_error で検査する（理由は上と同じ）。
# 半角だけ・1024 文字までなので、暗号化後も列（2048）に収まる
TeamsUrl = Annotated[str, StringConstraints(strip_whitespace=True)]


class NotificationIn(BaseModel):
    """Webhook・メールの宛先は None なら変更しない、空文字なら削除する"""

    mode: Literal["inherit", "custom", "off"]
    discord_webhook: WebhookUrl | None = None
    slack_webhook: WebhookUrl | None = None
    teams_webhook: TeamsUrl | None = None
    email_to: Annotated[str, StringConstraints(max_length=3000)] | None = None  # カンマ・改行区切り
    all_devices: bool = True
    device_group_ids: list[str] = Field(default_factory=list, max_length=500)
    include_ungrouped: bool = False
    # 対象のタグ（グループ・未分類の指定との和集合。どれか 1 つでも付いている機器）。None（省略）なら変更しない、[] なら外す。
    # all_devices が true のときは、省略しても [] として扱う
    tag_ids: list[Annotated[str, StringConstraints(max_length=36)]] | None = Field(
        default=None, max_length=device_tags.MAX_TAGS_PER_SETTING)
    # 通知する内容（省略時はコンフィグの変更だけ）
    on_change: bool = True
    on_violation: bool = False
    on_failure: bool = False
    on_system: bool = True
    on_inventory: bool = True
    on_ping: bool = True
    on_drift: bool = False
    on_unsaved: bool = False
    on_vuln: bool = False  # 脆弱性・サポート期限（VULN_ENABLED のときだけ届く）
    report: Literal["off", "weekly", "monthly", "both"] = "off"  # 定期レポート（services/report.py）


PreviewEvent = Literal["change", "violation", "failure", "inventory", "ping", "drift", "unsaved", "vuln"]


class EmailVerifyState(BaseModel):
    address: str
    verified: bool
    last_sent_at: datetime | None = None
    expires_at: datetime | None = None
    last_error: str | None = None  # 最後に確認のメールを送れなかった理由


class NotificationOut(BaseModel):
    mode: str
    discord_webhook: str | None = None  # 伏せ字
    slack_webhook: str | None = None
    teams_webhook: str | None = None
    has_discord: bool = False
    has_slack: bool = False
    has_teams: bool = False
    email_to: list[str] = []
    all_devices: bool = True
    device_group_ids: list[str] = []
    include_ungrouped: bool = False
    tag_ids: list[str] = []  # 対象のタグ（名前の順）
    tag_names: list[str] = []
    on_change: bool = True
    on_violation: bool = False
    on_failure: bool = False
    on_system: bool = True
    on_inventory: bool = True
    on_ping: bool = True
    on_drift: bool = False
    on_unsaved: bool = False
    on_vuln: bool = False
    report: str = "off"
    last_sent_at: datetime | None = None
    last_error: str | None = None
    # メールの宛先ごとの確認の状態（自分の設定だけ。確認を使わない設定・グループの設定では空）
    email_verify: list[EmailVerifyState] = []
    # 保存したときに確認のメールを送る宛先（{宛先: "sending"}。PUT /me の応答だけ）。送るのは応答のあと
    # （mail_verify.send_after_save）なので、応答の時点では結果は分からない。結果は email_verify の last_sent_at・last_error
    verify_mail: dict[str, str] | None = None


class ResendIn(BaseModel):
    address: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=254)]


class VerifyIn(BaseModel):
    token: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class GroupSummary(BaseModel):
    id: str
    name: str
    notification: NotificationOut


class MyNotification(NotificationOut):
    groups: list[GroupSummary]  # 所属するユーザーグループと、その通知設定


class GroupIn(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
    description: Annotated[str, StringConstraints(max_length=1000)] | None = None
    member_ids: list[str] = Field(default_factory=list, max_length=1000)
    notification: NotificationIn | None = None


class Member(BaseModel):
    id: str
    username: str
    is_active: bool


class GroupOut(BaseModel):
    id: str
    name: str
    description: str | None
    members: list[Member]
    notification: NotificationOut


class PreviewItem(BaseModel):
    kind: str
    webhook: str  # 伏せ字（メールはメールアドレス）
    via: list[str]


# ---------------------------------------------------------------- helpers


async def _tags_of(db: AsyncSession, s: NotificationSetting | None) -> list[tuple[str, str]]:
    """通知設定の対象のタグ [(id, 名前)]"""
    if s is None or s.id is None:
        return []
    return (await device_tags.setting_tags(db, NotificationSettingTag, "setting_id", [s.id])).get(s.id, [])


def _out(s: NotificationSetting | None, default_mode: str, verify: list[dict] | None = None,
         tags: list[tuple[str, str]] | None = None) -> NotificationOut:
    if s is None:
        return NotificationOut(mode=default_mode)
    return NotificationOut(
        tag_ids=[i for i, _ in tags or []], tag_names=[n for _, n in tags or []],
        email_verify=[EmailVerifyState(**v) for v in verify or []],
        mode=s.mode,
        discord_webhook=mask_webhook(s.discord_webhook),
        slack_webhook=mask_webhook(s.slack_webhook),
        teams_webhook=mask_webhook(s.teams_webhook),
        has_discord=bool(s.discord_webhook),
        has_slack=bool(s.slack_webhook),
        has_teams=bool(s.teams_webhook),
        email_to=s.emails,
        all_devices=s.all_devices,
        device_group_ids=s.group_ids,
        include_ungrouped=s.include_ungrouped,
        on_change=s.on_change, on_violation=s.on_violation, on_failure=s.on_failure, on_system=s.on_system,
        on_inventory=s.on_inventory, on_ping=s.on_ping, on_drift=s.on_drift,
        on_unsaved=s.on_unsaved, on_vuln=s.on_vuln,
        report=s.report,
        last_sent_at=s.last_sent_at,
        last_error=s.last_error,
    )


async def _get_setting(db: AsyncSession, owner_type: str, owner_id: str) -> NotificationSetting | None:
    return (await db.execute(select(NotificationSetting).where(
        NotificationSetting.owner_type == owner_type, NotificationSetting.owner_id == owner_id,
    ))).scalar_one_or_none()


async def _apply(db: AsyncSession, owner_type: str, owner_id: str, p: NotificationIn) -> tuple[NotificationSetting, dict]:
    """入力を検証して通知設定へ反映する。戻り値は（設定, 監査ログ用の変更内容）"""
    if owner_type == "group" and p.mode == "inherit":
        raise HTTPException(status_code=422, detail="グループの通知は「有効」か「無効」を指定してください")
    for kind in KINDS:
        v = getattr(p, f"{kind}_webhook")
        if v and kind == "teams" and (why := teams_url_error(v)):
            raise HTTPException(status_code=422, detail=f"Teams の Webhook URL が正しくありません: {why}")
        if v and kind == "teams":
            p.teams_webhook = normalize_teams_url(v)  # スキーム・ホストは小文字にそろえて保存
        elif v and (len(v) > WEBHOOK_MAX_CHARS or len(v.encode("utf-8", "surrogatepass")) > WEBHOOK_MAX_BYTES):
            raise HTTPException(
                status_code=422, detail=f"{kind.capitalize()} の Webhook URL が長すぎます（{WEBHOOK_MAX_CHARS} 文字まで）")
        if v and not valid_webhook(kind, v):
            example = "https://discord.com/api/webhooks/…" if kind == "discord" else "https://hooks.slack.com/services/…"
            raise HTTPException(
                status_code=422, detail=f"{kind.capitalize()} の Webhook URL の形式が正しくありません（{example}）"
            )
    emails = mail.parse_addresses(p.email_to) if p.email_to else []
    if emails:
        if len(emails) > mail.MAX_RECIPIENTS:
            raise HTTPException(status_code=422, detail=f"メールの宛先は {mail.MAX_RECIPIENTS} 件までです")
        cfg = await mail.load_config(db)
        if not cfg.enabled:
            raise HTTPException(status_code=422,
                                detail="メール送信が設定されていません（管理者が「通知設定 → メールサーバー」で設定します）")
        for a in emails:
            if err := mail.check_address(a, cfg.allowed_domains):
                raise HTTPException(status_code=422, detail=err)
    ids = list(dict.fromkeys(p.device_group_ids))
    if ids:
        found = set((await db.execute(select(DeviceGroup.id).where(DeviceGroup.id.in_(ids)))).scalars())
        if len(found) != len(ids):
            raise HTTPException(status_code=422, detail="存在しない機器グループが含まれています")

    s = await _get_setting(db, owner_type, owner_id)
    current_tags = [i for i, _ in await _tags_of(db, s)]
    # すべての機器が対象なら、タグは使わないので持たない（省略しても [] として扱う。使われない参照を残さない）
    tag_ids = [] if p.all_devices else current_tags if p.tag_ids is None else list(dict.fromkeys(p.tag_ids))
    if tag_ids or current_tags:
        # 確かめてから書くまでに、付いていないタグを消す処理と行き違わないよう、設定の行を書く前にロックを取る
        await device_tags.lock_tag_writes(db)
    if tag_ids and p.tag_ids is not None:
        try:
            await device_tags.check_tag_ids(db, tag_ids)
        except device_tags.SettingTagNotFound as e:
            raise HTTPException(status_code=422, detail=str(e)) from e
    if s is None:
        s = NotificationSetting(id=str(uuid.uuid4()), owner_type=owner_type, owner_id=owner_id)
        db.add(s)
    old_mode = s.mode if s.mode is not None else "inherit"  # 新規の行は mode がまだ無い（custom ではない扱い）
    labels = GROUP_MODE_LABELS if owner_type == "group" else USER_MODE_LABELS
    changes: dict = {"mode": labels[p.mode]}
    for kind in KINDS:
        v = getattr(p, f"{kind}_webhook")
        if v is not None:
            setattr(s, f"{kind}_webhook", v or None)
            changes[f"{kind}_webhook"] = "（変更）" if v else "（削除）"
    if p.email_to is not None:
        s.email_to = ",".join(emails) or None
        changes["email_to"] = len(emails)
    s.mode = p.mode
    s.all_devices = p.all_devices
    s.device_group_ids = json.dumps(ids)
    s.include_ungrouped = p.include_ungrouped
    s.on_change, s.on_violation, s.on_failure = p.on_change, p.on_violation, p.on_failure
    s.on_system, s.on_inventory, s.on_ping = p.on_system, p.on_inventory, p.on_ping
    s.on_drift, s.on_unsaved, s.on_vuln = p.on_drift, p.on_unsaved, p.on_vuln
    # 送るレポートの種類ごとに、「無効 → 有効」になったときだけ、その種類の since に「いま」を入れる（その時刻より前に終わった
    # 期間は送らない）。有効のままの種類は変えない（weekly → both の週次が止まらないように）。無効になった種類は NULL。
    # 有効 = mode が custom で、report がその種類を含む（個別設定に戻したときも、止めていた期間の分は送らない）
    was = report.kinds_of(s.report) if old_mode == "custom" else set()
    now_on = report.kinds_of(p.report) if p.mode == "custom" else set()
    now_t = utcnow()
    for k in report.KINDS:
        col = f"report_{k}_since"
        if k not in now_on:
            setattr(s, col, None)
        elif k not in was:
            setattr(s, col, now_t)
    s.report = p.report
    if tag_ids != current_tags:
        await device_tags.set_setting_tags(db, NotificationSettingTag, "setting_id", s.id, tag_ids)
    changes.update(all_devices=p.all_devices, device_groups=len(ids), include_ungrouped=p.include_ungrouped, tags=len(tag_ids),
                   on_change=p.on_change, on_violation=p.on_violation, on_failure=p.on_failure, on_system=p.on_system,
                   on_inventory=p.on_inventory, on_ping=p.on_ping, on_drift=p.on_drift,
                   on_unsaved=p.on_unsaved, on_vuln=p.on_vuln, report=p.report)
    if p.mode == "custom" and not (p.on_change or p.on_violation or p.on_failure or p.on_system
                                    or p.on_inventory or p.on_ping or p.on_drift or p.on_unsaved or p.on_vuln
                                    or p.report != "off"):
        raise HTTPException(status_code=422, detail="通知する内容（または定期レポート）を1つ以上選んでください")
    if p.mode == "custom" and not has_target(s):
        raise HTTPException(status_code=422,
                            detail="通知先（Discord・Slack・Teams の Webhook URL かメールの宛先）を1つ以上登録してください")
    if p.mode == "custom" and not p.all_devices and not ids and not p.include_ungrouped and not tag_ids:
        raise HTTPException(status_code=422, detail="通知の対象にする機器グループかタグを1つ以上選んでください")
    return s, changes


async def delete_settings_tags(db: AsyncSession, owner_type: str, owner_id: str) -> None:
    """通知設定を消す前に、その対象のタグの行を消す（SQLite では外部キーの CASCADE が効かないので明示して消す。
    どこにも使われなくなったタグも消す）。ユーザーの削除（api/users.py）からも呼ぶ"""
    ids = list((await db.execute(select(NotificationSetting.id).where(
        NotificationSetting.owner_type == owner_type, NotificationSetting.owner_id == owner_id))).scalars())
    if ids and (await db.execute(select(NotificationSettingTag.setting_id).where(
            NotificationSettingTag.setting_id.in_(ids)).limit(1))).first():
        await device_tags.lock_tag_writes(db)
        await device_tags.delete_setting_tags(db, NotificationSettingTag, "setting_id", ids)


# テスト送信の最短の間隔（利用者ごと。グループは管理者×グループごと）。閲覧者も自分の宛先へ送れるので、
# 組織の SMTP・Webhook から大量に送らせない（#30。「いま送る」の report.take_send_slot と同じ仕組み）
TEST_INTERVAL_SEC = 60


async def _test(db: AsyncSession, s: NotificationSetting | None, label: str, slot: str) -> dict:
    if not has_target(s):
        raise HTTPException(status_code=400, detail="通知先が登録されていません")
    cfg = await mail.load_config(db) if s.emails else None
    # 確認待ちのメールの宛先には送らない（#30）
    targets, blocked = await mail_verify.split_targets(db, s, setting_targets(s))
    # 接続の前の検査（メールの設定の不備・宛先のドメインの制限、Webhook の URL の形）で、すべての通知先が弾かれるときは、
    # 送らずにその理由を返し、間隔の枠を使わない（設定を直しながら試せるように）。1 か所でも実際に送る回は枠を使う
    pre = {(f"email:{url}" if k == "email" else k): _precheck(k, url, cfg) for k, url in targets}
    pre.update({f"email:{a}": mail_verify.BLOCKED_MESSAGE for a in blocked})
    if all(pre.values()):
        return {"results": pre}
    wait = await report.take_slot(slot, "notify-test", TEST_INTERVAL_SEC)
    if wait:
        raise HTTPException(status_code=429, detail=f"テスト通知は続けて送れません。{wait} 秒ほど待ってからやり直してください",
                            headers={"Retry-After": str(wait)})
    results = await send_test(s, label, cfg, targets)
    out = {k: (err or "ok") for k, err in results.items()}
    out.update({f"email:{a}": mail_verify.BLOCKED_MESSAGE for a in blocked})
    return {"results": out}


def _precheck(kind: str, url: str, cfg: "mail.MailConfig | None") -> str | None:
    """送る前の検査（接続しない）。弾かれるなら理由"""
    if kind == "email":
        cfg = cfg or mail.MailConfig()
        return mail.check_config(cfg) or mail.check_address(url, cfg.allowed_domains)
    return None if valid_webhook(kind, url) else "Webhook URL の形式が正しくありません"


# ---------------------------------------------------------------- 自分の設定


@router.get("/me", response_model=MyNotification)
async def get_my_notification(
    db: AsyncSession = Depends(get_db), user: User = Depends(require(Perm.NOTIFY_SELF))
):
    own = await _get_setting(db, "user", user.id)
    group_ids = list((await db.execute(
        select(UserGroupMember.group_id).where(UserGroupMember.user_id == user.id)
    )).scalars())
    groups = (await db.execute(
        select(UserGroup).where(UserGroup.id.in_(group_ids)).order_by(UserGroup.name)
    )).scalars().all() if group_ids else []
    summaries = []
    for g in groups:
        gs = await _get_setting(db, "group", g.id)
        summaries.append(GroupSummary(id=g.id, name=g.name, notification=_out(gs, "off", tags=await _tags_of(db, gs))))
    verify = await mail_verify.status_list(db, user.id, own.emails) if own else []
    return MyNotification(**_out(own, "inherit", verify, await _tags_of(db, own)).model_dump(), groups=summaries)


@router.put("/me", response_model=NotificationOut)
async def update_my_notification(
    payload: NotificationIn,
    background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.NOTIFY_SELF)),
    audit: Audit = Depends(get_audit),
):
    s, changes = await _apply(db, "user", user.id, payload)
    # メールの宛先の確認の行をそろえる（新しいアドレスは、管理者でなければ確認待ち。#30）
    to_send = await mail_verify.sync_addresses(db, user, s.emails) if payload.email_to is not None else []
    if to_send:
        changes["email_verify_pending"] = len(to_send)
    audit("notify.update", target_type="user", target_id=user.id, target_name=user.username, detail=changes)
    await db.commit()
    # 確認のメールは応答のあとに送る（SMTP が応答しないと 1 通 20 秒かかり、画面の時間切れになるため。
    # 送れなくても保存は取り消さない。結果は行の last_sent_at・last_error に残り、画面の再読み込みで分かる）
    if to_send:
        background.add_task(mail_verify.send_after_save, user.id, to_send, audit.ip)
    s = await _get_setting(db, "user", user.id)
    out = _out(s, "inherit", await mail_verify.status_list(db, user.id, s.emails), await _tags_of(db, s))
    # キーは email_to・email_verify[].address と同じ、入力どおりの大文字小文字のアドレス
    out.verify_mail = dict.fromkeys(to_send, "sending") or None
    return out


@router.post("/me/test")
async def test_my_notification(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.NOTIFY_SELF)),
    audit: Audit = Depends(get_audit),
):
    result = await _test(db, await _get_setting(db, "user", user.id), f"ユーザー {user.username}", user.id)
    audit("notify.test", target_type="user", target_id=user.id, target_name=user.username, detail=result["results"])
    await db.commit()
    return result


ReportPeriod = Literal["week", "month"]


@router.get("/report-preview")
async def report_preview(
    period: ReportPeriod = Query("week"),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.NOTIFY_SELF)),
):
    """自分の通知設定の範囲（設定が無ければすべての機器）で、直前の期間（先週・先月）のレポートを集計して返す（送らない）

    集計は重いので、利用者ごとに短い間隔（PREVIEW_INTERVAL_SEC）を空ける
    """
    wait = await report.take_preview_slot(user.id)
    if wait:
        raise HTTPException(status_code=429, detail=f"続けて確認できません。{wait} 秒ほど待ってからやり直してください",
                            headers={"Retry-After": str(wait)})
    return (await report.preview_report(db, await _get_setting(db, "user", user.id), user, period)).to_dict()


@router.post("/me/report")
async def send_my_report(
    period: ReportPeriod = Query("week"),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.NOTIFY_SELF)),
    audit: Audit = Depends(get_audit),
):
    """自分の通知先へ、直前の期間（先週・先月）のレポートを「いま」送る。連打で大量に送らないよう、利用者ごとに間隔を空ける"""
    s = await _get_setting(db, "user", user.id)
    if not has_target(s):
        raise HTTPException(status_code=400, detail="通知先が登録されていません")
    targets, blocked = await mail_verify.split_targets(db, s, setting_targets(s))
    if not targets:  # 通知先がすべて確認待ちのメール（#30）。送らず、間隔の枠も使わない
        return {"results": {f"email:{a}": mail_verify.BLOCKED_MESSAGE for a in blocked}}
    wait = await report.take_send_slot(user.id)
    if wait:
        raise HTTPException(status_code=429, detail=f"続けて送れません。{wait} 秒ほど待ってからやり直してください",
                            headers={"Retry-After": str(wait)})
    results = await report.send_now(db, s, user, period)
    out = {k: (err or "ok") for k, err in results.items()}
    audit("notify.report_send", target_type="user", target_id=user.id, target_name=user.username,
          detail={"period": period, **out})
    await db.commit()
    return {"results": out}


# ---------------------------------------------------------------- メールの宛先の確認（#30）


@router.post("/me/verify-mail/resend")
async def resend_verify_mail(
    payload: ResendIn,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.NOTIFY_SELF)),
    audit: Audit = Depends(get_audit),
):
    """自分の通知設定の、確認待ちのメールの宛先へ確認のメールを送り直す（回数・間隔の制限あり）"""
    s = await _get_setting(db, "user", user.id)
    if not mail_verify.enabled():
        raise HTTPException(status_code=400, detail="メールの宛先の確認は使われていません")
    if s is None or mail_verify.norm(payload.address) not in {mail_verify.norm(a) for a in s.emails}:
        raise HTTPException(status_code=404, detail="通知設定に登録されていないアドレスです")
    # 確認の行が無い宛先（MAIL_VERIFY_RECIPIENTS=false の間に登録した）も、ここで確認待ちの行を作って送れるようにする
    await mail_verify.sync_addresses(db, user, s.emails)
    await db.commit()
    if mail_verify.is_admin(user):  # 管理者の宛先は確認なしで送る（保存し直すと確認済みになる）
        return {"ok": True, "verified": True, "message": "管理者の宛先のため、確認なしで通知を送ります"}
    result, err, wait = await mail_verify.send_verification(db, user, payload.address)
    if result == "limited":
        raise HTTPException(status_code=429, detail=err, headers={"Retry-After": str(wait)})
    audit("notify.verify_send", target_type="user", target_id=user.id, target_name=user.username,
          detail={"count": 1, "sent": 1 if result == "sent" else 0}, success=result == "sent")
    await db.commit()
    if result != "sent":
        raise HTTPException(status_code=400, detail=err or "確認のメールを送れませんでした")
    return {"ok": True, "verified": False}


@router.post("/verify-mail")
async def verify_mail(
    payload: VerifyIn,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require(Perm.NOTIFY_SELF)),
    audit: Audit = Depends(get_audit),
):
    """確認のメールのコード（リンクのトークン）で、自分の宛先を確認済みにする。ほかの利用者の宛先は確認できない"""
    if wait := await mail_verify.take_attempt(user.id):
        raise HTTPException(status_code=429, detail=f"続けて確認できません。{wait} 秒ほど待ってからやり直してください",
                            headers={"Retry-After": str(wait)})
    addr, err = await mail_verify.verify_token(db, user, payload.token)
    audit("notify.verify", target_type="user", target_id=user.id, target_name=user.username,
          detail={"to_domain": addr.rsplit("@", 1)[-1]} if addr else {"result": "failed"}, success=addr is not None)
    await db.commit()
    if addr is None:
        raise HTTPException(status_code=400, detail=err)
    return {"ok": True, "address": addr}


# ---------------------------------------------------------------- 管理者による確認済み


class UserEmailVerify(BaseModel):
    user_id: str
    username: str
    is_admin: bool  # 管理者の宛先は確認なしで送る（確認済みにする必要はない）
    enabled: bool  # MAIL_VERIFY_RECIPIENTS（false なら確認なしで送る）
    email_verify: list[EmailVerifyState] = []


async def _user_or_404(db: AsyncSession, user_id: str) -> User:
    u = await db.get(User, user_id)
    if u is None:
        raise HTTPException(status_code=404, detail="ユーザーが見つかりません")
    return u


@router.get("/users/{user_id}/email-verify", response_model=UserEmailVerify,
            dependencies=[Depends(require(Perm.USER_ADMIN))])
async def get_user_email_verify(user_id: str, db: AsyncSession = Depends(get_db)):
    """ほかの利用者の通知のメールの宛先と、確認の状態（管理者だけ。確認済みにする画面用）"""
    u = await _user_or_404(db, user_id)
    s = await _get_setting(db, "user", u.id)
    items = await mail_verify.status_list(db, u.id, s.emails) if s else []
    return UserEmailVerify(user_id=u.id, username=u.username, is_admin=mail_verify.is_admin(u),
                           enabled=mail_verify.enabled(), email_verify=[EmailVerifyState(**v) for v in items])


@router.post("/users/{user_id}/email-verify/approve")
async def approve_user_email(
    user_id: str,
    payload: ResendIn,
    db: AsyncSession = Depends(get_db),
    me: User = Depends(require(Perm.USER_ADMIN)),
    audit: Audit = Depends(get_audit),
):
    """ほかの利用者の通知のメールの宛先を、確認のメールなしで確認済みにする（管理者だけ）

    本人が確認のメールを受け取れない・回数の制限で送れないときの逃げ道。パスワードの入れ直しは求めない（対象は管理者の作成・
    昇格・リセット・2 段階認証の解除だけ。これは宛先を 1 つ送れるようにするだけで、権限は変わらない）。本人への通知はしない
    （管理者がほかの人の設定を変えるほかの操作と同じ）。監査ログに対象の利用者と宛先のドメインを残す（アドレスそのものは残さない）
    """
    if not mail_verify.enabled():
        raise HTTPException(status_code=400, detail="メールの宛先の確認は使われていません")
    u = await _user_or_404(db, user_id)
    try:
        addr, already = await mail_verify.approve_by_admin(db, u, payload.address)
    except LookupError as e:
        raise HTTPException(status_code=404, detail="その利用者の通知設定に登録されていないアドレスです") from e
    except IntegrityError as e:  # 同時の操作で行が作られ、読み直しても見つからない（消された）とき
        await db.rollback()
        raise HTTPException(status_code=409, detail="ほかの操作と重なりました。画面を読み直してからやり直してください") from e
    if not already:
        audit("notify.verify_admin", target_type="user", target_id=u.id, target_name=u.username,
              detail={"to_domain": addr.rsplit("@", 1)[-1]})
    await db.commit()
    return {"ok": True, "address": addr, "already": already}


# ---------------------------------------------------------------- ユーザーグループ（管理者）


async def _group_out(db: AsyncSession, g: UserGroup) -> GroupOut:
    members = (await db.execute(
        select(User).join(UserGroupMember, UserGroupMember.user_id == User.id)
        .where(UserGroupMember.group_id == g.id).order_by(User.username)
    )).scalars().all()
    return GroupOut(
        id=g.id, name=g.name, description=g.description,
        members=[Member(id=u.id, username=u.username, is_active=u.is_active) for u in members],
        notification=_out(gs := await _get_setting(db, "group", g.id), "off", tags=await _tags_of(db, gs)),
    )


async def _get_group(db: AsyncSession, group_id: str) -> UserGroup:
    g = await db.get(UserGroup, group_id)
    if g is None:
        raise HTTPException(status_code=404, detail="ユーザーグループが見つかりません")
    return g


async def _set_members(db: AsyncSession, group_id: str, member_ids: list[str]) -> int:
    ids = list(dict.fromkeys(member_ids))
    if ids:
        found = set((await db.execute(select(User.id).where(User.id.in_(ids)))).scalars())
        if len(found) != len(ids):
            raise HTTPException(status_code=422, detail="存在しないユーザーが含まれています")
    await db.execute(delete(UserGroupMember).where(UserGroupMember.group_id == group_id))
    for uid in ids:
        db.add(UserGroupMember(group_id=group_id, user_id=uid))
    return len(ids)


@router.get("/groups", response_model=list[GroupOut], dependencies=[Depends(require(Perm.USER_ADMIN))])
async def list_groups(db: AsyncSession = Depends(get_db)):
    groups = (await db.execute(select(UserGroup).order_by(UserGroup.name))).scalars().all()
    return [await _group_out(db, g) for g in groups]


@router.post("/groups", response_model=GroupOut, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(require(Perm.USER_ADMIN))])
async def create_group(payload: GroupIn, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    g = UserGroup(id=str(uuid.uuid4()), name=payload.name, description=payload.description or None)
    db.add(g)
    try:
        await db.flush()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前のユーザーグループがあります") from e
    n = await _set_members(db, g.id, payload.member_ids)
    detail: dict = {"members": n}
    if payload.notification:
        _, changes = await _apply(db, "group", g.id, payload.notification)
        detail.update(changes)
    audit("user_group.create", target_type="user_group", target_id=g.id, target_name=g.name, detail=detail)
    await db.commit()
    return await _group_out(db, g)


@router.put("/groups/{group_id}", response_model=GroupOut, dependencies=[Depends(require(Perm.USER_ADMIN))])
async def update_group(
    group_id: str, payload: GroupIn, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)
):
    g = await _get_group(db, group_id)
    g.name = payload.name
    g.description = payload.description or None
    try:
        await db.flush()
    except IntegrityError as e:
        await db.rollback()
        raise HTTPException(status_code=409, detail="同じ名前のユーザーグループがあります") from e
    n = await _set_members(db, g.id, payload.member_ids)
    detail: dict = {"members": n}
    if payload.notification:
        _, changes = await _apply(db, "group", g.id, payload.notification)
        detail.update(changes)
    audit("user_group.update", target_type="user_group", target_id=g.id, target_name=g.name, detail=detail)
    await db.commit()
    return await _group_out(db, g)


@router.delete("/groups/{group_id}", status_code=status.HTTP_204_NO_CONTENT,
               dependencies=[Depends(require(Perm.USER_ADMIN))])
async def delete_group(group_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit)):
    g = await _get_group(db, group_id)
    await delete_settings_tags(db, "group", g.id)
    await db.execute(delete(UserGroupMember).where(UserGroupMember.group_id == g.id))
    await db.execute(delete(NotificationSetting).where(
        NotificationSetting.owner_type == "group", NotificationSetting.owner_id == g.id
    ))
    # 認証情報プロファイルの共有範囲からも外す（SQLite では外部キーの CASCADE が効かないため明示的に）
    await db.execute(delete(CredentialProfileAccess).where(CredentialProfileAccess.group_id == g.id))
    await db.delete(g)
    audit("user_group.delete", target_type="user_group", target_id=g.id, target_name=g.name)
    await db.commit()


@router.post("/groups/{group_id}/test")
async def test_group_notification(group_id: str, db: AsyncSession = Depends(get_db), audit: Audit = Depends(get_audit),
                                  user: User = Depends(require(Perm.USER_ADMIN))):
    g = await _get_group(db, group_id)
    result = await _test(db, await _get_setting(db, "group", g.id), f"グループ {g.name}", f"{user.id}:{g.id}")
    audit("notify.test", target_type="user_group", target_id=g.id, target_name=g.name, detail=result["results"])
    await db.commit()
    return result


@router.get("/preview", response_model=list[PreviewItem], dependencies=[Depends(require(Perm.USER_ADMIN))])
async def preview(device_group_id: str | None = None, event: PreviewEvent = "change", device_id: str | None = None,
                  db: AsyncSession = Depends(get_db)):
    """指定した機器グループ（未指定なら未分類）の機器で event が起きたとき、どこへ通知されるか

    device_id を指定すると、その機器（いまの所属グループとタグ）で求める（device_group_id は見ない）
    """
    if device_id:
        device = await db.get(Device, device_id)
        if device is None:
            raise HTTPException(status_code=404, detail="機器が見つかりません")
        dests = await resolve_destinations(db, device.group_id, event, device_id=device.id)
    else:
        dests = await resolve_destinations(db, device_group_id or None, event)
    return [PreviewItem(kind=d.kind, webhook=(d.url if d.kind == "email" else mask_webhook(d.url) or ""), via=sorted(d.via))
            for d in dests]
