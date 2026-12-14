"""通知のメールの宛先の確認（#30）

利用者（閲覧者も）は自分の通知の宛先にメールアドレスを登録できる。他人のアドレスを登録して、組織の SMTP・Microsoft 365・
Gmail から通知を送らせないよう、本人が確かめたアドレスにだけ送る。

- 確認は「利用者とアドレスの組」ごと（models/mail.py の MailAddressVerification）。ある人が確かめたアドレスでも、
  別の人の通知先としては確認が要る
- 管理者（USER_ADMIN。メールサーバーの設定そのものを変えられる）が登録した宛先は、確認なしで確認済み
- グループの通知設定の宛先は確認しない（管理者だけが変えられるため。api/notifications.py の /groups は USER_ADMIN）
- 未確認の宛先には、確認のメール以外は送らない（通知・テスト送信・定期レポート・「いま送る」・所有者への連絡）。
  止めるのは notify.resolve_destinations / resolve_user_destinations、report.eligible_settings / _send_one / send_now、
  api/notifications.py の _test（split_targets）
- 確認のメールの悪用（第三者への大量送信）を防ぐため、回数・間隔を制限する（MailVerifySend の記録で数える）。
  件名・本文は固定の文で、利用者が自由に書ける文は入れない（利用者名だけ。制御文字・改行を除き、URL はリンクにしない）
- トークンは 160 ビットの乱数（base32 の 32 文字）。DB には SHA-256 のハッシュだけ。1 回だけ・24 時間で期限切れ・
  照合は hmac.compare_digest・誤りが MAX_FAILED 回で、その利用者の確認待ちのトークンを無効にする（再送が要る）。
  リンクを開いただけでは確認にならない（画面のボタン＝POST で確認する。メールの安全装置のリンクの先読み対策）
- MAIL_VERIFY_RECIPIENTS=false なら、確認なしで送る（以前の動き）。false の間に登録した宛先は、true に戻すと確認待ちになる
"""
import asyncio
import base64
import hashlib
import hmac
import logging
import re
import secrets
import unicodedata
import urllib.parse
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.permissions import Perm, permissions_for
from app.core.timeutil import utcnow
from app.models.mail import MailAddressVerification, MailVerifySend
from app.models.notification import NotificationSetting
from app.models.user import User
from app.services import mail

logger = logging.getLogger(__name__)

TOKEN_TTL = timedelta(hours=24)
# 確認のメールの回数の枠は「利用者 × アドレス」と「アドレス全体」の 2 段にする。
# 利用者 × アドレスだけで数えると 1 人が何人分も送れず、アドレス全体だけで数えると、閲覧者が同僚のアドレスを登録して
# 再送を繰り返すだけで、本人がそのアドレスを最長 24 時間確かめられなくなる（12/14 のレビュー）
ADDRESS_INTERVAL = timedelta(minutes=10)  # 1 人の利用者から同じアドレスへ 10 分に 1 通
ADDRESS_PER_DAY = 3  # 1 人の利用者から同じアドレスへ 24 時間に 3 通
# アドレス全体（利用者を問わず）。1 人が自分の枠（24 時間に 3 通）を使い切っても、本人の 3 通が残る 10 通にする。
# 他人のアドレスへの大量送信を防ぐ上限としても残す（1 つのアドレスへは、何人で送っても 24 時間に 10 通・2 分に 1 通まで）
ADDRESS_TOTAL_PER_DAY = 10
ADDRESS_TOTAL_INTERVAL = timedelta(minutes=2)
USER_PER_HOUR = 5  # 1 人の利用者が 1 時間に送らせられる数
GLOBAL_PER_HOUR = 30  # システム全体で 1 時間に送る数
MAX_FAILED = 5  # 誤ったトークンの回数（これでその利用者の確認待ちのトークンを無効にする）
LOG_KEEP = timedelta(days=2)  # 送った記録を残す期間（制限の判定に要る分だけ）
# 確認のメールの回数の判定と記録を直列にするロックの番号（PostgreSQL の pg_advisory_xact_lock。ほかの用途と重ならない値）
SEND_LOCK_KEY = 0x4D41494C5646  # "MAILVF"
GLOBAL_WARN_INTERVAL = timedelta(hours=1)  # 全体の上限に達したことのログの警告の間隔
_global_warned_at: datetime | None = None

BLOCKED_MESSAGE = "確認待ちのアドレスのため送っていません（確認のメールで確かめてください）"


def enabled() -> bool:
    return bool(settings.MAIL_VERIFY_RECIPIENTS)


def norm(addr: str) -> str:
    """照合用のアドレス（前後の空白を除いて小文字。通知の宛先の重複の判定 resolve_destinations と同じ）"""
    return addr.strip().lower()


def is_admin(user: User) -> bool:
    return Perm.USER_ADMIN in permissions_for(user.role)


GMAIL_DOMAINS = ("gmail.com", "googlemail.com")  # ローカル部のドットを無視して配送するドメイン（同じ受信箱に届く）


def limit_key(addr: str) -> str:
    """回数・間隔の制限を数えるときのアドレス（同じ受信箱に届く書き方の違いで、制限を外させない）。

    受け取るのは mail.check_address を通ったあとの値（ASCII の形だけ。全角・末尾のドットは手前で弾かれる）。
    - 前後の空白を除き、casefold（大文字小文字）でそろえる。NFKC（全角を半角に）・末尾のドットの除去は、check_address を
      通らない呼び出しが将来できたときのための念のための処理で、いまの経路では効かない
    - すべてのドメインで、ローカル部の `+` から後ろを除く（victim+1@・victim+2@ は victim@ と同じ）
    - gmail.com・googlemail.com は、ローカル部のドットも除き、ドメインを gmail.com にそろえる
      （a.b@gmail.com・ab@googlemail.com は ab@gmail.com と同じ。ほかのドメインのドットは別のアドレスのまま。
      会社のメールでは first.last@ と firstlast@ が別人のことがあるため）
    多めに同じとみなしても制限が厳しくなるだけで、外す方向には働かない。確認済みかどうかの判定は完全一致（norm）のままで、
    これは使わない
    """
    a = unicodedata.normalize("NFKC", addr).strip().casefold()
    local, at, domain = a.rpartition("@")
    if not at:
        return a
    domain = domain.rstrip(".")
    local = local.split("+", 1)[0]
    if domain in GMAIL_DOMAINS:
        local, domain = local.replace(".", ""), GMAIL_DOMAINS[0]
    return f"{local}@{domain}"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _norm_token(token: str) -> str:
    """入力のトークン（リンクの値か、ハイフン・空白で区切ったコード）を比べる形にする"""
    return re.sub(r"[^A-Z0-9]", "", (token or "").upper())[:64]


def _new_token() -> str:
    """160 ビットの乱数を base32 にした 32 文字（A-Z と 2-7。リンクにもコードの入力にも使える）"""
    return base64.b32encode(secrets.token_bytes(20)).decode()


def format_code(token: str) -> str:
    """メールに書く確認のコード（4 文字ずつハイフンで区切る。入力のときは区切りを無視する）"""
    return "-".join(token[i:i + 4] for i in range(0, len(token), 4))


def safe_name(name: str) -> str:
    """メールの本文に入れる利用者名（改行・制御文字・書式の文字を除いて 1 行に、64 文字まで）。URL はリンクにしない"""
    s = "".join(ch if unicodedata.category(ch)[0] != "C" else " " for ch in (name or ""))
    s = " ".join(s.split())[:64]
    return mail.defang_links(s) or "（不明）"


# ---------------------------------------------------------------- 送ってよいか（通知の経路から使う）


class Verified:
    """送ってよいメールの宛先の判定に使う値: 確認済みの（利用者, アドレス）の組と、いま管理者の利用者"""

    def __init__(self, pairs: set[tuple[str, str]], admins: set[str]):
        self.pairs, self.admins = pairs, admins

    def __contains__(self, pair: tuple[str, str]) -> bool:
        # 管理者の宛先は、確認の行が無くても送る（MAIL_VERIFY_RECIPIENTS を false から true に戻したときに、
        # false の間に管理者が登録した宛先で、システムの異常の通知が止まらないように）
        return pair[0] in self.admins or pair in self.pairs


async def _admin_ids(db: AsyncSession, user_ids: list[str] | None = None) -> set[str]:
    q = select(User.id, User.role).where(User.is_active.is_(True))
    if user_ids is not None:
        q = q.where(User.id.in_(user_ids))
    return {uid for uid, role in await db.execute(q) if Perm.USER_ADMIN in permissions_for(role)}


async def verified_pairs(db: AsyncSession) -> Verified | None:
    """送ってよい宛先の判定の値。確認を使わない設定（MAIL_VERIFY_RECIPIENTS=false）なら None（すべて送る）"""
    if not enabled():
        return None
    rows = await db.execute(select(MailAddressVerification.user_id, MailAddressVerification.address).where(
        MailAddressVerification.status == "verified"))
    return Verified({(u, a) for u, a in rows}, await _admin_ids(db))


def target_allowed(s: NotificationSetting, kind: str, url: str, verified: "Verified | None") -> bool:
    """この通知設定の、この通知先へ送ってよいか。Webhook・グループの設定は常に可。利用者の設定のメールは確認済み
    （または持ち主がいま管理者）だけ"""
    if verified is None or kind != "email" or s.owner_type != "user":
        return True
    return (s.owner_id, norm(url)) in verified


def filter_targets(s: NotificationSetting, targets: list[tuple[str, str]],
                   verified: "Verified | None") -> tuple[list[tuple[str, str]], list[str]]:
    """（送ってよい通知先, 確認待ちのため送らないメールアドレス）"""
    ok, blocked = [], []
    for kind, url in targets:
        if target_allowed(s, kind, url, verified):
            ok.append((kind, url))
        else:
            blocked.append(url)
    return ok, blocked


async def split_targets(db: AsyncSession, s: NotificationSetting,
                        targets: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], list[str]]:
    """1 つの通知設定の通知先を、送ってよいものと確認待ちのメールアドレスに分ける"""
    if not enabled() or s.owner_type != "user" or not any(k == "email" for k, _ in targets):
        return list(targets), []
    rows = await db.execute(select(MailAddressVerification.address).where(
        MailAddressVerification.user_id == s.owner_id, MailAddressVerification.status == "verified"))
    verified = Verified({(s.owner_id, a) for (a,) in rows}, await _admin_ids(db, [s.owner_id]))
    return filter_targets(s, targets, verified)


# ---------------------------------------------------------------- 登録・変更（api/notifications.py の PUT /me から）


async def sync_addresses(db: AsyncSession, user: User, emails: list[str]) -> list[str]:
    """利用者の通知設定の宛先が変わったときに、確認の行をそろえる（commit は呼び出し側）。戻り値は確認のメールを送るアドレス
    （入力どおりの大文字小文字）

    - 新しいアドレス: 管理者なら確認済み、それ以外は確認待ち（確認のメールを送る）
    - 確認待ちのまま残っているアドレスを管理者が保存し直したら、確認済みにする
    - 宛先から外したアドレスの行は消す（もう一度登録したら確認からやり直し。送った記録は別の表なので制限は外れない）。
      MAIL_VERIFY_RECIPIENTS=false の間も消す（true に戻したときに、外したアドレスの確認済みが残らないように）
    - 同じ利用者の保存が同時に 2 つ来ても、一意の制約の違反（500）にしない（後の方は、先に入った行を使う）
    """
    originals: dict[str, str] = {}
    for a in emails:
        if a.strip():
            originals.setdefault(norm(a), a.strip())
    want = list(originals)
    rows = {r.address: r for r in (await db.execute(select(MailAddressVerification).where(
        MailAddressVerification.user_id == user.id))).scalars()}
    for addr, row in rows.items():
        if addr not in want:
            await db.delete(row)
    if not enabled():
        await db.flush()
        return []
    admin = is_admin(user)
    now = utcnow()
    to_send: list[str] = []
    for addr in want:
        row = rows.get(addr)
        if row is None:
            row = MailAddressVerification(user_id=user.id, address=addr, status="pending", created_at=now,
                                          send_count=0, failed_attempts=0)
            try:
                async with db.begin_nested():
                    db.add(row)
                    await db.flush()
            except IntegrityError:
                row = (await db.execute(select(MailAddressVerification).where(
                    MailAddressVerification.user_id == user.id, MailAddressVerification.address == addr))).scalar_one()
            else:
                if not admin:
                    to_send.append(originals[addr])
        if admin and row.status != "verified":
            row.status, row.verified_via, row.verified_at = "verified", "admin", now
            row.token_hash = row.expires_at = None
    await db.flush()
    return to_send


async def status_list(db: AsyncSession, user_id: str, emails: list[str]) -> list[dict]:
    """画面用: 宛先ごとの確認の状態（確認を使わない設定なら空の一覧）"""
    if not enabled() or not emails:
        return []
    rows = {r.address: r for r in (await db.execute(select(MailAddressVerification).where(
        MailAddressVerification.user_id == user_id))).scalars()}
    admin = user_id in await _admin_ids(db, [user_id])  # 管理者の宛先は確認なしで送る（Verified と同じ）
    out = []
    for a in emails:
        r = rows.get(norm(a))
        verified = admin or bool(r and r.status == "verified")
        out.append({"address": a, "verified": verified,
                    "last_sent_at": r.last_sent_at if r else None,
                    "expires_at": r.expires_at if r and not verified else None,
                    "last_error": r.last_error if r and not verified else None})
    return out


async def approve_by_admin(db: AsyncSession, target: User, addr: str) -> tuple[str, bool]:
    """管理者が、ほかの利用者の通知の宛先を確認済みにする（commit は呼び出し側）。
    戻り値は（確認済みにしたアドレス（norm）, もともと確認済みだったか。そのときは何も変えない）

    本人がそのアドレスを確かめられないとき（確認のメールが届かない・制限で送れない など）の逃げ道。宛先に登録されていない
    アドレスは LookupError。確認の行が無ければ（MAIL_VERIFY_RECIPIENTS=false の間に登録した）作る。確認待ちのトークンは
    使えなくする。verified_via は "admin_ok"（管理者が自分で登録した "admin" と区別する）
    """
    a = norm(addr)
    # 宛先の確かめから確認の行の書き込みまでの間に、本人の保存（PUT /me）で宛先が変わらないよう、通知設定の行をロックする
    # （PostgreSQL の SELECT … FOR UPDATE。本人の保存はこの行を書き換えるので待ち合わせになる。SQLite は書き込みが
    # もともと直列なので、FOR UPDATE は付かない）
    s = (await db.execute(select(NotificationSetting).where(
        NotificationSetting.owner_type == "user", NotificationSetting.owner_id == target.id)
        .with_for_update())).scalar_one_or_none()
    if s is None or a not in {norm(x) for x in s.emails}:
        raise LookupError(a)

    async def _row() -> MailAddressVerification | None:
        return (await db.execute(select(MailAddressVerification).where(
            MailAddressVerification.user_id == target.id, MailAddressVerification.address == a)
            .with_for_update())).scalar_one_or_none()
    row = await _row()
    if row is not None and row.status == "verified":
        return a, True
    now = utcnow()
    if row is None:
        row = MailAddressVerification(user_id=target.id, address=a, status="pending", created_at=now,
                                      send_count=0, failed_attempts=0)
        try:
            async with db.begin_nested():
                db.add(row)
                await db.flush()
        except IntegrityError:
            # 同時に同じ行が作られた（本人の保存・ほかの管理者の操作）。500 にせず、先に入った行を使う
            row = await _row()
            if row is None:
                raise
            if row.status == "verified":
                return a, True
    row.status, row.verified_via, row.verified_at = "verified", "admin_ok", now
    row.token_hash = row.expires_at = row.last_error = None
    row.failed_attempts = 0
    await db.flush()
    return a, False


# ---------------------------------------------------------------- 確認のメール


async def _limit(db: AsyncSession, user_id: str, addr: str, now: datetime) -> int:
    """送ってよければ 0、制限中なら待つ秒数。addr は limit_key の値（記録の address も同じ形）

    数えるのは送信の記録（MailVerifySend。送れなかった回も含む）。枠は 利用者 × アドレス（10 分に 1 通・24 時間に 3 通）、
    アドレス全体（2 分に 1 通・24 時間に 10 通）、利用者（1 時間に 5 通）、全体（1 時間に 30 通）
    """
    global _global_warned_at
    waits = []

    def _rate(times: list[datetime], interval: timedelta, per_day: int) -> None:
        if times and now - times[-1] < interval:
            waits.append(interval - (now - times[-1]))
        if len(times) >= per_day:
            waits.append(times[-per_day] + timedelta(days=1) - now)

    day = (await db.execute(select(MailVerifySend.user_id, MailVerifySend.sent_at).where(
        MailVerifySend.address == addr, MailVerifySend.sent_at > now - timedelta(days=1))
        .order_by(MailVerifySend.sent_at))).all()
    _rate([t for u, t in day if u == user_id], ADDRESS_INTERVAL, ADDRESS_PER_DAY)
    _rate([t for _, t in day], ADDRESS_TOTAL_INTERVAL, ADDRESS_TOTAL_PER_DAY)
    hour = now - timedelta(hours=1)
    mine = (await db.execute(select(MailVerifySend.sent_at).where(
        MailVerifySend.user_id == user_id, MailVerifySend.sent_at > hour).order_by(MailVerifySend.sent_at))).scalars().all()
    if len(mine) >= USER_PER_HOUR:
        waits.append(mine[-USER_PER_HOUR] + timedelta(hours=1) - now)
    total = (await db.execute(select(MailVerifySend.sent_at).where(MailVerifySend.sent_at > hour)
                              .order_by(MailVerifySend.sent_at))).scalars().all()
    if len(total) >= GLOBAL_PER_HOUR:
        waits.append(total[-GLOBAL_PER_HOUR] + timedelta(hours=1) - now)
        if _global_warned_at is None or now - _global_warned_at >= GLOBAL_WARN_INTERVAL:
            _global_warned_at = now
            logger.warning("確認のメールがシステム全体の上限（1 時間に %d 通）に達したため、送らずに止めています",
                           GLOBAL_PER_HOUR)
    if not waits:
        return 0
    return max(1, int(max(waits).total_seconds()) + 1)


def verify_url(token: str) -> str | None:
    base = settings.PUBLIC_URL.rstrip("/")
    return f"{base}/verify-mail?{urllib.parse.urlencode({'token': token})}" if base else None


def build_payload(user: User, token: str, expires_at: datetime) -> dict:
    """確認のメールの中身（notify の email の形。組み立ては mail.build_message）。利用者が自由に書ける文は入れない"""
    url = verify_url(token)
    local = expires_at.replace(tzinfo=ZoneInfo("UTC")).astimezone(ZoneInfo(settings.TIMEZONE)).strftime("%Y/%m/%d %H:%M")
    how = ("下のリンクを開き、ログインして「確認する」を押してください。" if url else
           "NetConfig Manager にログインし、「通知設定」の「確認コードを入力」に下の確認コードを入れてください。")
    body = (f"NetConfig Manager の利用者「{safe_name(user.username)}」が、このアドレスを通知の宛先に登録しました。\n"
            f"ご本人の登録であれば、{how}\n"
            "心当たりが無ければ、このメールは無視してください。確認されるまで、このアドレスへ通知は送りません。")
    return {"title": "メールアドレスの確認", "body": body,
            "facts": [("確認コード", format_code(token)), ("有効期限", f"{local}（24 時間）")],
            "url": url, "link_text": "確認の画面を開く"}


async def _lock_sends(db: AsyncSession) -> None:
    """回数の判定から送信の記録の commit までを直列にする（PostgreSQL のみ。トランザクションの終わりで外れる）。
    SQLite（テスト）は書き込みがもともと直列なので何もしない"""
    if db.get_bind().dialect.name == "postgresql":
        await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": SEND_LOCK_KEY})


async def send_verification(db: AsyncSession, user: User, addr: str) -> tuple[str, str | None, int]:
    """確認のメールを送る。（結果 sent / error / limited, 説明, 待つ秒数）。行が無い・確認済みなら error

    接続の前の検査（メールの設定・宛先のドメインの制限）で弾かれたときは、回数に数えない。実際に送る回は、
    ロックの中で回数を判定し、枠（送信の記録）を先に commit してから送る（同時に来たリクエストは次の判定で弾かれる）。
    送信の成否にかかわらず数える。結果（送れなかった理由）は行の last_error に残す（画面の再読み込みで分かる）。
    回数の制限（limited）のときは last_error を書かない（前に送ったメールは届いていてトークンも有効なので、
    「送れませんでした」と出し続けない。同時に送ったときに、送れた 1 本の結果を上書きしない。理由は 429 の本文で返す）。
    送信に失敗しても例外は出さない（通知先の保存は失敗させない）
    """
    addr = norm(addr)
    row = (await db.execute(select(MailAddressVerification).where(
        MailAddressVerification.user_id == user.id, MailAddressVerification.address == addr))).scalar_one_or_none()
    if row is None or row.status == "verified":
        return "error", "確認待ちのアドレスではありません", 0
    cfg = await mail.load_config(db)
    if err := (mail.check_config(cfg) or mail.check_address(addr, cfg.allowed_domains)):
        row.last_error = err
        await db.commit()
        return "error", err, 0
    await _lock_sends(db)
    now = utcnow()
    key = limit_key(addr)
    if wait := await _limit(db, user.id, key, now):
        msg = f"確認のメールは続けて送れません。{_wait_text(wait)}ほど待ってからやり直してください"
        await db.commit()  # ロックを外す（行は書き換えていない）
        return "limited", msg, wait
    token = _new_token()
    row.token_hash, row.expires_at, row.failed_attempts = _hash(token), now + TOKEN_TTL, 0
    row.send_count, row.last_sent_at, row.last_error = (row.send_count or 0) + 1, now, None
    db.add(MailVerifySend(user_id=user.id, address=key, sent_at=now))
    await db.execute(delete(MailVerifySend).where(MailVerifySend.sent_at < now - LOG_KEEP))
    await db.commit()  # 枠を確保してから送る（ロックも外れる）
    payload = build_payload(user, token, row.expires_at)
    err = await asyncio.to_thread(mail.send_notification, cfg, addr, payload)
    if err:
        logger.warning("確認のメールを送れませんでした: %s", err)
        row.last_error = err
        await db.commit()
        return "error", err, 0
    if row.last_error is not None:  # 送れたら空に戻す（枠の確保のときに空にしているが、念のため）
        row.last_error = None
        await db.commit()
    return "sent", None, 0


async def send_after_save(user_id: str, addresses: list[str], ip: str | None = None) -> None:
    """通知設定の保存の応答のあとに、新しい宛先へ確認のメールを送る（BackgroundTasks から。新しい DB セッションを開く）

    SMTP が応答しないと 1 通 20 秒かかるため、保存の応答を待たせない。結果は行の last_sent_at・last_error に残し、
    監査ログ（notify.verify_send）に件数と結果を残す（アドレスそのものは残さない）
    """
    from app.core.database import AsyncSessionLocal  # 循環 import を避けてここで読む
    from app.services.audit import Audit

    try:
        async with AsyncSessionLocal() as db:
            user = await db.get(User, user_id)
            if user is None:
                return
            results = [(await send_verification(db, user, addr))[0] for addr in addresses]
            n_sent = results.count("sent")
            Audit(db, user, ip)("notify.verify_send", target_type="user", target_id=user.id, target_name=user.username,
                                detail={"count": len(results), "sent": n_sent, "limited": results.count("limited"),
                                        "failed": results.count("error"), "when": "保存のあと"},
                                success=n_sent == len(results))
            await db.commit()
    except Exception:  # noqa: BLE001 - 応答のあとの処理。失敗しても保存は取り消さない（画面から再送できる）
        logger.exception("確認のメールの送信で想定外のエラー")


ATTEMPT_WINDOW_SEC = 600
ATTEMPT_MAX = 20  # 確認の API を 1 人が 10 分に呼べる回数（誤りの回数の上限とは別。監査ログを大量に増やさせない）


async def take_attempt(user_id: str) -> int:
    """確認の API の呼び出しの回数の制限。進めてよければ 0、制限中なら待つ秒数（Redis が使えなければ制限しない）"""
    from redis.exceptions import RedisError

    from app.services import login_limit

    key = f"netconfig:mail-verify:attempts:{user_id}"
    try:
        r = login_limit.client()
        n = await r.incr(key)
        if n == 1:
            await r.expire(key, ATTEMPT_WINDOW_SEC)
        if n > ATTEMPT_MAX:
            return max(1, await r.ttl(key))
    except (RedisError, OSError):
        return 0
    return 0


def _wait_text(sec: int) -> str:
    return f"{sec} 秒" if sec < 120 else f"{(sec + 59) // 60} 分"


async def verify_token(db: AsyncSession, user: User, token: str) -> tuple[str | None, str | None]:
    """トークンで確認する（ログインしている本人の確認待ちの宛先だけ）。（確認したアドレス, エラー）。commit する"""
    t = _norm_token(token)
    rows = (await db.execute(select(MailAddressVerification).where(
        MailAddressVerification.user_id == user.id, MailAddressVerification.status == "pending",
        MailAddressVerification.token_hash.is_not(None)))).scalars().all()
    h = _hash(t) if t else ""
    hit = None
    for r in rows:  # 見つかっても最後まで比べる（どの行で一致したかで時間を変えない）
        if hmac.compare_digest(r.token_hash or "", h) and t:
            hit = r
    now = utcnow()
    if hit is not None and hit.expires_at and hit.expires_at > now:
        hit.status, hit.verified_via, hit.verified_at = "verified", "mail", now
        hit.token_hash = hit.expires_at = None
        hit.failed_attempts = 0
        await db.commit()
        return hit.address, None
    if hit is not None:  # 期限切れ（正しいトークン）。使えないようにする
        hit.token_hash = hit.expires_at = None
        await db.commit()
        return None, "確認の期限が切れています。通知設定の画面から確認のメールを送り直してください"
    for r in rows:
        r.failed_attempts = (r.failed_attempts or 0) + 1
        if r.failed_attempts >= MAX_FAILED:
            r.token_hash = r.expires_at = None  # 誤りが続いたら、そのトークンは使えなくする（再送が要る）
    await db.commit()
    return None, "確認できません（コードが違う・使用済み・期限切れ、または別の利用者の確認のメールです）"
