"""通知（Discord / Slack / Teams の Webhook、メール）

コンフィグの変更・違反の発生・収集の失敗・機器情報の変化・基準のずれ・保存し忘れ

通知する内容は通知設定ごとに選ぶ（on_change / on_violation / on_failure / on_system / on_inventory / on_ping / on_drift /
on_unsaved / on_vuln）。
on_system（システムの異常）は機器に結び付かないため、対象の機器グループに関係なく送る。

通知先の決め方（機器のコンフィグに変更があったとき）
  有効なユーザーごとに:
    - 個別設定（custom）: 自分の通知先へ。対象の機器グループに含まれるときだけ
    - グループの設定を使う（inherit・設定なし）: 所属する各ユーザーグループの設定（有効なもの）で、
      対象に含まれるものの通知先へ
    - 通知しない（off）: 何もしない
  同じ Webhook URL・同じメールの宛先は1回だけ送る（グループの Webhook はメンバーが何人いても1回）。
  メールは宛先ごとに 1 通（ほかの宛先を見せない）。送信の設定（SMTP・OAuth 2.0）は services/mail.py。
  メンバーがいない・全員が個別設定のグループの Webhook には送らない。
  利用者の設定のメールの宛先は、本人が確かめたもの（services/mail_verify.py）だけに送る（MAIL_VERIFY_RECIPIENTS。#30）。

メンテナンス時間帯（services/maintenance.py）の中にある機器に関する通知（変更・違反・収集の失敗・機器情報の変化・
基準からのずれ・保存し忘れ）は mute_filter で止め、アクティビティ（notify.muted）に残す。
Ping 監視は services/ping_monitor.py で止める。
止めないもの: システムの異常・脆弱性・定期レポート・テスト通知・認証情報プロファイルの所有者への通知（機器の状態ではない）

通知内容は要約と画面へのリンクのみ（差分の中身はパスワードのハッシュ等を含みうるため載せない）。
"""
import asyncio
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import outbound
from app.core.config import settings
from app.core.timeutil import utcnow
from app.models.device import Device, DeviceGroup
from app.models.maintenance import MaintenanceWindow
from app.models.notification import NotificationSetting, NotificationSettingTag, UserGroup, UserGroupMember
from app.models.user import User
from app.services import device_tags, inventory, mail, mail_verify, maintenance
from app.services.activity import record as record_activity

logger = logging.getLogger(__name__)

KINDS = ("discord", "slack", "teams")  # Webhook の種類
KIND_LABELS = {"discord": "Discord", "slack": "Slack", "teams": "Teams", "email": "メール"}
# 宛先を公式の Webhook に限る（任意の URL にサーバーからリクエストを送らせないため）
WEBHOOK_RE = {
    "discord": re.compile(
        r"^https://(?:(?:ptb|canary)\.)?(?:discord\.com|discordapp\.com)/api/webhooks/\d+/[A-Za-z0-9_-]+$"
    ),
    "slack": re.compile(r"^https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]+$"),
}  # Teams は URL を分解して検査する（teams_url_error）
TIMEOUT_SEC = 10
MAX_RETRY_WAIT_SEC = 10
TRIGGER_LABELS = {"manual": "手動収集", "schedule": "スケジュール収集"}
EVENT_LABELS = {"change": "変更通知", "violation": "違反の通知", "failure": "収集失敗の通知", "system": "システムの通知",
                "inventory": "機器情報の変化の通知", "ping": "Ping監視の通知", "profile": "認証情報プロファイルの通知",
                "drift": "基準からのずれの通知", "unsaved": "保存し忘れの通知", "report": "定期レポート",
                "vuln": "脆弱性・サポート期限の通知"}
SENT_MESSAGES = {"change": "変更を通知しました", "violation": "コンプライアンス違反を通知しました",
                 "failure": "収集の失敗を通知しました", "system": "システムの状態を通知しました",
                 "inventory": "機器情報の変化を通知しました",
                 "ping": "Ping監視の応答なし・復旧を通知しました",
                 "profile": "認証情報プロファイルへの操作を所有者に通知しました",
                 "drift": "基準からのずれを通知しました", "unsaved": "保存し忘れを通知しました",
                 "report": "定期レポートを送信しました",
                 "vuln": "脆弱性・サポート期限を通知しました"}
SEVERITY_LABELS = {"high": "高", "medium": "中", "low": "低"}
MAX_LIST = 20  # 1通に載せる機器・ルールの数


# ---- Teams（ワークフローの「Webhook 要求を受信したとき」）の宛先の検査
TEAMS_HOST_SUFFIX = ".environment.api.powerplatform.com"
TEAMS_PATH_HEAD = "/powerautomate/automations/direct/"
TEAMS_PATH_TAIL = "/triggers/manual/paths/invoke"
TEAMS_MAX_URL = 1024
_TEAMS_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$")
_TEAMS_PATH_RE = re.compile(r"^[A-Za-z0-9._~/-]+$")
_TEAMS_QUERY_RE = re.compile(r"^[A-Za-z0-9._~%&=+/-]+$")
_TEAMS_FORMAT_HELP = (f"https://xxxx{TEAMS_HOST_SUFFIX}{TEAMS_PATH_HEAD}…{TEAMS_PATH_TAIL}?…&sig=… "
                      "の形式の URL を指定してください")
_TEAMS_OLD_HELP = ("旧形式（logic.azure.com）の URL は使えません。Teams の「ワークフロー」の画面で"
                   "「Webhook 要求を受信したとき」の Webhook のリンクをコピーし直してください")


def teams_url_error(url: str) -> str | None:
    """Teams の Webhook URL の検査。正しければ None、誤りなら理由（URL の中身は含めない）。

    任意の URL へサーバーから送らせないため、正規表現だけに頼らず urllib.parse で分解して調べる
    """
    if not url or len(url) > TEAMS_MAX_URL:
        return f"URL が長すぎます（{TEAMS_MAX_URL} 文字まで）" if url else "URL が空です"
    if not all(0x21 <= ord(ch) <= 0x7E for ch in url) or "\\" in url:
        return "URL に空白・制御文字・バックスラッシュ・全角文字は使えません"
    if "#" in url:
        return "URL に # 以降（フラグメント）は付けられません"
    try:
        sp = urllib.parse.urlsplit(url)
        port = sp.port
    except ValueError:
        return "URL を解釈できません"
    host = (sp.hostname or "").lower()
    if host == "logic.azure.com" or host.endswith(".logic.azure.com"):
        return _TEAMS_OLD_HELP
    if sp.scheme != "https":
        return "https:// で始まる URL を指定してください"
    if "@" in sp.netloc:
        return "URL にユーザー情報（@）は付けられません"
    if port not in (None, 443) or (port is None and ":" in sp.netloc):
        return "ポート番号は指定できません（443 のみ）"
    if (not host.endswith(TEAMS_HOST_SUFFIX) or len(host) <= len(TEAMS_HOST_SUFFIX)
            or not _TEAMS_HOST_RE.match(host) or any(lb.startswith("xn--") for lb in host.split("."))):
        return f"ホストは {TEAMS_HOST_SUFFIX} で終わる必要があります（Teams のワークフローの Webhook の URL を指定してください）"
    path = sp.path
    if (not path.startswith(TEAMS_PATH_HEAD) or not path.endswith(TEAMS_PATH_TAIL) or not _TEAMS_PATH_RE.match(path)
            or ".." in path or "//" in path):
        return _TEAMS_FORMAT_HELP
    if not sp.query or not _TEAMS_QUERY_RE.match(sp.query):
        return _TEAMS_FORMAT_HELP
    sig = [v for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True) if k == "sig"]
    if len(sig) != 1 or not sig[0]:
        return "URL に sig= のパラメーターがありません。ワークフローの Webhook のリンクを最後までコピーしてください"
    return None


def normalize_teams_url(url: str) -> str:
    """保存用: スキームとホストを小文字にそろえる（パスとクエリは大文字小文字を区別するのでそのまま）。検査に通った URL に使う"""
    m = re.match(r"^([A-Za-z]+)://([^/?#]*)(.*)$", url, re.S)
    return f"{m.group(1).lower()}://{m.group(2).lower()}{m.group(3)}" if m else url


def valid_webhook(kind: str, url: str) -> bool:
    if kind == "teams":
        return teams_url_error(url) is None
    return bool(WEBHOOK_RE[kind].match(url))


def mask_webhook(url: str | None) -> str | None:
    """画面表示用（トークン部分を隠す）"""
    if not url:
        return None
    if url[:8].lower() == "https://" and TEAMS_HOST_SUFFIX in url.split("/", 3)[2].lower():
        # Teams: sig・ワークフローの ID を出さない。ホストの先頭 4 文字だけ（大文字小文字は区別しない）
        host = url.split("/", 3)[2].split(":")[0].lower()
        return f"https://{host[:4]}…{TEAMS_HOST_SUFFIX}/…"
    m = re.match(r"^(https://[^/]+/[^/]+/[^/]+/)", url)
    head = m.group(1) if m else url[:24]
    return f"{head}…{url[-4:]}"


def setting_webhooks(s: NotificationSetting) -> dict[str, str]:
    return {k: url for k in KINDS if (url := getattr(s, f"{k}_webhook"))}


def setting_targets(s: NotificationSetting) -> list[tuple[str, str]]:
    """通知先の一覧（種類, Webhook URL かメールアドレス）"""
    return list(setting_webhooks(s).items()) + [("email", a) for a in s.emails]


def has_target(s: NotificationSetting | None) -> bool:
    return bool(s and (s.discord_webhook or s.slack_webhook or s.teams_webhook or s.emails))


# ---------------------------------------------------------------- メンテナンス時間帯


async def record_muted(db: AsyncSession, event: str, device_id: str, device_name: str, group_id: str | None,
                       window: MaintenanceWindow, ref: str | None = None, detail: dict | None = None,
                       cache: "DestCache | None" = None) -> None:
    """止めた通知をアクティビティに残す（機器・種類・時間帯の名前）。受け取る人がいない通知は残さない（commit は呼び出し側）

    cache: 通知先のキャッシュ（同じ event。多数の機器を続けて記録するときは、呼び出し側が prepare で機器のタグを
    まとめて読んでから渡す。機器ごとに問い合わせない）
    """
    if cache is None or cache.event != event:
        cache = DestCache(db, event)
    if not await cache.get(device_id, group_id):
        return
    record_activity(db, "notify.muted",
                    f"メンテナンス時間帯「{window.name}」のため{EVENT_LABELS[event]}を止めました（{device_name}）",
                    device_id=device_id, device_name=device_name, ref=ref,
                    detail={"event": event, "window_id": window.id, "window": window.name, **(detail or {})})


async def mute_filter(db: AsyncSession, event: str, devices: list[Device], ref: str | None = None,
                      when: "datetime | dict[str, datetime] | None" = None) -> dict[str, MaintenanceWindow]:
    """メンテナンス時間帯の中にある機器（通知を止める機器）→ その時間帯。止めたものはアクティビティに残して commit する"""
    muted = await maintenance.muted_map(db, [(d.id, d.group_id) for d in devices], when)
    if not muted:
        return {}
    cache = DestCache(db, event)
    await cache.prepare(list(muted))
    for d in devices:
        if d.id in muted:
            await record_muted(db, event, d.id, d.name, d.group_id, muted[d.id], ref, cache=cache)
    await db.commit()
    return muted


# ---------------------------------------------------------------- 通知先の決定


async def referenced_tag_ids(db: AsyncSession) -> frozenset[str]:
    """通知設定の対象として参照されているタグ（無ければ空。そのときは機器のタグを読まない）"""
    return frozenset((await db.execute(select(NotificationSettingTag.tag_id).distinct())).scalars())


class DestCache:
    """多数の機器の通知先を、(所属グループ, 機器のタグ ∩ 通知設定が参照しているタグ) ごとに 1 回だけ求める

    通知設定がタグを 1 つも参照していなければ、機器のタグは読まず、キーは今までどおり所属グループだけ。
    参照があっても、通知先を求める回数は「グループ × 参照されているタグの組み合わせ」までで、機器の台数には比例しない。
    使う前に prepare で対象の機器のタグをまとめて読む（読んでいない機器は get がその 1 台だけ読む）
    """

    def __init__(self, db: AsyncSession, event: str):
        self.db, self.event = db, event
        self.ref: frozenset[str] | None = None
        self.tags: dict[str, frozenset[str]] = {}
        self.cache: dict[tuple, list[Destination]] = {}

    async def prepare(self, device_ids: "Collection[str | None]") -> None:
        if self.ref is None:
            self.ref = await referenced_tag_ids(self.db)
        if not self.ref:
            return
        missing = [i for i in dict.fromkeys(device_ids) if i and i not in self.tags]
        if missing:
            got = await device_tags.tag_ids_by_device(self.db, missing)
            for i in missing:
                self.tags[i] = got.get(i, frozenset()) & self.ref

    async def get(self, device_id: str | None, group_id: str | None) -> "list[Destination]":
        await self.prepare([device_id])
        key = (group_id, self.tags.get(device_id, frozenset()) if device_id else frozenset())
        if key not in self.cache:
            self.cache[key] = await resolve_destinations(self.db, group_id, self.event, device_tag_ids=key[1])
        return self.cache[key]


@dataclass
class Destination:
    kind: str
    url: str  # Webhook URL、メールならメールアドレス
    setting_ids: set[str] = field(default_factory=set)  # この宛先を設定している通知設定（送信結果の記録用）
    via: set[str] = field(default_factory=set)  # 誰の設定で送るか（「ユーザー: xx」「グループ: yy」）


async def resolve_destinations(db: AsyncSession, device_group_id: str | None,
                               event: str = "change", any_group: bool = False,
                               device_tag_ids: Collection[str] | None = None,
                               device_id: str | None = None) -> list[Destination]:
    """指定した機器グループ（None は未分類）の機器で event（change / violation / failure）が起きたときの通知先。

    any_group: 対象の機器グループを見ない（機器に結び付かない event = system 用）
    device_tag_ids: その機器に付いているタグの ID（通知設定の対象のタグと照らす。送る時点のタグ）。
    省略して device_id を渡すと、ここで読む。どちらも無ければタグでは合わない（機器に結び付かない Ping の追加の IP など）
    """
    settings_rows = (await db.execute(select(NotificationSetting))).scalars().all()
    setting_tags: dict[str, set[str]] = {}
    for sid, tid in (await db.execute(select(NotificationSettingTag.setting_id, NotificationSettingTag.tag_id))).all():
        setting_tags.setdefault(sid, set()).add(tid)
    if device_tag_ids is None:
        device_tag_ids = (await device_tags.tag_ids_by_device(db, [device_id])).get(device_id, frozenset()) \
            if device_id and setting_tags else frozenset()
    user_settings = {s.owner_id: s for s in settings_rows if s.owner_type == "user"}
    group_settings = {s.owner_id: s for s in settings_rows if s.owner_type == "group"}
    users = (await db.execute(select(User).where(User.is_active.is_(True)))).scalars().all()
    groups = {g.id: g for g in (await db.execute(select(UserGroup))).scalars()}
    memberships: dict[str, list[str]] = {}
    for m in (await db.execute(select(UserGroupMember))).scalars():
        memberships.setdefault(m.user_id, []).append(m.group_id)

    dests: dict[tuple[str, str], Destination] = {}
    verified = await mail_verify.verified_pairs(db)  # 確認待ちのメールの宛先には送らない（#30）

    def add(s: NotificationSetting, label: str) -> None:
        for kind, url in setting_targets(s):
            if not mail_verify.target_allowed(s, kind, url, verified):
                continue
            key = (kind, url.lower() if kind == "email" else url)
            d = dests.setdefault(key, Destination(kind, url))
            d.setting_ids.add(s.id)
            d.via.add(label)

    for u in users:
        own = user_settings.get(u.id)
        mode = own.mode if own else "inherit"
        if mode == "custom":
            if (any_group or own.matches(device_group_id, device_tag_ids, setting_tags.get(own.id, ()))) \
                    and own.wants(event):
                add(own, f"ユーザー: {u.username}")
        elif mode == "inherit":
            for gid in memberships.get(u.id, []):
                gs = group_settings.get(gid)
                if (gid in groups and gs and gs.mode == "custom" and gs.wants(event)
                        and (any_group or gs.matches(device_group_id, device_tag_ids, setting_tags.get(gs.id, ())))):
                    add(gs, f"グループ: {groups[gid].name}")
    return list(dests.values())


# ---------------------------------------------------------------- 無害化（利用者・機器が決められる文字列）


def break_md(s: str) -> str:
    """Markdown のリンク・画像 `[x](url)` を偽のリンクとして出させない（`](` のあいだにゼロ幅スペースを入れる）。
    文字列の中の URL（https://…・www.…）も、自動でリンクにならないよう崩す（mail.defang_links。#32）。

    機器名・ルール名・Ping の名前・機器情報の値・エラー文などは利用者・機器が決められる。
    正当なリンク（画面への URL）は呼び出し側が自分で組み立てるので、この関数は通さない
    """
    while "](" in s:  # 1 回の置換で `](` が残らないようにする（連続・入れ子でも）
        s = s.replace("](", "]\u200b(")
    return mail.defang_links(s)


def slack_escape(s: str) -> str:
    """Slack の mrkdwn で `<url|text>`・`<!channel>`・`<@U…>` が働かないよう &・<・> を置き換える（Slack の公式のエスケープ）。

    `&` を先に置き換える（二重には置き換わらない）。入力にすでに `&amp;` があれば `&amp;amp;` になり、
    画面には入力どおりの `&amp;` の文字が見える（これが正しい）
    """
    # 文字列の中の URL も、自動でリンクにならないよう崩す（mail.defang_links。#32）
    return mail.defang_links(s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _discord(payload: dict) -> dict:
    """Discord へ送る JSON に allowed_mentions を付ける（@everyone・@here・<@id> で通知が飛ばないようにする）"""
    payload["allowed_mentions"] = {"parse": []}
    return payload


# ---------------------------------------------------------------- メッセージ


@dataclass
class ChangeEvent:
    device_id: str
    device_name: str
    hostname: str
    group_name: str | None
    added: int
    removed: int
    triggered_by: str
    commit_hash: str
    at: datetime  # UTC（naive）


def _local(at: datetime) -> str:
    return at.replace(tzinfo=ZoneInfo("UTC")).astimezone(ZoneInfo(settings.TIMEZONE)).strftime("%Y/%m/%d %H:%M")


def history_url(device_id: str) -> str | None:
    base = settings.PUBLIC_URL.rstrip("/")
    return f"{base}/history?device={device_id}" if base else None


def devices_url() -> str | None:
    base = settings.PUBLIC_URL.rstrip("/")
    return f"{base}/devices" if base else None


def build_payload(kind: str, ev: ChangeEvent) -> dict:
    title = f"コンフィグ変更: {ev.device_name}"
    facts = [
        ("機器", f"{ev.device_name}（{ev.hostname}）"),
        ("グループ", ev.group_name or "未分類"),
        ("変更", f"+{ev.added} 行 / -{ev.removed} 行"),
        ("収集", f"{TRIGGER_LABELS.get(ev.triggered_by, ev.triggered_by)}・{_local(ev.at)}"),
        ("世代", ev.commit_hash[:8]),
    ]
    url = history_url(ev.device_id)
    if kind in ("email", "teams"):
        return _message(kind, title, facts, url, "差分を画面で確認", 0x4F8EF7)
    if kind == "discord":
        embed = {
            "title": break_md(title),
            "color": 0x4F8EF7,
            "fields": [{"name": k, "value": break_md(v), "inline": k != "機器"} for k, v in facts],
            "footer": {"text": "NetConfig Manager"},
        }
        if url:
            embed["url"] = url
            embed["description"] = f"[差分を画面で確認]({url})"
        return _discord({"username": "NetConfig Manager", "embeds": [embed]})
    lines = [f"*{slack_escape(title)}*"] + [f"{k}: {slack_escape(v)}" for k, v in facts]
    if url:
        lines.append(f"<{url}|差分を画面で確認>")
    return {"text": "\n".join(lines)}


def build_test_payload(kind: str, owner_label: str) -> dict:
    text = f"NetConfig Manager からのテスト通知です（{owner_label} の通知設定）"
    if kind == "email":
        return {"title": "テスト通知", "body": text, "facts": [], "url": _page_url("/notifications"),
                "link_text": "通知設定を画面で確認"}
    if kind == "discord":
        return _discord({"username": "NetConfig Manager", "content": break_md(text)})
    if kind == "teams":
        return _teams_card("テスト通知", text, [], None, "", None)
    return {"text": slack_escape(text)}


# ---------------------------------------------------------------- 送信


# 外へ出る通信は core/outbound.py の opener を使う（OUTBOUND_PROXY・OUTBOUND_CA_FILE。環境変数のプロキシは見ない）


def _open_no_redirect(req: urllib.request.Request, timeout: float):
    """リダイレクトをたどらない（Discord・Slack・Teams とも。宛先は公式のホストに限るので、別のホスト・http:// へ
    転送されないようにする。#32）。Discord・Slack の Webhook は 30x を返さず、直接 2xx / 4xx で答える（2026-11 に確認）"""
    return outbound.urlopen(req, timeout=timeout, redirect=False)


# Slack・Discord の Webhook の URL（パスがトークン）。どの経路の文でもパスを伏せる
_WEBHOOK_URL = re.compile(r"(?i)(https://(?:[a-z0-9-]+\.)?(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/"
                          r"(?:services|workflows|triggers))/)[^\s\"'<>]+")


def _scrub(kind: str, url: str, text: str) -> str:
    """エラーの文言から Webhook の URL・ワークフローの ID・sig・ホストを取り除く（Teams）。

    相手の応答や接続エラーの文言に URL が含まれても、last_error・ログ・アクティビティに秘密を残さない
    """
    if kind != "teams":
        # Slack・Discord: URL のパス（トークン）が文に入っても残さない。URL そのもの・パスの長い部分を伏せ、
        # 途中で切れたものも含めて Webhook の URL の形は全部伏せる
        sp = urllib.parse.urlsplit(url or "")
        plain = {"webhooks", "services", "workflows", "triggers"}  # パスの決まった語（秘密ではない。文のほかの箇所を消さない）
        secrets = {url or ""} | {seg for seg in sp.path.split("/") if len(seg) >= 6 and seg.lower() not in plain}
        for sec in sorted(secrets, key=len, reverse=True):
            if sec:
                text = text.replace(sec, "***")
        return _WEBHOOK_URL.sub(r"\1***", text)
    sp = urllib.parse.urlsplit(url)
    secrets = {url, sp.hostname or "", sp.path, sp.query}
    secrets |= {seg for seg in sp.path.split("/") if len(seg) >= 6}  # ワークフローの ID など
    secrets |= {v for _, v in urllib.parse.parse_qsl(sp.query) if len(v) >= 4}
    for sec in sorted(secrets, key=len, reverse=True):
        if sec:
            text = re.sub(re.escape(sec), "***", text, flags=re.I)
    text = re.sub(r"https?://\S*", "***", text)  # 途中で切れた URL も含め、URL らしいものは全部伏せる
    return re.sub(r"sig=[^&\s\"']*", "sig=***", text)


def send_webhook(kind: str, url: str, payload: dict) -> str | None:
    """送信する。成功なら None、失敗ならエラーの説明。レート制限（429）は一度だけ待って再送する"""
    if not valid_webhook(kind, url):
        return "Webhook URL の形式が正しくありません"
    body = json.dumps(payload, ensure_ascii=False).encode()
    opener = _open_no_redirect
    for attempt in range(2):
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json", "User-Agent": "NetConfig-Manager",
        })
        try:
            with opener(req, timeout=TIMEOUT_SEC) as r:  # noqa: S310 - URL は valid_webhook で検証済み
                r.read()
            return None
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt == 0:
                wait = _retry_after(e)
                time.sleep(min(wait, MAX_RETRY_WAIT_SEC))
                continue
            detail = e.read()[:200].decode(errors="replace")
            if 300 <= e.code < 400:
                # たどらない（転送先は載せない）
                return f"リダイレクトされました（HTTP {e.code}）。Webhook の URL を確認してください"
            if kind == "teams" and e.code in (400, 401, 403, 404):
                # 相手の応答の本文は載せない（URL などの秘密が入りうるため）。コードと案内だけ
                return (f"Webhook が無効です（HTTP {e.code}。ワークフローが削除・オフになっていないか、"
                        "URL が再発行されていないか確認してください）")
            if e.code in (401, 403, 404):
                return f"Webhook が無効です（HTTP {e.code}。削除・再発行されていないか確認してください）"
            if kind == "teams":
                return f"HTTP {e.code}（Teams・Power Automate 側のエラーです。ワークフローの実行の履歴を確認してください）"
            # 相手の応答の本文は、URL・トークン・プロキシの秘密を伏せてから載せる
            return _scrub(kind, url, outbound.scrub(f"HTTP {e.code} {detail}".strip()))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            # プロキシ・証明書・時間切れは分かる文に。そのほかは例外の文を、プロキシの認証情報と（Teams は）URL を伏せて
            return _scrub(kind, url, outbound.scrub(f"送信できません（{outbound.describe(e)}）"))
    return "レート制限のため送信できませんでした"


def _send(kind: str, url: str, payload: dict, cfg: "mail.MailConfig | None") -> str | None:
    """1 か所へ送る（スレッドで実行）。メールは mail.send_notification、ほかは Webhook。

    例外は外へ出さず、失敗の説明にする（1 つの経路の想定外の例外で、その回のほかの経路の送信と記録を止めない。#31）
    """
    try:
        if kind == "email":
            return mail.send_notification(cfg or mail.MailConfig(), url, payload)
        return send_webhook(kind, url, payload)
    except Exception as e:  # noqa: BLE001
        # 例外の文・トレースバック（Webhook の URL などが入りうる）はログにも出さない。種類だけ
        logger.error("%s への送信で想定外のエラー（%s）", KIND_LABELS.get(kind, kind), type(e).__name__)
        # 例外の文は載せない（URL などの秘密が入りうる）。種類だけ
        return f"送信できません（想定外のエラー: {type(e).__name__}。サーバーのログを確認してください）"


async def send_all(targets: list[tuple[str, str, dict]], cfg: "mail.MailConfig | None") -> list[str | None]:
    """まとめて送る（[(種類, 宛先, 中身)] → [エラー or None]）。1 つが例外を出しても、ほかの結果は失わない"""
    results = await asyncio.gather(*(asyncio.to_thread(_send, k, url, payload, cfg) for k, url, payload in targets),
                                   return_exceptions=True)
    out: list[str | None] = []
    for r in results:
        if isinstance(r, BaseException):
            logger.error("通知の送信で想定外のエラー（%s）", type(r).__name__)  # 文・トレースバックは出さない
            out.append(f"送信できません（想定外のエラー: {type(r).__name__}。サーバーのログを確認してください）")
        else:
            out.append(r)
    return out


def _retry_after(e: urllib.error.HTTPError) -> float:
    try:
        return float(e.headers.get("Retry-After") or json.loads(e.read() or b"{}").get("retry_after", 1))
    except (ValueError, TypeError):
        return 1.0


async def _deliver(db: AsyncSession, event: str, sends: list[tuple[Destination, dict, Device | None]],
                   ref: str | None) -> dict:
    """送信して結果を記録する（アクティビティログ・通知設定の last_sent_at / last_error）"""
    if not sends:
        return {"sent": 0, "failed": 0}
    cfg = await mail.load_config(db) if any(d.kind == "email" for d, _, _ in sends) else None
    results = await send_all([(d.kind, d.url, payload) for d, payload, _ in sends], cfg)
    await mail.record_last([err for (d, _, _), err in zip(sends, results, strict=True) if d.kind == "email"])
    now = utcnow()
    errors: dict[str, list[str]] = {}
    label = EVENT_LABELS[event]
    for (d, _, device), err in zip(sends, results, strict=True):
        for sid in d.setting_ids:
            errors.setdefault(sid, [])
            if err:
                errors[sid].append(f"{KIND_LABELS[d.kind]}: {err}")
        # 送信先の URL（秘密）・メールアドレスは残さず、種類と誰の設定かだけ記録する
        via = "・".join(sorted(d.via))
        where = {"device_id": device.id, "device_name": device.name} if device else {}
        if err:
            logger.warning("%sの送信に失敗 %s: %s", label, d.kind, err)
            record_activity(db, "notify.failed", f"{KIND_LABELS[d.kind]} への{label}に失敗しました（{via}）: {err}",
                            detail={"kind": d.kind, "via": sorted(d.via), "error": err}, ref=ref, **where)
        else:
            record_activity(db, "notify.sent", f"{KIND_LABELS[d.kind]} へ{SENT_MESSAGES[event]}（{via}）",
                            detail={"kind": d.kind, "via": sorted(d.via)}, ref=ref, **where)
    for sid, errs in errors.items():
        st = await db.get(NotificationSetting, sid)
        if st is not None:
            st.last_sent_at = now
            st.last_error = " / ".join(errs) or None
    await db.commit()
    failed = sum(1 for e in results if e)
    logger.info("%s 送信=%d 失敗=%d", label, len(sends) - failed, failed)
    return {"sent": len(sends) - failed, "failed": failed}


async def notify_change(db: AsyncSession, device_id: str, commit_hash: str, added: int, removed: int,
                        triggered_by: str, ref: str | None = None) -> dict:
    """コンフィグ変更を通知する（worker から呼ぶ）。結果は通知設定の last_sent_at / last_error に残す"""
    device = await db.get(Device, device_id)
    if device is None:
        return {"sent": 0, "failed": 0}
    if await mute_filter(db, "change", [device], ref):
        return {"sent": 0, "failed": 0, "muted": True}
    group = await db.get(DeviceGroup, device.group_id) if device.group_id else None
    dests = await resolve_destinations(db, device.group_id, "change", device_id=device.id)
    ev = ChangeEvent(device.id, device.name, device.hostname, group.name if group else None,
                     added, removed, triggered_by, commit_hash, utcnow())
    return await _deliver(db, "change", [(d, build_payload(d.kind, ev), device) for d in dests], ref)


def _message(kind: str, title: str, facts: list[tuple[str, str]], url: str | None, link_text: str,
             color: int, body: str | None = None) -> dict:
    """Discord（埋め込み）/ Slack（テキスト）/ Teams（Adaptive Card）/ メール（材料のみ。組み立ては mail.build_message）"""
    if kind == "email":
        return {"title": title, "facts": facts, "url": url, "link_text": link_text, "body": body}
    if kind == "teams":
        return _teams_card(title, body, facts, url, link_text, color)
    if kind == "discord":
        embed: dict = {
            "title": break_md(title), "color": color,
            "fields": [{"name": k, "value": break_md(v)[:1000], "inline": len(v) < 40} for k, v in facts],
            "footer": {"text": "NetConfig Manager"},
        }
        desc = [break_md(body)] if body else []
        if url:
            embed["url"] = url
            desc.append(f"[{link_text}]({url})")  # 自分で組み立てる正当なリンク
        if desc:
            embed["description"] = "\n".join(desc)[:4000]
        return _discord({"username": "NetConfig Manager", "embeds": [embed]})
    lines = ([f"*{slack_escape(title)}*"] + ([slack_escape(body)] if body else [])
             + [f"{k}: {slack_escape(v)}" for k, v in facts])
    if url:
        lines.append(f"<{url}|{link_text}>")
    return {"text": "\n".join(lines)}


_TEAMS_COLORS = {0xEF4444: "Attention", 0xF87171: "Attention", 0xFB923C: "Warning", 0xFBBF24: "Warning",
                 0xF59E0B: "Warning", 0x34D399: "Good"}


def _teams_text(s: str) -> str:
    """Teams のカードへ入れる文字列の整形。

    - TextBlock は 1 つの改行を詰めてしまうので、改行は段落（2 つ）にする
    - 機器名・ルール名・エラー文などは利用者・機器が決められる。Markdown のリンク・画像 `[x](url)` を
      カードの中で偽のリンクとして出せないよう、`](` の間にゼロ幅スペースを入れて構文を壊す
      （正当なリンクは Action.OpenUrl だけ）
    """
    return break_md(s.replace("\r\n", "\n").replace("\n", "\n\n"))


TEAMS_MAX_BYTES = 24_000  # カードの大きさの上限（Teams のメッセージは 28KB 程度まで。余裕を見る）


def _teams_size(payload: dict) -> int:
    return len(json.dumps(payload, ensure_ascii=False).encode())


def _teams_shrink(payload: dict) -> dict:
    """大きすぎるカードを送れなくならないよう、本文・項目の値を切り詰める（保険）"""
    blocks = payload["attachments"][0]["content"]["body"]
    for limit in (2000, 1000, 500, 250, 100, 40):
        if _teams_size(payload) <= TEAMS_MAX_BYTES:
            break
        for b in blocks:
            if b["type"] == "TextBlock" and b is not blocks[0] and len(b["text"]) > limit:
                b["text"] = b["text"][:limit] + "…"
            if b["type"] == "FactSet":
                for f in b["facts"]:
                    if len(f["value"]) > limit:
                        f["value"] = f["value"][:limit] + "…"
    facts = next((b["facts"] for b in blocks if b["type"] == "FactSet"), None)
    while facts and len(facts) > 1 and _teams_size(payload) > TEAMS_MAX_BYTES:
        facts.pop()
    return payload


def _teams_card(title: str | None, body: str | None, facts: list[tuple[str, str]], url: str | None,
                link_text: str, color: int | None) -> dict:
    """Teams（ワークフローの Webhook）へ送る Adaptive Card。題・項目（FactSet）・本文・リンクのボタン"""
    blocks: list[dict] = []
    if title:
        head: dict = {"type": "TextBlock", "text": _teams_text(title[:300]), "weight": "Bolder", "size": "Medium", "wrap": True}
        if color in _TEAMS_COLORS:
            head["color"] = _TEAMS_COLORS[color]
        blocks.append(head)
    if facts:
        blocks.append({"type": "FactSet", "facts": [{"title": _teams_text(k), "value": _teams_text(v[:1000])} for k, v in facts]})
    if body:
        blocks.append({"type": "TextBlock", "text": _teams_text(body[:4000]), "wrap": True})
    card: dict = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                  "version": "1.4", "body": blocks}
    if url:
        card["actions"] = [{"type": "Action.OpenUrl", "title": link_text, "url": url}]
    return _teams_shrink({"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]})


def _page_url(path: str) -> str | None:
    base = settings.PUBLIC_URL.rstrip("/")
    return f"{base}{path}" if base else None


async def notify_violations(db: AsyncSession, items: list[tuple[str, list[tuple[str, str]]]],
                            ref: str | None = None) -> dict:
    """コンプライアンス違反の発生を通知する。items: [(機器ID, [(ルール名, 重要度), ...])]

    通知先ごとに1通にまとめる（ルールの追加などで多数の機器が一度に違反になっても通知が増えすぎないように）
    """
    devices = {d.id: d for d in (await db.execute(select(Device).where(
        Device.id.in_([i for i, _ in items])))).scalars()}
    groups = {g.id: g.name for g in (await db.execute(select(DeviceGroup))).scalars()}
    muted = await mute_filter(db, "violation", [devices[i] for i, rules in items if i in devices and rules], ref)
    per_dest: dict[tuple[str, str], tuple[Destination, list[tuple[Device, list[tuple[str, str]]]]]] = {}
    dests = DestCache(db, "violation")
    await dests.prepare(list(devices))
    for device_id, rules in items:
        device = devices.get(device_id)
        if device is None or not rules or device_id in muted:  # メンテナンス時間帯の機器は通知しない
            continue
        for d in await dests.get(device.id, device.group_id):
            entry = per_dest.setdefault((d.kind, d.url), (d, []))
            entry[1].append((device, rules))
    sends = []
    url = _page_url("/compliance")
    for d, entries in per_dest.values():
        if len(entries) == 1:
            device, rules = entries[0]
            facts = [("機器", f"{device.name}（{device.hostname}）"),
                     ("グループ", groups.get(device.group_id, "未分類") if device.group_id else "未分類"),
                     ("違反したルール", "\n".join(f"・{n}（重要度: {SEVERITY_LABELS.get(sv, sv)}）"
                                              for n, sv in rules[:MAX_LIST])
                      + (f"\n…ほか {len(rules) - MAX_LIST} 件" if len(rules) > MAX_LIST else ""))]
            payload = _message(d.kind, f"コンプライアンス違反: {device.name}", facts, url, "違反の一覧を画面で確認",
                               0xF87171)
            sends.append((d, payload, device))
        else:
            body = "\n".join(f"・{dev.name}: {'、'.join(n for n, _ in rules[:5])}{' ほか' if len(rules) > 5 else ''}"
                             for dev, rules in entries[:MAX_LIST])
            if len(entries) > MAX_LIST:
                body += f"\n…ほか {len(entries) - MAX_LIST} 台"
            payload = _message(d.kind, f"コンプライアンス違反: {len(entries)} 台", [], url, "違反の一覧を画面で確認",
                               0xF87171, body)
            sends.append((d, payload, None))
    return await _deliver(db, "violation", sends, ref)


VULN_SEVERITY_LABELS = {"critical": "重大", "high": "高", "medium": "中", "low": "低", "none": "不明"}


def _vuln_line(item: list) -> str:
    """勧告 1 件の 1 行: ID（重大度・CVSS・悪用確認済み）題。ID・題は外から来た文字列（無害化は _message が行う）"""
    ext_id, title, sev, cvss, kev = (list(item) + [None] * 5)[:5]
    tags = [VULN_SEVERITY_LABELS.get(sev, str(sev))] + ([f"CVSS {cvss:g}"] if isinstance(cvss, (int, float)) else [])
    if kev:
        tags.append("悪用確認済み")
    t = " ".join(str(title or "").split())[:60]
    return f"{ext_id}（{'・'.join(tags)}）" + (f" {t}" if t and t != ext_id else "")


async def notify_vulns(db: AsyncSession, items: list) -> dict:
    """新しく脆弱性に該当した機器と勧告を通知する（1 回の照合ぶんを、通知先ごとに 1 通）

    items: [[機器ID, [[勧告 ID, 題, 重大度, CVSS, KEV]…]]]

    対象の機器の範囲（通知設定の機器グループ）は、ほかの通知と同じ。候補・判定できないはここに来ない（vuln_service が選ぶ）。
    直し方・勧告の本文は載せない（ID・題・重大度だけ。詳しくは画面と勧告のページで）
    """
    if not settings.VULN_ENABLED:
        return {"sent": 0, "failed": 0}
    ids = [i for i, _ in items]
    devices = {d.id: d for d in (await db.execute(select(Device).where(Device.id.in_(ids)))).scalars()} if ids else {}
    groups = {g.id: g.name for g in (await db.execute(select(DeviceGroup))).scalars()}
    per_dest: dict[tuple[str, str], tuple[Destination, list[tuple[Device, list]]]] = {}
    dests = DestCache(db, "vuln")
    await dests.prepare(list(devices))
    for device_id, advs in items:
        device = devices.get(device_id)
        if device is None or not advs:
            continue
        for d in await dests.get(device.id, device.group_id):
            per_dest.setdefault((d.kind, d.url), (d, []))[1].append((device, advs))
    sends = []
    url = _page_url("/vulns")
    note = "勧告の影響範囲と機器の OS バージョンの照合の結果です（機能の設定までは見ていません）"
    for d, entries in per_dest.values():
        entries.sort(key=lambda e: e[0].name)
        if len(entries) == 1:
            device, advs = entries[0]
            facts = [("機器", f"{device.name}（{device.hostname}）"),
                     ("グループ", groups.get(device.group_id, "未分類") if device.group_id else "未分類"),
                     ("OS バージョン", device.os_version or "不明"),
                     ("該当した勧告", "\n".join(f"・{_vuln_line(a)}" for a in advs[:MAX_LIST])
                      + (f"\n…ほか {len(advs) - MAX_LIST} 件" if len(advs) > MAX_LIST else ""))]
            payload = _message(d.kind, f"脆弱性に該当: {device.name}", facts, url, "脆弱性の一覧を画面で確認", 0xEF4444, note)
            sends.append((d, payload, device))
            continue
        total = sum(len(a) for _, a in entries)
        body = "\n".join(f"・{dev.name}: {'、'.join(str(a[0]) for a in advs[:3])}"
                         + (f" ほか {len(advs) - 3} 件" if len(advs) > 3 else "") for dev, advs in entries[:MAX_LIST])
        if len(entries) > MAX_LIST:
            body += f"\n…ほか {len(entries) - MAX_LIST} 台"
        payload = _message(d.kind, f"脆弱性に該当: {len(entries)} 台・{total} 件", [("判定", note)], url,
                           "脆弱性の一覧を画面で確認", 0xEF4444, body)
        sends.append((d, payload, None))
    return await _deliver(db, "vuln", sends, None)


def _eol_label(g: dict) -> str:
    from app.services.config_service import PLATFORMS  # 循環 import を避ける

    plat = PLATFORMS[g["platform"]].label if g["platform"] in PLATFORMS else g["platform"]
    if g["kind"] == "hardware":
        return f"{plat} {g.get('model') or ''} のハードウェア"
    branch = g.get("branch") or ""
    return f"{plat} {'（すべての版）' if branch == '*' else branch} の OS"


def _eol_when(g: dict) -> str:
    d = g["days_left"]
    day = g["eol_date"].replace("-", "/")
    if d > 0:
        return f"あと {d} 日（{day}）"
    return f"サポート終了日になりました（{day}）" if d == 0 else f"サポートが終了しています（{day}・{-d} 日前）"


async def notify_eol(db: AsyncSession, groups_in: list[dict]) -> dict:
    """サポート終了日が近い（180・90・30 日前・当日）ことを、機種・系列（またはモデル）ごとにまとめて 1 通で通知する

    groups_in は vuln_service.collect_eol_notices の戻り値。台数は通知先の範囲（機器グループ）の機器だけで数える
    """
    if not settings.VULN_ENABLED or not groups_in:
        return {"sent": 0, "failed": 0}
    ids = sorted({i for g in groups_in for i in g["devices"]})
    devices = {d.id: d for d in (await db.execute(select(Device).where(Device.id.in_(ids)))).scalars()}
    per_dest: dict[tuple[str, str], tuple[Destination, dict[str, int]]] = {}
    dests = DestCache(db, "vuln")
    await dests.prepare(list(devices))
    for g in groups_in:
        for dev_id in g["devices"]:
            device = devices.get(dev_id)
            if device is None:
                continue
            for d in await dests.get(device.id, device.group_id):
                counts = per_dest.setdefault((d.kind, d.url), (d, {}))[1]
                counts[g["key"]] = counts.get(g["key"], 0) + 1
    by_key = {g["key"]: g for g in groups_in}
    sends = []
    url = _page_url("/vulns?tab=eol")
    for d, counts in per_dest.values():
        shown = [by_key[k] for k in by_key if k in counts]
        lines = [f"・{_eol_label(g)}: {_eol_when(g)}・{counts[g['key']]} 台" for g in shown[:MAX_LIST]]
        if len(shown) > MAX_LIST:
            lines.append(f"…ほか {len(shown) - MAX_LIST} 件")
        title = (f"サポート終了が近い: {_eol_label(shown[0])}" if len(shown) == 1
                 else f"サポート終了が近い OS・機種: {len(shown)} 件")
        facts = [("知らせる時期", "サポート終了日の 180・90・30 日前と当日（同じ時期は 1 回だけ）")]
        sends.append((d, _message(d.kind, title, facts, url, "サポート期限を画面で確認", 0xFBBF24, "\n".join(lines)), None))
    return await _deliver(db, "vuln", sends, None)


async def notify_failure(db: AsyncSession, device_id: str, error: str, triggered_by: str,
                         ref: str | None = None) -> dict:
    """収集の失敗（リトライしても失敗したとき）を通知する"""
    device = await db.get(Device, device_id)
    if device is None:
        return {"sent": 0, "failed": 0}
    if await mute_filter(db, "failure", [device], ref):
        return {"sent": 0, "failed": 0, "muted": True}
    group = await db.get(DeviceGroup, device.group_id) if device.group_id else None
    dests = await resolve_destinations(db, device.group_id, "failure", device_id=device.id)
    facts = [("機器", f"{device.name}（{device.hostname}）"), ("グループ", group.name if group else "未分類"),
             ("収集", f"{TRIGGER_LABELS.get(triggered_by, triggered_by)}・{_local(utcnow())}"),
             ("エラー", (error or "不明")[:500])]
    url = _page_url(f"/activity?device={device.id}")
    return await _deliver(db, "failure", [
        (d, _message(d.kind, f"収集失敗: {device.name}", facts, url, "アクティビティを画面で確認", 0xFB923C), device)
        for d in dests
    ], ref)


def _error_kind(error: str) -> str:
    """失敗の理由をまとめるための短い見出し（1 行目の先頭 60 文字）"""
    first = (error or "不明").strip().splitlines()[0] if (error or "").strip() else "不明"
    return first[:60] + ("…" if len(first) > 60 else "")


async def notify_failures(db: AsyncSession, items: list[dict]) -> dict:
    """まとめた収集の失敗を通知する。items: [{device_id, error, triggered_by, ref, at}]（services/failure_batch.py）

    通知先ごとに、その通知先が受け取る機器の失敗が 1 台ならこれまでどおりの詳しい通知、
    2 台以上なら 1 通にまとめる（台数・失敗の理由の内訳・機器の一覧）
    """
    latest: dict[str, dict] = {}
    for it in sorted(items, key=lambda x: x.get("at") or 0):
        latest[it["device_id"]] = it  # 同じ機器が何度も失敗したら最後のものだけ
    devices = {d.id: d for d in (await db.execute(select(Device).where(Device.id.in_(list(latest))))).scalars()}
    groups = {g.id: g.name for g in (await db.execute(select(DeviceGroup))).scalars()}
    # メンテナンス時間帯の機器は、まとめ通知からも外す（失敗した時刻で判定する。全部が中なら通知ごと出ない）
    whens = {i: datetime.fromtimestamp(it["at"], UTC).replace(tzinfo=None) for i, it in latest.items() if it.get("at")}
    refs_all = {it.get("ref") for it in latest.values() if it.get("ref")}
    muted = await mute_filter(db, "failure", list(devices.values()), refs_all.pop() if len(refs_all) == 1 else None, whens)
    per_dest: dict[tuple[str, str], tuple[Destination, list[tuple[Device, dict]]]] = {}
    dests = DestCache(db, "failure")
    await dests.prepare([i for i in devices if i not in muted])
    for device_id, it in latest.items():
        device = devices.get(device_id)
        if device is None or device_id in muted:  # まとめている間に削除された機器・メンテナンス時間帯の機器
            continue
        for d in await dests.get(device.id, device.group_id):
            per_dest.setdefault((d.kind, d.url), (d, []))[1].append((device, it))
    refs = {it.get("ref") for it in latest.values() if it.get("ref")}
    ref = refs.pop() if len(refs) == 1 else None  # 1 回の一括収集の失敗だけなら、その実行の記録に結び付ける
    sends = []
    for d, entries in per_dest.values():
        entries.sort(key=lambda e: e[0].name)
        if len(entries) == 1:
            device, it = entries[0]
            facts = [("機器", f"{device.name}（{device.hostname}）"),
                     ("グループ", groups.get(device.group_id, "未分類") if device.group_id else "未分類"),
                     ("収集", f"{TRIGGER_LABELS.get(it['triggered_by'], it['triggered_by'])}・{_local(utcnow())}"),
                     ("エラー", (it.get("error") or "不明")[:500])]
            payload = _message(d.kind, f"収集失敗: {device.name}", facts, _page_url(f"/activity?device={device.id}"),
                               "アクティビティを画面で確認", 0xFB923C)
            sends.append((d, payload, device))
            continue
        kinds: dict[str, int] = {}
        for _, it in entries:
            k = _error_kind(it.get("error", ""))
            kinds[k] = kinds.get(k, 0) + 1
        top = sorted(kinds.items(), key=lambda kv: -kv[1])
        breakdown = "\n".join(f"・{k}（{n} 台）" for k, n in top[:5]) + (f"\n…ほか {len(top) - 5} 種類" if len(top) > 5 else "")
        triggers = sorted({TRIGGER_LABELS.get(it["triggered_by"], it["triggered_by"]) for _, it in entries})
        body = "\n".join(f"・{dev.name}（{dev.hostname}）: {_error_kind(it.get('error', ''))}"
                         for dev, it in entries[:MAX_LIST])
        if len(entries) > MAX_LIST:
            body += f"\n…ほか {len(entries) - MAX_LIST} 台"
        facts = [("収集", f"{'・'.join(triggers)}・{_local(utcnow())}"), ("失敗の理由", breakdown)]
        payload = _message(d.kind, f"収集失敗: {len(entries)} 台", facts, _page_url("/activity?level=error"),
                           "アクティビティを画面で確認", 0xFB923C, body)
        sends.append((d, payload, None))
    return await _deliver(db, "failure", sends, ref)


async def notify_inventory(db: AsyncSession, device_id: str, changes: list[list[str]],
                           ref: str | None = None) -> dict:
    """機器情報の変化（OS バージョンアップ・機器の交換など）を通知する。changes は [項目, 以前, 今回] の並び"""
    device = await db.get(Device, device_id)
    if device is None or not changes:
        return {"sent": 0, "failed": 0}
    if await mute_filter(db, "inventory", [device], ref):
        return {"sent": 0, "failed": 0, "muted": True}
    group = await db.get(DeviceGroup, device.group_id) if device.group_id else None
    dests = await resolve_destinations(db, device.group_id, "inventory", device_id=device.id)
    # シリアル番号・モデルが変わるのは機器の交換（または登録先の取り違え）なので、目立つ色にする
    replaced = any(f in ("serial_number", "model") for f, _, _ in changes)
    title = f"{'機器の交換？' if replaced else '機器情報の変化'}: {device.name}"
    facts = [("機器", f"{device.name}（{device.hostname}）"), ("グループ", group.name if group else "未分類")]
    facts += [(inventory.LABELS.get(f, f), f"{a} → {b}") for f, a, b in changes]
    facts.append(("検出", _local(utcnow())))
    body = ("シリアル番号・モデルが変わりました。機器を交換していなければ、登録内容（接続先）を確認してください"
            if replaced else None)
    url = _page_url(f"/activity?device={device.id}")
    return await _deliver(db, "inventory", [
        (d, _message(d.kind, title, facts, url, "アクティビティを画面で確認", 0xFBBF24 if replaced else 0x60A5FA, body),
         device)
        for d in dests
    ], ref)


async def notify_drift(db: AsyncSession, device_id: str, added: int, removed: int, baseline_hash: str,
                       latest_hash: str, ref: str | None = None) -> dict:
    """機器が基準の世代からずれたこと（ずれなし → ずれあり）を通知する。差分の中身は載せない"""
    device = await db.get(Device, device_id)
    if device is None:
        return {"sent": 0, "failed": 0}
    if await mute_filter(db, "drift", [device], ref):
        return {"sent": 0, "failed": 0, "muted": True}
    group = await db.get(DeviceGroup, device.group_id) if device.group_id else None
    dests = await resolve_destinations(db, device.group_id, "drift", device_id=device.id)
    facts = [("機器", f"{device.name}（{device.hostname}）"), ("グループ", group.name if group else "未分類"),
             ("基準からのずれ", f"+{added} 行 / -{removed} 行"),
             ("基準の世代", baseline_hash[:8]), ("最新の世代", latest_hash[:8]), ("検出", _local(utcnow()))]
    url = history_url(device.id)
    return await _deliver(db, "drift", [
        (d, _message(d.kind, f"基準からのずれ: {device.name}", facts, url, "差分を画面で確認", 0xF87171), device)
        for d in dests
    ], ref)


async def notify_unsaved(db: AsyncSession, device_id: str, added: int, removed: int, ref: str | None = None) -> dict:
    """機器の running-config が startup-config に保存されていないこと（保存し忘れ）を通知する。差分の中身は載せない"""
    device = await db.get(Device, device_id)
    if device is None:
        return {"sent": 0, "failed": 0}
    if await mute_filter(db, "unsaved", [device], ref):
        return {"sent": 0, "failed": 0, "muted": True}
    group = await db.get(DeviceGroup, device.group_id) if device.group_id else None
    dests = await resolve_destinations(db, device.group_id, "unsaved", device_id=device.id)
    facts = [("機器", f"{device.name}（{device.hostname}）"), ("グループ", group.name if group else "未分類"),
             ("保存されていない変更", f"+{added} 行 / -{removed} 行"), ("検出", _local(utcnow()))]
    url = devices_url()
    return await _deliver(db, "unsaved", [
        (d, _message(d.kind, f"保存し忘れ: {device.name}", facts, url, "機器の一覧を開く", 0xFBBF24), device)
        for d in dests
    ], ref)


async def notify_ping(db: AsyncSession, down: list[dict], up: list[dict]) -> dict:
    """Ping監視（常時監視）の応答なし・復旧を通知する。通知先ごとに 1 通にまとめる（ネットワーク障害で多数が同時に落ちたとき）

    down / up の要素は services/ping_monitor.py の run_once の戻り値（name・address・group_id・since）
    """
    if not down and not up:
        return {"sent": 0, "failed": 0}
    per_dest: dict[tuple[str, str], tuple[Destination, list[dict], list[dict]]] = {}
    # 登録済みの機器の Ping は、機器のタグでも照らす（追加の IP は機器に結び付かないので、グループだけ）
    dests = DestCache(db, "ping")
    await dests.prepare([x.get("device_id") for x in down + up])
    for kind_list, item in [(0, x) for x in down] + [(1, x) for x in up]:
        for d in await dests.get(item.get("device_id"), item.get("group_id")):
            entry = per_dest.setdefault((d.kind, d.url), (d, [], []))
            entry[1 + kind_list].append(item)
    sends = []
    for d, ds, us in per_dest.values():
        if ds and not us:
            title = f"Ping監視: 応答なし {ds[0]['name']}" if len(ds) == 1 else f"Ping監視: {len(ds)} 件が応答なし"
            color = 0xEF4444
        elif us and not ds:
            title = f"Ping監視: 復旧 {us[0]['name']}" if len(us) == 1 else f"Ping監視: {len(us)} 件が復旧"
            color = 0x34D399
        else:
            title = f"Ping監視: 応答なし {len(ds)} 件・復旧 {len(us)} 件"
            color = 0xEF4444
        lines = []
        for x in ds[:MAX_LIST]:
            lines.append(f"🔴 {x['name']}（{x['address']}）応答なし（{_local(datetime.fromisoformat(x['since']))} から）"
                         if x.get("since") else f"🔴 {x['name']}（{x['address']}）応答なし")
        if len(ds) > MAX_LIST:
            lines.append(f"…ほか {len(ds) - MAX_LIST} 件が応答なし")
        for x in us[:MAX_LIST]:
            lines.append(f"🟢 {x['name']}（{x['address']}）復旧")
        if len(us) > MAX_LIST:
            lines.append(f"…ほか {len(us) - MAX_LIST} 件が復旧")
        rule = f"{settings.PING_ALERT_AFTER} 回続けて応答が無ければ応答なし（{settings.PING_MONITOR_INTERVAL_SEC} 秒ごと）"
        facts = [("判定", rule)]
        payload = _message(d.kind, title, facts, _page_url("/ping"), "Ping監視を画面で確認", color, "\n".join(lines))
        sends.append((d, payload, None))
    return await _deliver(db, "ping", sends, None)


async def notify_system(db: AsyncSession, title: str, body: str, facts: list[tuple[str, str]] | None = None,
                        ok: bool = False) -> dict:
    """システムの異常・復旧を通知する（services/system.py のウォッチドッグから呼ぶ）"""
    dests = await resolve_destinations(db, None, "system", any_group=True)
    url = _page_url("/system")
    return await _deliver(db, "system", [
        (d, _message(d.kind, title, facts or [], url, "システムの状態を画面で確認", 0x34D399 if ok else 0xEF4444, body), None)
        for d in dests
    ], None)


async def resolve_user_destinations(db: AsyncSession, user_id: str) -> list[Destination]:
    """特定のユーザー本人に届く通知先（個人の設定。グループの設定を引き継いでいる場合は所属グループの設定）。

    本人あての連絡なので、通知する内容の選択（on_*）と対象の機器グループは見ない
    """
    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        return []
    dests: dict[tuple[str, str], Destination] = {}
    verified = await mail_verify.verified_pairs(db)  # 確認待ちのメールの宛先には送らない（#30）

    def add(s: NotificationSetting, label: str) -> None:
        for kind, url in setting_targets(s):
            if not mail_verify.target_allowed(s, kind, url, verified):
                continue
            key = (kind, url.lower() if kind == "email" else url)
            d = dests.setdefault(key, Destination(kind, url))
            d.setting_ids.add(s.id)
            d.via.add(label)

    own = (await db.execute(select(NotificationSetting).where(
        NotificationSetting.owner_type == "user", NotificationSetting.owner_id == user_id))).scalars().first()
    mode = own.mode if own else "inherit"
    if mode == "custom":
        add(own, f"ユーザー: {user.username}")
    elif mode == "inherit":
        group_ids = (await db.execute(
            select(UserGroupMember.group_id).where(UserGroupMember.user_id == user_id))).scalars().all()
        if group_ids:
            groups = {g.id: g.name for g in (await db.execute(
                select(UserGroup).where(UserGroup.id.in_(group_ids)))).scalars()}
            for gs in (await db.execute(select(NotificationSetting).where(
                    NotificationSetting.owner_type == "group", NotificationSetting.owner_id.in_(group_ids)))).scalars():
                if gs.mode == "custom" and gs.owner_id in groups:
                    add(gs, f"グループ: {groups[gs.owner_id]}")
    return list(dests.values())


async def notify_profile_owner(owner_id: str, title: str, body: str, facts: list[tuple[str, str]]) -> dict:
    """認証情報プロファイルの所有者へ、ほかの人の操作（編集・割り当て・引き継ぎなど）を知らせる。

    API の応答を待たせないよう、応答を返したあとに別の DB セッションで送る（失敗しても操作は取り消さない）
    """
    from app.core.database import AsyncSessionLocal  # 循環 import を避けてここで読む

    try:
        async with AsyncSessionLocal() as db:
            dests = await resolve_user_destinations(db, owner_id)
            url = _page_url("/credential-profiles")
            return await _deliver(db, "profile", [
                (d, _message(d.kind, title, facts, url, "認証情報プロファイルを画面で確認", 0xF59E0B, body), None)
                for d in dests
            ], None)
    except Exception:  # noqa: BLE001 - 通知は付加的な処理。失敗しても呼び出し元へ伝えない
        logger.exception("認証情報プロファイルの所有者への通知に失敗しました")
        return {"sent": 0, "failed": 0}


async def wants_any(db: AsyncSession, event: str) -> bool:
    """event を通知する設定が1つでもあるか（無ければ通知のタスクを投入しない）"""
    col = getattr(NotificationSetting, f"on_{event}")
    return (await db.execute(select(NotificationSetting.id).where(
        NotificationSetting.mode == "custom", col.is_(True)).limit(1))).first() is not None


async def send_test(s: NotificationSetting, owner_label: str, cfg: "mail.MailConfig | None" = None,
                    targets: list[tuple[str, str]] | None = None) -> dict[str, str | None]:
    """設定されている通知先へテスト通知を送る。{kind: エラー or None}（メールは宛先ごとに "email:<宛先>"）

    targets: 送る通知先（省略時は設定のすべて。確認待ちのメールの宛先を除くときに呼び出し側が渡す。#30）
    """
    targets = setting_targets(s) if targets is None else targets
    results = await send_all([(k, url, build_test_payload(k, owner_label)) for k, url in targets], cfg)
    await mail.record_last([err for (k, _), err in zip(targets, results, strict=True) if k == "email"])
    return {(f"email:{url}" if k == "email" else k): err for (k, url), err in zip(targets, results, strict=True)}
