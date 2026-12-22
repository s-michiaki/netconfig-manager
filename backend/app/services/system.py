"""システムの状態の確認と、異常の検出・通知（ウォッチドッグ）

目的: 「止まっていることに気づけない」をなくす。
収集の失敗は「収集して失敗した」ときにしか通知されず、worker やスケジューラー（beat）が
止まっているときは何も起きない（2026/11 に本番で 3 日間、収集が止まっていたのに気づけなかった）。

確認する項目（components）
  db       : データベースに接続できるか
  redis    : Redis に接続できるか
  worker   : worker が応答するか（収集・通知・コンプライアンスチェックを実行する）
  beat     : スケジューラーが動いているか（beat が毎分投入し worker が実行する heartbeat の時刻で判断）
  schedule : 有効なスケジュールと、最後に実行した時刻（表示のみ）
  collect  : SYSTEM_STALE_DAYS 日以上収集できていない有効な機器
  mail     : メール送信の設定と最後の送信の結果（有効にしていなければ unknown）
  notes    : 通信の設定の注意（#30・#32・#39）。メールサーバーの暗号化なしのパスワード・証明書の未検証、外部 Git の http://、
             利用者の作成後も残っている ADMIN_PASSWORD は warn。宛先のドメインの制限なし・Redis の認証なしは ok のまま文だけ
             （既定の設定なので）。画面に出すだけで、通知はしない
  disk     : コンフィグ履歴・ターミナルの記録の保存先の空き
  config_history : コンフィグ履歴の容量（services/config_history.py）。worker が測って Redis に残した大きさ・世代の数・
             機器ごとの上位と、週 1 回の git gc の最後の結果を読む（API の中でディレクトリを歩かない）。
             CONFIG_HISTORY_WARN_MB（0 で無効）を超えた・最後の整理が失敗した／時間切れのときは warn
             （ディスクの空きと同じく通知する）。
             測定の記録が無ければ unknown
  cert     : HTTPS の証明書の期限。届かないときに PUBLIC_URL が https:// なら warn（証明書を読めず HTTP で動いている可能性。
             画面に出すだけで通知しない＝SILENT_ITEMS）
  backup   : 定期バックアップ（scripts/backup.sh）の結果。backup.sh が backend コンテナの
             app.tools.backup_report を呼んで Redis に書いた記録を読む。記録が無い環境（バックアップを
             使っていない・開発環境）では unknown にして、警告も通知もしない
  git_export : コンフィグ履歴の外部 Git への push（services/git_export.py）の最後の結果。設定していなければ unknown
  images   : コンテナのイメージ（DB・Redis・ビルドの土台）の作成日時。setup.sh が app.tools.image_report で伝える。
             古い（IMAGE_STALE_DAYS 日より前）・取り直せなかったら warn
  outbound : 外部への接続（core/outbound.py）。プロキシ（ホスト:ポートと認証の有無だけ）・追加の CA の件数と期限・
             最後の「接続を確かめる」の結果。CA の期限切れ・30 日以内・確認の失敗は warn（画面に出すだけで、通知はしない）
  key_rotation : 暗号鍵の入れ替え（docs/operations.md「暗号鍵の入れ替え」）。DEVICE_ENCRYPTION_KEY_OLD が設定されている間は warn
             （rotate_key を実行し、終わったら古い鍵を外す）。古い鍵のままの件数は数え直さず（全部を復号するので重い）、
             今の鍵の組み合わせで最後に実行した rotate_key の結果（Redis）だけを出す。画面に出すだけで、通知はしない
  vuln     : 脆弱性・サポート終了日の外部からの取得（VULN_ENABLED のときだけ）。最後の成功・失敗している情報源・
             STALE_DAYS 日以上取得できていなければ warn（画面に注意を出すだけで、通知はしない）
  audit_syslog : 監査ログの syslog への転送（services/audit_chain.py。AUDIT_SYSLOG_HOST を設定したときだけ）。
             最後に送った時刻・未送信の件数・最後の失敗。STALE_MIN 分より古い記録を送れていなければ warn（通知する）
  audit_chain  : 監査ログの改ざん検知（ハッシュの連鎖。AUDIT_HASH_CHAIN か syslog の転送が有効なとき）。
             1 日 1 回の検証で問題が見つかれば error、連鎖に入れられていない記録が STALE_MIN 分より古ければ warn
             （どちらも通知する）
  accounts : 長く使われていないアカウント（USER_INACTIVE_DAYS 日を過ぎた有効なアカウントの件数。0 で確認しない）。
             1 件以上で warn（画面に出すだけで、通知はしない）

ウォッチドッグは **API のプロセス**で動かす（worker / beat が止まっていても検出・通知できるように）。
- worker / beat / redis の異常は SYSTEM_ALERT_AFTER_MIN 分続いたら通知する（再起動中の一時的な停止では通知しない）
- 通知は状態が変わったときだけ（異常になった・悪化した・未収集の機器が増えた・復旧した）
- 通知済みの状態は Redis に保存する（API を再起動しても同じ通知を繰り返さない）。Redis が使えなければメモリに持つ
"""
import asyncio
import json
import logging
import os
import re
import shutil
import ssl
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from redis.exceptions import RedisError
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.timeutil import utcnow
from app.models.activity import ActivityLog
from app.models.device import CollectLog, Device, Schedule
from app.services import config_history, git_export, login_limit, notify
from app.services.activity import record as record_activity

logger = logging.getLogger(__name__)

HEARTBEAT_KEY = "netconfig:system:heartbeat"  # beat → worker の heartbeat タスクが書く時刻（UTC の ISO 形式）
STATE_KEY = "netconfig:system:alerts"  # 通知済みの状態（項目ごと）
IMAGES_KEY = "netconfig:system:images"  # setup.sh が伝えたコンテナのイメージ（名前・作成日時・取り直せなかったもの。JSON）
BACKUP_KEY = "netconfig:system:backup"  # バックアップの記録（最後の結果・最後の成功・タイマーの登録状況。JSON）
OUTBOUND_CHECK_KEY = "netconfig:system:outbound_check"  # 最後の「接続を確かめる」の結果（JSON。秘密は含めない）
BEAT_STALE_SEC = 180  # heartbeat（毎分）がこの秒数より古ければ、スケジューラーが止まっているとみなす
DISK_WARN_PCT, DISK_ERROR_PCT = 15, 5
CERT_WARN_DAYS, CERT_ERROR_DAYS = 30, 7
RANK = {"unknown": 0, "ok": 0, "warn": 1, "error": 2}
# 通知する項目（db は、止まっていると通知先も読めないため対象外）
ALERT_KEYS = ("redis", "worker", "beat", "collect", "disk", "config_history", "cert", "backup", "git_export", "images", "mail",
              "audit_syslog", "audit_chain")
GRACE_KEYS = ("redis", "worker", "beat")  # 一時的な停止では通知しない項目
# 画面に出すだけで通知しない注意（ALERT_KEYS の項目の中でも）。https_down: PUBLIC_URL は https:// なのに HTTPS に届かない
# （外部の装置で HTTPS を終端している構成・frontend の再起動と重なったときにも出るので、通知はしない。期限の通知は今までどおり）
SILENT_ITEMS = {"https_down"}


@dataclass
class Component:
    key: str
    label: str
    status: str  # ok / warn / error / unknown（確認できない・対象外）
    summary: str
    detail: dict = field(default_factory=dict)
    items: list[str] = field(default_factory=list)  # 通知の「増えた」を判定するための識別子（未収集の機器 ID など）


# ---------------------------------------------------------------- 個別の確認


async def check_db(db: AsyncSession) -> Component:
    try:
        await db.execute(text("SELECT 1"))
        return Component("db", "データベース", "ok", "接続できます")
    except Exception as e:  # noqa: BLE001 - 状態として返す
        return Component("db", "データベース", "error", f"接続できません: {str(e)[:200]}")


async def check_redis() -> tuple[Component, str | None]:
    """（Redis の状態, heartbeat の値）"""
    try:
        r = login_limit.client()
        await r.ping()
        hb = await r.get(HEARTBEAT_KEY)
        return Component("redis", "Redis", "ok", "接続できます"), hb.decode() if isinstance(hb, bytes) else hb
    except (RedisError, OSError) as e:
        return Component("redis", "Redis", "error",
                         f"接続できません（収集・スケジュール・ログインの試行制限が動きません）: {str(e)[:200]}"), None


def ping_workers(timeout: float = 1.5) -> list[str]:
    """応答した worker の名前。Celery が broker に接続できないときは例外"""
    from app.worker import celery_app  # 循環 import を避けるため、ここで読み込む

    return [name for reply in (celery_app.control.ping(timeout=timeout) or []) for name in reply]


async def check_worker(redis_ok: bool) -> Component:
    label = "worker（収集・通知の実行）"
    if not redis_ok:
        return Component("worker", label, "unknown", "Redis に接続できないため確認できません")
    try:
        names = await asyncio.to_thread(ping_workers)
    except Exception as e:  # noqa: BLE001 - 依存パッケージの不具合などで import・接続に失敗することがある
        return Component("worker", label, "error",
                         f"worker に指示を送れません（収集の受け付けが失敗します）: {type(e).__name__}: {str(e)[:200]}")
    if not names:
        return Component("worker", label, "error", "worker が応答しません（収集・通知・スケジュールの処理が実行されません）")
    return Component("worker", label, "ok", f"{len(names)} 個が応答しています", {"workers": names})


def check_beat(heartbeat: str | None, worker: Component, now: datetime) -> Component:
    label = "スケジューラー（beat）"
    if worker.status != "ok":
        return Component("beat", label, "unknown", "worker が応答しないため確認できません")
    try:
        at = datetime.fromisoformat(heartbeat) if heartbeat else None
    except ValueError:
        at = None
    if at is None:
        return Component("beat", label, "error",
                         "スケジューラーからの定期実行が届いていません（スケジュール収集が実行されません）")
    age = (now - at).total_seconds()
    detail = {"last_heartbeat": at.isoformat()}
    if age > BEAT_STALE_SEC:
        return Component("beat", label, "error",
                         f"{int(age // 60)} 分前から定期実行が届いていません（スケジュール収集が実行されません）", detail)
    return Component("beat", label, "ok", "動いています", detail)


async def check_schedules(db: AsyncSession) -> Component:
    active = (await db.execute(select(func.count()).select_from(Schedule).where(Schedule.is_active.is_(True)))).scalar_one()
    last = (await db.execute(select(func.max(ActivityLog.at)).where(ActivityLog.event == "schedule.run"))).scalar_one()
    detail = {"active": active, "last_run": last.isoformat() if last else None}
    if not active:
        return Component("schedule", "スケジュール", "ok", "有効なスケジュールはありません", detail)
    return Component("schedule", "スケジュール", "ok", f"有効 {active} 件", detail)


async def check_collect(db: AsyncSession, now: datetime) -> Component:
    label = "収集の状況"
    days = settings.SYSTEM_STALE_DAYS
    last_ok = (await db.execute(select(func.max(CollectLog.finished_at)).where(CollectLog.status == "success"))).scalar_one()
    detail: dict = {"last_success": last_ok.isoformat() if last_ok else None, "stale_days": days}
    if days <= 0:
        return Component("collect", label, "ok", "長期間収集できていない機器の確認は無効です", detail)
    rows = (await db.execute(
        select(Device.id, Device.name, Device.created_at, func.max(CollectLog.finished_at))
        .outerjoin(CollectLog, (CollectLog.device_id == Device.id) & (CollectLog.status == "success"))
        .where(Device.is_active.is_(True)).group_by(Device.id, Device.name, Device.created_at).order_by(Device.name)
    )).all()
    border = now - timedelta(days=days)
    stale = [(i, n, last) for i, n, created, last in rows if (last or created or now) < border]
    detail["devices"] = [{"id": i, "name": n, "last_success": last.isoformat() if last else None} for i, n, last in stale]
    if stale:
        return Component("collect", label, "warn", f"{len(stale)} 台が {days} 日以上収集できていません",
                         detail, items=[i for i, _, _ in stale])
    if not rows:
        return Component("collect", label, "ok", "有効な機器はありません", detail)
    return Component("collect", label, "ok", f"有効な {len(rows)} 台すべて、{days} 日以内に収集できています", detail)


def check_disk() -> Component:
    worst, parts, seen = "ok", [], set()
    for name, path in (("コンフィグ履歴", settings.GIT_REPO_PATH), ("ターミナルの記録", settings.TERMINAL_LOG_PATH)):
        target = Path(path)
        while not target.exists() and target != target.parent:  # まだ作られていなければ、置かれる先のディスクを見る
            target = target.parent
        try:
            u = shutil.disk_usage(target)
        except OSError:
            continue
        if (u.total, u.free) in seen:  # 同じディスクは1回だけ
            continue
        seen.add((u.total, u.free))
        pct = u.free * 100 / u.total if u.total else 100
        st = "error" if pct < DISK_ERROR_PCT else "warn" if pct < DISK_WARN_PCT else "ok"
        worst = max(worst, st, key=RANK.get)
        parts.append({"name": name, "path": path, "free_gb": round(u.free / 1e9, 1), "total_gb": round(u.total / 1e9, 1),
                      "free_pct": round(pct, 1), "status": st})
    if not parts:
        return Component("disk", "ディスクの空き", "unknown", "保存先を確認できません")
    low = min(parts, key=lambda p: p["free_pct"])
    return Component("disk", "ディスクの空き", worst,
                     f"空き {low['free_gb']} GB（{low['free_pct']}%）" + ("。空きが少なくなっています" if worst != "ok" else ""),
                     {"volumes": parts})


def fetch_cert_expiry(host: str, port: int) -> datetime:
    from cryptography import x509

    pem = ssl.get_server_certificate((host, port), timeout=3)
    return x509.load_pem_x509_certificate(pem.encode()).not_valid_after_utc.replace(tzinfo=None)


async def check_cert(now: datetime) -> Component:
    label = "HTTPS の証明書"
    endpoint = settings.SYSTEM_CERT_ENDPOINT.strip()
    if not endpoint:
        return Component("cert", label, "unknown", "確認しない設定です")
    host, _, port = endpoint.rpartition(":")
    try:
        expires = await asyncio.to_thread(fetch_cert_expiry, host or endpoint, int(port) if host else 443)
    except Exception:  # noqa: BLE001 - HTTPS を使っていない環境では接続できない
        if settings.PUBLIC_URL.strip().lower().startswith("https://"):
            # 利用者が開く URL は https:// なのに、frontend の HTTPS に届かない: 証明書を読み込めず、nginx が HTTP だけで
            # 起動している可能性（.env の HTTPS_REQUIRED=false のとき。true なら frontend は起動に失敗する）
            return Component("cert", label, "warn",
                             "PUBLIC_URL は https:// ですが、HTTPS で応答がありません。証明書を読み込めず HTTP だけで"
                             "動いている可能性があります（frontend のログの「証明書を読み込めません」を確かめ、"
                             "scripts/import_cert.sh で取り込み直してください）。外部の装置で HTTPS を終端している場合は、"
                             "SYSTEM_CERT_ENDPOINT を空にするとこの確認を止められます", {"public_url_https": True},
                             items=["https_down"])
        return Component("cert", label, "unknown", "HTTPS が無効か、証明書を確認できません")
    days = (expires - now).days
    detail = {"expires_at": expires.isoformat(), "days_left": days}
    if days < 0:
        return Component("cert", label, "error",
                         "期限が切れています（scripts/import_cert.sh で新しい証明書を取り込んでください）", detail)
    st = "error" if days <= CERT_ERROR_DAYS else "warn" if days <= CERT_WARN_DAYS else "ok"
    hint = "。更新してください（scripts/import_cert.sh）" if st != "ok" else ""
    return Component("cert", label, st, f"期限まであと {days} 日{hint}", detail)


# ---------------------------------------------------------------- バックアップ


async def load_backup_state() -> dict:
    raw = await login_limit.client().get(BACKUP_KEY)
    try:
        state = json.loads(raw) if raw else {}
    except ValueError:
        state = {}
    return state if isinstance(state, dict) else {}


async def save_backup_state(state: dict) -> None:
    await login_limit.client().set(BACKUP_KEY, json.dumps(state, ensure_ascii=False))


async def record_backup_result(result: dict) -> dict:
    """backup.sh の結果を記録する（app.tools.backup_report から呼ぶ）。最後の成功は失敗しても引き継ぐ"""
    state = await load_backup_state()
    state["last"] = result
    if result.get("status") == "ok":
        state["last_success"] = result
    await save_backup_state(state)
    return state


async def record_backup_schedule(enabled: bool, calendar: str | None, now: datetime) -> None:
    """setup.sh がタイマーを登録・解除したことを記録する（登録したのに一度も届かないことに気づけるように）"""
    state = await load_backup_state()
    prev = state.get("schedule") or {}
    since = prev.get("since") if prev.get("enabled") == enabled else None
    state["schedule"] = {"enabled": enabled, "calendar": calendar, "since": since or now.isoformat()}
    await save_backup_state(state)


def _parse_at(value) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if value else None
    except (TypeError, ValueError):
        return None


def _size_text(size) -> str:
    try:
        n = float(size)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return "—"


async def check_backup(now: datetime, redis_ok: bool = True) -> Component:
    label = "バックアップ"
    hours = settings.BACKUP_STALE_HOURS
    if not redis_ok:
        return Component("backup", label, "unknown", "Redis に接続できないため確認できません")
    try:
        state = await load_backup_state()
    except (RedisError, OSError):
        return Component("backup", label, "unknown", "Redis に接続できないため確認できません")
    last, ok, schedule = state.get("last") or {}, state.get("last_success") or {}, state.get("schedule") or {}
    enabled = schedule.get("enabled")  # True / False / None（setup.sh からの連絡が無い）
    detail = {"last": last or None, "last_success": ok or None, "schedule": schedule or None, "stale_hours": hours}
    if not last:
        since = _parse_at(schedule.get("since"))
        if enabled and hours > 0 and since and now - since > timedelta(hours=hours):
            return Component("backup", label, "warn",
                             f"定期バックアップを登録してから {int((now - since).total_seconds() // 3600)} 時間、"
                             "実行の記録が届いていません（systemctl status netconfig-backup.timer で確認してください）",
                             detail, items=["never"])
        if enabled is False:
            return Component("backup", label, "unknown", "定期バックアップは無効です（BACKUP_ON_CALENDAR=off）", detail)
        return Component("backup", label, "unknown", "バックアップの記録はまだありません", detail)
    at = last.get("at") or ""
    if last.get("status") != "ok":
        msg = last.get("message") or "原因はサーバーの journalctl -u netconfig-backup.service で確認してください"
        return Component("backup", label, "error", f"前回のバックアップに失敗しました: {msg}", detail,
                         items=[f"failed:{at}"])
    ok_at = _parse_at(ok.get("at"))
    if enabled is not False and hours > 0 and ok_at and now - ok_at > timedelta(hours=hours):
        return Component("backup", label, "warn",
                         f"{int((now - ok_at).total_seconds() // 3600)} 時間バックアップが成功していません"
                         "（タイマーが止まっている可能性があります）", detail, items=["stale"])
    # 外部への保管の失敗と、中身の欠け（.env・ファイル）は別の問題なので、重なったら全部を出す
    problems: list[tuple[str, str]] = []  # （文, items のキー）
    failed = [name for key, name in (("copy", "外部へのコピー"), ("post", "後処理のコマンド"))
              if last.get(key) == "failed"]
    if failed:
        msg = last.get("message") or ""
        problems.append((f"サーバー内には保存しましたが、{'と'.join(failed)}に失敗しました" + (f": {msg}" if msg else ""),
                         f"offsite:{at}"))
    if last.get("env_missing"):
        problems.append(("前回のバックアップには .env が無いため、暗号鍵（DEVICE_ENCRYPTION_KEY）が入っていません。"
                         "機器のパスワードを復号できないバックアップです（.env を戻してから、もう一度実行してください）",
                         "env_missing"))
    if last.get("files_changed"):
        problems.append(("注意: 前回のバックアップは取り出し中にファイルが変わった／消えたため、欠けている可能性があります"
                         "（収集やターミナルを使っていないときに、もう一度実行してください）", "files_changed"))
    if problems:
        return Component("backup", label, "warn", "。".join(text for text, _ in problems), detail,
                         items=[item for _, item in problems])
    if last.get("passphrase_weak"):
        # パスフレーズのファイルをほかの人が読める・所有者が違う（backup.sh が確かめて伝える。バックアップは止めない。#39 の 8）
        return Component("backup", label, "warn",
                         "暗号化のパスフレーズのファイル（BACKUP_ENCRYPT_PASSPHRASE_FILE）を root 以外が読める・書き換えられる"
                         "可能性があります（sudo chown root:root <ファイル> && sudo chmod 600 <ファイル>）。バックアップ自体は"
                         "成功しています", detail, items=["passphrase"])
    if last.get("encrypted") is False and (last.get("copy"), last.get("post")) != ("none", "none"):
        # 外部へ出すのに暗号化していない: 1 つ漏れれば .env の鍵で全機器のパスワードを復号できる（#15）
        return Component("backup", label, "warn",
                         "バックアップをサーバーの外へ保管していますが、暗号化していません"
                         "（BACKUP_ENCRYPT_PASSPHRASE_FILE を設定してください）", detail, items=["unencrypted"])
    copied = "。外部へのコピーも成功" if last.get("copy") == "ok" else ""
    return Component("backup", label, "ok", f"前回のバックアップは成功しました（{_size_text(last.get('size'))}{copied}）",
                     detail)


def parse_image_created(value: str) -> datetime | None:
    """podman image inspect の Created（例 "2026-11-19 03:12:45.123456789 +0000 UTC"）や ISO 形式を読む"""
    value = (value or "").strip()
    m = re.match(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?", value)
    if not m:
        return None
    tz = (m.group(3) or "+0000").replace("Z", "+0000").replace(":", "")
    try:
        return datetime.strptime(f"{m.group(1)} {m.group(2)} {tz}", "%Y-%m-%d %H:%M:%S %z").astimezone(UTC)
    except ValueError:
        return None


def _short_image(name: str) -> str:
    """表示用に Docker Hub の公式イメージの接頭辞を省く（docker.io/library/nginx:1.30-alpine → nginx:1.30-alpine）"""
    return name.removeprefix("docker.io/library/")


async def record_images(report: dict) -> None:
    await login_limit.client().set(IMAGES_KEY, json.dumps(report, ensure_ascii=False))


async def check_images(now: datetime, redis_ok: bool = True) -> Component:
    """コンテナのイメージ（DB・Redis と、ビルドの土台）が古いまま動いていないか（#18）

    公式のイメージはセキュリティ修正のたびに作り直されるので、作成日時が IMAGE_STALE_DAYS 日より古ければ、
    取り直していない（setup.sh を長く実行していない）とみなして注意を出す
    """
    key, label, days = "images", "コンテナのイメージ", settings.IMAGE_STALE_DAYS
    if not redis_ok:
        return Component(key, label, "unknown", "Redis に接続できないため確認できません")
    try:
        raw = await login_limit.client().get(IMAGES_KEY)
        report = json.loads(raw) if raw else {}
    except (RedisError, OSError, ValueError):
        return Component(key, label, "unknown", "Redis に接続できないため確認できません")
    if not report:
        return Component(key, label, "unknown", "記録がありません（setup.sh で更新すると表示します）")
    images = []
    for img in report.get("images") or []:
        at = _parse_at(img.get("created"))
        if at and at.tzinfo:  # 記録は UTC（タイムゾーン付き）。比べる now は UTC（タイムゾーンなし）
            at = at.astimezone(UTC).replace(tzinfo=None)
        images.append({**img, "age_days": (now - at).days if at else None})
    detail = {"reported_at": report.get("reported_at"), "images": images, "pull_failed": report.get("pull_failed") or [],
              "stale_days": days}
    if detail["pull_failed"]:
        return Component(key, label, "warn",
                         "イメージを取り直せませんでした（手元の古いイメージで動いています）: "
                         + "、".join(_short_image(n) for n in detail["pull_failed"]),
                         detail, items=[f"pull:{n}" for n in detail["pull_failed"]])
    old = [i for i in images if days > 0 and i["age_days"] is not None and i["age_days"] > days]
    if old:
        names = "、".join(f"{_short_image(i['name'])}（{i['age_days']} 日前）" for i in old)
        return Component(key, label, "warn",
                         f"{days} 日より前に作られたイメージのまま動いています: {names}。"
                         "setup.sh で更新すると取り直します", detail, items=[f"old:{i['name']}" for i in old])
    return Component(key, label, "ok", f"{len(images)} 個のイメージ。どれも {days} 日以内に作られたものです", detail)


async def check_vuln(db: AsyncSession, now: datetime) -> Component:
    """脆弱性情報の取得（services/vuln_service.py）。無効なら unknown（画面にも出さない）"""
    from app.models.vuln import VulnSource
    from app.services import vuln_service

    key, label = "vuln", "脆弱性情報の取得"
    if not settings.VULN_ENABLED:
        return Component(key, label, "unknown", "無効です（.env の VULN_ENABLED=true で有効）")
    names = vuln_service.active_sources()
    saved = {s.source: s for s in (await db.execute(select(VulnSource))).scalars()}
    srcs = [{"source": n, "label": vuln_service.SOURCE_LABELS[n], "last_ok_at": saved[n].last_ok_at.isoformat()
             if n in saved and saved[n].last_ok_at else None, "last_error": saved[n].last_error if n in saved else None}
            for n in names]
    oks = [s.last_ok_at for s in saved.values() if s.source in names and s.last_ok_at]
    detail = {"last_success": max(oks).isoformat() if oks else None, "sources": srcs,
              "failed": [s["label"] for s in srcs if s["last_error"]], "stale_days": vuln_service.STALE_DAYS}
    if not names:
        return Component(key, label, "unknown", "使う情報源がありません（VULN_SOURCES）", detail)
    if detail["failed"]:
        return Component(key, label, "warn", "取得に失敗している情報源があります: " + "、".join(detail["failed"]), detail)
    never = [s["label"] for s in srcs if not s["last_ok_at"]]
    if never and not oks:
        return Component(key, label, "ok", f"まだ取得していません（毎日 {settings.VULN_FETCH_HOUR} 時以降に取得します）", detail)
    old = [s["label"] for s in srcs if s["last_ok_at"] and now - datetime.fromisoformat(s["last_ok_at"])
           > timedelta(days=vuln_service.STALE_DAYS)]
    if old or never:
        return Component(key, label, "warn", f"{vuln_service.STALE_DAYS} 日以上取得できていない情報源があります: "
                         + "、".join(old + never), detail)
    return Component(key, label, "ok", "取得できています", detail)


async def check_git_export(redis_ok: bool = True) -> Component:
    key, label = "git_export", "外部 Git への push"
    if not git_export.enabled():
        return Component(key, label, "unknown", "設定していません（GIT_EXPORT_URL）")
    detail = {"url": git_export.mask_setting_url(settings.GIT_EXPORT_URL), "branch": settings.GIT_EXPORT_BRANCH}
    if not redis_ok:
        return Component(key, label, "unknown", "Redis に接続できないため確認できません", detail)
    try:
        raw = await login_limit.client().get(git_export.STATE_KEY)
        state = json.loads(raw) if raw else {}
    except (RedisError, OSError, ValueError):
        return Component(key, label, "unknown", "Redis に接続できないため確認できません", detail)
    detail.update(last=state or None)
    if not state:
        return Component(key, label, "unknown",
                         "まだ push していません（収集でコンフィグが変わったとき、または 1 時間ごとに push します）", detail)
    if not state.get("ok"):
        return Component(key, label, "error", f"push に失敗しています: {state.get('error') or '原因不明'}", detail,
                         items=[(state.get("error") or "")[:80]])
    if git_export.url_has_credentials(settings.GIT_EXPORT_URL):
        # 動くが、.env を見られると漏れる。調査用ログ・.git/config には残らないが、設定の場所を移してもらう（#14）
        return Component(key, label, "warn",
                         "GIT_EXPORT_URL に認証情報が書かれています。GIT_EXPORT_USERNAME / GIT_EXPORT_TOKEN に移してください",
                         detail, items=["URL の認証情報"])
    return Component(key, label, "ok", state.get("message") or "push できています", detail)


async def check_mail(db: AsyncSession, redis_ok: bool = True) -> Component:
    """メール送信（通知設定 → メールサーバー）の最後の結果。有効にしていなければ unknown"""
    from app.services import mail  # notify → mail の循環を避ける

    key, label = "mail", "メール送信"
    cfg = await mail.load_config(db)
    if not cfg.enabled:
        return Component(key, label, "unknown", "使っていません（通知設定 → メールサーバー）")
    detail: dict = {"host": f"{cfg.host}:{cfg.port}", "auth": mail.AUTH_LABELS.get(cfg.auth, cfg.auth)}
    if problem := mail.check_config(cfg):
        return Component(key, label, "error", problem, detail, items=["config"])
    last = None
    if redis_ok:
        try:
            last = await mail.last_result()
        except (RedisError, OSError, ValueError):
            last = None
    detail["mail_last"] = last
    if not last:
        return Component(key, label, "ok", "設定済み（まだ送っていません）", detail)
    if not last.get("ok"):
        # 失敗が続いている間は同じ注意（items）なので、通知は最初の 1 回だけ。成功すると「復旧」を知らせる
        return Component(key, label, "error", f"最後の送信に失敗しました: {last.get('error')}", detail, items=["send"])
    return Component(key, label, "ok", "送信できています", detail)


async def check_notes(db: AsyncSession) -> Component:
    """通信の設定の注意（送信・push は止めない。画面に出すだけで、通知はしない＝ALERT_KEYS に入れない）

    危険な組み合わせ（暗号化なしのパスワード・証明書の未検証・外部 Git の http://）だけを注意（warn）にする。
    宛先のドメインの制限が空なのは既定の設定なので、正常のまま文だけ出す（恒常的な注意で本当の異常を埋もれさせない）
    """
    from app.services import mail  # notify → mail の循環を避ける

    key, label = "notes", "通信の設定の注意"
    cfg = await mail.load_config(db)
    danger = [f"メール: {w}" for w in mail.config_warnings(cfg) if w != mail.DOMAIN_WARNING]
    if git_export.enabled() and git_export.plain_http(settings.GIT_EXPORT_URL):
        danger.append("外部 Git: GIT_EXPORT_URL が http:// です（トークンとコンフィグが暗号化されずに流れます）。"
                      "https:// か SSH の URL にしてください")
    if running_as_root_in_container():
        danger.append("backend のコンテナが root（uid 0）で動いています（本番の構成は uid 10001 で動かします）。"
                      "イメージが古いままか、compose の設定を変えている可能性があります。"
                      "bash scripts/setup.sh を実行してください（docs/security.md「コンテナの権限」）")
    admin_pw = await admin_password_state(db)
    if admin_pw == ADMIN_PW_SAME:
        # 初期管理者が、まだ .env（とコンテナの環境変数）に平文で残っているパスワードのまま（#39 の 7）
        danger.append(f"初期管理者（{settings.ADMIN_USERNAME}）のパスワードが、まだ .env の ADMIN_PASSWORD のままです。"
                      "ログインしてパスワードを変更してください（変更し、新しいパスワードを控えたあとは、"
                      ".env の ADMIN_PASSWORD の行を消してかまいません）")
    info = ["宛先のドメインを制限していません（管理 → 通知設定 → メールサーバーで設定できます）"] \
        if cfg.enabled and not cfg.allowed_domains else []
    if admin_pw == ADMIN_PW_LEFT:
        # 残っていても使われない（利用者は作成済みで、初期管理者のパスワードは変わっている）。害は小さいので正常のまま文だけ
        info.append(".env に ADMIN_PASSWORD が残っています。使われていないので、消してかまいません")
    if not settings.REDIS_PASSWORD:
        # 内部のネットワークだけなので正常のまま文だけ（既存の環境で恒常的な注意にしない）
        info.append("Redis に認証を設定していません（.env の REDIS_PASSWORD。docs/security.md「Redis の認証」）")
    if danger:
        return Component(key, label, "warn", "。".join(danger + info), {"notes": danger, "info": info}, items=danger)
    if info:
        return Component(key, label, "ok", "。".join(info), {"notes": [], "info": info})
    return Component(key, label, "ok", "注意する設定はありません")


# コンテナの中にいる印（podman は /run/.containerenv、docker は /.dockerenv を作る）。テストで差し替える
CONTAINER_MARKERS = ("/run/.containerenv", "/.dockerenv")


def running_as_root_in_container() -> bool:
    """このプロセス（backend）がコンテナの中で root として動いているか（#38。本番の構成は uid 10001 で動かす）

    開発用の docker-compose.yml は root のまま動かすので、そこでも出る（画面に出すだけで、通知はしない）。
    コンテナの外（開発機で直接起動・テスト）では出さない
    """
    return os.geteuid() == 0 and any(Path(m).exists() for m in CONTAINER_MARKERS)


ADMIN_PW_SAME = "same"  # 初期管理者が、まだ ADMIN_PASSWORD のまま
ADMIN_PW_LEFT = "left"  # ADMIN_PASSWORD は残っているが使われていない（変更済み・その利用者がいない・無効）
ADMIN_PW_CACHE_SEC = 600  # 照合（bcrypt。重い）の結果を覚える時間
_admin_pw_cache: dict = {}  # {"key": (利用者の id, パスワードの指紋), "at": 時刻（monotonic）, "state": 結果}。値は持たない


async def admin_password_state(db: AsyncSession) -> str | None:
    """.env の ADMIN_PASSWORD の扱い。None = 設定なし・利用者がまだいない（これから使う）/ ADMIN_PW_SAME / ADMIN_PW_LEFT。

    ADMIN_USERNAME の利用者の今のパスワードと照合する。照合は重いのでスレッドで行い、結果は、その利用者のパスワードの
    指紋（pwv）が変わるまで、または ADMIN_PW_CACHE_SEC 秒覚える（システム状態の読み込み・watchdog のたびに照合しない）。
    照合の結果・値はログ・応答に出さない（応答は上の状態の文だけ）
    """
    import time

    from app.core import security
    from app.models.user import User

    password = settings.ADMIN_PASSWORD
    if not password:
        return None
    user = (await db.execute(select(User).where(User.username == settings.ADMIN_USERNAME))).scalar_one_or_none()
    if user is None or not user.is_active:
        has_users = bool((await db.execute(select(func.count()).select_from(User))).scalar_one())
        return ADMIN_PW_LEFT if has_users else None
    key = (user.id, security.password_fingerprint(user.hashed_password))
    now = time.monotonic()
    if _admin_pw_cache.get("key") == key and now - _admin_pw_cache.get("at", -1e9) < ADMIN_PW_CACHE_SEC:
        return _admin_pw_cache["state"]
    same = await asyncio.to_thread(security.verify_password, password, user.hashed_password)
    state = ADMIN_PW_SAME if same else ADMIN_PW_LEFT
    _admin_pw_cache.update(key=key, at=now, state=state)
    return state


async def check_accounts(db: AsyncSession, now: datetime) -> Component:
    """長く使われていないアカウント（USER_INACTIVE_DAYS。0 で確認しない）。画面に出すだけ（通知は ALERT_KEYS に入れない）"""
    from app.services import user_activity  # users の API との循環を避ける

    key, label = "accounts", "使われていないアカウント"
    if settings.USER_INACTIVE_DAYS <= 0:
        return Component(key, label, "unknown", "確認していません（USER_INACTIVE_DAYS=0）")
    n = await user_activity.count_inactive(db, now)
    days = settings.USER_INACTIVE_DAYS
    detail = {"count": n, "days": days}
    if n:
        summary = f"長く使われていないアカウントが {n} 件あります（{days} 日以上ログインしていません）"
        return Component(key, label, "warn", summary, detail)
    return Component(key, label, "ok", "長く使われていないアカウントはありません", detail)


async def record_outbound_check(result: dict) -> None:
    try:
        await login_limit.client().set(OUTBOUND_CHECK_KEY, json.dumps(result, ensure_ascii=False))
    except (RedisError, OSError):
        pass


async def check_outbound(now: datetime, redis_ok: bool = True) -> Component:
    """外部への接続の設定と、最後の「接続を確かめる」の結果。認証情報・プロキシの URL は出さない"""
    from app.core import outbound

    key, label = "outbound", "外部への接続"
    detail: dict = outbound.summary()
    warns: list[str] = []
    if detail["proxy_error"]:
        warns.append(detail["proxy_error"])
    try:
        ca = outbound.ca_info(now)
    except ValueError as e:  # ファイル名が不正（起動時に確かめているので、実行中に変えたときだけ）
        ca = {"file": settings.OUTBOUND_CA_FILE, "count": 0, "error": str(e)}
    detail["ca"] = ca
    if ca and ca.get("error"):
        warns.append(ca["error"])
    elif ca and ca["expired"]:
        warns.append("追加の CA 証明書の期限が切れています（OUTBOUND_CA_FILE を新しい証明書にしてください）")
    elif ca and ca["days_left"] <= outbound.CA_WARN_DAYS:
        warns.append(f"追加の CA 証明書の期限まであと {ca['days_left']} 日です")
    last = None
    if redis_ok:
        try:
            raw = await login_limit.client().get(OUTBOUND_CHECK_KEY)
            last = json.loads(raw) if raw else None
        except (RedisError, OSError, ValueError):
            last = None
    detail["last_check"] = last
    if last and last.get("result") != "ok":
        warns.append(f"最後の接続の確認に失敗しました: {last.get('message') or last.get('label')}")
    how = (f"プロキシ {detail['proxy']}（認証{'あり' if detail['proxy_auth'] else 'なし'}）を通して接続します"
           if detail["proxy"] else "プロキシを使わず直接接続します")
    if ca and not ca.get("error"):
        how += f"。追加の CA {ca['count']} 件"
    if warns:
        return Component(key, label, "warn", "。".join([how, *warns]), detail, items=warns)
    if not detail["proxy"] and not ca and not last:
        return Component(key, label, "unknown", how + "（プロキシ・追加の CA は設定していません）", detail)
    return Component(key, label, "ok", how, detail)


def _local_time(value) -> str:
    """UTC の ISO 形式の日時を、TIMEZONE の「YYYY-MM-DD HH:MM」にする（読めなければ「日時不明」）"""
    from zoneinfo import ZoneInfo

    at = _parse_at(value)
    if at is None:
        return "日時不明"
    try:
        return at.replace(tzinfo=UTC).astimezone(ZoneInfo(settings.TIMEZONE)).strftime("%Y-%m-%d %H:%M")
    except (ValueError, KeyError):
        return at.strftime("%Y-%m-%d %H:%M") + " UTC"


async def check_key_rotation(redis_ok: bool = True) -> Component:
    """暗号鍵の入れ替えの途中か（古い鍵が設定されているか）と、最後の rotate_key の結果（件数だけ）。

    結果は、今の鍵の組み合わせの印（crypto.keys_id）と一致するものだけを使う（前の入れ替え・古い鍵を設定する前の確認・
    復元の前の結果で「外してよい」と見せないため）。「外してよい」と言い切るのはツールだけで、ここでは
    「最後の確認では 0 件でした。外す前にもう一度確かめてください」に留める
    """
    from app.core import crypto
    from app.services import key_rotation

    key, label = "key_rotation", "暗号鍵の入れ替え"
    last = None
    if redis_ok:
        try:
            last = await key_rotation.last_result()
        except (RedisError, OSError, ValueError):
            last = None
    n = crypto.old_key_count()
    # 今の設定で数えた結果だけ（古い鍵の無い設定で数えたものは、入れ替えの根拠にしない）
    usable = last if (last and n and last.get("old_keys") and last.get("keys_id") == crypto.keys_id()) else None
    # 画面に出すのは件数と日時だけ（鍵の組み合わせの印は API の応答に出さない）。日時は要約と同じ形の文字列
    shown = ({k: v for k, v in usable.items() if k not in ("keys_id", "targets")} | {"at_text": _local_time(usable.get("at"))}
             if usable else None)
    detail = {"old_keys": n, "rotation": shown}
    if not n:
        return Component(key, label, "unknown", "入れ替えの途中ではありません（DEVICE_ENCRYPTION_KEY_OLD は未設定）", detail)
    msg = ["暗号鍵の入れ替えの途中です。rotate_key を実行し、終わったら古い鍵（DEVICE_ENCRYPTION_KEY_OLD）を外してください"]
    if not usable:
        msg.append("今の鍵の設定では、まだ確認していません。rotate_key を実行してください")
    else:
        when = _local_time(usable.get("at"))
        if usable.get("old") == 0 and not usable.get("failed") and not usable.get("skipped"):
            msg.append(f"最後の確認（{when}）では、古い鍵のままのデータは 0 件でした。外す前に、もう一度 rotate_key で"
                       "確かめてください")
        else:
            msg.append(f"最後の確認（{when}）では、古い鍵のまま {usable.get('old', 0)} 件"
                       + (f"・失敗 {usable['failed']} 件" if usable.get("failed") else "")
                       + "でした。rotate_key --apply を実行してください")
        if usable.get("invalid"):
            msg.append(f"どの鍵でも復号できないデータが {usable['invalid']} 件あります"
                       "（rotate_key の表示で場所を確かめてください）")
    return Component(key, label, "warn", "。".join(msg), detail, items=["old_keys"])


def _size_mb_text(n: int) -> str:
    if n < 1024 ** 3:
        return f"{n / MIB:.1f} MB"
    return f"{n / 1024 ** 3:.2f} GB"


MIB = config_history.MIB
GC_STATUS_TEXT = {"ok": "成功", "partial": "一部を飛ばした・失敗した", "timeout": "時間切れ", "failed": "失敗"}


async def check_config_history(redis_ok: bool = True) -> Component:
    """コンフィグ履歴の容量。測定（worker）と整理（git gc）の最後の結果を Redis から読む"""
    key, label = "config_history", "コンフィグ履歴の容量"
    detail: dict = {"warn_mb": settings.CONFIG_HISTORY_WARN_MB, "gc_enabled": settings.CONFIG_HISTORY_GC_ENABLED,
                    "stats": None, "gc": None}
    if not redis_ok:
        return Component(key, label, "unknown", "Redis に接続できないため確認できません", detail)
    try:
        stats_raw = await login_limit.client().get(config_history.STATS_KEY)
        gc_raw = await login_limit.client().get(config_history.GC_KEY)
        stats = json.loads(stats_raw) if stats_raw else None
        gc = json.loads(gc_raw) if gc_raw else None
    except (RedisError, OSError, ValueError):
        return Component(key, label, "unknown", "Redis に接続できないため確認できません", detail)
    if gc:
        gc = {**gc, "at_text": _local_time(gc.get("at"))}
    detail["gc"] = gc
    if not stats:
        return Component(key, label, "unknown", "まだ測っていません（worker が 1 時間ごとに測ります）", detail)
    stats = {**stats, "at_text": _local_time(stats.get("at"))}
    detail["stats"] = stats
    total = int(stats.get("total_bytes") or 0)
    msg = [f"履歴の大きさ {_size_mb_text(total)}・世代 {int(stats.get('commits') or 0):,}（機器 {stats.get('devices', 0)} 台）"]
    status, items = "ok", []
    if config_history.over_threshold(total):
        status = "warn"
        items.append("size")
        msg.append(f"目安（CONFIG_HISTORY_WARN_MB={settings.CONFIG_HISTORY_WARN_MB} MB）を超えています")
    if not settings.CONFIG_HISTORY_GC_ENABLED:
        msg.append("定期的な整理（git gc）は止めています")
    elif not gc:
        msg.append("まだ整理（git gc）していません（毎週日曜 4:30）")
    else:
        text = GC_STATUS_TEXT.get(gc.get("status"), "不明")
        msg.append(f"最後の整理 {gc['at_text']}（{text}）")
        if gc.get("status") in ("failed", "timeout"):
            status = "warn"
            items.append("gc")
    return Component(key, label, status, "。".join(msg), detail, items=items)


def _minutes_since(at: datetime | None, now: datetime) -> int | None:
    return int((now - at).total_seconds() // 60) if at else None


async def check_audit_forwarding(db: AsyncSession, now: datetime) -> list[Component]:
    """監査ログの syslog への転送（audit_syslog）と改ざん検知（audit_chain）。数は DB の状態の行と件数から作る。
    エラーの文は worker が残したもの（例外の種類と文だけ。秘密は扱わない）"""
    from app.services import audit_chain

    s_key, s_label = "audit_syslog", "監査ログの転送（syslog）"
    c_key, c_label = "audit_chain", "監査ログの改ざん検知"
    syslog_on, chain_on = audit_chain.syslog_enabled(), audit_chain.chain_active()
    if not chain_on:
        return [Component(s_key, s_label, "unknown", "使っていません（.env の AUDIT_SYSLOG_HOST）"),
                Component(c_key, c_label, "unknown", "使っていません（.env の AUDIT_HASH_CHAIN）")]
    nums = await audit_chain.status_numbers(db)
    state = nums["state"]
    out = []
    if not syslog_on:
        out.append(Component(s_key, s_label, "unknown", "使っていません（.env の AUDIT_SYSLOG_HOST）"))
    elif state is None:
        out.append(Component(s_key, s_label, "error", "転送の状態（audit_chain_state）の行がありません", items=["no_state"]))
    else:
        detail = {"destination": audit_chain.destination(), "facility": settings.AUDIT_SYSLOG_FACILITY,
                  "sent_at": state.sent_at.isoformat() if state.sent_at else None, "sent_seq": state.sent_seq,
                  "unsent": nums["unsent"],
                  "unsent_oldest": nums["unsent_oldest"].isoformat() if nums["unsent_oldest"] else None,
                  "last_error": state.send_error,
                  "last_error_at": state.send_error_at.isoformat() if state.send_error_at else None,
                  "dropped_unsent": state.dropped_unsent or 0}
        late = _minutes_since(nums["unsent_oldest"], now)
        dropped = (f"。送る前に保持期間の削除で消えた記録が累計 {detail['dropped_unsent']} 件あります"
                   if detail["dropped_unsent"] else "")
        err = f"。最後の失敗: {state.send_error}" if state.send_error else ""
        if late is not None and late >= audit_chain.STALE_MIN:
            out.append(Component(s_key, s_label, "warn",
                                 f"{nums['unsent']} 件を送れていません（最も古いものは {late} 分前）{err}{dropped}", detail,
                                 items=["stale"]))
        elif state.sent_at is None:
            out.append(Component(s_key, s_label, "ok", f"まだ送っていません（{detail['destination']}。未送信 "
                                 f"{nums['unsent']} 件）{err}{dropped}", detail))
        else:
            out.append(Component(s_key, s_label, "ok", f"送れています（{detail['destination']}。最後の送信 "
                                 f"{_local_time(detail['sent_at'])}・未送信 {nums['unsent']} 件）{err}{dropped}", detail))
    if state is None:
        out.append(Component(c_key, c_label, "error", "連鎖の状態（audit_chain_state）の行がありません。"
                             "python -m app.tools.verify_audit で確かめてください", items=["no_state"]))
        return out
    try:
        verify = json.loads(state.verify_result) if state.verify_result else None
    except ValueError:
        verify = None
    detail = {"chained_seq": state.chained_seq, "chained_at": state.chained_at.isoformat() if state.chained_at else None,
              "anchor_seq": state.anchor_seq, "pending": nums["pending_chain"], "verify": verify}
    base = f"連鎖 {state.chained_seq - state.anchor_seq:,} 件"
    if verify and not verify.get("ok"):
        problems = verify.get("problems") or []
        kinds = "、".join(dict.fromkeys(x.get("text", "") for x in problems[:5]))
        items = sorted({f"{x.get('kind')}:{x.get('seq') or x.get('seq_from') or ''}" for x in problems[:10]})
        found = f"最後の検証（{_local_time(verify.get('at'))}）で問題が {verify.get('problem_count')} 件見つかりました"
        out.append(Component(c_key, c_label, "error",
                             f"{found}（{kinds}）。サーバーで python -m app.tools.verify_audit を実行して確かめてください",
                             detail, items=items or ["verify"]))
        return out
    late = _minutes_since(nums["pending_chain_oldest"], now)
    if late is not None and late >= audit_chain.STALE_MIN:
        out.append(Component(c_key, c_label, "warn",
                             f"{nums['pending_chain']} 件を連鎖に入れられていません（最も古いものは {late} 分前。"
                             "worker が止まっている可能性があります）", detail, items=["stale"]))
    elif nums.get("stuck"):
        detail["stuck"] = nums["stuck"]
        out.append(Component(c_key, c_label, "warn",
                             f"{base}。保持期間を過ぎた記録が、時刻の新しい記録の後ろに {nums['stuck']} 件残っています"
                             "（記録の時刻が戻っていた可能性。保持期間内の記録を消さないため、前の記録が消えるまで残します）",
                             detail, items=["stuck"]))
    elif not verify:
        out.append(Component(c_key, c_label, "ok", f"{base}（まだ検証していません。1 日 1 回検証します）", detail))
    else:
        out.append(Component(c_key, c_label, "ok", f"{base}。最後の検証 {_local_time(verify.get('at'))}"
                             f"（直近 {verify.get('checked', 0):,} 件）で問題はありません", detail))
    return out


async def collect_status(db: AsyncSession, now: datetime | None = None) -> list[Component]:
    now = now or utcnow()
    database = await check_db(db)
    redis_c, heartbeat = await check_redis()
    worker = await check_worker(redis_c.status == "ok")
    out = [database, redis_c, worker, check_beat(heartbeat, worker, now)]
    if database.status == "ok":
        out += [await check_schedules(db), await check_collect(db, now), await check_mail(db, redis_c.status == "ok"),
                await check_notes(db), *await check_audit_forwarding(db, now)]
    extra = [await check_vuln(db, now)] if database.status == "ok" and settings.VULN_ENABLED else []
    if database.status == "ok":
        extra.append(await check_accounts(db, now))
    return [*out, check_disk(), await check_config_history(redis_c.status == "ok"), await check_cert(now),
            await check_backup(now, redis_c.status == "ok"), await check_git_export(redis_c.status == "ok"),
            await check_images(now, redis_c.status == "ok"),
            await check_outbound(now, redis_c.status == "ok"), await check_key_rotation(redis_c.status == "ok"),
            *extra]


def overall(components: list[Component]) -> str:
    return max((c.status for c in components), key=RANK.get, default="ok").replace("unknown", "ok")


def to_dict(components: list[Component]) -> dict:
    return {"overall": overall(components), "checked_at": utcnow().isoformat(),
            "components": [{k: v for k, v in asdict(c).items() if k != "items"} for c in components]}


# ---------------------------------------------------------------- 異常の検出と通知


class Watchdog:
    def __init__(self) -> None:
        self.first_bad: dict[str, datetime] = {}  # 異常を最初に見た時刻（一時的な停止を通知しないため）
        self.memory: dict[str, dict] = {}  # 通知済みの状態（Redis が使えないときの代わり）

    async def _load(self) -> dict[str, dict]:
        try:
            raw = await login_limit.client().hgetall(STATE_KEY)
            state = {(k.decode() if isinstance(k, bytes) else k): json.loads(v) for k, v in raw.items()}
            self.memory.update(state)
            return dict(state)
        except (RedisError, OSError, ValueError):
            return dict(self.memory)

    async def _save(self, key: str, value: dict) -> None:
        self.memory[key] = value
        try:
            await login_limit.client().hset(STATE_KEY, key, json.dumps(value))
        except (RedisError, OSError):
            pass

    async def tick(self, db: AsyncSession, now: datetime | None = None) -> list[tuple[str, str]]:
        """状態を確認し、変化があれば通知する。通知した（項目, "alert" / "recovered"）を返す"""
        now = now or utcnow()
        components = await collect_status(db, now)
        state = await self._load()
        sent: list[tuple[str, str]] = []
        for c in components:
            if c.key not in ALERT_KEYS or c.status == "unknown" or (c.items and set(c.items) <= SILENT_ITEMS):
                continue
            prev = state.get(c.key) or {"status": "ok", "items": []}
            if c.status == "ok":
                self.first_bad.pop(c.key, None)
                if prev["status"] != "ok":
                    await self._notify(db, c, recovered=True)
                    await self._save(c.key, {"status": "ok", "items": []})
                    sent.append((c.key, "recovered"))
                continue
            first = self.first_bad.setdefault(c.key, now)
            if c.key in GRACE_KEYS and now - first < timedelta(minutes=settings.SYSTEM_ALERT_AFTER_MIN):
                continue
            worse = RANK[c.status] > RANK[prev["status"]]
            added = [i for i in c.items if i not in prev.get("items", [])]
            if worse or added:
                await self._notify(db, c, recovered=False)
                sent.append((c.key, "alert"))
            if worse or added or c.items != prev.get("items", []) or c.status != prev["status"]:
                await self._save(c.key, {"status": c.status, "items": c.items})
        return sent

    async def _notify(self, db: AsyncSession, c: Component, recovered: bool) -> None:
        if recovered:
            title, body, event = f"復旧: {c.label}", c.summary, "system.recovered"
        else:
            title, body, event = f"システムの異常: {c.label}", c.summary, "system.alert"
        names = [d["name"] for d in c.detail.get("devices", [])]
        facts = [("機器", "・".join(names[:notify.MAX_LIST]) + (f" ほか {len(names) - notify.MAX_LIST} 台"
                                                             if len(names) > notify.MAX_LIST else ""))] if names else []
        logger.warning("%s: %s", title, body)
        try:
            record_activity(db, event, f"{c.label}: {body}", level="info" if recovered else None,
                            detail={"component": c.key, "status": c.status, **({"devices": names} if names else {})})
            await db.commit()
            await notify.notify_system(db, title, body, facts, ok=recovered)
        except Exception:  # noqa: BLE001 - 通知の失敗でウォッチドッグを止めない
            logger.exception("システムの状態の通知に失敗しました")
            await db.rollback()


watchdog = Watchdog()


async def watchdog_loop() -> None:
    from app.core.database import AsyncSessionLocal

    while True:
        await asyncio.sleep(settings.SYSTEM_CHECK_INTERVAL_SEC)
        try:
            async with AsyncSessionLocal() as db:
                await watchdog.tick(db)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception("システムの状態の確認に失敗しました")
