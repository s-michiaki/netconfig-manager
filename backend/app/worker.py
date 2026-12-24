"""
Celeryワーカー定義
- collect_device_config: 単一デバイスのコンフィグ収集タスク
- collect_all_devices: 全デバイスの一括収集タスク
- dispatch_due_schedules: beat から毎分起動され、DBのスケジュールに従って収集を投入する
- purge_audit_logs: beat から毎日起動され、保持期間を過ぎた監査ログ・ターミナル記録・アクティビティ・収集ログ・
  Ping監視の結果・コマンド実行の結果・定期レポートの送信の記録を削除する（失効・期限切れから 30 日を過ぎた API トークンも）
- audit_chain_tick: 監査ログのハッシュの連鎖を埋め、syslog へ転送し、1 日 1 回連鎖を検証する（30 秒ごと。
  AUDIT_HASH_CHAIN・AUDIT_SYSLOG_HOST が無効なら何もしない。services/audit_chain.py）
- run_command_device: コマンド実行（表示コマンドの一括実行）の機器 1 台ぶん。実行前にもう一度コマンドを検証する
- send_change_notification: コンフィグに変更があったときの通知（Discord / Slack / Teams / メール）
- send_violation_notification / send_failure_notification: 違反の発生・収集の失敗の通知
- send_inventory_notification: 機器情報（OS バージョン・シリアル番号など）が変わったときの通知
- send_drift_notification: 基準の世代からずれたとき（ずれなし → ずれあり）の通知
- send_unsaved_notification: running-config が startup-config に保存されていない状態に変わったときの通知
- send_periodic_reports: 定期レポート（週次・月次）の毎時の判定（月曜・1 日の REPORT_HOUR 時以降に送る。二重には送らない）
- ping_monitor: Ping監視の常時監視（PING_MONITOR_INTERVAL_SEC ごと。応答なし・復旧を通知）
- git_export_sync: コンフィグ履歴を外部 Git へ push（GIT_EXPORT_URL を設定したとき。収集で変わったときと 1 時間ごと）
  （収集の失敗は flush_failure_notifications で NOTIFY_FAILURE_BATCH_SEC 秒ごとにまとめて送る）
- measure_config_history: コンフィグ履歴の大きさ・世代の数を測って Redis に残す（1 時間ごと。システム状態が読む）
- gc_config_history: コンフィグ履歴の git gc（毎週日曜 4:30。CONFIG_HISTORY_GC_ENABLED=false で止める。
  収集と同じ機器ごとのロックを取る）
- fetch_vulns: 脆弱性・サポート終了日の外部からの取得（beat が毎時に判定。VULN_ENABLED のときだけ、1 日 1 回）。
  あわせて、サポート終了日が近いことの通知（1 日 1 回まで）
- import_fortinet_advisories: 管理者が指定した Fortinet の過去の勧告の取り込み
- send_vuln_notification: 新しく脆弱性に該当した機器と勧告の通知（照合の commit のあとに投入される）
- poll_snmp / collect_fw_hits_all / collect_fw_hits_device: モニタリング（試験導入。MONITORING_ENABLED のときだけ動く）
収集に成功したら、その機器のコンプライアンスチェックも行う。
収集の結果・スケジュールの実行などはアクティビティログに記録する（ref で同じ実行の記録をまとめる）
"""
import asyncio
import logging
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from zoneinfo import ZoneInfo

import redis
from celery import Celery
from celery.exceptions import Retry
from celery.schedules import crontab
from celery.signals import beat_init, worker_init, worker_ready
from croniter import croniter
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core import outbound, ssh_hostkeys
from app.core.config import settings
from app.core.timeutil import utcnow
from app.models import (
    CollectLog,
    CommandResult,
    CommandRun,
    ConfigBaseline,
    ConfigSnapshot,
    Device,
    DeviceGroup,
    Schedule,
    ScheduleTag,
    Tag,
)
from app.models.command_run import STATUS_FAILED, STATUS_OK, STATUS_QUEUED, STATUS_RUNNING, STATUS_SKIPPED
from app.services import api_tokens as api_tokens_svc
from app.services import (
    audit_chain,
    collect_state,
    compliance_jobs,
    config_history,
    config_service,
    device_lock,
    device_tags,
    failure_batch,
    fw_hits,
    git_export,
    inventory,
    monitoring,
    system,
)
from app.services import baseline as baseline_svc
from app.services import command_run as command_run_svc
from app.services import hostkeys as hostkeys_svc
from app.services import ping_monitor as ping_monitor_svc
from app.services import report as report_svc
from app.services import vuln_service as vuln_svc
from app.services.activity import SYSTEM_ACTOR, record
from app.services.audit import purge_old
from app.services.compliance import recheck_expired_exceptions as _recheck_expired
from app.services.compliance import run_checks
from app.services.config_service import (
    CollectResult,
    DeviceConnectionInfo,
    collect_config_sync,
    describe_failure,
    head_commit_hash,
    head_commit_record,
)
from app.services.connection import load_connection_info
from app.services.ignore_rules import SKIP_TIMEOUT, SKIP_TOO_HEAVY, SKIP_UNAVAILABLE, WARN_RATIO
from app.services.ignore_rules import load_patterns as load_ignore_patterns
from app.services.notify import (
    notify_change,
    notify_drift,
    notify_eol,
    notify_failure,
    notify_failures,
    notify_inventory,
    notify_ping,
    notify_unsaved,
    notify_violations,
    notify_vulns,
    wants_any,
)
from app.services.ping import PingUnavailable

logger = logging.getLogger(__name__)

celery_app = Celery(
    "netconfig",
    broker=settings.redis_url,
    backend=settings.redis_url,
)


@worker_init.connect
def _wait_db_for_worker(**_kw) -> None:
    """更新の直後に、backend のマイグレーションの適用より先にタスクを動かさない（待つ上限は STARTUP_DB_WAIT_SEC）"""
    from app.tools.wait_for_db import wait_for_migrations

    wait_for_migrations(who="worker")


@beat_init.connect
def _wait_db_for_beat(**_kw) -> None:
    from app.tools.wait_for_db import wait_for_migrations

    wait_for_migrations(who="beat")


@worker_ready.connect
def _log_outbound(sender=None, **_kw) -> None:
    """worker の起動時に、外部への接続の設定を 1 行（プロキシはホスト:ポートと認証の有無だけ）。
    あわせて、コマンド実行の枠（COMMAND_RUN_WORKER_SLOTS）が worker の並列数に対して大きすぎないかを確かめる"""
    outbound.startup_log(logger)
    check_command_slots(getattr(getattr(sender, "controller", None), "concurrency", None))
    # 以前の版が Redis に残した待ち行列を、更新の直後から流す（5 分ごとの定期処理を待たない）
    _recover_quietly()
    _pump_quietly()
    _measure_history_quietly()


def check_command_slots(concurrency: int | None) -> bool:
    """枠が worker の並列数より 1 以上小さいか（ほかの処理の枠が残るか）。足りなければ警告を出して False。
    1 未満は設定の読み込み（Field(ge=1)）で起動時にエラーになる"""
    slots = settings.COMMAND_RUN_WORKER_SLOTS
    if concurrency and slots >= concurrency:
        logger.warning("COMMAND_RUN_WORKER_SLOTS=%d が worker の並列数（-c %d）以上です。コマンド実行が worker を使い切り、"
                       "Ping 監視・収集・通知が止まることがあります。%d 以下にしてください", slots, concurrency,
                       max(concurrency - 2, 1))
        return False
    return True


AUDIT_CHAIN_INTERVAL_SEC = 30  # 監査ログの連鎖・転送の間隔（秒）
AUDIT_CHAIN_LOCK = "netconfig:audit:chain-lock"

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_expires=3600,
    task_track_started=True,  # 画面に「収集中」を表示するため STARTED 状態を記録する
    timezone=settings.TIMEZONE,
    enable_utc=True,
    # Redis に届かないまま起動しても、届くまで再接続を試みる（今の動きのまま）。Celery 6 で既定が変わるため明示する
    # （指定しないと起動のたびに CPendingDeprecationWarning が出る）
    broker_connection_retry_on_startup=True,
    beat_schedule={
        # スケジューラーと worker が動いていることの印（services/system.py が時刻を見て停止を検出する）
        "system-heartbeat": {
            "task": "app.worker.heartbeat",
            "schedule": 60.0,
        },
        "dispatch-due-schedules": {
            "task": "app.worker.dispatch_due_schedules",
            "schedule": 60.0,
        },
        # 収集失敗の通知のまとめ: 予約した送信が失われた（worker の再起動など）ときに、残った分を送る
        "flush-failure-notifications": {
            "task": "app.worker.flush_failure_notifications",
            "schedule": 300.0,
            "kwargs": {"stale_only": True},
        },
        "recheck-expired-exceptions": {
            "task": "app.worker.recheck_expired_exceptions",
            "schedule": 300.0,
        },
        # コンプライアンスの再検査の予約のうち、backend・worker の停止で止まったものを拾い直す（services/compliance_jobs.py）
        "resume-compliance-checks": {
            "task": "app.worker.resume_compliance_checks",
            "schedule": 60.0,
        },
        # モニタリング（無効のときはタスク側で何もしない）
        "monitor-poll-snmp": {
            "task": "app.worker.poll_snmp",
            "schedule": float(settings.MONITOR_INTERVAL_SEC),
        },
        "monitor-fw-hits": {
            "task": "app.worker.collect_fw_hits_all",
            "schedule": float(settings.MONITOR_FW_INTERVAL_MIN * 60),
        },
        "ping-monitor": {
            "task": "app.worker.ping_monitor",
            "schedule": float(settings.PING_MONITOR_INTERVAL_SEC),
        },
        # 外部 Git への push（設定していなければ何もしない）。送り損ねの再送も兼ねる
        "git-export-sync": {
            "task": "app.worker.git_export_sync",
            "schedule": 3600.0,
        },
        # コマンド実行: worker の停止などで終わらなくなった機器を失敗にする
        "fail-stale-command-runs": {
            "task": "app.worker.fail_stale_command_runs",
            "schedule": 300.0,
        },
        # 定期レポート: 毎時に「今が送る日・時刻か」「送信済みか」を判定する（送信済みの期間は DB に記録。二重には送らない）
        "send-periodic-reports": {
            "task": "app.worker.send_periodic_reports",
            "schedule": 3600.0,
        },
        # 脆弱性・サポート終了日の取得: 毎時に「今が取る時刻か・今日は取得済みか」を判定する（無効のときは何もしない）
        "fetch-vulns": {
            "task": "app.worker.fetch_vulns",
            "schedule": 3600.0,
        },
        # コンフィグ履歴の容量: 測定（システム状態が読む）と、週 1 回の git gc（無効のときはタスク側で何もしない）。
        # gc は beat の再起動に左右されないよう、間隔ではなく曜日・時刻で指定する（TIMEZONE の日曜 4:30）
        "measure-config-history": {
            "task": "app.worker.measure_config_history",
            "schedule": 3600.0,
        },
        "gc-config-history": {
            "task": "app.worker.gc_config_history",
            "schedule": crontab(minute=30, hour=4, day_of_week="sun"),
        },
        "purge-audit-logs": {
            "task": "app.worker.purge_audit_logs",
            "schedule": 24 * 3600.0,
        },
        # 監査ログの連鎖・syslog への転送・1 日 1 回の検証（無効のときはタスク側で何もしない）
        "audit-chain-tick": {
            "task": "app.worker.audit_chain_tick",
            "schedule": float(AUDIT_CHAIN_INTERVAL_SEC),
            # worker が詰まっている間に溜まった分を、あとでまとめて実行しない（次の回が同じことをする）
            "options": {"expires": AUDIT_CHAIN_INTERVAL_SEC},
        },
    },
)

# このウィンドウ内に直近のcron発火時刻があれば実行する（beat の60秒間隔の揺らぎを吸収）
SCHEDULE_WINDOW = timedelta(seconds=90)
# worker が収集で埋まって判定が遅れたとき・止まっていたときに、さかのぼって実行する上限（これより前の予定は記録だけ残す）
SCHEDULE_CATCHUP = timedelta(hours=1)
# スケジュールごとの「最後に判定した時刻」（Redis のハッシュ。スケジュール ID → UNIX 時刻）
SCHEDULE_CHECKED_KEY = "netconfig:schedule-checked"
# 実行できなかった予定の記録（_record_missed）: 同じスケジュールの記録の間隔、まとめている分の置き場所と期限、数える上限
MISSED_RECORD_INTERVAL = timedelta(hours=1)
SCHEDULE_MISSED_PREFIX = "netconfig:schedule-missed:"
SCHEDULE_MISSED_TTL = 7 * 86400
MISSED_COUNT_MAX = 1000
VULN_FETCH_LOCK_TIMEOUT = 1800  # 脆弱性の取得の最大（vuln_service.MAX_FETCH_SECONDS = 約 16 分）より長くする（テストで確認）
# 同じ機器へ SSH で入る処理（コンフィグ収集・コマンド実行・FW ヒット数の取得）は1つずつにする。
# FortiGate は接続のたびに console の output を変えて終了時に戻すため、重なると片方の出力がページングで止まる。
# ロック（機器の SSH・機器の収集）の期限は短く（device_lock.LOCK_TTL）し、処理の間は LockKeeper が延長し続ける
# （処理が長くても途中で外れず、worker が落ちたときは短い時間で外れる）
SSH_LOCK_WAIT = 300  # ほかの SSH 処理が終わるのを待つ最長（秒）
# 待つ間は worker を占有しない（ブロックせず、この秒数後に再試行するタスクとして投入し直す）
SSH_LOCK_RETRY_SEC = 15

# ---- タスクの時間の上限（Celery の soft_time_limit / time_limit）
# 正当な処理の最長より長くする。soft を超えると SoftTimeLimitExceeded（その機器を失敗にして後片付けする）、
# hard（soft + TIME_LIMIT_GRACE）を超えると worker の子プロセスごと止める（ロックは延長が止まり LOCK_TTL で外れる）
MAX_READ_TIMEOUT = 600  # 1 回の読み取りの応答待ちの最長（機器の read_timeout・SSH_READ_TIMEOUT の上限 le=600）
# 接続の最長: 踏み台と機器のそれぞれで TCP（SSH_TIMEOUT）・バナー（SSH_TIMEOUT）・認証（SSH_AUTH_TIMEOUT）
CONNECT_SECONDS = 2 * (2 * settings.SSH_TIMEOUT + settings.SSH_AUTH_TIMEOUT)
# 接続直後の Netmiko の準備（プロンプトの確認・ページングの無効化・enable など）の読み取り。応答の遅い機器では
# それぞれに応答待ち時間がかかる（read_timeout_override）
SESSION_READS = 6
TIME_LIMIT_MARGIN = 300  # Git への保存・コンプライアンスチェック・DB への保存などの余裕
TIME_LIMIT_GRACE = 120  # soft から hard まで（後片付け・結果の保存の時間）


def _time_limits(reads: int) -> tuple[int, int]:
    """読み取り reads 回の処理の (soft, hard)"""
    soft = CONNECT_SECONDS + (SESSION_READS + reads) * MAX_READ_TIMEOUT + TIME_LIMIT_MARGIN
    return soft, soft + TIME_LIMIT_GRACE


def _collect_reads() -> int:
    """収集の 1 回の読み取りの最多（機種ごとの準備・収集・設定モードのコマンド＋機器台帳＋startup）"""
    per_platform = max(len(sp.prep_commands) + len(sp.commands) + 2 * bool(sp.config_mode_commands)
                       + len(sp.config_mode_commands) for sp in config_service.PLATFORMS.values())
    return per_platform + max(len(cmds) for cmds, _ in inventory.SPECS.values()) + 1


COLLECT_TIME_LIMITS = _time_limits(_collect_reads())
COMMAND_TIME_LIMITS = _time_limits(command_run_svc.MAX_COMMANDS)  # 1 回に送れるコマンドは最大 5 個
# 「実行中」のまま止まった機器を失敗にするまでの時間: コマンド実行の hard の上限 ＋ 後片付け・定期処理の間隔（5 分）の余裕。
# 上限より短いと、まだ動いている機器を失敗にしてしまう（SSH_TIMEOUT などを延ばすと上限も延びる）
COMMAND_STALE_RUNNING = timedelta(seconds=COMMAND_TIME_LIMITS[1] + 600)
FW_HITS_TIME_LIMITS = _time_limits(2)  # FortiGate は 2 コマンド（show firewall policy・diagnose ...）、PAN-OS は 1


class _WaitForLock(Exception):  # 制御のための内部の例外（ロックを待って再試行に回す）
    pass


def _ssh_lock(device_id: str):
    return device_lock.make_lock(_redis(), f"netconfig:ssh:{device_id}")


def _lock_wait_limit() -> int:
    """SSH ロックを待って再試行する回数の上限（SSH_LOCK_WAIT 秒ぶん）"""
    return int(SSH_LOCK_WAIT // SSH_LOCK_RETRY_SEC)


def _record_lock_lost(keeper: device_lock.LockKeeper, what: str, device_id: str, device_name: str | None,
                      actor: str | None, ref: str | None) -> None:
    """処理の途中でロックが外れていた（延長できなかった・解放のときに自分のロックでなかった）ことを残す"""
    if not keeper.lost:
        return
    logger.warning("%sの途中でロックが外れていました device=%s locks=%s", what, device_id, keeper.lost)
    try:
        _run_async(_record("ssh.lock_lost", f"{what}の途中で、機器のロックが外れていました（同じ機器へのほかの処理と"
                           "重なった可能性があります。Redis の状態を確認してください）", level="warning",
                           device_id=device_id, device_name=device_name, detail={"locks": keeper.lost},
                           actor=actor or SYSTEM_ACTOR, ref=ref))
    except Exception:  # noqa: BLE001 - 記録の失敗で処理の結果を変えない
        logger.exception("アクティビティログの記録に失敗しました")


async def _save_hostkey_events(events: list[dict], actor: str, ref: str | None) -> None:
    async with _sessionmaker()() as db:
        hostkeys_svc.record_events(db, events, actor=actor, ref=ref)
        await db.commit()


def _flush_hostkey_events(actor: str | None, ref: str | None) -> None:
    """TOFU で新しく登録したホスト鍵を、アクティビティ・監査ログに残す（SSH で接続したタスクの終わりに呼ぶ）"""
    events = ssh_hostkeys.take_events()
    if not events:
        return
    try:
        _run_async(_save_hostkey_events(events, actor or SYSTEM_ACTOR, ref))
    except Exception:  # noqa: BLE001 - 記録の失敗で処理の結果を変えない（ログには残る）
        logger.exception("新しいホスト鍵の記録に失敗しました: %s", [e.get("recorded_as") for e in events])


@lru_cache
def _sessionmaker() -> async_sessionmaker[AsyncSession]:
    # タスクごとに asyncio.run で新しいイベントループを作るため、
    # ループをまたいでコネクションを使い回さないよう NullPool にする
    engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool, hide_parameters=True)  # ログに値を出さない
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


# Redis が応答しないまま固まったときに、延長のスレッド・ロックの解放が止まり続けないよう、待ちに上限を付ける
# （延長の間隔 device_lock.EXTEND_INTERVAL = 30 秒より十分短く。ロックの期限 120 秒の中で何度かやり直せる）
REDIS_SOCKET_TIMEOUT = 5


@lru_cache
def _redis() -> redis.Redis:
    return redis.Redis.from_url(settings.redis_url, socket_timeout=REDIS_SOCKET_TIMEOUT,
                                socket_connect_timeout=REDIS_SOCKET_TIMEOUT)


def _run_async(coro):
    """Celeryの同期コンテキストで非同期DBアクセスを実行するヘルパー"""
    return asyncio.run(coro)


def mark_collect_queued(device_id: str, triggered_by: str = "manual") -> str:
    """画面に「収集待ち」と出せるよう、収集を依頼した時点で状態を記録する（すでに動いている機器は上書きしない）

    返す値（この依頼の印）は、収集のタスクに queued_token として渡す。タスクがスキップしたときに、
    この依頼が書いた「待ち」だけを消すのに使う（上書きしなかったときは、どの印とも合わないので何も消さない）
    """
    owner = collect_state.new_owner()
    collect_state.mark(_redis(), device_id, "queued", triggered_by, only_if_idle=True, owner=owner)
    return owner


def enqueue_collect(device_id: str, triggered_by: str = "manual", actor: str | None = None, ref: str | None = None):
    """1 台の収集を依頼する"""
    owner = mark_collect_queued(device_id, triggered_by)
    return collect_device_config.delay(device_id, triggered_by, actor, ref, queued_token=owner)


async def _get_device(device_id: str) -> DeviceConnectionInfo | None:
    async with _sessionmaker()() as db:
        return await load_connection_info(db, device_id)


async def _get_ignore_patterns(device: DeviceConnectionInfo) -> list[str]:
    """機器に効く「無視する行」の正規表現。読めなければ例外のまま返す

    無視せずに保存すると、その回だけ行が戻る偽の変更になるため、呼び出し側は保存しない（再試行できる失敗にする）
    """
    async with _sessionmaker()() as db:
        return await load_ignore_patterns(db, device.id, device.platform)


IGNORE_LOAD_FAILED = "無視する行の設定を読み込めなかったため、コンフィグを保存しませんでした"


def _actor(triggered_by: str, actor: str | None) -> str:
    """アクティビティログの「きっかけ」（手動ならユーザー名、スケジュールならスケジュール名）"""
    if actor:
        return actor
    return "スケジュール" if triggered_by == "schedule" else SYSTEM_ACTOR


async def _save_result(
    device: DeviceConnectionInfo, result: CollectResult, started_at: datetime, triggered_by: str,
    actor: str, ref: str | None, will_retry: bool = False, attempt: int = 0,
) -> list[list[str]]:
    device_id = device.id
    async with _sessionmaker()() as db:
        db.add(
            CollectLog(
                device_id=device_id,
                status="success" if result.success else "failed",
                message=result.error,
                started_at=started_at,
                finished_at=utcnow(),
            )
        )
        if result.success and result.commit_hash:
            db.add(
                ConfigSnapshot(
                    device_id=device_id,
                    commit_hash=result.commit_hash,
                    lines_added=result.added,
                    lines_removed=result.removed,
                    triggered_by=triggered_by,
                )
            )
        kw = dict(device_id=device_id, device_name=device.name, actor=actor, ref=ref)
        seconds = round((utcnow() - started_at).total_seconds(), 1)
        if not result.success:
            if will_retry:
                record(db, "collect.failed", f"収集に失敗しました（{attempt + 1}回目。1分後に再試行します）: {result.error}",
                       level="warning", detail={"error": result.error, "seconds": seconds}, **kw)
            else:
                record(db, "collect.failed", f"収集に失敗しました: {result.error}",
                       detail={"error": result.error, "attempt": attempt + 1, "seconds": seconds}, **kw)
        elif result.commit_hash and result.first:
            record(db, "collect.first", f"初めてコンフィグを取得しました（{result.added} 行）",
                   detail={"commit": result.commit_hash, "lines": result.added, "seconds": seconds}, **kw)
        elif result.commit_hash:
            record(db, "collect.changed", f"コンフィグの変更を検出しました（+{result.added} / -{result.removed} 行）",
                   detail={"commit": result.commit_hash, "added": result.added, "removed": result.removed,
                           "seconds": seconds}, **kw)
        elif lost := await _restore_snapshot(db, device_id):
            what = (f"前回までに取得した最初のコンフィグ（{lost['added']} 行）" if lost["first"]
                    else f"前回までに検出したコンフィグの変更（+{lost['added']} / -{lost['removed']} 行）")
            record(db, "collect.first" if lost["first"] else "collect.changed",
                   f"{what}の記録がデータベースに無かったため、世代の一覧に補いました（今回の変更はありません）",
                   detail={"commit": lost["commit_hash"], "added": lost["added"], "removed": lost["removed"],
                           "restored": True, "seconds": seconds}, **kw)
        elif settings.ACTIVITY_LOG_UNCHANGED:
            record(db, "collect.unchanged", "変更はありませんでした", detail={"seconds": seconds}, **kw)
        for sk in result.ignore_skipped:
            # 時間切れと、そもそも使えない正規表現（不正・読み込みが重すぎる）は分けて記録する
            detail = {"pattern": sk.pattern[:500], "reason": sk.reason}
            if sk.reason == SKIP_TIMEOUT:
                record(db, "ignore.timeout", "「無視する行」の正規表現の照合が時間切れになったため、"
                       "コンフィグを保存しませんでした", level="warning", detail=detail, **kw)
            elif sk.reason == SKIP_UNAVAILABLE:
                # 重さを測る子プロセスの起動の失敗など一時的なもの。正規表現そのものの問題とは分けて残す
                record(db, "ignore.unavailable", "「無視する行」の正規表現の重さを確かめられなかったため、"
                       "コンフィグを保存しませんでした（再試行します）", level="warning", detail=detail, **kw)
            else:
                why = "読み込みが重すぎます" if sk.reason == SKIP_TOO_HEAVY else "正規表現が正しくありません"
                record(db, "ignore.skipped", "「無視する行」の正規表現を使えなかったため、"
                       f"コンフィグを保存しませんでした（{why}）", level="warning", detail=detail, **kw)
        if result.success and result.ignore_dropped:
            dropped, before = result.ignore_dropped
            if before and dropped / before >= WARN_RATIO:
                record(db, "ignore.broad", f"「無視する行」で全行の {int(dropped * 100 / before)}% が消えました"
                       f"（{dropped} / {before} 行）。正規表現が広すぎないか確認してください",
                       level="warning", detail={"dropped": dropped, "lines": before}, **kw)
        inventory_changes: list[list[str]] = []
        if result.success and result.inventory:
            inventory_changes = await _save_inventory(db, device_id, result.inventory, kw)
        if result.success and result.startup is not None:
            result.unsaved_notify = await _save_startup(db, device_id, result.startup, kw)
        await db.commit()
        return inventory_changes


async def _restore_snapshot(db: AsyncSession, device_id: str) -> dict | None:
    """最新の世代（Git のコミット）に対応する config_snapshots の行が無ければ補い、その値を返す（あれば None）

    「変更なし」の回に呼ぶ。コミットのあと DB への保存に失敗すると、次からは「変更なし」になり、行の無い世代が
    変更の一覧・確認に出ないままになるため
    """
    head = head_commit_hash(device_id)
    if head is None or (await db.execute(select(ConfigSnapshot.id).where(
            ConfigSnapshot.device_id == device_id, ConfigSnapshot.commit_hash == head).limit(1))).first():
        return None
    lost = head_commit_record(device_id)
    if lost is None:
        return None
    logger.warning("世代の行が無かったため補いました device=%s commit=%s", device_id, head)
    db.add(ConfigSnapshot(device_id=device_id, commit_hash=lost["commit_hash"], collected_at=lost["collected_at"],
                          lines_added=lost["added"], lines_removed=lost["removed"], triggered_by=lost["triggered_by"]))
    return lost


async def _save_inventory(db: AsyncSession, device_id: str, facts: dict, kw: dict) -> list[list[str]]:
    """機器台帳を保存する。OS バージョンやシリアル番号が変わったら（バージョンアップ・機器の交換）記録に残す。

    変わった項目を [項目, 以前, 今回] の並びで返す（通知に使う）
    """
    d = await db.get(Device, device_id)
    if d is None:
        return []
    old = {f: getattr(d, f) for f in inventory.FIELDS}
    for f in inventory.FIELDS:
        if facts.get(f):  # 今回読み取れなかった項目は、前回の値を残す
            setattr(d, f, facts[f])
    d.inventory_at = utcnow()
    diff = inventory.changes(old, facts)
    if diff:
        text = "、".join(f"{inventory.LABELS[f]}: {a} → {b}" for f, a, b in diff)
        # シリアル番号・モデルが変わるのは機器の交換（または登録先の取り違え）なので、警告にする
        level = "warning" if any(f in ("serial_number", "model") for f, _, _ in diff) else "info"
        record(db, "inventory.changed", f"機器情報が変わりました（{text}）", level=level,
               detail={f: {"before": a, "after": b} for f, a, b in diff}, **kw)
    return [[f, a, b] for f, a, b in diff]


async def _save_startup(db: AsyncSession, device_id: str, check, kw: dict) -> tuple[int, int] | None:
    """保存し忘れ（startup と running の不一致）の状態を機器に保存する。収集が成功した回だけ呼ぶ。

    - 対象外・無効（state が None）なら、前回の値を消して NULL に戻す
    - unknown（読み取れなかった・比べられなかった）の回は、前回の状態・行数・差分・日時を上書きしない
      （startup_checked_at は「最後に比べられた日時」のまま）。理由は（中身を含まない短い文で）ログにだけ残す。
      一度も比べられていない機器（state が NULL）のときだけ unknown を保存する
    - 通知するのは synced → unsaved のときだけ（追加, 削除の行数を返す）。初めて比べられた回（NULL・unknown → unsaved）は、
      導入直後に未保存の機器の通知がまとめて届かないよう通知しない。unsaved のままの間も通知しない
    - unsaved → synced はアクティビティに残すだけ
    差分の本文は機器にだけ保存し、アクティビティ・通知には行数しか入れない（コンフィグの中身を含むため）
    """
    d = await db.get(Device, device_id)
    if d is None:
        return None
    before = d.startup_state
    if check.state is None:
        d.startup_state = d.startup_added = d.startup_removed = d.startup_diff = d.startup_checked_at = None
        return None
    if check.state == "unknown":
        logger.info("startup と running を比べられませんでした device=%s: %s", device_id, check.reason)
        if before is None:
            d.startup_state = "unknown"
            d.startup_added = d.startup_removed = d.startup_diff = d.startup_checked_at = None
        return None
    d.startup_state = check.state
    d.startup_added, d.startup_removed = check.added, check.removed
    d.startup_diff = check.diff if check.state == "unsaved" else None
    d.startup_checked_at = utcnow()
    if check.state == "unsaved" and before != "unsaved":
        record(db, "startup.unsaved", f"running-config が startup-config に保存されていません"
               f"（+{check.added} / -{check.removed} 行）", level="warning",
               detail={"added": check.added, "removed": check.removed}, **kw)
        return (check.added or 0, check.removed or 0) if before == "synced" else None
    if check.state == "synced" and before == "unsaved":
        record(db, "startup.synced", "running-config が startup-config に保存されました", **kw)
    return None


async def _recheck_baseline(device_id: str, device_name: str, actor: str | None, ref: str | None,
                            only_if_stale: bool = False):
    """基準の世代があれば、最新とのずれを計算し直して保存する。

    only_if_stale: 世代が増えなかった収集で呼ぶとき。保存した値が最新（HEAD）のものでなく、または未計算のときだけ計算する
    （HEAD は本文を読まずに確かめる）。

    保存は「読んだときの基準のまま」のときだけ行う（計算している間に API で基準が付け替えられたら、結果は捨てる）。
    ずれなし → ずれあり に変わったときだけ（added, removed, 基準の世代, 最新の世代）を返す（通知する）。
    未計算 → ずれあり（計算できなかった後など）は通知しない。ずれあり → ずれなしはアクティビティに残すだけ。
    計算できないとき（基準の世代・リポジトリが無いなど）は、ずれを未計算に戻し、アクティビティに警告（baseline.error）を
    1 回だけ残す（同じ状態が続く間は増やさない）
    """
    async with _sessionmaker()() as db:
        row = await db.get(ConfigBaseline, device_id)
        if row is None:
            return None
        base_hash = row.commit_hash
        was_unknown = baseline_svc.is_unknown(row)
        was_drift = baseline_svc.drift_total(row) > 0
        had_error = was_unknown and row.checked_at is not None  # 前回までに計算を試みて失敗している
        if only_if_stale and not was_unknown:
            head = await asyncio.to_thread(head_commit_hash, device_id)
            if head is not None and row.latest_hash == head:
                return None
        drift = await asyncio.to_thread(baseline_svc.compute_drift, device_id, base_hash)
        kw = dict(device_id=device_id, device_name=device_name, actor=actor, ref=ref)
        same = (ConfigBaseline.device_id == device_id) & (ConfigBaseline.commit_hash == base_hash)
        if drift is None:
            logger.warning("基準からのずれを計算できませんでした（基準の世代か最新の世代を読めません）device=%s", device_id)
            res = await db.execute(update(ConfigBaseline).where(same).values(
                drift_added=None, drift_removed=None, latest_hash=None, checked_at=utcnow()))
            if res.rowcount and not had_error:
                record(db, "baseline.error", "基準からのずれを計算できませんでした（基準の世代がコンフィグの履歴に無いか、"
                       "履歴を読めません）。基準を指定し直してください", level="warning",
                       detail={"baseline": base_hash}, **kw)
            await db.commit()
            return None
        res = await db.execute(update(ConfigBaseline).where(same).values(
            drift_added=drift.added, drift_removed=drift.removed, latest_hash=drift.latest_hash, checked_at=utcnow()))
        if not res.rowcount:  # 計算の間に基準が付け替えられた・解除された。古い基準の結果は捨てる
            await db.rollback()
            return None
        detail = {"baseline": base_hash, "latest": drift.latest_hash, "added": drift.added, "removed": drift.removed}
        if drift.total > 0 and not was_drift:
            record(db, "baseline.drift", f"基準の世代からずれました（+{drift.added} / -{drift.removed} 行）",
                   detail=detail, **kw)
        elif drift.total == 0 and was_drift:
            record(db, "baseline.resolved", "基準の世代と同じ状態に戻りました", detail=detail, **kw)
        await db.commit()
        if drift.total > 0 and not was_drift and not was_unknown:
            return drift.added, drift.removed, base_hash, drift.latest_hash
        return None


async def _record(event: str, message: str, **kw) -> None:
    async with _sessionmaker()() as db:
        record(db, event, message, **kw)
        await db.commit()


@celery_app.task(bind=True, max_retries=2, default_retry_delay=60,
                 soft_time_limit=COLLECT_TIME_LIMITS[0], time_limit=COLLECT_TIME_LIMITS[1])
def collect_device_config(
    self, device_id: str, triggered_by: str = "manual", actor: str | None = None, ref: str | None = None,
    lock_waits: int = 0, failures: int = 0, queued_token: str | None = None, **_ignored,
):
    """単一デバイスのコンフィグを収集する

    actor: アクティビティログに残すきっかけ（手動ならユーザー名、スケジュールなら名前）
    ref: 同じ実行の記録をまとめる ID（一括収集・スケジュールでは親の ID、省略時はこのタスクの ID）
    lock_waits: 今回の試行で、同じ機器への別の SSH 処理が終わるのを待って再試行した回数（毎回の試行で最大 SSH_LOCK_WAIT 秒。
      失敗の再試行のときは 0 に戻す）
    failures: 失敗による再試行の回数（max_retries と比べる。Celery の request.retries は待った回数も数えるので使わない）
    queued_token: 依頼したときに「待ち」の印に入れた値（mark_collect_queued の戻り値）。スキップしたときに、
      自分の印だけを消すのに使う。無いとき（更新前に投入されたタスク）はタスクの ID を使う（依頼の「待ち」は期限で消える）
    _ignored: 知らない引数は読み捨てる（後の版で引数が増えたとき、更新の途中の古い worker が新しいタスクを受けても
      TypeError で落とさないため。今回の queued_token には効かない）
    """
    started_at = utcnow()
    actor = _actor(triggered_by, actor)
    ref = ref or self.request.id
    failure_retries = failures
    r = _redis()
    task_id = self.request.id or ""
    owner = queued_token or task_id  # このタスク（と再試行）が書く状態の印

    # 同じ機器の収集が重なると git の index.lock が競合するため、機器単位でロックする。
    # ほかの SSH 処理を待っている収集がある間（収集のロックは放している）も、後から来た依頼はスキップする（以前と同じ動き）
    lock = device_lock.make_lock(r, f"netconfig:collect:{device_id}")
    waiting_by = r.get(_collect_wait_key(device_id))
    waiting_by = waiting_by.decode() if isinstance(waiting_by, bytes) else waiting_by
    # 止められなかった git gc が残っているかもしれない機器は、収集もしない（生きている gc のロックを壊さない）
    gc_stuck = bool(r.exists(config_history.stuck_key(device_id)))
    if gc_stuck or (waiting_by and waiting_by != task_id) or not lock.acquire(blocking=False):
        # この依頼が付けた「待ち」（再試行の回なら自分の「再試行待ち」・「収集待ち」）だけを消す。
        # 同じ機器の収集が実行中・待機中なら、印はその収集のもの（owner が違う）なので残る
        collect_state.clear_if_owner(r, device_id, owner)
        try:
            gc_busy = bool(r.exists(config_history.running_key(device_id)))  # コンフィグ履歴の整理（git gc）中
        except redis.exceptions.RedisError:
            gc_busy = False
        if gc_stuck:
            reason, error = ("コンフィグ履歴の整理が終わっていないため、スキップしました",
                             "コンフィグ履歴の整理が終わっていないため、収集をスキップしました")
        elif gc_busy:
            reason, error = ("コンフィグ履歴の整理中のため、スキップしました",
                             "コンフィグ履歴の整理中のため、収集をスキップしました（整理が終わってから収集してください）")
        else:
            reason, error = "同じ機器の収集が実行中のため、スキップしました", "同じデバイスの収集が実行中です"
        try:
            _run_async(_record("collect.skipped", reason, device_id=device_id,
                               device_name=_run_async(_device_name(device_id)), actor=actor, ref=ref))
        except Exception:  # noqa: BLE001 - 記録の失敗で処理を止めない
            logger.exception("アクティビティログの記録に失敗しました")
        return {"success": False, "skipped": True, "error": error}

    keeper = device_lock.LockKeeper()
    keeper.hold("collect", lock)
    will_retry = wait_for_ssh = False
    device = None
    running = collect_state.RunningMark(r, device_id, triggered_by, owner)
    keeper.hold("state", running)  # 「収集中」の印も、ロックと同じ間隔で延ばす
    try:
        device = _run_async(_get_device(device_id))
        if not device:
            return {"success": False, "error": f"Device {device_id} not found"}

        try:
            extra: list[str] | None = _run_async(_get_ignore_patterns(device))
        except Exception:  # noqa: BLE001 - 読めないまま無視せずに保存すると偽の変更になるので、接続もしない
            logger.exception("無視する行の設定を読めませんでした device=%s", device_id)
            extra = None
        ssh = _ssh_lock(device_id)
        if extra is None:
            result = CollectResult(False, error=IGNORE_LOAD_FAILED, retryable=True)
        elif ssh.acquire(blocking=False):
            keeper.hold("ssh", ssh)
            try:
                # 設定が無いときは引数を足さない（従来の呼び出しのまま）
                result = (collect_config_sync(device, triggered_by, extra_ignore=extra) if extra
                          else collect_config_sync(device, triggered_by))
            finally:
                keeper.release(ssh)
        elif lock_waits < _lock_wait_limit():
            # 別の SSH 処理（コマンド実行・FW ヒット数の取得など）の途中。worker を占有して待たず、少し後に再試行する
            wait_for_ssh = True
            raise _WaitForLock
        else:
            result = CollectResult(False, error="同じ機器への別の SSH 処理（コマンド実行・FW ヒット数の取得など）が"
                                                "終わらないため、収集できませんでした", retryable=True)
        # 認証失敗などはリトライしても結果が変わらないので、一時的な失敗のみリトライする
        will_retry = not result.success and result.retryable and failure_retries < self.max_retries
        inventory_changes = _run_async(_save_result(device, result, started_at, triggered_by, actor, ref,
                                                    will_retry=will_retry, attempt=failure_retries))
        if result.success:
            try:
                _run_async(_check_compliance(device_id, actor, ref))
            except Exception:  # noqa: BLE001 - 検査の失敗で収集を失敗扱いにしない
                logger.exception("コンプライアンスチェックに失敗しました device=%s", device_id)
        if result.success and result.inventory and (result.inventory.get("os_version") or result.inventory.get("model")) \
                and settings.VULN_ENABLED:
            try:  # OS バージョンが変わったかもしれないので、その機器だけ照合し直す（外部へはつながない）
                _run_async(_reconcile_vulns(device_id))
            except Exception:  # noqa: BLE001 - 照合の失敗で収集を失敗扱いにしない
                logger.exception("脆弱性の照合に失敗しました device=%s", device_id)
        if not result.success and not will_retry:
            try:
                if _run_async(_wants("failure")):
                    queue_failure_notification(device_id, result.error or "", triggered_by, ref)
            except Exception:  # noqa: BLE001 - 通知の投入の失敗で収集の結果を変えない
                logger.exception("収集失敗の通知を投入できませんでした device=%s", device_id)
        if inventory_changes:
            try:
                if _run_async(_wants("inventory")):
                    send_inventory_notification.delay(device_id, inventory_changes, ref)
            except Exception:  # noqa: BLE001 - 通知の投入の失敗で収集の結果を変えない
                logger.exception("機器情報の変化の通知を投入できませんでした device=%s", device_id)
        if result.unsaved_notify:
            try:
                if _run_async(_wants("unsaved")):
                    send_unsaved_notification.delay(device_id, *result.unsaved_notify, ref)
            except Exception:  # noqa: BLE001 - 通知の投入の失敗で収集の結果を変えない
                logger.exception("保存し忘れの通知を投入できませんでした device=%s", device_id)
        if result.success:
            # 基準の世代があれば、最新とのずれを計算し直す（失敗しても収集は成功のまま）。変更なしの回は古い・未計算のときだけ
            try:
                drifted = _run_async(_recheck_baseline(device_id, device.name, actor, ref,
                                                       only_if_stale=not result.commit_hash))
                if drifted and _run_async(_wants("drift")):
                    send_drift_notification.delay(device_id, *drifted, ref)
            except Exception:  # noqa: BLE001 - ずれの再計算・通知の投入の失敗で収集の結果を変えない
                logger.warning("基準からのずれの再計算に失敗しました device=%s", device_id, exc_info=True)
        if result.success and result.commit_hash:
            try:
                schedule_git_export()
            except Exception:  # noqa: BLE001 - push の予約の失敗で収集の結果を変えない（1 時間ごとの同期で送る）
                logger.exception("外部 Git への push を予約できませんでした")
        if result.success and result.commit_hash and not result.first:
            # 送信（外部への HTTP）は別タスクにして、収集の完了を待たせない
            send_change_notification.delay(device_id, result.commit_hash, result.added, result.removed, triggered_by,
                                           ref)
    except _WaitForLock:
        pass  # 後片付け（finally）のあとで再試行に回す
    finally:
        keeper.release(running)  # 先に延長を止める（消した印を書き直さないように）
        # やり直す場合は「再試行待ち」、SSH ロックを待つ場合は「収集待ち」、それ以外（成功・失敗・例外）は状態を消す
        if will_retry:
            collect_state.mark(_redis(), device_id, "retry", triggered_by, owner=owner)
        elif wait_for_ssh:
            collect_state.mark(_redis(), device_id, "queued", triggered_by, owner=owner)
        else:
            collect_state.clear(_redis(), device_id)
        if not wait_for_ssh:
            _clear_collect_wait(r, device_id, task_id)
        keeper.close()
        _record_lock_lost(keeper, "収集", device_id, device.name if device else None, actor, ref)
        _flush_hostkey_events(actor, ref)

    # max_retries は今の回数より大きい値を必ず渡す（None はタスクの既定値の意味で、無制限ではない）。
    # 回数の上限は lock_waits（待ち）・failures（失敗）で数える
    allow = (self.request.retries or 0) + 1
    if wait_for_ssh:
        r.set(_collect_wait_key(device_id), task_id, ex=COLLECT_WAIT_MARK_TTL)  # 待っている印（後から来た依頼をスキップ）
        try:
            raise self.retry(args=(device_id, triggered_by, actor, ref),
                             kwargs={"lock_waits": lock_waits + 1, "failures": failures, "queued_token": owner},
                             countdown=SSH_LOCK_RETRY_SEC, max_retries=allow)
        except Retry:
            raise
        except Exception:  # noqa: BLE001 - 再試行を予約できない（broker の停止など）。「収集待ち」のまま残さない
            logger.exception("収集の再試行を予約できませんでした device=%s", device_id)
            return _give_up_collect(device, "ほかの SSH 処理を待ったあとの再試行を予約できなかったため、収集できませんでした",
                                    started_at, triggered_by, actor, ref, failure_retries)
    if will_retry:
        try:
            # 失敗の再試行では、待ちの回数を 0 に戻す（次の試行でも、ほかの SSH 処理を最大 SSH_LOCK_WAIT 秒待てる）
            raise self.retry(exc=RuntimeError(result.error), args=(device_id, triggered_by, actor, ref),
                             kwargs={"lock_waits": 0, "failures": failures + 1, "queued_token": owner},
                             max_retries=allow)
        except Retry:
            raise
        except Exception:  # noqa: BLE001 - 再試行を予約できない。最終の失敗として残す
            logger.exception("収集の再試行を予約できませんでした device=%s", device_id)
            return _give_up_collect(device, f"{result.error}（再試行を予約できませんでした）", started_at, triggered_by,
                                    actor, ref, failure_retries)

    return result.as_dict()


# 収集が SSH ロックを待っている印の期限。待つ上限（SSH_LOCK_WAIT）＋余裕（worker が埋まっていて再試行のタスクが
# 届くのが遅れても、待ちの途中で印が切れて同じ機器の収集が重ならないように）。待つたびに付け直す
COLLECT_WAIT_MARK_TTL = SSH_LOCK_WAIT + 300


def _collect_wait_key(device_id: str) -> str:
    return f"netconfig:collect:waiting:{device_id}"


def _clear_collect_wait(r, device_id: str, task_id: str) -> None:
    try:
        cur = r.get(_collect_wait_key(device_id))
        if cur is not None and (cur.decode() if isinstance(cur, bytes) else cur) == task_id:
            r.delete(_collect_wait_key(device_id))
    except redis.exceptions.RedisError:
        pass  # 期限（COLLECT_WAIT_MARK_TTL）で消える


def _give_up_collect(device, error: str, started_at, triggered_by: str, actor: str, ref: str, attempt: int) -> dict:
    """再試行に回せなかった収集を、最終の失敗として残す（収集ログ・collect.failed・失敗の通知。状態は消す）"""
    device_id = device.id
    try:
        _redis().delete(_collect_wait_key(device_id))
    except redis.exceptions.RedisError:
        pass
    collect_state.clear(_redis(), device_id)
    result = CollectResult(False, error=error)
    try:
        _run_async(_save_result(device, result, started_at, triggered_by, actor, ref, attempt=attempt))
        if _run_async(_wants("failure")):
            queue_failure_notification(device_id, error, triggered_by, ref)
    except Exception:  # noqa: BLE001
        logger.exception("収集の失敗を記録できませんでした device=%s", device_id)
    return result.as_dict()


async def _device_name(device_id: str) -> str | None:
    async with _sessionmaker()() as db:
        d = await db.get(Device, device_id)
        return d.name if d else None


async def _device_state(device_id: str) -> tuple[str | None, bool]:
    """機器の名前と、有効かどうか（無ければ (None, False)）"""
    async with _sessionmaker()() as db:
        d = await db.get(Device, device_id)
        return (d.name, bool(d.is_active)) if d else (None, False)


@celery_app.task
def send_change_notification(device_id: str, commit_hash: str, added: int, removed: int, triggered_by: str,
                             ref: str | None = None):
    async def run():
        async with _sessionmaker()() as db:
            return await notify_change(db, device_id, commit_hash, added, removed, triggered_by, ref=ref)

    try:
        return _run_async(run())
    except Exception:  # noqa: BLE001 - 通知の失敗は収集に影響させない
        logger.exception("変更通知に失敗しました device=%s", device_id)
        return {"error": True}


@celery_app.task
def send_inventory_notification(device_id: str, changes: list[list[str]], ref: str | None = None):
    async def run():
        async with _sessionmaker()() as db:
            return await notify_inventory(db, device_id, changes, ref=ref)

    try:
        return _run_async(run())
    except Exception:  # noqa: BLE001 - 通知の失敗は収集に影響させない
        logger.exception("機器情報の変化の通知に失敗しました device=%s", device_id)
        return {"error": True}


@celery_app.task
def send_drift_notification(device_id: str, added: int, removed: int, baseline_hash: str, latest_hash: str,
                            ref: str | None = None):
    async def run():
        async with _sessionmaker()() as db:
            return await notify_drift(db, device_id, added, removed, baseline_hash, latest_hash, ref=ref)

    try:
        return _run_async(run())
    except Exception:  # noqa: BLE001 - 通知の失敗は収集に影響させない
        logger.exception("基準からのずれの通知に失敗しました device=%s", device_id)
        return {"error": True}


@celery_app.task
def send_unsaved_notification(device_id: str, added: int, removed: int, ref: str | None = None):
    async def run():
        async with _sessionmaker()() as db:
            return await notify_unsaved(db, device_id, added, removed, ref=ref)

    try:
        return _run_async(run())
    except Exception:  # noqa: BLE001 - 通知の失敗は収集に影響させない
        logger.exception("保存し忘れの通知に失敗しました device=%s", device_id)
        return {"error": True}


PING_MONITOR_LOCK = "netconfig:ping:monitor-lock"


async def _ping_monitor(r) -> dict:
    async with _sessionmaker()() as db:
        res = await ping_monitor_svc.run_once(db, r)
        if res["down"] or res["up"]:
            try:
                res["notify"] = await notify_ping(db, res["down"], res["up"])
            except Exception:  # noqa: BLE001 - 通知の失敗で監視を止めない
                logger.exception("Ping監視の通知に失敗しました")
        return res


@celery_app.task
def ping_monitor():
    """Ping監視の常時監視（1 回分）。前の実行が終わっていなければ飛ばす"""
    r = _redis()
    lock = r.lock(PING_MONITOR_LOCK, timeout=max(30, settings.PING_MONITOR_INTERVAL_SEC * 2), blocking=False)
    if not lock.acquire(blocking=False):
        return {"skipped": True}
    try:
        res = _run_async(_ping_monitor(r))
        if res["down"] or res["up"]:
            logger.info("Ping監視: 応答なし %d 件・復旧 %d 件", len(res["down"]), len(res["up"]))
        return {"checked": res["checked"], "down": len(res["down"]), "up": len(res["up"])}
    except PingUnavailable as e:
        logger.warning("Ping監視の常時監視: %s", e)
        return {"error": str(e)}
    finally:
        try:
            lock.release()
        except redis.exceptions.LockError:
            pass


def schedule_git_export() -> None:
    """収集でコンフィグが変わったときに呼ぶ。GIT_EXPORT_DELAY_SEC 秒後に 1 回だけ同期する（その間の変更はまとめる）"""
    if not git_export.enabled():
        return
    r = _redis()
    if r.set(git_export.PENDING_KEY, "1", nx=True, ex=settings.GIT_EXPORT_DELAY_SEC + 600):
        git_export_sync.apply_async(countdown=settings.GIT_EXPORT_DELAY_SEC)


async def _export_devices() -> list[git_export.DeviceFile]:
    async with _sessionmaker()() as db:
        groups = {g.id: g.name for g in (await db.execute(select(DeviceGroup))).scalars()}
        return [git_export.DeviceFile(d.id, d.name, d.hostname, d.platform, groups.get(d.group_id))
                for d in (await db.execute(select(Device))).scalars()]


@celery_app.task
def git_export_sync():
    """コンフィグ履歴を外部 Git へ push する（services/git_export.py）。同時に 1 つだけ動かす"""
    if not git_export.enabled():
        return {"enabled": False}
    r = _redis()
    lock = r.lock(git_export.LOCK_KEY, timeout=settings.GIT_EXPORT_TIMEOUT + 300, blocking_timeout=settings.GIT_EXPORT_TIMEOUT)
    if not lock.acquire():
        return {"skipped": True}
    try:
        r.delete(git_export.PENDING_KEY)  # これより後の変更は、次の同期で送る
        prev = git_export.load_state(r)
        result = git_export.sync(r, _run_async(_export_devices()))
        if not result.get("ok") and (prev.get("ok", True) or prev.get("error") != result.get("error")):
            _run_async(_record("export.failed", f"外部 Git への push に失敗しました: {result.get('error')}",
                               detail={"url": result.get("url"), "branch": result.get("branch")}))
        elif result.get("ok") and not result.get("skipped") and result.get("pushed"):
            names = result.get("devices") or []
            _run_async(_record("export.pushed", f"外部 Git へ push しました（{len(names)} 台の変更）" if names
                               else "外部 Git へ push しました", detail={"commit": result["pushed"], "devices": names[:50]}))
        return {k: result.get(k) for k in ("ok", "committed", "pushed", "error")}
    finally:
        try:
            lock.release()
        except redis.exceptions.LockError:
            pass


# ---------------------------------------------------------------- コンフィグ履歴の容量（services/config_history.py）

GC_TIME_LIMITS = (config_history.GC_TIMEOUT_SEC + 120, config_history.GC_TIMEOUT_SEC + 240)  # 全体の上限＋後片付け
MEASURE_TIME_LIMITS = (900, 1020)


async def _device_names() -> dict[str, str]:
    async with _sessionmaker()() as db:
        return dict((await db.execute(select(Device.id, Device.name))).all())


def _measure_history_quietly() -> None:
    """worker の起動のあと、1 時間ごとの測定を待たずに 1 回測る（画面に「まだ測っていません」を長く出さない）"""
    try:
        measure_config_history.apply_async(countdown=30)
    except Exception:  # noqa: BLE001 - 投入の失敗で起動を止めない
        logger.exception("コンフィグ履歴の測定を投入できませんでした")


@celery_app.task(soft_time_limit=MEASURE_TIME_LIMITS[0], time_limit=MEASURE_TIME_LIMITS[1])
def measure_config_history():
    """コンフィグ履歴の大きさ・世代の数・機器ごとの上位を測って Redis に残す（システム状態が読む）"""
    names = _run_async(_device_names())
    stats = config_history.measure(names)
    config_history.save_json(_redis(), config_history.STATS_KEY, stats, ex=config_history.STATS_TTL_SEC)
    return {k: stats[k] for k in ("total_bytes", "devices", "commits", "seconds")}


@celery_app.task(soft_time_limit=GC_TIME_LIMITS[0], time_limit=GC_TIME_LIMITS[1])
def gc_config_history():
    """コンフィグ履歴の git gc（毎週日曜）。履歴（世代）は消さない。

    機器ごとに、収集と同じロックを取ってから実行する（収集中の機器は飛ばす）。全体に時間の上限があり、超えたら残りは次の回に回す。
    結果は Redis（システム状態）とアクティビティに残す。同時に 1 つだけ動かす
    """
    if not settings.CONFIG_HISTORY_GC_ENABLED:
        return {"enabled": False}
    r = _redis()
    lock = r.lock(config_history.GC_LOCK_KEY, timeout=config_history.GC_TIMEOUT_SEC + 300)
    if not lock.acquire(blocking=False):
        return {"skipped": True}
    try:
        try:
            result = config_history.run_gc(lambda device_id: device_lock.make_lock(r, f"netconfig:collect:{device_id}"), r=r)
        except Exception as e:  # noqa: BLE001 - 失敗は記録して、システム状態に出す
            logger.exception("コンフィグ履歴の整理（git gc）に失敗しました")
            result = config_history.gc_result(config_history.GC_FAILED, errors=[{"id": "-", "error": f"{type(e).__name__}"}])
        config_history.save_json(r, config_history.GC_KEY, result)
        status = result["status"]
        text = {"ok": "完了しました", "partial": "一部を飛ばした・失敗したまま完了しました", "timeout": "時間切れで途中までです",
                "failed": "失敗しました"}[status]
        msg = (f"コンフィグ履歴の整理（git gc）が{text}（{result['done']} / {result['repos']} 台。"
               f"収集中で飛ばした {result['busy']} 台・失敗 {result['failed']} 台。{result['seconds']} 秒）")
        try:
            _run_async(_record("system.config_history_gc", msg, level="info" if status == "ok" else "warning",
                               detail={k: result[k] for k in ("status", "repos", "done", "busy", "failed", "symlinked", "errors",
                                                              "before_bytes", "after_bytes", "after_measured", "seconds",
                                                              "removed_locks")}))
        except Exception:  # noqa: BLE001 - 記録の失敗で結果を変えない（Redis には残っている）
            logger.exception("アクティビティログの記録に失敗しました")
        try:  # 整理のあとの大きさを、次の定期の測定を待たずに反映する
            measure_config_history.apply_async(countdown=5)
        except Exception:  # noqa: BLE001
            logger.exception("コンフィグ履歴の測定を投入できませんでした")
        return {k: result[k] for k in ("status", "repos", "done", "busy", "failed")}
    finally:
        try:
            lock.release()
        except redis.exceptions.LockError:
            pass


# ---------------------------------------------------------------- モニタリング（試験導入）


@celery_app.task
def poll_snmp():
    """SNMP を有効にした機器の帯域を取得する（MONITOR_INTERVAL_SEC ごと）"""
    if not settings.MONITORING_ENABLED:
        return {"disabled": True}
    # 定期実行と「今すぐ取得」が重なると、インタフェースの同時作成（一意制約違反）で全体が失敗したり、
    # 間隔の短すぎるサンプルが入ったりするため、1つずつ実行する
    lock = _redis().lock("netconfig:snmp-poll", timeout=max(settings.MONITOR_INTERVAL_SEC * 2, 600))
    if not lock.acquire(blocking=False):
        return {"skipped": True}

    async def run():
        async with _sessionmaker()() as db:
            return await monitoring.poll_all(db)

    try:
        result = _run_async(run())
    finally:
        try:
            lock.release()
        except redis.exceptions.LockError:
            pass
    if result.get("failed"):
        logger.warning("SNMP の取得に失敗した機器があります: %s", result)
    return result


async def _fw_device_ids() -> list[str]:
    async with _sessionmaker()() as db:
        return list((await db.execute(select(Device.id).where(
            Device.is_active.is_(True), Device.platform.in_(list(fw_hits.SUPPORTED))))).scalars())


@celery_app.task
def collect_fw_hits_all():
    """FW（PAN-OS・FortiGate）のルールのヒット数を取得する（MONITOR_FW_INTERVAL_MIN ごと）"""
    if not settings.MONITORING_ENABLED:
        return {"disabled": True}
    ids = _run_async(_fw_device_ids())
    for device_id in ids:
        collect_fw_hits_device.delay(device_id, SYSTEM_ACTOR)
    return {"devices": len(ids)}


@celery_app.task(soft_time_limit=FW_HITS_TIME_LIMITS[0], time_limit=FW_HITS_TIME_LIMITS[1])
def collect_fw_hits_device(device_id: str, actor: str | None = None, ref: str | None = None):
    """1台の FW のルールのヒット数を取得して保存する"""
    # コンフィグ収集と同じ機器の SSH ロックを使う。収集中なら今回は取得しない（次の定期取得で取る）
    lock = _ssh_lock(device_id)
    if not lock.acquire(blocking=False):
        return {"skipped": True}
    keeper = device_lock.LockKeeper()
    keeper.hold("ssh", lock)
    device = None
    try:
        device = _run_async(_get_device(device_id))
        if device is None:
            return {"error": "not found"}
        res = fw_hits.collect_fw_hits(device)
        keeper.release(lock)  # 機器への接続は終わり。保存の前に放す

        async def save():
            async with _sessionmaker()() as db:
                await monitoring.store_fw_result(db, device_id, res)
                if res.error:
                    record(db, "monitor.fw_failed", f"FW ルールのヒット数を取得できませんでした: {res.error}",
                           device_id=device_id, device_name=device.name, detail={"error": res.error},
                           actor=actor or SYSTEM_ACTOR, ref=ref)
                    await db.commit()

        _run_async(save())
        return {"rules": len(res.rules), "error": res.error}
    finally:
        keeper.close()
        _record_lock_lost(keeper, "FW ヒット数の取得", device_id, device.name if device else None, actor, ref)
        _flush_hostkey_events(actor, ref)


async def _wants(event: str) -> bool:
    async with _sessionmaker()() as db:
        return await wants_any(db, event)


@celery_app.task
def send_violation_notification(items: list, ref: str | None = None):
    """コンプライアンス違反の発生の通知。items: [[機器ID, [[ルール名, 重要度], ...]], ...]"""
    async def run():
        async with _sessionmaker()() as db:
            return await notify_violations(db, [(i, [tuple(r) for r in rules]) for i, rules in items], ref=ref)

    try:
        return _run_async(run())
    except Exception:  # noqa: BLE001
        logger.exception("違反の通知に失敗しました")
        return {"error": True}


def queue_failure_notification(device_id: str, error: str, triggered_by: str, ref: str | None) -> None:
    """収集の失敗を通知する。NOTIFY_FAILURE_BATCH_SEC 秒の間の失敗をまとめて送る（0 ならすぐ機器ごとに送る）"""
    wait = settings.NOTIFY_FAILURE_BATCH_SEC
    if wait > 0:
        try:
            if failure_batch.add(_redis(), device_id, error, triggered_by, ref, wait):
                flush_failure_notifications.apply_async(countdown=wait)
            return
        except redis.exceptions.RedisError:
            logger.warning("収集失敗の通知をまとめられないため、すぐに送ります device=%s", device_id)
    send_failure_notification.delay(device_id, error, triggered_by, ref)


@celery_app.task
def flush_failure_notifications(stale_only: bool = False):
    """ためた収集の失敗を、通知先ごとに 1 通にまとめて送る。

    stale_only: beat の定期実行。送信のタスクが失われて残っている分だけを送る（予約どおりなら何もしない）
    """
    r = _redis()
    if stale_only and not failure_batch.stale(r):
        return {"sent": 0, "failed": 0}
    items = failure_batch.take(r)
    if not items:
        return {"sent": 0, "failed": 0}

    async def run():
        async with _sessionmaker()() as db:
            return await notify_failures(db, items)

    try:
        result = _run_async(run())
        logger.info("収集失敗の通知（まとめ） 機器=%d 件 %s", len({i["device_id"] for i in items}), result)
        return result
    except Exception:  # noqa: BLE001
        logger.exception("収集失敗の通知（まとめ）に失敗しました 件数=%d", len(items))
        return {"error": True}


@celery_app.task
def send_failure_notification(device_id: str, error: str, triggered_by: str, ref: str | None = None):
    """収集の失敗（リトライしても失敗したとき）の通知"""
    async def run():
        async with _sessionmaker()() as db:
            return await notify_failure(db, device_id, error, triggered_by, ref=ref)

    try:
        return _run_async(run())
    except Exception:  # noqa: BLE001
        logger.exception("収集失敗の通知に失敗しました device=%s", device_id)
        return {"error": True}


async def _check_compliance(device_id: str, actor: str | None = None, ref: str | None = None) -> None:
    async with _sessionmaker()() as db:
        await run_checks(db, device_ids=[device_id], actor=actor, ref=ref)
        await db.commit()


async def _reconcile_vulns(device_id: str) -> None:
    async with _sessionmaker()() as db:
        await vuln_svc.reconcile(db, device_ids=[device_id])
        await db.commit()


async def _recheck_expired_exceptions() -> int:
    async with _sessionmaker()() as db:
        return await _recheck_expired(db)


@celery_app.task
def recheck_expired_exceptions() -> int:
    """期限が切れたコンプライアンスの例外を反映する（5分ごと）"""
    n = _run_async(_recheck_expired_exceptions())
    if n:
        logger.info("期限切れの例外 %d 件を反映して再検査しました", n)
    return n


async def _resume_compliance_checks() -> int:
    return await compliance_jobs.process(_sessionmaker(), stale_only=True)


@celery_app.task
def resume_compliance_checks() -> int:
    """予約・実行中のまま生存の印が古くなった（backend・worker が途中で止まった）コンプライアンスの再検査を、
    ここで検査し直す（1 分ごと。動いている検査・API がすぐ取る予約には手を出さない）"""
    n = _run_async(_resume_compliance_checks())
    if n:
        logger.info("止まっていたコンプライアンスの再検査 %d 件を検査し直しました", n)
    return n


async def _purge() -> dict:
    async with _sessionmaker()() as db:
        result = await purge_old(db)
        result["collect_logs"] = await collect_state.purge_logs(db)  # 機器ごとの最後の成功・失敗は残す
        result["ping_results"] = await ping_monitor_svc.purge(db)
        result["command_runs"] = await command_run_svc.purge_old_runs(db)
        result["api_tokens"] = await api_tokens_svc.purge_old(db)  # 失効・期限切れから 30 日を過ぎた API トークン
        result["report_sends"] = await report_svc.purge_old(db)  # 定期レポートの古い送信の記録
        await db.commit()
        return result


async def _send_reports() -> dict:
    async with _sessionmaker()() as db:
        return await report_svc.send_due_reports(db)


@celery_app.task
def send_periodic_reports():
    """定期レポートの送信（beat が毎時に呼ぶ。月曜（週次）・1 日（月次）の REPORT_HOUR 時以降なら、未送信の設定へ送る）"""
    try:
        result = _run_async(_send_reports())
    except Exception:  # noqa: BLE001 - 次の毎時にやり直せる。ほかのタスクに影響させない
        logger.exception("定期レポートの送信に失敗しました")
        return {"error": True}
    if result["sent"] or result["failed"]:
        logger.info("定期レポート: %s", result)
    return result


async def _fetch_vulns(force: bool) -> dict:
    async with _sessionmaker()() as db:
        sources = vuln_svc.active_sources() if force else await vuln_svc.due_sources(db)
        if not sources:
            return {"due": []}
        return await vuln_svc.run_fetch(db, sources)


async def _eol_notices() -> dict:
    """サポート終了日が近いことの通知（毎日 VULN_FETCH_HOUR 時以降の最初の判定。1 日 1 回まで）

    印（どの段階まで知らせたか）は、送信が済んでから確定する。すべての宛先で失敗したら印を残さず、次の毎時の判定で
    送り直す（1 つでも届いた・通知する設定が無いときは確定して、二重には送らない）。脆弱性の取得と同じロックの中で呼ぶ
    """
    if vuln_svc.local_now().hour < settings.VULN_FETCH_HOUR:
        return {"sent": 0, "failed": 0}
    async with _sessionmaker()() as db:
        groups, cursor = await vuln_svc.plan_eol_notices(db)
        if not groups or not await wants_any(db, "vuln"):
            await vuln_svc.save_eol_notice_state(db, cursor)
            await db.commit()
            return {"sent": 0, "failed": 0, "groups": len(groups)}
        result = await notify_eol(db, groups)
        if result.get("sent") or not result.get("failed"):
            await vuln_svc.save_eol_notice_state(db, cursor)
            await db.commit()
        return {**result, "groups": len(groups)}


@celery_app.task
def send_vuln_notification(items: list):
    """新しく脆弱性に該当した機器と勧告の通知。items: [[機器ID, [[勧告 ID, 題, 重大度, CVSS, KEV], ...]], ...]"""
    async def run():
        async with _sessionmaker()() as db:
            return await notify_vulns(db, items)

    try:
        return _run_async(run())
    except Exception:  # noqa: BLE001
        logger.exception("脆弱性の通知に失敗しました")
        return {"error": True}


@celery_app.task
def import_fortinet_advisories(ids: list[str], actor: str | None = None):
    """Fortinet の過去の勧告の取り込み（管理者が API から投入）。結果は vuln_sources の fortinet_import に残す（画面に出す）

    毎日の取得と同じロックを取る（同時に Fortinet へ要求しない）。取れなければ「取得中」として終わる
    """
    if not settings.VULN_ENABLED:
        return {"disabled": True}

    async def save(state: dict) -> None:
        async with _sessionmaker()() as db:
            await vuln_svc.set_import_state(db, state)
            await db.commit()

    base = {"by": actor, "ids": ids, "at": utcnow().isoformat()}
    lock = _redis().lock("netconfig:vuln-fetch", timeout=VULN_FETCH_LOCK_TIMEOUT)
    if not lock.acquire(blocking=False):
        _run_async(save({**base, "status": "busy",
                         "message": "取得の途中のため、取り込めませんでした。しばらくしてからやり直してください"}))
        return {"busy": True}

    async def run():
        async with _sessionmaker()() as db:
            return await vuln_svc.import_fortinet(db, ids)

    try:
        results = _run_async(run())
        _run_async(save({**base, "status": "done", "results": results, "finished_at": utcnow().isoformat()}))
        return {"results": len(results)}
    except Exception:  # noqa: BLE001
        logger.exception("Fortinet の勧告の取り込みに失敗しました")
        _run_async(save({**base, "status": "error", "message": "想定外のエラーで取り込めませんでした（ログを確認してください）"}))
        return {"error": True}
    finally:
        try:
            lock.release()
        except redis.exceptions.LockError:
            pass


@celery_app.task
def fetch_vulns(force: bool = False):
    """脆弱性・サポート終了日を外部から取得する（beat が毎時に呼ぶ。force は管理者の「いま取得」）。

    VULN_ENABLED=false（既定）なら何もしない（外部へはつながない）。取得するのは製品単位の公開情報だけで、機器の情報は送らない
    """
    if not settings.VULN_ENABLED:
        return {"disabled": True}
    lock = _redis().lock("netconfig:vuln-fetch", timeout=VULN_FETCH_LOCK_TIMEOUT)
    if not lock.acquire(blocking=False):
        return {"skipped": True}
    try:
        try:
            result = _run_async(_fetch_vulns(force))
        except Exception:  # noqa: BLE001 - 次の毎時にやり直せる。ほかのタスクに影響させない
            logger.exception("脆弱性情報の取得に失敗しました")
            return {"error": True}
        if result.get("sources"):
            logger.info("脆弱性情報の取得: %s", {k: ("ok" if v["ok"] else "failed") for k, v in result["sources"].items()})
        try:  # サポート終了日の通知も同じロックの中で（2 つの worker が同時に送らない）
            eol = _run_async(_eol_notices())
            if eol.get("sent") or eol.get("failed") or eol.get("groups"):
                result["eol_notices"] = eol
        except Exception:  # noqa: BLE001 - 次の毎時にやり直せる
            logger.exception("サポート終了日の通知に失敗しました")
        return result
    finally:
        try:
            lock.release()
        except redis.exceptions.LockError:
            pass


@celery_app.task
def purge_audit_logs():
    """保持期間（AUDIT_LOG_RETENTION_DAYS・COLLECT_LOG_RETENTION_DAYS など、記録ごとの設定）を過ぎた記録を削除する"""
    result = _run_async(_purge())
    if any(result.values()):
        logger.info("古いログを削除しました: %s", result)
    return result


async def _audit_chain_tick() -> dict:
    async with _sessionmaker()() as db:
        return await audit_chain.tick(db)


@celery_app.task
def audit_chain_tick():
    """監査ログのハッシュの連鎖を埋め、syslog へ送り、1 日 1 回検証する（beat が 30 秒ごとに呼ぶ）。

    送るのは 1 つの worker だけ（Redis のロック。取れなければ今回は飛ばす）。連鎖を埋める処理は DB の行ロックでも
    1 つずつにしているので、Redis に届かないときはロックなしで続ける（二重に送ることがあるだけで、連鎖は崩れない）
    """
    if not audit_chain.chain_active():
        return {"disabled": True}
    lock = _redis().lock(AUDIT_CHAIN_LOCK, timeout=600)
    try:
        got = lock.acquire(blocking=False)
    except redis.exceptions.RedisError:
        lock, got = None, True
    if not got:
        return {"skipped": True}
    try:
        return _run_async(_audit_chain_tick())
    except Exception:  # noqa: BLE001 - 次の回にやり直せる。ほかのタスクに影響させない
        logger.exception("監査ログの連鎖・転送に失敗しました")
        return {"error": True}
    finally:
        if lock is not None:
            try:
                lock.release()
            except redis.exceptions.RedisError:
                pass


# ---------------------------------------------------------------- コマンド実行（表示コマンドの一括実行）


# ---- 投入の流れ（枠が空いたときだけ投入する。待つタスクを回し続けない）
# 1. enqueue_command_run: 実行の全機器を、その実行の待ち行列（Redis のリスト）に入れ、実行を「待っている実行」
#    （CMD_QUEUE_KEY。値は最後に投入した時刻）に加えてから pump_command_queue を呼ぶ
# 2. pump_command_queue: 同時実行の枠（COMMAND_RUN_WORKER_SLOTS 個）の空きを見て、空きの数だけ投入する。
#    投入する機器は「最後に投入した時刻がいちばん古い実行」の先頭から 1 台ずつ（古い実行から順に、実行の間で交互に）。
#    1 つの実行で同時に動かすのは COMMAND_RUN_CONCURRENCY 台まで。投入するときに枠を予約し（値は「実行 ID:乱数」）、
#    予約をタスクに渡す。タスクは予約をそのまま引き継いで（延長して）使う
# 3. 機器 1 台の処理が終わる・待ちに戻る（枠を放す）たびに、タスクが pump_command_queue を呼ぶ。
#    取りこぼし（投入の失敗・worker の再起動など）は、5 分ごとの fail_stale_command_runs も pump して拾う
CMD_QUEUE_KEY = "netconfig:cmdrun:queue"
CMD_PUMP_LOCK = "netconfig:cmdrun:pump"
# 予約した枠の期限（秒）。タスクが worker に届くまでの待ち（worker が収集などで埋まっている間）を見込む。
# タスクが始まれば LockKeeper の延長（LOCK_TTL）に切り替わる。タスクが失われたときは、この時間で枠が空く
SLOT_RESERVE_TTL = 600
PENDING_TTL = 24 * 3600


def _pending_key(run_id: str) -> str:
    return f"netconfig:cmdrun:{run_id}:pending"


PENDING_PATTERN = "netconfig:cmdrun:*:pending"  # 以前の版も同じ名前の待ち行列を使っている
ORPHANS_KEY = "netconfig:cmdrun:orphans"  # 保険の処理が「失われたかもしれない」と見た機器と、最初に見た時刻


def _retrying_key(result_id: str) -> str:
    return f"netconfig:cmdrun:retrying:{result_id}"


def _slot_key(i: int) -> str:
    return f"netconfig:cmdrun:slot:{i}"


def _pending_entry(result_id: str, lock_waits: int = 0) -> str:
    return f"{result_id}|{lock_waits}" if lock_waits else result_id


def _parse_entry(raw) -> tuple[str, int]:
    text = raw.decode() if isinstance(raw, bytes) else raw
    rid, _, waits = text.partition("|")
    return rid, int(waits) if waits.isdigit() else 0


def enqueue_command_run(run_id: str, result_ids: list[str]) -> None:
    """実行の各機器を待ち行列に入れ、枠が空いている数だけ投入する（残りは枠が空くたびに投入される）"""
    r = _redis()
    if result_ids:
        r.rpush(_pending_key(run_id), *result_ids)
        r.expire(_pending_key(run_id), PENDING_TTL)
        r.zadd(CMD_QUEUE_KEY, {run_id: time.time()}, nx=True)
    pump_command_queue()


def _requeue_command(run_id: str, result_id: str, lock_waits: int) -> None:
    """枠が取れなかった機器を、その実行の待ち行列の先頭に戻す（順番を守る）"""
    r = _redis()
    r.lpush(_pending_key(run_id), _pending_entry(result_id, lock_waits))
    r.expire(_pending_key(run_id), PENDING_TTL)
    r.zadd(CMD_QUEUE_KEY, {run_id: 0}, nx=True)


def _slot_token(run_id: str, result_id: str) -> str:
    """枠の予約の値（実行 ID:結果 ID:乱数）。どの実行・どの機器が枠を持っているかを、保険の処理が見分けられるように"""
    return f"{run_id}:{result_id}:{uuid.uuid4().hex}"


def _slot_values(r) -> list[str | None]:
    vals = r.mget([_slot_key(i) for i in range(settings.COMMAND_RUN_WORKER_SLOTS)])
    return [v.decode() if isinstance(v, bytes) else v for v in vals]


def _slot_holders(r) -> list[str | None]:
    """枠ごとの持ち主の実行 ID（空いていれば None）"""
    return [v.split(":", 1)[0] if v else None for v in _slot_values(r)]


def pump_command_queue() -> int:
    """空いている枠の数だけ、待っている機器を投入する。投入した台数を返す（同時に 1 つだけ動かす）"""
    r = _redis()
    pump = r.lock(CMD_PUMP_LOCK, timeout=30, blocking_timeout=10, thread_local=False)
    if not pump.acquire():
        logger.warning("コマンド実行の投入の順番を取れませんでした（5 分ごとの定期処理でやり直します）")
        return 0
    sent = 0
    try:
        for _ in range(10_000):  # 念のための上限（待ち行列が壊れていても回り続けない）
            holders = _slot_holders(r)
            free = [i for i, h in enumerate(holders) if h is None]
            if not free:
                break
            picked = None
            for raw in r.zrange(CMD_QUEUE_KEY, 0, -1):  # 最後に投入した時刻の古い順
                run_id = raw.decode() if isinstance(raw, bytes) else raw
                if not r.llen(_pending_key(run_id)):
                    r.zrem(CMD_QUEUE_KEY, run_id)
                    continue
                if holders.count(run_id) >= settings.COMMAND_RUN_CONCURRENCY:
                    continue
                picked = run_id
                break
            if picked is None:
                break
            entry = r.lpop(_pending_key(picked))
            if entry is None:
                continue
            rid, waits = _parse_entry(entry)
            token = _slot_token(picked, rid)
            if not r.set(_slot_key(free[0]), token, nx=True, ex=SLOT_RESERVE_TTL):
                r.lpush(_pending_key(picked), entry)  # ほかの処理が先に取った。数え直す
                continue
            r.zadd(CMD_QUEUE_KEY, {picked: time.time()})
            try:
                run_command_device.delay(rid, lock_waits=waits, slot=free[0], slot_token=token)
            except Exception:
                # 投入できなかった（broker の停止など）。予約を戻し、機器を待ち行列の先頭へ戻す（定期処理でやり直す）
                _drop_reservation(free[0], token)
                r.lpush(_pending_key(picked), entry)
                raise
            sent += 1
    finally:
        try:
            pump.release()
        except redis.exceptions.LockError:
            logger.warning("コマンド実行の投入の順番のロックが途中で外れていました")
    return sent


def _drop_reservation(slot: int | None, token: str | None) -> None:
    """予約した枠を、まだ自分の予約のままなら放す（ほかの処理が取り直した枠は消さない）"""
    if slot is None or not token:
        return
    lock = device_lock.make_lock(_redis(), _slot_key(slot))
    lock.local.token = token.encode()
    try:
        lock.release()
    except redis.exceptions.LockError:
        pass  # すでに放した・期限が切れてほかの処理が取った


def _pump_quietly(run_id: str | None = None) -> bool:
    """投入する。投入の処理が最後まで動いたら True（broker に送れないなどで失敗したら False）"""
    try:
        pump_command_queue()
        return True
    except Exception:  # noqa: BLE001 - 投入の失敗で、この機器の結果を変えない（5 分ごとの定期処理でやり直す）
        logger.exception("コマンド実行の次の機器を投入できませんでした run=%s", run_id)
        return False


def _take_command_slot(run_id: str, result_id: str, slot: int | None, token: str | None):
    """投入のときに予約された枠を引き継ぐ（無い・期限が切れていたら空いている枠を取る）。取れなければ None"""
    r = _redis()
    if slot is not None and token:
        lock = device_lock.make_lock(r, _slot_key(slot))
        lock.local.token = token.encode()
        try:
            lock.reacquire()  # 期限を LOCK_TTL に戻す（以後は LockKeeper が延長する）
            return lock
        except redis.exceptions.LockError:
            logger.warning("コマンド実行の枠の予約が切れていました（空いている枠を取り直します）slot=%s", slot)
    for i in range(settings.COMMAND_RUN_WORKER_SLOTS):
        lock = device_lock.make_lock(r, _slot_key(i))
        if lock.acquire(blocking=False, token=_slot_token(run_id, result_id)):
            return lock
    return None


async def _claim_command_result(result_id: str) -> dict | None:
    """結果を「実行中」にして、実行の ID とコマンドを返す。結果が無ければ None。
    すでに着手済み（queued 以外）なら claimed=False"""
    async with _sessionmaker()() as db:
        res = await db.get(CommandResult, result_id)
        if res is None:
            return None
        run = await db.get(CommandRun, res.run_id)
        info: dict = {"run_id": res.run_id, "claimed": False, "commands": list(run.commands) if run else []}
        if run is None:
            return info
        # 読んでから書くのではなく、「待機中なら実行中にする」を 1 つの UPDATE で行い、変えた行数で判定する
        # （同じ機器のタスクが 2 つ動いても、取れるのは 1 つだけ。SQLite・PostgreSQL のどちらでも同じ）
        claimed = await db.execute(
            update(CommandResult).where(CommandResult.id == result_id, CommandResult.status == STATUS_QUEUED)
            .values(status=STATUS_RUNNING, started_at=utcnow()).execution_options(synchronize_session=False))
        await db.commit()
        info["claimed"] = claimed.rowcount == 1
        return info


async def _unclaim_command_result(result_id: str) -> None:
    """待つため、「実行中」にした結果を「待機中」に戻す（まだ機器へは接続していない）"""
    async with _sessionmaker()() as db:
        await db.execute(update(CommandResult).where(CommandResult.id == result_id, CommandResult.status == STATUS_RUNNING)
                         .values(status=STATUS_QUEUED, started_at=None))
        await db.commit()


async def _load_command_device(result_id: str) -> tuple[DeviceConnectionInfo | None, bool]:
    """結果の機器の接続情報と、有効かどうか"""
    async with _sessionmaker()() as db:
        res = await db.get(CommandResult, result_id)
        dev = await db.get(Device, res.device_id) if res is not None and res.device_id else None
        if dev is None:
            return None, False
        return await load_connection_info(db, dev.id), bool(dev.is_active)


async def _save_command_result(result_id: str, run_id: str, commands: list[str], status: str,
                               raw: list[str] | None = None, error: str | None = None) -> None:
    """結果を保存する（出力は 1 コマンドと実行全体の上限で切り、暗号化して保存）。"""
    async with _sessionmaker()() as db:
        res = await db.get(CommandResult, result_id)
        if res is None:
            return
        res.status = status
        res.error = error
        res.finished_at = utcnow()
        if raw is not None:
            used_by_others = (await db.execute(
                select(func.coalesce(func.sum(CommandResult.output_chars), 0))
                .where(CommandResult.run_id == run_id, CommandResult.id != result_id)
            )).scalar_one()
            budget = max(settings.COMMAND_RUN_MAX_RUN_OUTPUT - int(used_by_others), 0)
            items, used = command_run_svc.build_outputs(commands, raw, budget)
            res.outputs = command_run_svc.dumps_outputs(items)
            res.output_chars = used
        await db.commit()


async def _finish_command_run(run_id: str) -> None:
    """全台が終わっていれば実行を終わらせる。自分の結果を確定してから数える（同時に終わった別の機器と、
    どちらかが必ず「全部終わった」と判定する）。保存（成功など）とは別の処理で、失敗しても結果は変えない"""
    async with _sessionmaker()() as db:
        await command_run_svc.mark_finished_if_done(db, run_id)
        await db.commit()


LOCK_WAIT_FAILED = "同じ機器への別の SSH 処理（収集など）が終わらないため、実行できませんでした"
RETRY_FAILED = "待ったあとの再試行を予約できなかったため、実行できませんでした"


@celery_app.task(bind=True, soft_time_limit=COMMAND_TIME_LIMITS[0], time_limit=COMMAND_TIME_LIMITS[1])
def run_command_device(self, result_id: str, lock_waits: int = 0, slot: int | None = None,
                       slot_token: str | None = None):
    """コマンド実行の 1 台ぶん。機器へ接続する直前に、コマンドをもう一度検証する（キューの値を信用しない）。
    失敗しても再試行はしない（同じコマンドを何度も機器へ送らない）。
    「実行中」にしたあとは、何があっても（例外でも）その機器を失敗か待機中にし、必ず枠を放して次の機器を投入する。

    slot / slot_token: pump_command_queue が予約した同時実行の枠（引き継いで使う）。枠が取れなければ機器へ接続せず、
    待ち行列の先頭へ戻す（枠が空いたときに投入され直す）。
    同じ機器への別の SSH 処理（収集など）の途中なら、ブロックせず、枠を放して SSH_LOCK_RETRY_SEC 後に再試行する
    （lock_waits: 待った回数。SSH_LOCK_WAIT 秒ぶん待っても空かなければ失敗）
    """
    keeper = device_lock.LockKeeper()
    info = None
    run_id = None
    retry_after: int | None = None  # SSH ロックを待って再試行するときの秒数
    try:
        info = _run_async(_claim_command_result(result_id))
        if info is None:
            return {"error": "not found"}
        run_id, commands = info["run_id"], info["commands"]
        if not info["claimed"]:
            return {"skipped": True}
        try:
            _redis().delete(_retrying_key(result_id))
        except redis.exceptions.RedisError:
            pass  # 期限で消える

        def save(status, raw=None, error=None):
            _run_async(_save_command_result(result_id, run_id, commands, status, raw, error))
            try:  # 保存が済んだあとの後処理の失敗で、保存した結果を失敗に上書きしない（残りは fail_stale が終わらせる）
                _run_async(_finish_command_run(run_id))
            except Exception:  # noqa: BLE001
                logger.exception("コマンド実行の終了判定に失敗しました run=%s", run_id)

        device = None
        try:
            slot_lock = _take_command_slot(run_id, result_id, slot, slot_token)
            if slot_lock is None:
                # 枠が空いていない（予約が切れた・直接投入された）。接続せずに待ち行列の先頭へ戻す
                _run_async(_unclaim_command_result(result_id))
                _requeue_command(run_id, result_id, lock_waits)
                return {"status": "waiting"}
            keeper.hold("slot", slot_lock)
            device, active = _run_async(_load_command_device(result_id))
            if not settings.COMMAND_RUN_ENABLED:
                save(STATUS_SKIPPED, error="コマンド実行が無効になっているため、実行しませんでした")
                return {"status": STATUS_SKIPPED}
            if device is None:
                save(STATUS_SKIPPED, error="機器が削除されているため、実行しませんでした")
                return {"status": STATUS_SKIPPED}
            if not active:
                save(STATUS_SKIPPED, error="無効な機器のため、実行しませんでした")
                return {"status": STATUS_SKIPPED}
            try:
                # 機器の今の機種で検証し直す（作成後に機種を変えられていても、送れるものだけ送る）
                commands = command_run_svc.validate_for_platform(device.platform, commands)
            except command_run_svc.CommandError as e:
                save(STATUS_SKIPPED, error=f"送れないコマンドのため、実行しませんでした（{e}）")
                return {"status": STATUS_SKIPPED}
            ssh = _ssh_lock(device.id)
            if not ssh.acquire(blocking=False):
                if lock_waits < _lock_wait_limit():
                    _run_async(_unclaim_command_result(result_id))
                    # 再試行を待っている印（保険の処理がこの機器を「失われた」とみなして入れ直さないように）
                    _redis().set(_retrying_key(result_id), "1", ex=SLOT_RESERVE_TTL)
                    retry_after = SSH_LOCK_RETRY_SEC
                    return {"status": "waiting"}
                save(STATUS_FAILED, error=LOCK_WAIT_FAILED)
                return {"status": STATUS_FAILED}
            keeper.hold("ssh", ssh)
            try:
                raw = config_service.run_commands(device, commands)
            except Exception as e:  # noqa: BLE001 - 失敗の理由を日本語にして結果に残す（再試行しない）
                msg, _ = describe_failure(e, device)
                save(STATUS_FAILED, error=msg)
                return {"status": STATUS_FAILED}
            save(STATUS_OK, raw=raw)
            return {"status": STATUS_OK}
        except Exception as e:  # noqa: BLE001 - 想定外の失敗でも、この機器を「実行中」のままにしない（出力は入れない）
            logger.exception("コマンド実行に失敗しました result=%s", result_id)
            retry_after = None
            try:
                save(STATUS_FAILED, error=f"内部エラーのため実行できませんでした（{type(e).__name__}）")
            except Exception:  # noqa: BLE001 - 保存もできないときは、古い結果の整理（fail_stale）が失敗にする
                logger.exception("コマンド実行の結果を保存できませんでした result=%s", result_id)
            return {"status": STATUS_FAILED}
        finally:
            if device is not None:
                keeper.close()  # 枠・SSH ロックを放してから、記録・次の投入
                _record_lock_lost(keeper, "コマンド実行", device.id, device.name, None, run_id)
            _flush_hostkey_events(None, run_id)
    finally:
        keeper.close()
        _drop_reservation(slot, slot_token)  # 着手しなかった（結果が無い・着手済み）ときも、予約した枠を放す
        if retry_after is not None:
            _pump_quietly(run_id)  # 放した枠をほかの機器に回す
            try:
                # max_retries は今の回数より大きい値を必ず渡す（None はタスクの既定値（3）の意味で、無制限ではない）。
                # 待つ回数の上限は lock_waits で数える
                raise self.retry(args=(result_id,), kwargs={"lock_waits": lock_waits + 1}, countdown=retry_after,
                                 max_retries=(self.request.retries or 0) + 1)
            except Retry:
                raise
            except Exception:  # noqa: BLE001 - 再試行を予約できない（broker の停止など）。待機中のまま残さない
                logger.exception("コマンド実行の再試行を予約できませんでした result=%s", result_id)
                try:
                    _run_async(_save_command_result(result_id, run_id, info["commands"], STATUS_FAILED,
                                                    error=RETRY_FAILED))
                    _run_async(_finish_command_run(run_id))
                except Exception:  # noqa: BLE001
                    logger.exception("コマンド実行の結果を保存できませんでした result=%s", result_id)
        _pump_quietly(run_id)


async def _fail_stale_runs(waiting_runs: set[str], system_active: bool) -> int:
    async with _sessionmaker()() as db:
        n = await command_run_svc.fail_stale(db, stale_running=COMMAND_STALE_RUNNING, waiting_runs=waiting_runs,
                                             system_active=system_active)
        await db.commit()
        return n


def _waiting_runs() -> tuple[set[str], bool]:
    """枠を待っている（待ち行列に機器がある・枠を予約している）実行と、枠を使っている処理があるか"""
    r = _redis()
    holders = _slot_holders(r)
    waiting = {h for h in holders if h}
    for raw in r.zrange(CMD_QUEUE_KEY, 0, -1):
        run_id = raw.decode() if isinstance(raw, bytes) else raw
        if r.llen(_pending_key(run_id)):
            waiting.add(run_id)
    return waiting, any(holders)


async def _queued_results() -> list[tuple[str, str]]:
    """待機中（queued）の機器の（結果 ID, 実行 ID）。終わった実行のものは除く"""
    async with _sessionmaker()() as db:
        rows = await db.execute(
            select(CommandResult.id, CommandResult.run_id).join(CommandRun, CommandRun.id == CommandResult.run_id)
            .where(CommandResult.status == STATUS_QUEUED, CommandRun.finished_at.is_(None)))
        return [(a, b) for a, b in rows.all()]


async def _run_created(run_ids: list[str]) -> dict[str, datetime]:
    if not run_ids:
        return {}
    async with _sessionmaker()() as db:
        rows = await db.execute(select(CommandRun.id, CommandRun.created_at).where(CommandRun.id.in_(run_ids)))
        return {row[0]: row[1] for row in rows.all()}


def recover_command_queue(now: float | None = None) -> dict:
    """投入の取りこぼしを拾う（5 分ごとの fail_stale_command_runs と、worker の起動時に呼ぶ）。

    1. 待ち行列（netconfig:cmdrun:*:pending）に機器があるのに「待っている実行」（CMD_QUEUE_KEY）に入っていない実行を
       加える（以前の版が残した待ち行列・ZSET だけが消えたとき）。スコアは実行の作成時刻（無ければ今）
    2. DB では待機中なのに、どの待ち行列にも、枠の予約・実行中の枠にも、SSH ロックを待つ再試行の印にも無い機器
       （LPOP のあと投入の前に落ちた・Redis の再起動で待ち行列が消えた）を、SLOT_RESERVE_TTL 秒より長く続けて
       そう見えたものだけ、その実行の待ち行列の末尾へ入れ直す
    戻り値: {"runs": 加えた実行の数, "requeued": 入れ直した機器の数}
    """
    r = _redis()
    # 起動時の呼び出しと 5 分ごとの呼び出しが重なっても、同じ機器を 2 回戻さないよう、全体を 1 つずつにする
    # （取れなければ、いま動いているほうに任せて何もしない。期限は処理が途中で落ちたときに残らないため）
    token = uuid.uuid4().hex
    if not r.set(RECOVER_LOCK, token, nx=True, ex=RECOVER_LOCK_TTL):
        return {"runs": 0, "requeued": 0, "skipped": True}
    try:
        return _recover_command_queue(r, now)
    finally:
        try:
            cur = r.get(RECOVER_LOCK)
            if cur is not None and (cur.decode() if isinstance(cur, bytes) else cur) == token:
                r.delete(RECOVER_LOCK)
        except redis.exceptions.RedisError:
            pass  # 期限で外れる


RECOVER_LOCK = "netconfig:cmdrun:recover-lock"
RECOVER_LOCK_TTL = 60


def _recover_command_queue(r, now: float | None) -> dict:
    now = now if now is not None else time.time()
    pending: dict[str, set[str]] = {}
    for raw in r.scan_iter(match=PENDING_PATTERN, count=500):
        key = raw.decode() if isinstance(raw, bytes) else raw
        run_id = key[len("netconfig:cmdrun:"):-len(":pending")]
        entries = r.lrange(key, 0, -1)
        if entries:
            pending[run_id] = {_parse_entry(e)[0] for e in entries}
    queued_runs = {(x.decode() if isinstance(x, bytes) else x) for x in r.zrange(CMD_QUEUE_KEY, 0, -1)}
    missing = [run_id for run_id in pending if run_id not in queued_runs]
    created = _run_async(_run_created(missing))
    for run_id in missing:
        ts = created[run_id].replace(tzinfo=UTC).timestamp() if run_id in created else now
        r.zadd(CMD_QUEUE_KEY, {run_id: ts}, nx=True)
    # 2. 失われた機器
    in_queue = set().union(*pending.values()) if pending else set()
    in_slots = {v.split(":")[1] for v in _slot_values(r) if v and v.count(":") >= 2}
    seen = {(k.decode() if isinstance(k, bytes) else k): float(v) for k, v in r.hgetall(ORPHANS_KEY).items()}
    still: set[str] = set()
    requeued = 0
    candidates = [(rid, run_id) for rid, run_id in _run_async(_queued_results())
                  if rid not in in_queue and rid not in in_slots]
    pipe = r.pipeline(transaction=False)  # 再試行の印は 1 回の往復でまとめて確かめる
    for rid, _ in candidates:
        pipe.exists(_retrying_key(rid))
    retrying = pipe.execute() if candidates else []
    for (rid, run_id), has_mark in zip(candidates, retrying, strict=True):
        if has_mark:
            continue
        still.add(rid)
        first = seen.get(rid)
        if first is None:
            r.hset(ORPHANS_KEY, rid, now)
        elif now - first > SLOT_RESERVE_TTL:
            # 予約（SLOT_RESERVE_TTL 秒で切れる）よりも長く、どこにも無い。投入されないまま失われたとみなして戻す。
            # 万一まだ動いているタスクがあっても、着手（_claim_command_result）は 1 つしか取れない
            r.rpush(_pending_key(run_id), rid)
            r.expire(_pending_key(run_id), PENDING_TTL)
            r.zadd(CMD_QUEUE_KEY, {run_id: 0}, nx=True)
            r.hdel(ORPHANS_KEY, rid)
            still.discard(rid)
            requeued += 1
            logger.warning("投入されないままだったコマンド実行の機器を待ち行列へ戻しました result=%s", rid)
    gone = [rid for rid in seen if rid not in still]
    if gone:
        r.hdel(ORPHANS_KEY, *gone)
    return {"runs": len(missing), "requeued": requeued}


def _recover_quietly() -> None:
    try:
        recover_command_queue()
    except Exception:  # noqa: BLE001 - 保険の処理の失敗で、定期処理・起動を止めない
        logger.exception("コマンド実行の取りこぼしの確認に失敗しました")


@celery_app.task
def fail_stale_command_runs() -> int:
    """worker の停止などで終わらなくなったコマンド実行の機器を失敗にする（5 分ごと）。
    あわせて、取りこぼした機器を待ち行列へ戻し（recover_command_queue）、枠が空いていれば投入する（保険）。

    順序は recover → pump → fail_stale（失敗にする判定は、投入できる機器を投入してから）。worker の再起動のあとは、
    枠（LOCK_TTL で空く）より DB の「実行中」が長く残るため、先に判定すると、この回で投入されるはずの実行を失敗にしてしまう。
    さらに、投入の処理が最後まで動き（broker に送れた）、いま空いている枠があって待ち行列に機器が残っている（この回か
    次の回で投入される）なら、待っている実行は失敗にしない。投入できない（broker・worker が動いていない）ときは、
    今までどおり動きの時刻だけで判断する（待っている実行が永久に残らない）
    """
    _recover_quietly()
    pumped = _pump_quietly()
    try:
        waiting, active = _waiting_runs()
        if pumped and not active and waiting:
            active = any(h is None for h in _slot_holders(_redis()))  # 空いた枠がある（この回か次の回で投入される）
    except redis.exceptions.RedisError:
        logger.warning("コマンド実行の待ち行列を読めませんでした（待っている実行も、動きの時刻だけで判断します）")
        waiting, active = set(), False
    n = _run_async(_fail_stale_runs(waiting, active))
    if n:
        logger.warning("止まっていたコマンド実行の機器 %d 台を失敗にしました", n)
    return n


async def _active_device_ids(group_id: str | None = None) -> list[str]:
    """有効な機器（group_id を指定するとそのグループの機器だけ）"""
    async with _sessionmaker()() as db:
        q = select(Device.id).where(Device.is_active.is_(True))
        if group_id:
            q = q.where(Device.group_id == group_id)
        result = await db.execute(q)
        return list(result.scalars().all())


async def _active_device_ids_with_tags(tag_ids: list[str]) -> list[str]:
    """有効な機器のうち、指定したタグがどれか 1 つでも付いているもの（OR。いまの時点のタグ）"""
    async with _sessionmaker()() as db:
        return await device_tags.device_ids_with_tags(db, set(tag_ids), active_only=True)


async def _tag_names(tag_ids: list[str]) -> list[str]:
    """タグの名前（名前の順。無くなったタグは除く）"""
    async with _sessionmaker()() as db:
        return list((await db.execute(select(Tag.name).where(Tag.id.in_(list(tag_ids))).order_by(Tag.name_key))).scalars())


async def _group_name(group_id: str) -> str | None:
    async with _sessionmaker()() as db:
        g = await db.get(DeviceGroup, group_id)
        return g.name if g else None


@celery_app.task(bind=True)
def collect_all_devices(
    self, triggered_by: str = "manual", actor: str | None = None, ref: str | None = None, group_id: str | None = None,
    tag_ids: list[str] | None = None,
):
    """有効な機器のコンフィグを一括収集する（group_id を指定するとそのグループだけ。tag_ids を指定すると、
    このタスクが動いた時点でそのタグがどれか 1 つでも付いている機器だけ＝タグのスケジュール）。

    各機器の記録はこのタスクの ID（または ref）でまとめる
    """
    actor = _actor(triggered_by, actor)
    ref = ref or self.request.id
    if tag_ids is not None:
        device_ids = _run_async(_active_device_ids_with_tags(tag_ids))
    else:
        device_ids = _run_async(_active_device_ids(group_id))
    task_ids = [enqueue_collect(device_id, triggered_by, actor, ref).id for device_id in device_ids]
    if tag_ids is not None:
        # タグの対象はこのタスクの中で決まるので、スケジュールからの実行でも台数を 1 件残す（0 台なら警告）
        names = "・".join(_run_async(_tag_names(tag_ids))) or "（なし）"
        msg = (f"タグ「{names}」の有効な機器 {len(task_ids)} 台の収集を開始しました" if task_ids
               else f"タグ「{names}」が付いた有効な機器がありません（収集しませんでした）")
        _run_async(_record("collect.batch", msg, level="info" if task_ids else "warning",
                           detail={"devices": len(task_ids), "tag_ids": list(tag_ids)}, actor=actor, ref=ref))
    elif triggered_by != "schedule":  # スケジュールは schedule.run で記録済み
        where = f"グループ「{_run_async(_group_name(group_id))}」の" if group_id else ""
        _run_async(_record("collect.batch", f"{where}有効な機器 {len(task_ids)} 台の収集を開始しました",
                           detail={"devices": len(task_ids), "group_id": group_id}, actor=actor, ref=ref))
    return {"success": True, "dispatched": len(task_ids), "task_ids": task_ids}


async def _scheduled_compliance(device_ids: list[str], actor: str, ref: str, where: str) -> dict:
    async with _sessionmaker()() as db:
        result = await run_checks(db, device_ids=device_ids, actor=actor, ref=ref)
        n_v, n_r = result.get("new_violations", 0), result.get("resolved", 0)
        record(db, "compliance.run",
               f"{where}{result['devices']} 台 × {result['rules']} ルールを検査しました（新しい違反 {n_v} 件・解消 {n_r} 件）",
               level="warning" if n_v else "info", detail=result, actor=actor, ref=ref)
        await db.commit()
        return result


@celery_app.task
def run_compliance_checks(actor: str, ref: str, target: str = "all", tag_ids: list[str] | None = None,
                          where: str = "") -> dict:
    """収集済みのコンフィグをコンプライアンスチェックする（スケジュール用。収集はしない）

    target: all（有効な機器すべて）/ group:<id> / 機器 ID / tags（このタスクが動いた時点で tag_ids のタグが
    どれか 1 つでも付いている有効な機器。where は記録の頭に付ける対象の説明）。期限切れになった例外もここで反映される
    """
    if target == "tags":
        device_ids = _run_async(_active_device_ids_with_tags(list(tag_ids or [])))
        return _run_async(_scheduled_compliance(device_ids, actor, ref, where))
    if target == "all":
        device_ids, where = _run_async(_active_device_ids()), ""
    elif target.startswith("group:"):
        gid = target.split(":", 1)[1]
        device_ids, where = _run_async(_active_device_ids(gid)), f"グループ「{_run_async(_group_name(gid))}」の "
    else:
        device_ids, where = [target], ""
    return _run_async(_scheduled_compliance(device_ids, actor, ref, where))


async def _schedule_tags(schedule_id: str) -> list[tuple[str, str]]:
    """タグを対象にしたスケジュールの対象のタグ [(id, 名前)]（機器はタスクの中で求める）"""
    async with _sessionmaker()() as db:
        return (await device_tags.setting_tags(db, ScheduleTag, "schedule_id", [schedule_id])).get(schedule_id, [])


async def _active_schedules() -> list[tuple[str, str, str, str, str]]:
    async with _sessionmaker()() as db:
        result = await db.execute(select(Schedule).where(Schedule.is_active.is_(True)))
        return [(s.id, s.cron_expression, s.target, s.name, s.kind or "collect") for s in result.scalars().all()]


def _fires_at(wall: datetime, tz) -> tuple[datetime, ...]:
    """壁時計の時刻に当たる実際の時刻（UTC）。2 回ある時刻は 2 つ（ふだんは同じ値）、存在しない時刻は切り替えのぶん後ろの 1 つ"""
    first, second = (wall.replace(tzinfo=tz, fold=n).astimezone(UTC) for n in (0, 1))
    exists = first.astimezone(tz).replace(tzinfo=None, fold=0) == wall
    return (first, second) if exists else (first,)


def _last_fire(cron_expression: str, at: datetime) -> datetime:
    """at 以前（at を含む）の最後の発火時刻

    croniter には壁時計の時刻だけを渡し、実際の時刻（UTC）には自分で直す（croniter は、夏時間の終了日に 2 回ある時刻の
    2 回目を返さず、開始日の存在しない時刻は、まだ来ていない時刻を返すことがあるため）。
    2 回ある時刻は 2 回とも発火とし、存在しない時刻（2:30 など）は切り替えのぶん後ろ（3:30）で 1 回とする
    """
    tz = at.tzinfo
    at_utc = at.astimezone(UTC)
    offsets = {at.utcoffset(), (at_utc - timedelta(hours=3)).astimezone(tz).utcoffset()}  # 切り替えの直後は前の時差も見る
    found = []
    for offset in offsets:
        # croniter は「開始時刻より前」の発火時刻を返すため、1秒進めて丁度の時刻も拾う
        it = croniter(cron_expression, at_utc.replace(tzinfo=None) + offset + timedelta(seconds=1))
        while True:
            hits = [t for t in _fires_at(it.get_prev(datetime), tz) if t <= at_utc]
            if hits:
                found.append(max(hits))
                break
    return max(found).astimezone(tz)


def next_fire(cron_expression: str, at: datetime) -> datetime:
    """at より後の最初の発火時刻（画面の「次回の実行」）。夏時間の扱いは _last_fire と同じにする"""
    tz = at.tzinfo
    at_utc = at.astimezone(UTC)
    # 前の時差: 開始日の存在しない時刻（切り替えのぶん後ろで発火する）、後の時差: 終了日の 2 回目の時刻を拾う
    offsets = {(at_utc + timedelta(hours=h)).astimezone(tz).utcoffset() for h in (-3, 0, 3)}
    found = []
    for offset in offsets:
        it = croniter(cron_expression, at_utc.replace(tzinfo=None) + offset)
        while True:
            hits = [t for t in _fires_at(it.get_next(datetime), tz) if t > at_utc]
            if hits:
                found.append(min(hits))
                break
    return min(found).astimezone(tz)


def is_due(cron_expression: str, now: datetime, checked: datetime | None = None) -> datetime | None:
    """実行する発火時刻を返す（無ければ None）。何回分あっても、最後の 1 回だけ

    checked（最後に判定した時刻）から now までの発火を拾う。さかのぼるのは SCHEDULE_CATCHUP まで。
    checked が無いとき・SCHEDULE_WINDOW より新しいときは、SCHEDULE_WINDOW の中だけを見る（重なりは発火時刻の印で防ぐ）
    """
    now_utc = now.astimezone(UTC)  # 引き算・比較は UTC で行う（壁時計では夏時間の切り替えでずれる）
    since = now_utc - SCHEDULE_WINDOW
    if checked is not None:
        since = max(min(since, checked.astimezone(UTC)), now_utc - SCHEDULE_CATCHUP)
    prev = _last_fire(cron_expression, now)
    return prev if prev.astimezone(UTC) > since else None


def missed_fires(cron_expression: str, now: datetime, checked: datetime | None) -> tuple[datetime, datetime] | None:
    """SCHEDULE_CATCHUP より前で実行できなかった予定の（最初, 最後）。無ければ None"""
    if checked is None:
        return None
    limit = (now.astimezone(UTC) - SCHEDULE_CATCHUP).astimezone(now.tzinfo)
    if checked.timestamp() >= limit.timestamp():
        return None
    last = _last_fire(cron_expression, limit)
    if last.timestamp() <= checked.timestamp():
        return None
    return next_fire(cron_expression, checked.astimezone(now.tzinfo)), last


def _schedule_checked(r, active_ids: set[str], tz) -> dict[str, datetime]:
    """スケジュールごとの、最後に判定した時刻。いま有効でないものの記録は消す
    （止めていた間の予定を、有効に戻したときにさかのぼって実行しない）"""
    out: dict[str, datetime] = {}
    stale = []
    for k, v in r.hgetall(SCHEDULE_CHECKED_KEY).items():
        sid = k.decode() if isinstance(k, bytes) else k
        try:
            if sid in active_ids:
                out[sid] = datetime.fromtimestamp(float(v), tz)
                continue
        except (ValueError, OverflowError, OSError):
            pass  # 読めない値は、記録が無いときと同じ扱い
        stale.append(sid)
    if stale:
        r.hdel(SCHEDULE_CHECKED_KEY, *stale)
    return out


def _count_fires(cron_expression: str, first: datetime, last: datetime) -> int:
    """first から last まで（両端を含む）の予定の回数。MISSED_COUNT_MAX で数えるのをやめる"""
    n, at = 1, first
    while n < MISSED_COUNT_MAX and (at := next_fire(cron_expression, at)).timestamp() <= last.timestamp():
        n += 1
    return n


def _record_missed(schedule_id: str, name: str, cron_expression: str, target: str, compliance: bool,
                   missed: tuple[datetime, datetime] | None, now: datetime) -> bool:
    """さかのぼれる上限を超えて実行できなかった予定を、アクティビティに残す

    同じスケジュールの記録は MISSED_RECORD_INTERVAL に 1 件まで。その間に増えた分は Redis に溜め、時間がたったところで
    回数を付けて 1 件にまとめる（投入の前の失敗が続く間、毎分のスケジュールで毎分 1 件ずつ増えないように）。
    Redis の値: last=数え終えた最後の予定、recorded=最後に記録した時刻、first・count=まだ記録していない最初の予定と回数
    ロックが取れず missed を数えられなかったときは False（呼び出し側は判定の時刻を進めず、次の判定で数え直す）
    """
    r = _redis()
    key = SCHEDULE_MISSED_PREFIX + schedule_id
    if missed is None and not r.hexists(key, "count"):
        return True
    # 溜まっていた判定が同時に動いても、片方だけが数えて記録する
    lock = device_lock.make_lock(r, f"{key}:lock")
    if not lock.acquire(blocking=False):
        return missed is None
    try:
        st = {k.decode(): float(v) for k, v in r.hgetall(key).items()}
        if missed:
            first, last = missed
            if first.timestamp() <= st.get("last", 0):  # 数え終えた分（記録に失敗してやり直したときなど）は除く
                first = next_fire(cron_expression, datetime.fromtimestamp(st["last"], now.tzinfo))
            if first.timestamp() <= last.timestamp():
                st = {**st, "last": last.timestamp(), "first": st.get("first", first.timestamp()),
                      "count": st.get("count", 0) + _count_fires(cron_expression, first, last)}
                r.hset(key, mapping=st)
                r.expire(key, SCHEDULE_MISSED_TTL)
        if "count" not in st or 0 <= now.timestamp() - st.get("recorded", 0) < MISSED_RECORD_INTERVAL.total_seconds():
            return True
        first, last = (datetime.fromtimestamp(st[k], now.tzinfo) for k in ("first", "last"))
        count = int(st["count"])
        when = f"{first:%Y/%m/%d %H:%M}" + (f" 〜 {last:%Y/%m/%d %H:%M}" if last != first else "")
        times = f"{MISSED_COUNT_MAX} 回以上" if count >= MISSED_COUNT_MAX else f"{count} 回"
        what = "コンプライアンスチェック" if compliance else "収集"
        _run_async(_record(
            "schedule.missed", f"スケジュール「{name}」: {when} の予定の{what}を実行できませんでした（{times}分。"
            "システムが止まっていたか、worker がほかの処理で埋まっていたか、開始の処理の失敗が続いていました）",
            detail={"cron": cron_expression, "target": target, "schedule_kind": "compliance" if compliance else "collect",
                    "first": first.isoformat(), "last": last.isoformat(), "count": count},
            actor=f"スケジュール「{name}」"))
        # 記録できなかったとき（例外）は溜めた分が残り、次の判定で記録し直す
        r.hset(key, "recorded", now.timestamp())
        r.hdel(key, "first", "count")
        logger.warning("実行できなかったスケジュールの予定があります: schedule=%s %s（%s）", schedule_id, when, times)
        return True
    finally:
        try:
            lock.release()
        except redis.exceptions.RedisError:
            pass  # 期限で外れる


@celery_app.task
def heartbeat(record: bool = True) -> str:
    """beat が毎分投入する。実行できた時刻を残す（record=False は自己診断用で、時刻を残さない）"""
    if record:
        _redis().set(system.HEARTBEAT_KEY, utcnow().isoformat(), ex=86400)
    return "ok"


@celery_app.task
def dispatch_due_schedules():
    """DBのスケジュールを確認し、発火時刻を迎えたものの収集を投入する"""
    return dispatch_schedules_at(datetime.now(ZoneInfo(settings.TIMEZONE)))


def _prepare_dispatch(schedule_id: str, cron_expression: str, target: str, name: str, kind: str, now: datetime,
                      fire_at: datetime) -> Callable[[], object] | None:
    """対象を確かめて開始の記録を残し、収集・検査を投入する関数を返す。実行しないとき（対象が無いなど）は None"""
    actor = f"スケジュール「{name}」"
    ref = str(uuid.uuid4())
    compliance = kind == "compliance"
    what = "コンプライアンスチェック" if compliance else "収集"
    tag_ids: list[str] = []
    where = ""
    if target == "all":
        device_name, msg = None, f"全機器の{what}を開始しました"
    elif target == "tags":
        # 実行の時点で、そのタグがどれか 1 つでも付いている有効な機器（あとで付けた機器も入り、外した機器は外れる）
        tags = _run_async(_schedule_tags(schedule_id))
        tag_ids, tag_names = [i for i, _ in tags], [n for _, n in tags]
        if not tags:
            _run_async(_record("schedule.invalid", f"スケジュール「{name}」の対象のタグがありません",
                               detail={"target": target}, actor=actor))
            return None
        where = f"タグ「{'・'.join(tag_names)}」の"
        device_name, msg = None, f"{where}有効な機器の{what}を開始しました"
    elif target.startswith("group:"):
        gname = _run_async(_group_name(target.split(":", 1)[1]))
        if gname is None:
            _run_async(_record("schedule.invalid", f"スケジュール「{name}」の対象グループが削除されています",
                               detail={"target": target}, actor=actor))
            return None
        device_name, msg = None, f"グループ「{gname}」の{what}を開始しました"
    else:
        device_name, active = _run_async(_device_state(target))
        if device_name is None:
            _run_async(_record("schedule.invalid", f"スケジュール「{name}」の対象機器が削除されています",
                               detail={"target": target}, actor=actor))
            return None
        if not active and not compliance:
            # 一括・グループの収集と同じく、無効な機器は収集しない（スケジュールは残す。飛ばしたことを記録する）
            _run_async(_record("collect.skipped", f"スケジュール「{name}」: 機器が無効のため、収集しませんでした",
                               device_id=target, device_name=device_name,
                               detail={"cron": cron_expression, "target": target, "reason": "inactive"},
                               actor=actor, ref=ref))
            return None
        msg = f"{what}を開始しました"
    # 開始の記録を先に残す（タスクの記録と同じ ref でまとまる）
    many = target in ("all", "tags") or target.startswith("group:")
    detail = {"cron": cron_expression, "target": target, "schedule_kind": kind}
    if target == "tags":
        detail["tags"] = tag_names
    if now.astimezone(UTC) - fire_at.astimezone(UTC) >= SCHEDULE_WINDOW:
        msg += f"（{fire_at:%H:%M} の予定を遅れて実行）"
        detail["scheduled_at"] = fire_at.isoformat()
    _run_async(_record("schedule.run", f"スケジュール「{name}」: {msg}",
                       device_id=None if many else target,
                       device_name=device_name,
                       detail=detail, actor=actor, ref=ref))
    if compliance and target == "tags":
        return lambda: run_compliance_checks.delay(actor, ref, target, tag_ids, f"{where} ")
    if compliance:
        return lambda: run_compliance_checks.delay(actor, ref, target)
    if target == "tags":
        # 機器の展開と投入は別のタスクで（毎分の振り分けを止めない。全機器・グループと同じ）
        return lambda: collect_all_devices.delay("schedule", actor, ref, None, tag_ids)
    if target == "all":
        return lambda: collect_all_devices.delay("schedule", actor, ref)
    if target.startswith("group:"):
        return lambda: collect_all_devices.delay("schedule", actor, ref, target.split(":", 1)[1])
    return lambda: enqueue_collect(target, "schedule", actor, ref)


def _dispatch_schedule(row: tuple[str, str, str, str, str], now: datetime, checked: datetime | None) -> bool:
    """1 つのスケジュールを判定し、予定の時刻を迎えていれば投入する。投入したら True"""
    schedule_id, cron_expression, target, name, kind = row
    r = _redis()
    try:
        fire_at = is_due(cron_expression, now, checked)
        missed = missed_fires(cron_expression, now, checked)
    except (ValueError, KeyError):
        logger.error("不正なCron式のためスキップ: schedule=%s expr=%r", schedule_id, cron_expression)
        # 毎分呼ばれるため、記録は1時間に1回まで
        if r.set(f"netconfig:schedule-invalid:{schedule_id}", "1", nx=True, ex=3600):
            _run_async(_record("schedule.invalid", f"スケジュール「{name}」の Cron 式が不正なため実行できません",
                               detail={"cron": cron_expression}, actor=f"スケジュール「{name}」"))
        return False
    # 記録するものが無い回も呼ぶ（まとめている分を、1 時間たったところで記録する）
    counted = _record_missed(schedule_id, name, cron_expression, target, kind == "compliance", missed, now)
    if missed and counted:
        # 記録した分は、このあと失敗してやり直すときに重ねて記録しない
        checked = max(checked, now.astimezone(UTC) - SCHEDULE_CATCHUP, key=datetime.timestamp)
    if counted:  # 数えられなかった回は進めない（この回の投入は行う。次の判定で繰り返さないよう、下の印で防ぐ）
        r.hset(SCHEDULE_CHECKED_KEY, schedule_id, now.timestamp())
    if fire_at is None:
        return False
    # 同じ発火時刻で二重に投入しないよう Redis で冪等にする（印は、さかのぼって拾う範囲より長く残す。
    # fire_at は UTC の時刻にして使うので、夏時間の終了日に 2 回ある時刻も別の印になる）
    key = f"netconfig:schedule-fired:{schedule_id}:{int(fire_at.timestamp())}"
    if not r.set(key, "1", nx=True, ex=int((SCHEDULE_CATCHUP + SCHEDULE_WINDOW).total_seconds()) * 2):
        return False
    try:
        submit = _prepare_dispatch(schedule_id, cron_expression, target, name, kind, now, fire_at)
    except Exception:
        # まだ投入していない（DB の一時的な失敗など）。次の判定でやり直せるよう、印と判定の時刻を戻す
        r.delete(key)
        r.hset(SCHEDULE_CHECKED_KEY, schedule_id, (checked or now - SCHEDULE_WINDOW).timestamp())
        raise
    if submit is None:
        return False
    submit()  # ここから先の失敗では戻さない（投入できていたときに二重にしない）
    logger.info("スケジュール実行: %s (kind=%s target=%s)", schedule_id, kind, target)
    return True


def dispatch_schedules_at(now: datetime) -> dict:
    dispatched = []
    error: Exception | None = None
    schedules = _run_async(_active_schedules())
    checked = _schedule_checked(_redis(), {s[0] for s in schedules}, now.tzinfo)
    for row in schedules:
        try:
            if _dispatch_schedule(row, now, checked.get(row[0])):
                dispatched.append(row[0])
        except Exception as e:  # noqa: BLE001 - 1 つの失敗で、残りのスケジュールの判定を止めない
            logger.exception("スケジュールの判定・投入に失敗しました: schedule=%s", row[0])
            error = error or e
    if error is not None:
        raise error  # タスクは今までどおり失敗にする
    return {"dispatched": dispatched}
