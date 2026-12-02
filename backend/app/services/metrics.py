"""外部の監視システム向けの出力（Prometheus の text exposition format。GET /api/metrics）

- 機器ごとの系列は出さない（機器名を外へ出さない・系列の数を増やさない）。全体の数だけ
- 値はシステム状態（services/system.py の collect_status）とダッシュボードと同じ数え方の集計から作る
- 監視システムは 15〜60 秒ごとに来るので、集めた結果を CACHE_SEC 秒だけ覚える。同時に来た要求は 1 回の集計を待つ
- DB・Redis に届かなくても集計は止めない（届かない項目は出さず、システム状態の項目の値で分かる）
"""
import asyncio
import hmac
import logging
import time
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.timeutil import utcnow
from app.models.device import Device
from app.services import login_limit, overview
from app.services import system as system_service

logger = logging.getLogger(__name__)

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
CACHE_SEC = 15  # 集計した結果を覚えておく秒数
COLLECT_TIMEOUT_SEC = 20  # 集計にかけられる時間（DB が応答しないときに、監視システムの取りに来る側が待ち続けない）
STATUS_VALUE = {"ok": 0, "warn": 1, "error": 2, "unknown": -1}


# ---------------------------------------------------------------- 認証

def token_matches(header: str | None) -> bool:
    """Authorization ヘッダーが METRICS_TOKEN と一致するか（定数時間で比べる）"""
    token = settings.METRICS_TOKEN
    scheme, _, value = (header or "").partition(" ")
    if not token or len(token) < MIN_TOKEN_LENGTH or scheme.lower() != "bearer":
        return False
    return hmac.compare_digest(value.strip().encode("utf-8"), token.encode("utf-8"))


MIN_TOKEN_LENGTH = 24


def token_problem() -> str | None:
    """有効なのにトークンが使えない理由（未設定・短すぎる）。問題が無ければ None。値は含めない
    （短い値で設定の検査を落とすと worker・beat まで起動しなくなるため、検査ではなくここで 503 にする）"""
    if not settings.METRICS_TOKEN:
        return "METRICS_TOKEN を設定してください"
    if len(settings.METRICS_TOKEN) < MIN_TOKEN_LENGTH:
        return f"METRICS_TOKEN が短すぎます（{MIN_TOKEN_LENGTH} 文字以上にしてください）"
    return None


def startup_log(log: logging.Logger) -> None:
    """起動時に 1 回。有効なのにトークンが無い・短いときは知らせる（値は出さない）"""
    if settings.METRICS_ENABLED and settings.METRICS_TOKEN and len(settings.METRICS_TOKEN) < MIN_TOKEN_LENGTH:
        log.warning("METRICS_TOKEN が %d 文字未満のため、/api/metrics は 503 を返します"
                    "（openssl rand -hex 32 などで作った値を .env に設定してください）", MIN_TOKEN_LENGTH)
    elif settings.METRICS_ENABLED and not settings.METRICS_TOKEN:
        log.warning("METRICS_ENABLED=true ですが METRICS_TOKEN が未設定のため、/api/metrics は 503 を返します"
                    "（openssl rand -hex 32 などで作った 24 文字以上の値を .env に設定してください）")
    elif settings.METRICS_ENABLED:
        log.info("外部の監視システム向けの出力（/api/metrics）が有効です")


# ---------------------------------------------------------------- 書式


def _escape_label(v: object) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _escape_help(v: str) -> str:
    return v.replace("\\", "\\\\").replace("\n", "\\n")


def _num(v: float) -> str:
    if isinstance(v, bool):
        return "1" if v else "0"
    return str(v) if isinstance(v, int) else repr(round(float(v), 3))


class Registry:
    """名前ごとに HELP・TYPE を 1 回だけ出し、系列を並べる"""

    def __init__(self) -> None:
        self._order: list[str] = []
        self._meta: dict[str, tuple[str, str]] = {}
        self._rows: dict[str, list[tuple[dict[str, object], float]]] = {}

    def add(self, name: str, help_text: str, value: float, labels: dict[str, object] | None = None,
            kind: str = "gauge") -> None:
        if name not in self._meta:
            self._order.append(name)
            self._meta[name] = (help_text, kind)
            self._rows[name] = []
        self._rows[name].append((labels or {}, value))

    def render(self) -> str:
        out: list[str] = []
        for name in self._order:
            help_text, kind = self._meta[name]
            out.append(f"# HELP {name} {_escape_help(help_text)}")
            out.append(f"# TYPE {name} {kind}")
            for labels, value in self._rows[name]:
                lab = ",".join(f'{k}="{_escape_label(v)}"' for k, v in labels.items())
                out.append(f"{name}{{{lab}}} {_num(value)}" if lab else f"{name} {_num(value)}")
        return "\n".join(out) + "\n"


# ---------------------------------------------------------------- 集計


def _age(at: datetime | None, now: datetime) -> float | None:
    if at is None:
        return None
    if at.tzinfo is not None:
        at = at.astimezone(UTC).replace(tzinfo=None)
    return max(0.0, (now - at).total_seconds())


def _parse(value) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if value else None
    except (TypeError, ValueError):
        return None


def add_components(reg: Registry, components: list, now: datetime) -> None:
    """システム状態の各項目（項目が増えても追従する）と、項目の詳細から取れる数値"""
    for c in components:
        reg.add("netconfig_component_status",
                "システム状態の項目ごとの状態（0=正常 1=注意 2=異常 -1=確認できない・対象外）",
                STATUS_VALUE.get(c.status, -1), {"component": c.key})
    by_key = {c.key: c for c in components}
    collect = by_key.get("collect")
    if collect:
        age = _age(_parse(collect.detail.get("last_success")), now)
        if age is not None:
            reg.add("netconfig_collect_last_success_age_seconds",
                    "全機器のうち最も新しい、コンフィグ収集の成功からの経過秒", age)
        if "devices" in collect.detail:  # SYSTEM_STALE_DAYS が 0（確認しない）のときは出さない
            reg.add("netconfig_collect_stale_devices",
                    "SYSTEM_STALE_DAYS 日以上収集できていない有効な機器の数（システム状態の「収集の状況」と同じ基準）",
                    len(collect.detail["devices"]))
    backup = by_key.get("backup")
    if backup:
        ok = (backup.detail.get("last_success") or {}).get("at")
        age = _age(_parse(ok), now)
        if age is not None:
            reg.add("netconfig_backup_last_success_age_seconds", "最後に成功したバックアップからの経過秒", age)
    disk = by_key.get("disk")
    if disk and disk.detail.get("volumes"):
        reg.add("netconfig_disk_free_ratio", "保存先のディスクの空きの割合（0〜1。複数あるときは最も少ないもの）",
                min(v["free_pct"] for v in disk.detail["volumes"]) / 100)
    cert = by_key.get("cert")
    if cert and "days_left" in cert.detail:
        reg.add("netconfig_cert_days_left", "HTTPS の証明書の期限までの日数（切れていれば負の数）", cert.detail["days_left"])


async def _count(db: AsyncSession, q) -> int:
    return int((await db.execute(q)).scalar_one() or 0)


async def add_database(reg: Registry, db: AsyncSession, now: datetime) -> None:
    """DB の集計。ダッシュボードと同じ数え方。1 つの塊が失敗しても、ほかの塊は出す"""
    from app.api.config_baselines import count_baselines
    from app.api.config_reviews import count_unexpected, count_unreviewed
    from app.services import maintenance, ping_monitor

    async def part(name, fn):
        try:
            # PostgreSQL は SQL が失敗するとトランザクションが失敗の状態になる。後ろまで落ちないよう塊ごとに SAVEPOINT で包む
            async with db.begin_nested():
                await fn()
        except Exception:  # noqa: BLE001 - 1 つの集計の失敗で、ほかの値まで出せなくならないようにする
            logger.warning("メトリクスの集計に失敗しました（%s）", name, exc_info=True)

    async def devices():
        total = await _count(db, select(func.count()).select_from(Device))
        active = await _count(db, select(func.count()).select_from(Device).where(Device.is_active.is_(True)))
        for state, n in (("all", total), ("active", active), ("inactive", total - active)):
            reg.add("netconfig_devices", "登録している機器の数（state: all=全体 active=有効 inactive=無効）", n,
                    {"state": state})
        # 収集の失敗・未収集（有効な機器。ダッシュボードと同じ関数 services/overview.py で数える）
        rows = (await db.execute(select(Device))).scalars().all()
        last = await overview.latest_collect_logs(db)
        ids = [d.id for d in rows if d.is_active]
        reg.add("netconfig_collect_failing_devices", "直近の収集に失敗している有効な機器の数",
                sum(1 for i in ids if i in last and last[i].status != "success"))
        reg.add("netconfig_collect_never_devices", "一度も収集していない有効な機器の数", sum(1 for i in ids if i not in last))
        if settings.STARTUP_CHECK_ENABLED:
            reg.add("netconfig_startup_unsaved_devices", "保存し忘れ（startup と running の不一致）の機器の数",
                    overview.startup_counts(rows)[1])

    async def compliance():
        fails = await overview.compliance_failures(db)
        violations, devs = len(fails), len({d for d, _ in fails})
        reg.add("netconfig_compliance_violations", "コンプライアンス違反の件数（有効なルール）", violations)
        reg.add("netconfig_compliance_violating_devices", "コンプライアンス違反のある機器の数", devs)

    async def changes():
        reg.add("netconfig_baseline_drift_devices", "基準の世代からずれている機器の数", (await count_baselines(db))["drift"])
        reg.add("netconfig_changes_unreviewed", "未確認の変更の数（CHANGE_REVIEW_DAYS 日以内）",
                await count_unreviewed(db, settings.CHANGE_REVIEW_DAYS))
        reg.add("netconfig_changes_unexpected", "「想定外」を付けた変更の数", await count_unexpected(db))

    async def ping():
        items, _ = await ping_monitor.monitored_items(db)
        reg.add("netconfig_ping_monitor_targets", "Ping の常時監視の対象の数（無効な機器を除く）", len(items))
        try:
            raw = await login_limit.client().hgetall(ping_monitor.STATE_KEY)
        except Exception:  # noqa: BLE001 - Redis に届かなければ「応答なし」の数だけ出さない
            return
        import json
        keys = {it.key for it in items}
        down = 0
        for k, v in (raw or {}).items():
            key = k.decode() if isinstance(k, bytes) else k
            try:
                state = json.loads(v)
            except (ValueError, TypeError):
                continue
            down += key in keys and bool(state.get("down"))
        reg.add("netconfig_ping_monitor_down", "Ping の常時監視で「応答なし」になっている対象の数", down)

    async def windows():
        reg.add("netconfig_maintenance_windows_active", "いま実施中のメンテナンス時間帯の数（対象が空のものを除く）",
                len(await maintenance.active_windows(db, now)))

    for name, fn in (("devices", devices), ("compliance", compliance), ("changes", changes), ("ping", ping),
                     ("maintenance", windows)):
        await part(name, fn)


async def build(db: AsyncSession, version: str) -> str:
    """全体の集計と書式。DB・Redis に届かなくても、up と届く項目だけを返す"""
    now = utcnow()
    reg = Registry()
    reg.add("netconfig_up", "このアプリが応答している（常に 1。DB・Redis の状態は netconfig_component_status で見る）", 1)
    reg.add("netconfig_info", "バージョンの情報（値は常に 1）", 1, {"version": version})
    components = await system_service.collect_status(db, now)
    add_components(reg, components, now)
    if any(c.key == "db" and c.status == "ok" for c in components):
        await add_database(reg, db, now)
    return reg.render()


# ---------------------------------------------------------------- 結果を覚える

_cache: dict = {"at": 0.0, "text": None}
_lock = asyncio.Lock()


def reset_cache() -> None:
    """覚えた結果を捨てる（テスト用。イベントループをまたいで同じ Lock を使わないよう、Lock も作り直す）"""
    global _lock
    _cache.update(at=0.0, text=None)
    _lock = asyncio.Lock()


def _minimal() -> str:
    reg = Registry()
    reg.add("netconfig_up", "このアプリが応答している（常に 1。DB・Redis の状態は netconfig_component_status で見る）", 1)
    return reg.render()


async def get_text(db: AsyncSession, version: str) -> str:
    """CACHE_SEC 秒以内に集計した結果があればそれを返す。同時の要求は 1 回の集計を待つ（二重に集計しない）"""
    fresh = _cache["text"] is not None and time.monotonic() - _cache["at"] < CACHE_SEC
    if fresh:
        return _cache["text"]
    async with _lock:
        if _cache["text"] is not None and time.monotonic() - _cache["at"] < CACHE_SEC:
            return _cache["text"]
        try:
            text = await asyncio.wait_for(build(db, version), COLLECT_TIMEOUT_SEC)
        except Exception:  # noqa: BLE001 - 集計が丸ごと失敗しても、アプリが生きていることは伝える
            logger.warning("メトリクスの集計に失敗しました", exc_info=True)
            text = _minimal()
        _cache.update(at=time.monotonic(), text=text)
        return text
