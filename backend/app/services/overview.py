"""ダッシュボード（api/dashboard.py）と外部の監視システム向けの出力（services/metrics.py）が共通で使う集計

数え方が 2 か所でずれないよう、同じ関数から呼ぶ（tests/test_metrics.py が、ダッシュボードの API と数を突き合わせる）
"""
from collections.abc import Iterable

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.compliance import ComplianceResult, ComplianceRule
from app.models.device import CollectLog, Device
from app.services.config_service import PLATFORMS


async def latest_collect_logs(db: AsyncSession) -> dict[str, CollectLog]:
    """機器ごとの最新の収集結果（収集の記録が無い機器は含まない）"""
    latest_at = select(CollectLog.device_id, func.max(CollectLog.started_at).label("at")).group_by(
        CollectLog.device_id).subquery()
    logs = (await db.execute(select(CollectLog).join(
        latest_at, (CollectLog.device_id == latest_at.c.device_id) & (CollectLog.started_at == latest_at.c.at)
    ))).scalars().all()
    return {log.device_id: log for log in logs}


async def compliance_failures(db: AsyncSession) -> list[tuple[str, str]]:
    """違反（有効なルールの fail）の (機器 ID, 重要度)。存在する機器だけ"""
    rows = (await db.execute(
        select(ComplianceResult.device_id, ComplianceRule.severity)
        .join(ComplianceRule, ComplianceRule.id == ComplianceResult.rule_id)
        .join(Device, Device.id == ComplianceResult.device_id)
        .where(ComplianceResult.status == "fail", ComplianceRule.enabled.is_(True))
    )).all()
    return [(d, sev) for d, sev in rows]


def startup_counts(devices: Iterable[Device]) -> tuple[int, int]:
    """保存し忘れの確認の (対象の機種の機器数, 未保存の機器数)。STARTUP_CHECK_ENABLED が false なら未保存は 0"""
    platforms = {k for k, v in PLATFORMS.items() if v.startup_command}
    targets = [d for d in devices if d.platform in platforms]
    unsaved = sum(1 for d in targets if d.startup_state == "unsaved") if settings.STARTUP_CHECK_ENABLED else 0
    return len(targets), unsaved
