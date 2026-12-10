# 全モデルをここで読み込み、Base.metadata に登録する
# （base.py から device.py を import すると循環importになるため、ここに集約）
from app.models.activity import ActivityLog
from app.models.api_token import ApiToken
from app.models.audit import AuditChainState, AuditLog, TerminalSession
from app.models.base import Base
from app.models.command_run import CommandResult, CommandRun
from app.models.compliance import ComplianceException, ComplianceResult, ComplianceRule
from app.models.device import (
    CollectLog,
    ConfigBaseline,
    ConfigComment,
    ConfigReview,
    ConfigSnapshot,
    CredentialProfile,
    Device,
    DeviceGroup,
    DeviceTag,
    JumpHost,
    Schedule,
    ScheduleTag,
    Tag,
)
from app.models.ignore_rule import ConfigIgnoreRule
from app.models.mail import MailAddressVerification, MailServer, MailVerifySend
from app.models.maintenance import MaintenanceWindow, MaintenanceWindowTag
from app.models.monitoring import FwHitStatus, FwRuleHit, IfSample, MonInterface, SnmpSetting
from app.models.notification import NotificationSetting, NotificationSettingTag, ReportSend, UserGroup, UserGroupMember
from app.models.ping import PingMonitor, PingResult, PingTarget
from app.models.topology import TopologyMap
from app.models.user import User
from app.models.vuln import EolDate, VulnAdvisory, VulnMatch, VulnSource

__all__ = [
    "ActivityLog",
    "ApiToken",
    "AuditChainState",
    "AuditLog",
    "Base",
    "CollectLog",
    "CommandResult",
    "CommandRun",
    "ComplianceException",
    "ComplianceResult",
    "ComplianceRule",
    "ConfigBaseline",
    "ConfigComment",
    "ConfigIgnoreRule",
    "ConfigReview",
    "ConfigSnapshot",
    "CredentialProfile",
    "Device",
    "DeviceGroup",
    "DeviceTag",
    "EolDate",
    "FwHitStatus",
    "FwRuleHit",
    "IfSample",
    "JumpHost",
    "MailAddressVerification",
    "MailServer",
    "MailVerifySend",
    "MaintenanceWindow",
    "MaintenanceWindowTag",
    "MonInterface",
    "NotificationSetting",
    "NotificationSettingTag",
    "PingMonitor",
    "PingResult",
    "PingTarget",
    "ReportSend",
    "Schedule",
    "ScheduleTag",
    "SnmpSetting",
    "Tag",
    "TerminalSession",
    "TopologyMap",
    "User",
    "UserGroup",
    "UserGroupMember",
    "VulnAdvisory",
    "VulnMatch",
    "VulnSource",
]
