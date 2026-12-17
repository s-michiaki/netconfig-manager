"""メール通知の送信設定（メールサーバー）。システム全体で 1 件（id = "default"）

auth（認証方式）
  none        : 認証しない（社内のリレー）
  password    : SMTP Auth（ユーザー名＋パスワード。アプリパスワードを含む）
  microsoft   : Microsoft 365 の OAuth 2.0（アプリの登録＋client credentials。username は送信に使うメールボックス）
  google_sa   : Google Workspace のサービスアカウント（ドメイン全体の委任。username は送信者として振る舞うユーザー）
  google_user : Google アカウントの同意（OAuth クライアント＋更新用トークン。個人の Gmail でも使える）

パスワード・クライアントシークレット・サービスアカウントの鍵・更新用トークンは DEVICE_ENCRYPTION_KEY で暗号化して保存する
"""
import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.crypto import EncryptedString, EncryptedText
from app.core.timeutil import utcnow
from app.models.base import Base

AUTH_TYPES = ("none", "password", "microsoft", "google_sa", "google_user")
SECURITY_TYPES = ("starttls", "ssl", "none")


class MailServer(Base):
    __tablename__ = "mail_server"

    id: Mapped[str] = mapped_column(String(16), primary_key=True, default="default")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auth: Mapped[str] = mapped_column(String(16), nullable=False, default="password")
    host: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=587)
    security: Mapped[str] = mapped_column(String(16), nullable=False, default="starttls")
    verify_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)  # 証明書を確認する
    username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    password: Mapped[str | None] = mapped_column(EncryptedString(1024), nullable=True)
    from_address: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    from_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    subject_prefix: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # 宛先に使えるドメイン（カンマ区切り。空なら制限しない）。閲覧者も自分の宛先を登録できるため、社外へ送らせない
    allowed_domains: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Microsoft 365
    ms_tenant_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ms_client_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ms_client_secret: Mapped[str | None] = mapped_column(EncryptedString(1024), nullable=True)
    # Google（サービスアカウントの鍵の JSON、または OAuth クライアント＋更新用トークン）
    google_sa_json: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    google_client_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    google_client_secret: Mapped[str | None] = mapped_column(EncryptedString(1024), nullable=True)
    google_refresh_token: Mapped[str | None] = mapped_column(EncryptedString(2048), nullable=True)
    google_authorized_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class MailAddressVerification(Base):
    """通知のメールの宛先の確認（#30）。利用者とアドレスの組ごとに 1 行

    利用者の通知設定（owner_type = user）の宛先だけが対象。グループの通知設定は管理者だけが変えられるので確認しない
    （services/mail_verify.py）。確認のトークンは SHA-256 のハッシュだけを保存する（生の値はメールの中だけ）。
    status: pending（確認待ち）/ verified（確認済み）。verified_via: mail（本人が確認）/ admin（管理者が登録）/
    admin_ok（管理者が、ほかの利用者の宛先を確認済みにした。v1.81.0）/ migration（0046 で既存の宛先を確認済みにした）
    """

    __tablename__ = "mail_address_verifications"
    __table_args__ = (UniqueConstraint("user_id", "address", name="uq_mail_verify_user_address"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", name="fk_mail_verify_user_id", ondelete="CASCADE"), nullable=False
    )
    address: Mapped[str] = mapped_column(String(254), nullable=False, index=True)  # 小文字にそろえた値
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    verified_via: Mapped[str | None] = mapped_column(String(16), nullable=True)
    token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    send_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # 最後に確認のメールを送れなかった理由（送れたら NULL。保存の応答のあとに送るので、画面の再読み込みで見せる）
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class MailVerifySend(Base):
    """確認のメールを送った記録（回数・間隔の制限に使う。2 日より古いものは送るときに消す）

    利用者やアドレスの行（mail_address_verifications）を消しても残す（宛先を消して登録し直すことで、制限を外させない）
    """

    __tablename__ = "mail_verify_sends"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    # 制限を数えるときのアドレス（mail_verify.limit_key。ローカル部の + から後ろを除いた値）
    address: Mapped[str] = mapped_column(String(254), nullable=False, index=True)
    sent_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)
