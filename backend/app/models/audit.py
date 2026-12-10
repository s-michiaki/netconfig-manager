import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.timeutil import utcnow
from app.models.base import Base


class AuditLog(Base):
    """操作履歴（誰が・いつ・何をしたか）

    機器やユーザーが削除されても履歴が残るよう、外部キーは張らずに名前も一緒に保存する
    """

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_at", "at"), Index("ix_audit_logs_chain_seq", "chain_seq"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)  # 例: device.update（一覧は app/services/audit.py）
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    target_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON（秘密情報は含めない）
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    # ハッシュの連鎖（改ざん検知。services/audit_chain.py）。書き込みのときは空のまま（NULL）で、worker があとから
    # 順番（1, 2, 3, …）とハッシュを埋める。0 = この仕組みを入れる前の記録（連鎖の対象外。ハッシュは NULL のまま）
    chain_seq: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    chain_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AuditChainState(Base):
    """監査ログの連鎖と転送の状態（1 行だけ。id = 1）。Redis ではなく DB に持つ（消えると再送・取りこぼしになるため）"""

    __tablename__ = "audit_chain_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    chained_seq: Mapped[int] = mapped_column(BigInteger, default=0)  # 最後にハッシュを埋めた行の順番
    chained_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)  # その行のハッシュ
    chained_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # アンカー: 保持期間の削除で消えた先頭の直前（最後に消した行）の順番とハッシュ。検証はここから始める
    anchor_seq: Mapped[int] = mapped_column(BigInteger, default=0)
    anchor_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # 検証で見つかった問題を調べ終えて「確認済み」として受け入れた順番（verify_audit --accept）。ここまでの行は、
    # アンカーより前でも消えずに残っていてよい（保持期間の削除で消える）
    accepted_seq: Mapped[int] = mapped_column(BigInteger, default=0)
    legacy_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # 対象外（0）の記録の最も新しい時刻
    sent_seq: Mapped[int] = mapped_column(BigInteger, default=0)  # syslog へ送り終えた順番
    sent_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    send_error: Mapped[str | None] = mapped_column(String(500), nullable=True)  # 最後の送信の失敗（成功すると空）
    send_error_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    dropped_unsent: Mapped[int] = mapped_column(BigInteger, default=0)  # 送る前に保持期間の削除で消えた件数（累計）
    verify_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # 定期的な検証の最後の実行
    verify_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    verify_result: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON（範囲・見つかった問題の一部）


class TerminalSession(Base):
    """SSH ターミナルのセッション。画面出力は asciicast v2 形式のファイルに記録する"""

    __tablename__ = "terminal_sessions"
    __table_args__ = (Index("ix_terminal_sessions_started_at", "started_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    device_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    device_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    device_host: Mapped[str | None] = mapped_column(String(256), nullable=True)
    via: Mapped[str | None] = mapped_column(String(128), nullable=True)  # 経由した踏み台
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    end_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)  # 終了の理由（人が読む短い説明）
    # 終了の理由の種類（services/terminal_end.py の定数）。NULL はこの版より前の記録か、終了を記録できなかったもの
    end_kind: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    log_file: Mapped[str | None] = mapped_column(String(256), nullable=True)  # TERMINAL_LOG_PATH からの相対パス
    bytes_out: Mapped[int] = mapped_column(BigInteger, default=0)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)  # 上限に達して記録を打ち切った
    cols: Mapped[int] = mapped_column(Integer, default=120)
    rows: Mapped[int] = mapped_column(Integer, default=40)
