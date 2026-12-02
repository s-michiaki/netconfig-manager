"""機器パスワード等をDBに暗号化して保存するための型

鍵は .env の DEVICE_ENCRYPTION_KEY（今の鍵）と DEVICE_ENCRYPTION_KEY_OLD（入れ替える前の鍵。カンマ区切りで複数）。
- 暗号化: 常に今の鍵
- 復号  : 今の鍵 → 古い鍵の順に試す（MultiFernet）。古い鍵が無ければ今までどおり今の鍵だけ
古い鍵で暗号化されたデータを今の鍵で暗号化し直すのは app/tools/rotate_key.py（docs/operations.md「暗号鍵の入れ替え」）
"""
import hashlib
import hmac
import logging

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sqlalchemy import String, Text
from sqlalchemy.types import TypeDecorator

from app.core.config import settings

logger = logging.getLogger(__name__)

_PREFIX = "enc:"
_fernet: Fernet
_old: list[Fernet] = []
_multi: MultiFernet
_current_raw = ""
_old_raw: list[str] = []


def configure(current: str, old: list[str] | tuple[str, ...] = ()) -> list[str]:
    """使う鍵を決める（起動時は .env の値。テストは差し替えたあと、必ず元の値で呼び直す）。

    今の鍵と同じ値の古い鍵は外す（外した注意の文を返す。鍵の値は文に入れない）
    """
    global _fernet, _old, _multi, _current_raw, _old_raw
    notes = []
    olds = []
    for i, k in enumerate(old, 1):
        if k == current:
            notes.append(f"DEVICE_ENCRYPTION_KEY_OLD の {i} 番目の鍵は今の DEVICE_ENCRYPTION_KEY と同じなので使いません")
        elif k not in olds:
            olds.append(k)
    _fernet = Fernet(current.encode())
    _old = [Fernet(k.encode()) for k in olds]
    _multi = MultiFernet([_fernet, *_old])
    _current_raw, _old_raw = current, olds
    return notes


for _note in configure(settings.DEVICE_ENCRYPTION_KEY, settings.device_old_keys):
    logger.warning(_note)


def keys_id() -> str:
    """今の鍵の組み合わせ（今の鍵と古い鍵の並び）の印。鍵そのものは分からない形（今の鍵を鍵とした HMAC-SHA256）。
    rotate_key の結果が、どの設定で数えたものかを見分けるのに使う（システム状態）"""
    msg = "\n".join(["netconfig-key-rotation", *_old_raw]).encode()
    return hmac.new(_current_raw.encode(), msg, hashlib.sha256).hexdigest()


def old_key_count() -> int:
    """使っている古い鍵の数（0 なら入れ替えの途中ではない）"""
    return len(_old)


def encrypt(value: str) -> str:
    return _PREFIX + _fernet.encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    if not is_encrypted(value):
        # 旧バージョンで平文保存された値（起動時に暗号化へ移行される）
        return value
    return _multi.decrypt(value[len(_PREFIX):].encode()).decode()


def encrypt_line(text: str) -> str:
    """1行分のテキストを暗号化する（改行を含まない ASCII のトークンになる）。ターミナルの記録用"""
    return _fernet.encrypt(text.encode()).decode()


def decrypt_line(token: str) -> str:
    return _multi.decrypt(token.strip().encode()).decode()


def is_encrypted(value: str) -> bool:
    return value.startswith(_PREFIX)


# ---------------------------------------------------------------- 鍵の入れ替え（app/tools/rotate_key.py）

CURRENT, OLD, INVALID = "current", "old", "invalid"


def rotate_token(token: str) -> tuple[str, str | None]:
    """Fernet のトークン（enc: を除いたもの）がどの鍵のものかを調べ、古い鍵なら今の鍵で暗号化し直す。

    (CURRENT, None) / (OLD, 今の鍵のトークン) / (INVALID, None) を返す。作った時刻（トークンの時刻）は元のまま。
    中身（復号した値）は返さない・記録しない
    """
    raw = token.strip().encode()
    try:
        _fernet.decrypt(raw)
        return CURRENT, None
    except InvalidToken:
        pass
    for f in _old:
        try:
            data = f.decrypt(raw)
        except InvalidToken:
            continue
        return OLD, _fernet.encrypt_at_time(data, f.extract_timestamp(raw)).decode()
    return INVALID, None


def rotate_value(value: str) -> tuple[str, str | None]:
    """DB の列の値（enc:…）の版。平文（enc: で始まらない旧データ）は鍵と関係が無いので ("plain", None)"""
    if not is_encrypted(value):
        return "plain", None
    state, new = rotate_token(value[len(_PREFIX):])
    return state, (_PREFIX + new) if new else None


class EncryptedString(TypeDecorator):
    """書き込み時に Fernet で暗号化、読み込み時に復号する文字列カラム"""

    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return encrypt(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return decrypt(value)


class EncryptedText(EncryptedString):
    """長い値（SSH秘密鍵など）用。暗号化後の長さに上限が無い TEXT カラム"""

    impl = Text
    cache_ok = True
