"""SSHホスト鍵の検証（Paramiko / Netmiko 共通）

- known_hosts は backend と worker で共有するボリュームに置く
- 鍵が登録済みで一致しない場合は BadHostKeyException（中間者攻撃対策）
- 未登録ホストは SSH_HOST_KEY_POLICY に従い、tofu なら記録して接続、strict なら拒否
- 踏み台経由の機器は、踏み台ごとに別の名前（`jump-<踏み台の ID>/[host]:port`）で記録する。
  拠点ごとに別の踏み台の先に同じ `10.0.0.1:22` があっても、互いの鍵と比べて「一致しない」にならない。
  この版より前の記録（踏み台の区別なし。`[host]:port`）しか無い機器は、その記録と比べ、一致して接続できたら踏み台ごとの
  名前でも記録する（引き継ぎ）。一致しなければ今までどおり拒否する（strict でも、引き継ぎで「未登録」にはならない）
- TOFU で新しく登録したら、指紋などを take_events() で取り出せる形でためる（呼び出し側がアクティビティ・監査ログに残す）
- 管理画面（api/hostkeys.py）向けに、行の一覧（list_entries）と削除（remove_entries）を持つ。
  削除は一時ファイルに書いてから置き換える。追記と削除は同じロック（known_hosts そのものへの flock）で順番にし、
  置き換えのあいだ待っていた追記は、ロックを取ったあと開いたファイルが置き換え前のもの（別の inode）なら開き直す（行を失わない）
"""
import base64
import binascii
import fcntl
import hashlib
import hmac
import logging
import os
import re
import stat
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

import paramiko

from app.core.config import settings

logger = logging.getLogger(__name__)

MAX_PENDING_EVENTS = 1000  # 取り出されないままの記録の上限（取り出す処理が無い経路でも増え続けないように）


class UnknownHostKeyError(paramiko.SSHException):
    pass


def _known_hosts_path() -> Path:
    return Path(settings.SSH_KNOWN_HOSTS)


def host_key_name(host: str, port: int) -> str:
    """Paramiko が known_hosts を引くときの名前（22 番なら host、それ以外は [host]:port）"""
    return host if port == 22 else f"[{host}]:{port}"


def scoped_name(jump_id: str, name: str) -> str:
    """踏み台経由の機器の記録の名前"""
    return f"jump-{jump_id}/{name}"


def fingerprint(key: paramiko.PKey) -> str:
    """OpenSSH と同じ形の指紋（SHA256:...）"""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


@contextmanager
def _locked(path: Path):
    """known_hosts を開いて排他ロックを取る（追記・削除で共通）。

    削除は一時ファイルへの置き換えなので、ロックを待っているあいだにファイルが置き換わることがある。
    ロックを取れたら、開いたものがいまのパスのファイル（同じ inode）かを確かめ、違えば開き直す
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    while True:
        # バイトのまま扱う（UTF-8 でない行・改行の書き方を変えない）
        f = open(path, "a+b")  # noqa: SIM115 ロックを持ったまま呼び出し側へ渡すため
        try:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                now = os.stat(path)
            except FileNotFoundError:
                now = None
            held = os.fstat(f.fileno())
            if now is not None and (now.st_ino, now.st_dev) == (held.st_ino, held.st_dev):
                break
        except BaseException:
            f.close()
            raise
        f.close()  # 置き換え前のファイルだった（閉じるとロックも外れる）
    try:
        yield f
    finally:
        try:
            f.flush()  # 書いた分は、ロックを外す前にファイルへ（外してから書くと、置き換えと入れ違って失われる）
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
            f.close()


def _append_known_host(hostname: str, key: paramiko.PKey) -> None:
    line = f"{hostname} {key.get_name()} {key.get_base64()}\n".encode()
    # 複数ワーカーから同時に追記されても壊れないようにロックする
    with _locked(_known_hosts_path()) as f:
        f.seek(0)
        data = f.read()
        # 同じ行が既にあるかは行ごとに比べる（ファイル全体への部分一致だと、`jump-<ID>/10.0.0.1 …` や `110.0.0.1 …` の
        # 中の `10.0.0.1 …` を「ある」と取り違え、直接の記録が書かれず毎回 TOFU の新規登録になる）
        want = line.rstrip(b"\n")
        if all(raw.strip() != want for raw, _sep in _lines(data)):
            # 手で直して最後の改行が無いファイルでも、前の行とつながらないように
            f.write((b"\n" if data and not data.endswith((b"\n", b"\r")) else b"") + line)


def _stored_keys() -> paramiko.HostKeys:
    path = _known_hosts_path()
    return paramiko.HostKeys(str(path)) if path.is_file() else paramiko.HostKeys()


# ---------------------------------------------------------------- TOFU の記録

_events: list[dict] = []
_events_mu = threading.Lock()


def _push_event(event: dict) -> None:
    with _events_mu:
        if len(_events) < MAX_PENDING_EVENTS:
            _events.append(event)


def take_events(match=None) -> list[dict]:
    """TOFU で新しく登録した鍵の記録を取り出す（取り出したものは消える）。秘密の値は含まない。

    match: 取り出す記録を選ぶ関数（API のプロセスで、同時に動くほかの接続の記録を取らないように）。None ならすべて
    """
    with _events_mu:
        out = [e for e in _events if match is None or match(e)]
        _events[:] = [e for e in _events if not (match is None or match(e))]
    return out


class HostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """known_hosts の検証の設定と、存在しないホストの扱い

    jump_id: 踏み台経由の機器のとき、その踏み台の ID。prepare() でクライアントへ「比べる鍵」（踏み台ごとの記録。無ければ
    以前の版の記録）だけを入れ、比べるのは Paramiko 本体に任せる（鍵の種類の選び方・不一致の判定は今までどおり）。
    以前の記録で接続できたときは after_connect() で踏み台ごとの名前でも記録する（引き継ぎ。比べて一致した鍵だけ）
    context: TOFU の記録に添える情報（機器の ID・名前、踏み台の名前など。秘密の値は入れない）
    """

    def __init__(self, jump_id: str | None = None, context: dict | None = None):
        self.jump_id = jump_id
        self.context = dict(context or {})
        self._migrate_to: str | None = None

    def prepare(self, client: paramiko.SSHClient, host: str, port: int) -> None:
        if not self.jump_id:
            path = _known_hosts_path()
            if path.is_file():
                client.load_host_keys(str(path))
            return
        name = host_key_name(host, port)
        scoped = scoped_name(self.jump_id, name)
        stored = _stored_keys()
        known = stored.lookup(scoped)
        if known is None:
            known = stored.lookup(name)  # 以前の版の記録（踏み台の区別なし）
            self._migrate_to = scoped if known is not None else None
        for key_type in (known.keys() if known is not None else ()):
            client.get_host_keys().add(name, key_type, known[key_type])

    def after_connect(self, client: paramiko.SSHClient) -> None:
        """接続（ホスト鍵の照合）が済んだあとに呼ぶ。以前の記録で照合できた鍵を、踏み台ごとの名前でも記録する"""
        if self._migrate_to is None:
            return
        transport = client.get_transport()
        key = transport.get_remote_server_key() if transport is not None else None
        if key is not None:
            _append_known_host(self._migrate_to, key)
            logger.info("ホスト鍵の記録を踏み台ごとの名前へ引き継ぎました: %s", self._migrate_to)
        self._migrate_to = None

    def missing_host_key(self, client, hostname, key):
        record_as = scoped_name(self.jump_id, hostname) if self.jump_id else hostname
        fp = fingerprint(key)
        if settings.SSH_HOST_KEY_POLICY == "strict":
            raise UnknownHostKeyError(
                f"未登録のホスト鍵です ({record_as} {key.get_name()} {fp})。"
                f"{settings.SSH_KNOWN_HOSTS} に登録してください。"
            )
        logger.warning("新しいホスト鍵を登録しました: %s %s %s", record_as, key.get_name(), fp)
        _append_known_host(record_as, key)
        client.get_host_keys().add(hostname, key.get_name(), key)
        _push_event({**self.context, "host": hostname, "recorded_as": record_as, "key_type": key.get_name(),
                     "fingerprint": fp})


def load_known_hosts(client: paramiko.SSHClient, jump_id: str | None = None, host: str | None = None, port: int = 22,
                     context: dict | None = None) -> HostKeyPolicy:
    """クライアントにホスト鍵の検証を設定する。踏み台経由の機器は jump_id と機器の host・port を渡し、
    接続のあとに戻り値の after_connect(client) を呼ぶ"""
    policy = HostKeyPolicy(jump_id if host else None, context)
    policy.prepare(client, host or "", port)
    client.set_missing_host_key_policy(policy)
    return policy


def describe_ssh_error(e: Exception) -> str:
    """利用者向けに内部情報を出しすぎないエラーメッセージを返す"""
    if isinstance(e, paramiko.BadHostKeyException):
        return "ホスト鍵が登録済みのものと一致しません（機器の入れ替え、または中間者攻撃の可能性）"
    if isinstance(e, UnknownHostKeyError):
        return str(e)
    if isinstance(e, paramiko.AuthenticationException):
        return "認証に失敗しました"
    if isinstance(e, TimeoutError) or "timed out" in str(e).lower():
        return "接続がタイムアウトしました"
    if isinstance(e, (OSError, paramiko.SSHException)):
        return f"接続できませんでした ({type(e).__name__})"
    return "接続に失敗しました"


# ---------------------------------------------------------------- 一覧・削除（管理画面）
#
# 行の読み方は paramiko（HostKeys.load）に合わせる:
# - 改行は \n・\r\n・\r だけ（テキストモードの読み込み）。U+2028・\x85・\x0c などでは分けない
# - 前後の空白を除き、空行と # で始まる行は飛ばす。欄は 1 つの空白かタブで分ける（連続した空白は空の欄になる）
# - 鍵として読めない行（種類が未知・本文が壊れている・@cert-authority / @revoked の印）は、paramiko も使わない
# 書き換えはバイトのまま行い、変えない行は元のバイト列（改行の書き方も）のまま書き戻す

HASHED_PREFIX = "|1|"  # ssh-keygen -H でハッシュ化した名前
_BRACKET_RE = re.compile(r"^\[(?P<host>[^\]]+)\]:(?P<port>\d{1,5})$")
_JUMP_RE = re.compile(r"^jump-(?P<jump>[^/\s]+)/(?P<rest>.+)$")
_NEWLINE_RE = re.compile(rb"(\r\n|\r|\n)")
_FIELD_RE = re.compile(" |\t")
MARKER = "marker"  # @cert-authority・@revoked の行
BAD = "bad"  # 読めない行


def split_name(name: str) -> tuple[str | None, str, int]:
    """記録の名前を (踏み台の ID, ホスト, ポート) に分ける。`jump-<ID>/[host]:port`・`[host]:port`・`host`（22 番）"""
    jump_id = None
    m = _JUMP_RE.match(name)
    if m:
        jump_id, name = m.group("jump"), m.group("rest")
    b = _BRACKET_RE.match(name)
    if b and 1 <= int(b.group("port")) <= 65535:
        return jump_id, b.group("host"), int(b.group("port"))
    return jump_id, name, 22


def _lines(data: bytes) -> list[tuple[bytes, bytes]]:
    """(行, 改行) の並び。最後の行に改行が無ければ改行は b"" """
    parts = _NEWLINE_RE.split(data)
    out = [(parts[i], parts[i + 1] if i + 1 < len(parts) else b"") for i in range(0, len(parts), 2)]
    if out and out[-1] == (b"", b""):
        out.pop()
    return out


def _parse_line(raw: bytes) -> tuple[list[str], str, str] | str | None:
    """1 行を (名前の一覧, 鍵の種類, 指紋) に。空行・コメントは None、印の行は MARKER、paramiko が読まない行は BAD"""
    line = raw.decode("utf-8", "surrogateescape").strip()
    if not line or line[0] == "#":
        return None
    if line[0] == "@":
        return MARKER
    try:
        entry = paramiko.hostkeys.HostKeyEntry.from_line(line)
    except Exception:  # noqa: BLE001 paramiko が読めない行（読み込みでは飛ばされる）
        return BAD
    if entry is None:
        return BAD
    names, key_type, b64 = _FIELD_RE.split(line)[:3]
    try:
        blob = base64.decodebytes(b64.encode())  # paramiko と同じ（緩い）復号
    except (binascii.Error, ValueError):
        return BAD
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return names.split(","), key_type, fp


def _read_bytes() -> bytes:
    path = _known_hosts_path()
    return path.read_bytes() if path.is_file() else b""


class Listing(NamedTuple):
    items: list[dict]
    skipped: int  # 読めずに飛ばした行
    markers: int  # @cert-authority / @revoked の行
    non_utf8: int  # UTF-8 として読めない行（paramiko はファイル全体を読めず、すべての接続が失敗する）


def list_entries() -> Listing:
    """known_hosts の行の一覧と、飛ばした行などの数。鍵の本文は返さない。

    1 行に名前が複数（カンマ区切り）あれば名前ごとに 1 件（pos は行の中の何番目か）。
    ハッシュ化された名前は hashed=True で、ホスト・ポートは None（照合用に hashed_name。API の応答には出さない）
    """
    items: list[dict] = []
    skipped = markers = non_utf8 = 0
    for no, (raw, _sep) in enumerate(_lines(_read_bytes()), start=1):
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            non_utf8 += 1
        parsed = _parse_line(raw)
        if parsed is None:
            continue
        if parsed == MARKER:
            markers += 1
            continue
        if parsed == BAD:
            skipped += 1
            continue
        names, key_type, fp = parsed
        for pos, name in enumerate(names):
            if not name:
                continue
            if name.startswith(HASHED_PREFIX):
                items.append({"line": no, "pos": pos, "name": None, "hashed": True, "jump_id": None, "host": None,
                              "port": None, "key_type": key_type, "fingerprint": fp, "hashed_name": name})
                continue
            jump_id, host, port = split_name(name)
            items.append({"line": no, "pos": pos, "name": name, "hashed": False, "jump_id": jump_id, "host": host,
                          "port": port, "key_type": key_type, "fingerprint": fp})
    return Listing(items, skipped, markers, non_utf8)


def hashed_name_matches(name: str, host: str, port: int, jump_id: str | None = None) -> bool:
    """ハッシュ化された名前が、そのホスト・ポート（踏み台ごとの記録なら jump_id も）の記録か"""
    canonical = host_key_name(host, port)
    return _hashed_matches(name, scoped_name(jump_id, canonical) if jump_id else canonical)


def _hashed_matches(name: str, canonical: str) -> bool:
    """ハッシュ化された名前（|1|salt|hash）が canonical のものか。形の崩れた名前は「一致しない」"""
    parts = name.split("|")
    if len(parts) != 4 or parts[0] or parts[1] != "1":
        return False
    try:
        salt = base64.b64decode(parts[2], validate=True)
        want = base64.b64decode(parts[3], validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(salt) != hashlib.sha1().digest_size:
        return False
    got = hmac.new(salt, canonical.encode("utf-8", "surrogateescape"), hashlib.sha1).digest()
    return hmac.compare_digest(got, want)


def _replace_file(f, path: Path, data: bytes) -> None:
    """一時ファイルに書いてから置き換える（権限はいまのファイルに合わせ、所有者も合わせられれば合わせる）。
    f はロック中のいまのファイル"""
    st = os.fstat(f.fileno())
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), stat.S_IMODE(st.st_mode))
            try:
                os.fchown(out.fileno(), st.st_uid, st.st_gid)
            except PermissionError:
                pass  # ほかの利用者の持ち物のファイル（root 以外で動かしているとき）。権限は合わせてある
            os.fsync(out.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    try:
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def remove_entries(host: str, port: int, key_type: str | None = None, jump_id: str | None = None,
                   legacy: bool = False) -> list[dict]:
    """指定したホスト・ポート（踏み台ごとの記録なら jump_id も）の行を消し、消したもの（名前・種類・指紋）を返す。

    key_type を省くと、そのホストの全種類。legacy=True（jump_id があるときだけ意味を持つ）なら、同じホスト・ポートの
    以前の版の記録（踏み台の区別なし）も消す（消したものは legacy=True）。
    1 行に名前が複数あれば、その名前だけを行から外す（ほかの名前は残す）。同じホストのハッシュ化された名前も消す。
    追記（_append_known_host）と同じロックの中で読み直してから書くので、同時の追記は失われない
    """
    path = _known_hosts_path()
    if not path.is_file():
        return []
    targets = {(jump_id, host, port): False}
    if legacy and jump_id:
        targets[(None, host, port)] = True
    canonical = {(scoped_name(j, host_key_name(h, p)) if j else host_key_name(h, p)): lg
                 for (j, h, p), lg in targets.items()}

    def match(name: str) -> bool | None:
        """消す名前なら、以前の版の記録か（True / False）。消さないなら None"""
        if name.startswith(HASHED_PREFIX):
            return next((lg for c, lg in canonical.items() if _hashed_matches(name, c)), None)
        return targets.get(split_name(name)) if name else None

    removed: list[dict] = []
    with _locked(path) as f:
        f.seek(0)
        out: list[bytes] = []
        for raw, sep in _lines(f.read()):
            parsed = _parse_line(raw)
            if not isinstance(parsed, tuple) or (key_type is not None and parsed[1] != key_type):
                out.append(raw + sep)  # コメント・空行・印・読めない行・ほかの種類は元のまま残す
                continue
            names, kt, fp = parsed
            hits = [match(n) for n in names]
            if all(h is None for h in hits):
                out.append(raw + sep)
                continue
            for n, h in zip(names, hits, strict=True):
                if h is not None:
                    hashed = n.startswith(HASHED_PREFIX)
                    removed.append({"name": None if hashed else n, "hashed": hashed, "legacy": h, "key_type": kt,
                                    "fingerprint": fp})
            keep = [n for n, h in zip(names, hits, strict=True) if h is None]
            if keep:
                line = raw.decode("utf-8", "surrogateescape").strip()
                rest = line[len(_FIELD_RE.split(line, maxsplit=1)[0]):]
                out.append((",".join(keep) + rest).encode("utf-8", "surrogateescape") + sep)
        if removed:
            _replace_file(f, path, b"".join(out))
    for r in removed:
        logger.warning("SSH ホスト鍵の記録を削除しました: %s %s %s", r["name"] or "(ハッシュ化された行)", r["key_type"],
                       r["fingerprint"])
    return removed
