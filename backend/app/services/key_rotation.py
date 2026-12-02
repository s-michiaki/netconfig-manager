"""暗号鍵（DEVICE_ENCRYPTION_KEY）の入れ替え: 古い鍵で暗号化されたデータを、今の鍵で暗号化し直す

実行は app/tools/rotate_key.py（コンテナの中で python -m app.tools.rotate_key）。手順は docs/operations.md「暗号鍵の入れ替え」。

対象（DEVICE_ENCRYPTION_KEY で暗号化しているものすべて）
  - DB の列: EncryptedString / EncryptedText の列（app/core/crypto.py。値は「enc:」+ Fernet のトークン）。
    Base.metadata から型で探すので、列を足しても自動で対象になる
  - ファイル: ターミナルの記録（TERMINAL_LOG_PATH の *.cast.enc・*.txt.enc。1 行 = 1 つの Fernet のトークン）
  鍵と関係のないもの（Redis の値・バックアップの gpg・API トークンや予備コードのハッシュ）は対象外

動き
  - 既定は確認だけ（データは書き換えない。確認した結果＝件数だけを Redis に残す）。apply=True で書き換える
  - 今の鍵のものは飛ばす（何度実行してもよい・途中で止まってもやり直せる）
  - DB は BATCH 行ずつ（主キーの順）読み、1 行ずつ「読んだときの値のままなら」書き換える。同時に書き換えられた行は
    触らずに読み直して数え直す（今の鍵 / 古い鍵のまま＝次の実行で処理 / 復号できない）。BATCH 行ごとに commit
    （行のロックを長く持たない）
  - ファイルはバイト列で読み、読める行のトークンだけを差し替える（改行・CR・読めない行は 1 バイトも変えない）。
    一時ファイルに書いて fsync してから置き換え、親ディレクトリも fsync する（途中で失敗しても元のファイルが残る）。
    直前（RECENT_SEC 秒以内）に書かれたファイルと、置き換えの直前に確かめて読んだときから変わっていた（大きさ・更新時刻・
    inode）ファイルは飛ばす（古い鍵のままとして数える）。--apply では、terminal_sessions で終わっていない（ended_at が
    NULL）・始まってから LIVE_HOURS 時間以内のセッションの記録（.cast.enc と .txt.enc）も飛ばす（開いたまま書き足して
    いるので、置き換えると以後の記録が失われる。1 分以上出力が無くても見分けられる）
  - どの鍵でも復号できないものは、数えて場所を返すだけ（消さない・止めない）
  - 同時に 2 つ動かさない（Redis のロック。apply のときだけ）
  - 鍵・復号した中身は、戻り値・出力・ログ・アクティビティのどこにも出さない
"""
import json
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from pathlib import Path

from redis.exceptions import RedisError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.core import crypto
from app.core.config import settings
from app.core.timeutil import utcnow
from app.services import login_limit

LOCK_KEY = "netconfig:key_rotation:lock"
LOCK_TTL_SEC = 600  # 止まった（強制終了した）ときに、ロックが自然に外れるまで。実行中は BATCH ごとに延ばす
STATE_KEY = "netconfig:system:key_rotation"  # 最後の実行の結果（件数だけ。システム状態に表示する）
BATCH = 20  # 1 回の commit で書き換える行数（PostgreSQL の行ロックを長く持たない）
RECENT_SEC = 60  # これより新しいファイルは記録中かもしれないので書き換えない（DB に行が無い記録のための基準）
LIVE_HOURS = 24  # 終わっていないセッションを「記録中かもしれない」とみなす、始まってからの時間
MAX_WHERE = 20  # 復号できない場所を、対象ごとに何件まで返すか
FILE_TARGET = "ターミナルの記録（*.cast.enc・*.txt.enc）"
TMP_SUFFIX = ".rotate.tmp"


@dataclass
class TargetResult:
    name: str
    kind: str  # db / file
    total: int = 0  # 値のある行・ファイル
    current: int = 0  # 今の鍵のもの
    old: int = 0  # 古い鍵のまま（確認だけのとき・書き換えなかったもの）
    rotated: int = 0  # 今の鍵で暗号化し直したもの
    plain: int = 0  # 平文の旧データ（鍵と関係が無い。起動時の移行で暗号化される）
    invalid: int = 0  # どの鍵でも復号できないもの（ファイルは、そういう行を含むファイルの数）
    skipped: int = 0  # 記録中・同時に変わったため飛ばしたもの（old にも数える）
    live: int = 0  # うち、記録中のターミナルのセッションのファイル（skipped にも数える）
    failed: int = 0  # 書き換えに失敗したもの（old にも数える）
    where: list[str] = field(default_factory=list)  # 復号できない・失敗した場所（行の ID・相対パス。中身は入れない）

    def note(self, place: str) -> None:
        if len(self.where) < MAX_WHERE:
            self.where.append(place)


@dataclass
class Report:
    apply: bool
    old_keys: int
    targets: list[TargetResult] = field(default_factory=list)

    @property
    def old(self) -> int:
        return sum(t.old for t in self.targets)

    @property
    def invalid(self) -> int:
        return sum(t.invalid for t in self.targets)

    @property
    def failed(self) -> int:
        return sum(t.failed for t in self.targets)

    @property
    def rotated(self) -> int:
        return sum(t.rotated for t in self.targets)

    @property
    def skipped(self) -> int:
        return sum(t.skipped for t in self.targets)

    @property
    def live(self) -> int:
        return sum(t.live for t in self.targets)

    @property
    def can_drop_old_keys(self) -> bool:
        """古い鍵のままのデータが無い（DEVICE_ENCRYPTION_KEY_OLD を外しても、今読めるものはすべて読める）。
        飛ばしたもの・失敗したもの（読めなかったファイルを含む）があれば言い切らない。古い鍵が無い設定では判定しない"""
        return self.old_keys > 0 and self.old == 0 and self.skipped == 0 and self.failed == 0

    def summary(self) -> dict:
        """件数だけ（場所・鍵・中身は入れない）。アクティビティと Redis に残す"""
        return {"apply": self.apply, "old_keys": self.old_keys, "old": self.old, "rotated": self.rotated,
                "invalid": self.invalid, "failed": self.failed, "skipped": self.skipped, "live": self.live,
                "targets": {t.name: {k: v for k, v in asdict(t).items() if k not in ("name", "kind", "where") and v}
                            for t in self.targets if t.total}}


class LockBusy(Exception):
    """別の rotate_key が実行中"""


class RotationLock:
    """Redis のロック（コンテナが違っても効く）。値はこの実行だけの乱数で、自分のものだけを外す"""

    def __init__(self) -> None:
        self.token = secrets.token_hex(16)

    async def acquire(self) -> None:
        if not await login_limit.client().set(LOCK_KEY, self.token, nx=True, ex=LOCK_TTL_SEC):
            raise LockBusy()

    async def refresh(self) -> None:
        r = login_limit.client()
        if (await r.get(LOCK_KEY) or b"").decode() == self.token:
            await r.expire(LOCK_KEY, LOCK_TTL_SEC)
        else:  # 期限切れで外れ、別の実行が取った
            raise LockBusy()

    async def release(self) -> None:
        try:
            r = login_limit.client()
            if (await r.get(LOCK_KEY) or b"").decode() == self.token:
                await r.delete(LOCK_KEY)
        except (RedisError, OSError):
            pass


def encrypted_columns() -> list[tuple[str, str, str]]:
    """（テーブル, 主キーの列, 暗号化の列）の一覧。EncryptedString / EncryptedText の列をすべて"""
    import app.models  # noqa: F401 - Base.metadata に全モデルを登録する
    from app.models.base import Base

    out = []
    for table in Base.metadata.sorted_tables:
        cols = [c for c in table.columns if isinstance(c.type, crypto.EncryptedString)]
        if not cols:
            continue
        pk = list(table.primary_key.columns)
        if len(pk) != 1:  # 今は無い。足したら、ここを直すまで気づけるように止める
            raise RuntimeError(f"{table.name}: 主キーが 1 列でない表は暗号鍵の入れ替えに対応していません")
        out += [(table.name, pk[0].name, c.name) for c in cols]
    return sorted(out)


async def _rotate_column(engine: AsyncEngine, table: str, pk: str, col: str, apply: bool,
                         res: TargetResult, tick: Callable) -> None:
    q = engine.dialect.identifier_preparer.quote
    t, p, c = q(table), q(pk), q(col)
    last = None
    while True:
        async with engine.begin() as conn:
            where = f"{c} IS NOT NULL" + (f" AND {p} > :last" if last is not None else "")
            rows = (await conn.execute(text(f"SELECT {p}, {c} FROM {t} WHERE {where} ORDER BY {p} LIMIT :n"),
                                       {"last": last, "n": BATCH})).all()
            for key, value in rows:
                res.total += 1
                state, new = crypto.rotate_value(value)
                if state == crypto.CURRENT:
                    res.current += 1
                elif state == "plain":
                    res.plain += 1
                elif state == crypto.INVALID:
                    res.invalid += 1
                    res.note(f"{p}={key}")
                elif not apply:
                    res.old += 1
                else:
                    # 読んだときの値のままなら書き換える（アプリが同時に書いた行は、今の鍵で書かれているので触らない）
                    r = await conn.execute(text(f"UPDATE {t} SET {c} = :new WHERE {p} = :key AND {c} = :old"),
                                           {"new": new, "key": key, "old": value})
                    if r.rowcount == 1:
                        res.rotated += 1
                    else:  # 読んだあとに書き換えられた（または消された）。書き換えずに、今の値で数え直す
                        now = (await conn.execute(text(f"SELECT {c} FROM {t} WHERE {p} = :key"), {"key": key})).first()
                        _count_again(res, p, key, now[0] if now else None)
        if rows:
            last = rows[-1][0]
        await tick()
        if len(rows) < BATCH:
            return


def _count_again(res: TargetResult, pk: str, key, value: str | None) -> None:
    """同時に書き換えられた行を、今の値で数え直す（書き換えはしない。古い鍵のままなら次の実行で処理される）"""
    if value is None:  # 消された・値が無くなった
        res.total -= 1
        return
    state, _ = crypto.rotate_value(value)
    if state == crypto.CURRENT:
        res.current += 1
    elif state == "plain":
        res.plain += 1
    elif state == crypto.OLD:
        res.old += 1
    else:
        res.invalid += 1
        res.note(f"{pk}={key}")


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_ino, a.st_size, a.st_mtime_ns) == (b.st_ino, b.st_size, b.st_mtime_ns)


def _fsync_dir(d: Path) -> None:
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _rotate_file(path: Path, rel: str, apply: bool, res: TargetResult, live: frozenset[str] = frozenset()) -> None:
    st = path.stat()
    # バイト列のまま扱う（読めない行・CR・最後の改行の有無を変えない。差し替えるのは読める行のトークンだけ）
    parts = path.read_bytes().split(b"\n")
    old = invalid = 0
    for i, seg in enumerate(parts):
        tok = seg.strip()
        if not tok:
            continue
        try:
            state, new = crypto.rotate_token(tok.decode("ascii"))
        except UnicodeDecodeError:
            state, new = crypto.INVALID, None
        if state == crypto.OLD:
            old += 1
            head = len(seg) - len(seg.lstrip())
            parts[i] = seg[:head] + new.encode() + seg[head + len(tok):]
        elif state == crypto.INVALID:
            invalid += 1  # 壊れた行（書き込みの途中で止まった最後の行など）は、そのまま残す
    res.total += 1
    if invalid:
        res.invalid += 1
        res.note(f"{rel}（読めない行 {invalid}）")
    if not old:
        if not invalid:
            res.current += 1
        return
    if not apply:
        res.old += 1
        return
    if rel in live:  # 記録中のセッション（開いたまま書き足すので、置き換えると以後の記録が消える）
        res.old += 1
        res.skipped += 1
        res.live += 1
        return
    if time.time() - st.st_mtime < RECENT_SEC:
        res.old += 1
        res.skipped += 1
        return
    tmp = path.with_name(path.name + TMP_SUFFIX)
    try:
        with open(tmp, "wb") as f:
            f.write(b"\n".join(parts))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, st.st_mode & 0o777)
        # 置き換えの直前に確かめる（読んでから書き足された・別のファイルに置き換わった＝記録中なら、置き換えない）
        if not _same_file(path.stat(), st):
            tmp.unlink()
            res.old += 1
            res.skipped += 1
            return
        os.replace(tmp, path)
        _fsync_dir(path.parent)
        res.rotated += 1
    except OSError as e:
        tmp.unlink(missing_ok=True)
        res.old += 1
        res.failed += 1
        res.note(f"{rel}（書き換えに失敗: {e.strerror or type(e).__name__}）")


async def live_recordings(engine: AsyncEngine) -> frozenset[str]:
    """記録中かもしれないターミナルのセッションの記録（TERMINAL_LOG_PATH からの相対パス。.cast.enc と .txt.enc の両方）。

    TerminalRecorder（services/audit.py）はセッションの間ファイルを開いたまま書き足すので、置き換えると以後の記録が
    消えた古い inode に書かれて失われる。終わっていない（ended_at が NULL）セッションのうち、始まってから
    LIVE_HOURS 時間以内のもの（異常終了で NULL のまま残った古い行は、終わったとみなす）
    """
    from app.models.audit import TerminalSession
    from app.services.audit import text_path_for

    since = utcnow() - timedelta(hours=LIVE_HOURS)
    async with AsyncSession(engine) as db:
        rows = (await db.execute(select(TerminalSession.log_file).where(
            TerminalSession.ended_at.is_(None), TerminalSession.started_at >= since,
            TerminalSession.log_file.is_not(None)))).scalars().all()
    out = set()
    for rel in rows:
        out.add(rel)
        out.add(str(text_path_for(Path(rel))))
    return frozenset(out)


async def _rotate_files(base: Path, apply: bool, res: TargetResult, tick: Callable,
                        live: frozenset[str] = frozenset()) -> None:
    if not base.is_dir():
        return
    if apply:  # 前に止まった実行の一時ファイル（ロックを持っているので、ほかの実行のものではない）
        for t in base.rglob("*" + TMP_SUFFIX):
            t.unlink(missing_ok=True)
    for n, p in enumerate(sorted(base.rglob("*.enc")), 1):
        if p.is_symlink() or not p.is_file() or not p.name.endswith((".cast.enc", ".txt.enc")):
            continue
        try:
            _rotate_file(p, str(p.relative_to(base)), apply, res, live)
        except OSError as e:  # 読めない（権限など）。ほかのファイルは続ける
            res.total += 1
            res.failed += 1
            res.note(f"{p.relative_to(base)}（読めません: {e.strerror or type(e).__name__}）")
        if n % 50 == 0:
            await tick()


async def run(apply: bool = False, engine: AsyncEngine | None = None, base: Path | None = None,
              progress: Callable[[TargetResult], None] | None = None) -> Report:
    """すべての対象を調べる（apply なら今の鍵で暗号化し直す）。apply のときはロックを取る（取れなければ LockBusy）"""
    if engine is None:
        from app.core.database import engine as default_engine
        engine = default_engine
    base = Path(base or settings.TERMINAL_LOG_PATH)
    report = Report(apply=apply, old_keys=crypto.old_key_count())
    keys_id = crypto.keys_id()  # 実行の初めの設定（結果がどの鍵の組み合わせで数えたものか）
    lock = RotationLock() if apply else None
    if lock:
        await lock.acquire()

    async def tick() -> None:
        if lock:
            await lock.refresh()

    try:
        for table, pk, col in encrypted_columns():
            res = TargetResult(f"{table}.{col}", "db")
            report.targets.append(res)
            await _rotate_column(engine, table, pk, col, apply, res, tick)
            if progress:
                progress(res)
        res = TargetResult(FILE_TARGET, "file")
        report.targets.append(res)
        await _rotate_files(base, apply, res, tick, await live_recordings(engine) if apply else frozenset())
        if progress:
            progress(res)
    finally:
        if lock:
            await lock.release()
    await _record(engine, report, keys_id)
    return report


async def _record(engine: AsyncEngine, report: Report, keys_id: str) -> None:
    """システム状態に出す最後の結果（Redis。件数・日時・鍵の組み合わせの印）と、--apply ならアクティビティ（件数だけ）を残す。
    確認だけの実行はアクティビティには残さない（データを書き換えないため）。残せなくても結果は変えない"""
    from app.services.activity import record as record_activity

    s = report.summary()
    try:
        await login_limit.client().set(STATE_KEY, json.dumps({**s, "at": utcnow().isoformat(), "keys_id": keys_id},
                                                             ensure_ascii=False))
    except (RedisError, OSError):
        pass
    if not report.apply:
        return
    msg = (f"暗号鍵の入れ替え（暗号化し直し）: 古い鍵のまま {report.old} 件・"
           f"暗号化し直した {report.rotated} 件・復号できない {report.invalid} 件"
           + (f"・失敗 {report.failed} 件" if report.failed else ""))
    level = "warning" if report.invalid or report.failed else None
    async with AsyncSession(engine) as db:
        record_activity(db, "system.key_rotation", msg, level=level, detail=s, actor="rotate_key（サーバーで実行）")
        await db.commit()


async def last_result() -> dict | None:
    raw = await login_limit.client().get(STATE_KEY)
    return json.loads(raw) if raw else None
