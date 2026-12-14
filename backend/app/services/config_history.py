"""コンフィグ履歴（機器ごとの Git リポジトリ。GIT_REPO_PATH/<機器ID>/）の大きさの測定と、定期的な整理（git gc）

- 測定（measure）: worker が定期的に測り（app.worker.measure_config_history）、結果を Redis に残す。
  API のリクエストの中ではディレクトリを歩かない（システム状態は Redis の結果を読むだけ。services/system.py）
  - 大きさは .git を含むディスク上の合計（ファイルが使っているブロックの数。du と同じ数え方）
  - 世代は各リポジトリの HEAD から数えたコミット数
  - 外部 Git への書き出し用のリポジトリ（GIT_REPO_PATH/_export）は機器ではないので、大きさだけ別に数える
- 整理（run_gc）: 機器ごとのリポジトリに `git gc`（通常の gc。--auto・--prune=now・--aggressive は使わない。猶予は既定のまま）
  - 収集の書き込み（services/config_service.save_config）は、機器ごとの収集のロック（netconfig:collect:<機器ID>）を
    持ったまま行われる。整理も同じロックを取ってから実行する（取れない機器＝収集中は飛ばして、次の回に回す）
  - 全体に時間の上限を設ける。上限に達したら、動いている gc を止めて、残りは次の回に回す
  - 外部 Git への push（git_export）は別のリポジトリ（_export）と別のロックを使うので、影響しない（_export は整理しない）
- 履歴（世代）を消すことはしない
"""
import json
import logging
import os
import signal
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from app.core.config import settings
from app.core.timeutil import utcnow
from app.services import device_lock
from app.services.config_service import DEVICE_ID_RE, STALE_LOCK_SEC, clean_locks  # noqa: F401 - 収集の側と同じ掃除を使う

logger = logging.getLogger(__name__)

STATS_KEY = "netconfig:system:config_history"  # 最後の測定の結果（JSON）
GC_KEY = "netconfig:system:config_history_gc"  # 最後の整理の結果（JSON）
GC_LOCK_KEY = "netconfig:config-history:gc"  # 整理を同時に 1 つだけ動かす
STATS_TTL_SEC = 7 * 24 * 3600  # 測定が止まったまま古い値を出し続けない（過ぎたら「まだ測っていません」）
GC_TIMEOUT_SEC = 600  # 整理の全体の上限（秒）。超えたら、動いている gc を止めて残りは次の回に回す
TOP_N = 5  # 機器ごとの上位に出す件数
EXPORT_DIRNAME = "_export"
MIB = 1024 * 1024

GC_OK, GC_PARTIAL, GC_TIMEOUT, GC_FAILED = "ok", "partial", "timeout", "failed"


# ---------------------------------------------------------------- 測定


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env.update(GIT_TERMINAL_PROMPT="0", LC_ALL="C", LANG="C")
    return env


def repo_dirs() -> list[tuple[str, Path]]:
    """機器ごとのリポジトリ（GIT_REPO_PATH 直下の「機器 ID」の名前で .git があるもの。シンボリックリンクは除く）。ID の順"""
    base = Path(settings.GIT_REPO_PATH)
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    return [(n, base / n) for n in names
            if DEVICE_ID_RE.match(n) and not (base / n).is_symlink() and (base / n / ".git").is_dir()]


def dir_size(path: Path) -> int:
    """ディレクトリの中の合計（バイト）。ファイルが実際に使っているブロックの数（スパースでも過大にならない）。
    シンボリックリンクはたどらない。読めないものは数えない"""
    total = 0
    stack = [str(path)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            st = e.stat(follow_symlinks=False)
                            total += getattr(st, "st_blocks", 0) * 512 or st.st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def commit_count(path: Path) -> int:
    """HEAD から数えた世代（コミット）の数。コミットが無い・読めないリポジトリは 0"""
    try:
        r = subprocess.run(["git", "-C", str(path), "rev-list", "--count", "HEAD"], capture_output=True, text=True,
                           timeout=60, env=_git_env(), check=False)
    except (OSError, subprocess.SubprocessError):
        return 0
    try:
        return int(r.stdout.strip()) if r.returncode == 0 else 0
    except ValueError:
        return 0


def _entry_size(e: os.DirEntry) -> int:
    try:
        if e.is_symlink():
            return 0
        if e.is_dir(follow_symlinks=False):
            return dir_size(Path(e.path))
        st = e.stat(follow_symlinks=False)
        return getattr(st, "st_blocks", 0) * 512 or st.st_size
    except OSError:
        return 0


def measure(names: dict[str, str] | None = None) -> dict:
    """リポジトリの大きさと世代の数を測る（重いので worker で実行する）

    names: 機器 ID → 機器名（画面に出す名前。DB に無い＝削除済みの機器は名前なし）
    合計は保存先の直下を 1 回だけ歩いて作る（機器ごとのリポジトリ＋そのほかの直下のもの。_export など）。
    GIT_EXPORT_PATH が保存先の外にあるときは、その大きさを合計には入れず、別に出す（export_in_total=False）
    """
    names = names or {}
    started = time.monotonic()
    base = Path(settings.GIT_REPO_PATH)
    repo_ids = {d for d, _ in repo_dirs()}
    rows, others = [], {}
    try:
        with os.scandir(base) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        entries = []
    for e in entries:
        if e.name in repo_ids:
            size = _entry_size(e)
            rows.append({"id": e.name, "name": names.get(e.name), "bytes": size, "commits": commit_count(Path(e.path))})
        else:
            others[e.name] = _entry_size(e)
    export = Path(settings.GIT_EXPORT_PATH or os.path.join(settings.GIT_REPO_PATH, EXPORT_DIRNAME))
    try:
        inside = export.resolve().parent == base.resolve()
    except OSError:
        inside = False
    if inside:
        export_bytes = others.get(export.name, 0)
    else:
        export_bytes = dir_size(export) if export.is_dir() else 0
    repos_bytes = sum(r["bytes"] for r in rows)
    return {
        "at": utcnow().isoformat(),
        "total_bytes": repos_bytes + sum(others.values()),
        "devices": len(rows),
        "commits": sum(r["commits"] for r in rows),
        "repos_bytes": repos_bytes,
        "export_bytes": export_bytes,
        "export_in_total": inside,
        "symlinked": symlinked_count(),
        "top_bytes": sorted(rows, key=lambda r: (-r["bytes"], r["id"]))[:TOP_N],
        "top_commits": sorted(rows, key=lambda r: (-r["commits"], r["id"]))[:TOP_N],
        "seconds": round(time.monotonic() - started, 1),
    }


def over_threshold(total_bytes: int | None) -> bool:
    """CONFIG_HISTORY_WARN_MB（0 は無効）を超えているか。1 MB は 1024 × 1024 バイト"""
    return bool(settings.CONFIG_HISTORY_WARN_MB) and (total_bytes or 0) > settings.CONFIG_HISTORY_WARN_MB * MIB


def save_json(r, key: str, value: dict, ex: int | None = None) -> None:
    r.set(key, json.dumps(value, ensure_ascii=False), ex=ex)


def load_json(r, key: str) -> dict | None:
    raw = r.get(key)
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


# ---------------------------------------------------------------- 整理（git gc）

MIN_START_SEC = 60  # 残り時間がこれより短いときは、新しい gc を始めない（途中で止めると残骸が出やすい）
KILL_WAIT_SEC = 10  # SIGKILL のあと終わるのを待つ秒数（過ぎても残れば「止まらなかった」）
TERM_WAIT_SEC = 8  # 止めるとき、SIGTERM のあと終わるのを待つ秒数（過ぎたら SIGKILL）
UNKILLABLE = "unkillable"  # 止められなかった（SIGKILL のあとも終わらない）印
GC_RUNNING_PREFIX = "netconfig:config-history:gc-running:"  # gc 中の機器の印（収集のスキップの文言を変える）
GC_STUCK_PREFIX = "netconfig:config-history:gc-stuck:"  # 止められなかった gc がある機器の印（収集・次の整理は飛ばす）
STUCK_TTL_SEC = 3600


def running_key(device_id: str) -> str:
    return GC_RUNNING_PREFIX + device_id


def stuck_key(device_id: str) -> str:
    return GC_STUCK_PREFIX + device_id


def symlinked_count() -> int:
    """保存先の直下の、機器の ID の名前のシンボリックリンク（整理・測定の対象から外すもの）の数"""
    try:
        return sum(1 for n in os.listdir(settings.GIT_REPO_PATH)
                   if DEVICE_ID_RE.match(n) and (Path(settings.GIT_REPO_PATH) / n).is_symlink())
    except OSError:
        return 0


def _terminate(proc: subprocess.Popen) -> bool:
    """プロセスのグループへ、まず SIGTERM（git が自分のロックを片付ける）。TERM_WAIT_SEC 待って残れば SIGKILL。
    止まったら True。SIGKILL のあとも終わらなかった（I/O 待ちなど）ら False"""
    for sig, wait in ((signal.SIGTERM, TERM_WAIT_SEC), (signal.SIGKILL, KILL_WAIT_SEC)):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.communicate(timeout=wait)
            return True
        except subprocess.TimeoutExpired:
            continue
        except (subprocess.SubprocessError, OSError):
            return proc.poll() is not None
    return False


def _run_gc(path: Path, timeout: float, should_stop: Callable[[], bool] | None = None) -> tuple[str, str]:
    """git gc を 1 つのリポジトリで実行する。(結果, 出力の末尾)。結果: ok / failed / timeout / stopped

    git gc は子のプロセス（repack など）を起こすので、新しいセッションで起動し、時間切れ・中断のときはグループごと止める。
    should_stop（収集のロックが外れたなど）が True になったら、止めて stopped を返す
    """
    proc = subprocess.Popen(["git", "-C", str(path), "gc"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            env=_git_env(), start_new_session=True)
    end = time.monotonic() + max(timeout, 1)
    try:
        while True:
            try:
                out, _ = proc.communicate(timeout=min(1.0, max(end - time.monotonic(), 0.01)))
                break
            except subprocess.TimeoutExpired:
                if should_stop and should_stop():
                    return "stopped", ("" if _terminate(proc) else UNKILLABLE)
                if time.monotonic() >= end:
                    return "timeout", ("" if _terminate(proc) else UNKILLABLE)
    except BaseException:  # noqa: BLE001 - タスクの中断（SoftTimeLimitExceeded など）でも、gc を残さない
        _terminate(proc)
        raise
    return ("ok" if proc.returncode == 0 else "failed"), (out or "").strip()[-300:]


def gc_result(status: str, **over) -> dict:
    """整理の結果（Redis・アクティビティに残す形）を作る。形はここ 1 か所（例外のときも同じキーがそろう）"""
    base = {"at": utcnow().isoformat(), "status": status, "repos": 0, "done": 0, "busy": 0, "failed": 0,
            "timed_out": False, "symlinked": 0, "errors": [], "removed_locks": [],
            "before_bytes": 0, "after_bytes": 0, "after_measured": True, "seconds": 0}
    base.update(over)
    return base


def run_gc(lock_for: Callable[[str], object], timeout_sec: float = GC_TIMEOUT_SEC, r=None) -> dict:
    """機器ごとのリポジトリを整理する。結果（Redis に残す形）を返す

    lock_for(機器 ID): 収集と同じロック（netconfig:collect:<機器 ID>）。取れない機器（収集中）は飛ばす
    r: Redis（同期）。あれば、gc 中の機器に印（running_key）を置く（収集のスキップの文言のため）
    各機器で、収集のロックを持ったまま: gc の前に古いロックファイルを消し、止めたあとは残りを消す
    残り時間が MIN_START_SEC 未満なら新しい gc を始めない（timeout。残りは次の回）
    結果の status: ok（すべて成功）/ partial（一部を飛ばした・失敗した）/ timeout（時間切れで残りがある）/
    failed（1 つも成功しない）
    """
    started = time.monotonic()
    deadline = started + timeout_sec
    repos = repo_dirs()
    before = sum(dir_size(p) for _, p in repos)
    done, busy, failed, errors, removed = 0, 0, 0, [], []
    timed_out = False
    for device_id, path in repos:
        remaining = deadline - time.monotonic()
        if remaining < min(MIN_START_SEC, timeout_sec / 2):  # 上限が短い（テスト）ときは、上限の半分
            timed_out = True
            break
        if r is not None and r.exists(stuck_key(device_id)):  # 前に止められなかった gc が残っているかもしれない
            busy += 1
            continue
        lock = lock_for(device_id)
        if not lock.acquire(blocking=False):
            busy += 1
            continue
        stuck = False
        keeper = device_lock.LockKeeper()
        keeper.hold("collect", lock)  # 長い gc の間も、収集のロックを延長し続ける
        if r is not None:
            try:
                r.set(running_key(device_id), "1", ex=int(remaining) + 60)
            except Exception:  # noqa: BLE001 - 印の失敗で整理を止めない
                logger.warning("gc 中の印を置けませんでした device=%s", device_id)
        try:
            gone = clean_locks(path)
            res, msg = _run_gc(path, remaining, should_stop=lambda k=keeper: bool(k.lost))
            if res in ("timeout", "stopped"):
                # 自分が止めた gc の残り。収集のロックを失っていたときは、ほかの処理の書き込み中かもしれないので古いものだけ
                if msg == UNKILLABLE:
                    # まだ動いているかもしれない gc のロックは消さない（古いものだけ）
                    logger.error("git gc を止められませんでした（SIGKILL のあとも終わりません）device=%s", device_id)
                    stuck = True
                    gone += clean_locks(path)
                    if r is not None:
                        try:  # 収集のロックを放しても、収集・次の整理がこの機器を触らないようにする
                            r.set(stuck_key(device_id), "1", ex=STUCK_TTL_SEC)
                        except Exception:  # noqa: BLE001
                            logger.error("止められなかった gc の印を置けませんでした device=%s", device_id)
                else:
                    gone += clean_locks(path, force=res == "timeout")
            removed += [f"{device_id[:8]}:{x}" for x in gone]
        finally:
            keeper.release(lock)
            keeper.close()
            if r is not None:
                try:
                    r.delete(running_key(device_id))
                except Exception:  # noqa: BLE001
                    pass
        if keeper.lost:
            logger.warning("gc の途中で収集のロックが外れました device=%s", device_id)
            failed += 1
            if len(errors) < 5:
                errors.append({"id": device_id, "error": "gc の途中で収集のロックが外れたため、止めました"
                               + ("（git gc を止められませんでした。ロックファイルは消していません）" if stuck else "")})
        elif res == "ok":
            done += 1
        elif res == "timeout":
            timed_out = True
            if stuck:
                failed += 1
                if len(errors) < 5:
                    errors.append({"id": device_id, "error": "git gc を止められませんでした。ロックファイルは消していません"})
            break
        else:
            failed += 1
            if len(errors) < 5:
                errors.append({"id": device_id, "error": msg or "git gc が失敗しました"})
    if removed:
        logger.warning("コンフィグ履歴の残りのロックファイルを消しました: %s", removed[:20])
    # 整理のあとの測定。ここで失敗・時間切れ（soft time limit）になっても、整理自体の成否は変えない
    # （測り直しは次の定期の測定に任せる。大きさは整理の前と同じ値にして after_measured=False で区別する）
    after_measured = True
    symlinked = 0
    try:
        after = sum(dir_size(p) for _, p in repos)
        symlinked = symlinked_count()
    except Exception:  # noqa: BLE001 - SoftTimeLimitExceeded を含む
        logger.warning("整理のあとの大きさを測れませんでした（次の定期の測定で反映します）", exc_info=True)
        after, after_measured = before, False
    total = len(repos)
    if timed_out:
        status = GC_TIMEOUT
    elif total and done == 0 and failed:
        status = GC_FAILED
    elif failed or busy:
        status = GC_PARTIAL
    else:
        status = GC_OK
    return gc_result(status, repos=total, done=done, busy=busy, failed=failed, timed_out=timed_out,
                     symlinked=symlinked, errors=errors, removed_locks=removed[:20], before_bytes=before,
                     after_bytes=after, after_measured=after_measured, seconds=round(time.monotonic() - started, 1))
