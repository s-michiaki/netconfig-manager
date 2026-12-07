"""compose の backend の起動コマンド: 停止のときに処理中のリクエストを待つ時間を抑える（--timeout-graceful-shutdown）

podman の停止は 10 秒で SIGKILL になる。uvicorn は処理中のリクエストが終わってから lifespan の後片付け
（コンプライアンスの再検査の予約を pending に戻す。app.services.compliance_jobs.shutdown）に入るので、
待ちの上限と後片付けの上限の合計が 10 秒に収まることを確かめる
"""
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from app.services import compliance_jobs

ROOT = Path(__file__).resolve().parents[2]
STOP_GRACE = 10  # podman stop の既定の猶予（秒）


@pytest.mark.parametrize("file", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_backend_graceful_shutdown_fits_stop_grace(file):
    path = ROOT / file
    if not path.is_file():
        pytest.skip(f"{file} が無い（backend だけをマウントした環境）")
    cmd = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]["backend"]["command"]
    m = re.search(r"--timeout-graceful-shutdown (\d+)", cmd)
    assert m, cmd
    assert int(m.group(1)) + compliance_jobs.SHUTDOWN_WAIT + 1 <= STOP_GRACE  # 1 秒は DB を閉じるなどの余裕


def test_uvicorn_accepts_timeout_graceful_shutdown():
    """入っている uvicorn の版がこの引数を受け付ける"""
    r = subprocess.run([sys.executable, "-m", "uvicorn", "--help"], capture_output=True, text=True, timeout=60)
    assert "--timeout-graceful-shutdown" in r.stdout


def test_terminal_wait_cleanup_waits_until_timeout():
    """API の停止時に、ターミナルの切断後の後片付けを待つ（終われば待たずに戻り、長くても上限で戻る）"""
    import asyncio
    import time

    from app.api import terminal

    async def main():
        done = []

        async def short():
            await asyncio.sleep(0.2)
            done.append(1)
        t1 = asyncio.ensure_future(short())
        terminal._cleanup_tasks.add(t1)
        t1.add_done_callback(terminal._cleanup_tasks.discard)
        await terminal.wait_cleanup(5)
        assert done == [1]
        t2 = asyncio.ensure_future(asyncio.sleep(30))
        terminal._cleanup_tasks.add(t2)
        t2.add_done_callback(terminal._cleanup_tasks.discard)
        t0 = time.monotonic()
        await terminal.wait_cleanup(0.3)
        assert time.monotonic() - t0 < 2 and not t2.done()
        t2.cancel()
    asyncio.run(main())
