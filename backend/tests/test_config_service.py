"""コンフィグの保存（services/config_service.py）: HEAD との比較・変更行数・機器のエラー文を保存しない"""
import uuid
from pathlib import Path

import fake_sshd
import pytest

from app.core.config import settings
from app.services import config_service as cs


@pytest.fixture
def did(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "GIT_REPO_PATH", str(tmp_path / "configs"))
    return str(uuid.uuid4())


def _device(port: int, device_id: str, platform: str = "cisco_ios", **kw) -> cs.DeviceConnectionInfo:
    return cs.DeviceConnectionInfo(id=device_id, name="sw1", hostname="127.0.0.1", port=port, platform=platform,
                                   username="admin", password="pw", enable_secret=None, **kw)


def _fail_save(did: str, text: str) -> None:
    """index.lock を置いて、作業ファイルへ書いたあと・コミットの前に失敗させる"""
    lock = cs.repo_path(did) / ".git" / "index.lock"
    lock.touch()
    with pytest.raises(OSError):
        cs.save_config(did, text, "manual")
    lock.unlink()


def test_change_is_kept_after_a_failed_save(did):
    """保存が途中で失敗しても、次の収集で同じ内容が「変更なし」にならず、世代に残る"""
    cs.save_config(did, "hostname a\n", "manual")
    _fail_save(did, "hostname b\nvlan 10\n")
    res = cs.save_config(did, "hostname b\nvlan 10\n", "manual")
    assert res.commit_hash and (res.added, res.removed, res.first) == (2, 1, False)
    assert cs.get_config_version(did)["content"] == "hostname b\nvlan 10\n"
    assert cs.save_config(did, "hostname b\nvlan 10\n", "manual").commit_hash is None


def test_first_save_is_retried_after_a_failure(did):
    """初回の保存が途中で失敗しても、次が最初の世代になる"""
    cs._get_or_init_repo(did)
    _fail_save(did, "hostname a\n")
    res = cs.save_config(did, "hostname a\n", "manual")
    assert res.commit_hash and res.first and res.added == 1
    assert len(cs.get_config_history(did)) == 1


def test_working_file_is_restored_when_config_went_back(did):
    """失敗のあと機器の設定が元に戻っていれば「変更なし」。検索・検査が読む作業ファイルは最新の世代に合わせる"""
    cs.save_config(did, "hostname a\n", "manual")
    _fail_save(did, "hostname b\n")
    f: Path = cs.repo_path(did) / cs.CONFIG_FILENAME
    assert f.read_text() == "hostname b\n"
    assert cs.save_config(did, "hostname a\n", "manual").commit_hash is None
    assert f.read_text() == "hostname a\n" and len(cs.get_config_history(did)) == 1
    f.unlink()
    assert cs.save_config(did, "hostname a\n", "manual").commit_hash is None and f.read_text() == "hostname a\n"


def test_count_changes_counts_lines_starting_with_marks():
    """「--」「++」で始まる行の削除・追加も数える（差分の見出しと取り違えない）"""
    assert cs.count_changes("a\n-----\nb\n", "a\nb\n") == (0, 1)
    assert cs.count_changes("a\nb\n", "a\n++ x\nb\n") == (1, 0)
    assert cs.count_changes("--\n", "++\n") == (1, 1)
    assert cs.count_changes("", "a\n") == (1, 0) and cs.count_changes("a\n", "a\n") == (0, 0)


@pytest.mark.parametrize("text", [
    "% Invalid input detected at '^' marker.\n",
    "             ^\n% Invalid input detected at '^' marker.\n",
    "% Authorization failed.\n",
    "Command authorization failed.\n",
    "ERROR: Command authorization failed\n",
    "Error: Unrecognized command found at '^' position.\n",
    "Invalid input: running-config\n",
    "error: permission denied for user\n",
    "unknown command.\n",
    "Permission denied.\n",
    "Invalid syntax.\n",
    "Unknown action 0\nCommand fail. Return code -1\n",
    "Command fail. Return code -61\n",
    "Command failed\n",
    "bad command name export (line 1 column 2)\n",
    "not authorized\n",
    "This command is not authorized\n",
    "Cannot execute command: show running-config\n",
])
def test_error_output_is_detected(text):
    assert cs.error_output(text)


@pytest.mark.parametrize("text", [
    "hostname r1\n",  # 短いだけのコンフィグ
    "set system host-name r1\n",
    "error-recovery interval 30\n",
    "command failover enable\n",
    "hostname r1\nbanner motd ^permission denied^\n",  # 本文の途中にエラー文と同じ言葉
    "!\nhostname r1\n% Invalid input\n",
    "% Invalid input\nhostname r1\nvlan 1\nvlan 2\nvlan 3\n",  # 行数がある
    "\n",
])
def test_short_config_is_not_treated_as_an_error(text):
    assert cs.error_output(text) is None


def test_refused_show_command_is_not_saved(did):
    """特権の無いアカウントで show running-config が拒否されたら、保存せず、再試行しない失敗にする"""
    port, _, _ = fake_sshd.start(mode="awplus")
    cs.save_config(did, "hostname a\nvlan 10\n", "manual")
    res = cs.collect_config_sync(_device(port, did))
    assert not res.success and not res.retryable and res.commit_hash is None
    assert "Enable パスワード" in res.error and "権限" in res.error and "Invalid input detected" in res.error
    assert cs.get_config_version(did)["content"] == "hostname a\nvlan 10\n" and len(cs.get_config_history(did)) == 1


def test_short_config_is_still_saved(did, monkeypatch):
    monkeypatch.setattr(cs, "fetch_config", lambda d: ("hostname r1\r\nend", None, None))
    res = cs.collect_config_sync(_device(22, did))
    assert res.success and res.commit_hash and res.added == 2


def _damage(did: str, text: str, how: str) -> Path:
    """その内容の blob を壊す・消す"""
    sha = cs.blob_sha(text.encode())
    f = cs.repo_path(did) / ".git" / "objects" / sha[:2] / sha[2:]
    f.chmod(0o644)
    if how == "broken":
        f.write_bytes(b"broken")
    else:
        f.unlink()
    return f


@pytest.mark.parametrize("damage", ["broken", "missing"])
def test_same_content_repairs_unreadable_generation(did, damage, caplog):
    """最新の世代の中身が壊れていれば、同じ内容の収集で書き直す（世代は増やさない）"""
    first = cs.save_config(did, "hostname a\n", "manual").commit_hash
    f = _damage(did, "hostname a\n", damage)
    with caplog.at_level("WARNING"):
        res = cs.save_config(did, "hostname a\n", "manual")
    assert res.success and res.commit_hash is None and "書き直します" in caplog.text
    assert cs.get_config_content(did, first) == "hostname a\n" and len(cs.get_config_history(did)) == 1
    assert not list(f.parent.glob("tmp_obj_*"))


@pytest.mark.parametrize("damage", ["broken", "missing"])
def test_going_back_to_a_damaged_generation_repairs_it(did, damage):
    """A → B → A と戻ったとき、最初の A の壊れたファイルを使い回さない"""
    first = cs.save_config(did, "hostname a\n", "manual").commit_hash
    cs.save_config(did, "hostname b\n", "manual")
    _damage(did, "hostname a\n", damage)
    res = cs.save_config(did, "hostname a\n", "manual")
    assert res.commit_hash
    assert cs.get_config_content(did, res.commit_hash) == cs.get_config_content(did, first) == "hostname a\n"


def test_repair_failure_fails_the_collection(did, monkeypatch, caplog):
    """書き直せなければ「変更なし」にせず失敗にし、壊れたファイルは元の場所に残す"""
    from git.db import GitCmdObjectDB
    cs.save_config(did, "hostname a\n", "manual")
    f = _damage(did, "hostname a\n", "broken")
    monkeypatch.setattr(cs, "fetch_config", lambda d: ("hostname a", None, None))
    with monkeypatch.context() as mp:
        mp.setattr(GitCmdObjectDB, "store", lambda *a: (_ for _ in ()).throw(OSError("容量不足")))
        res = cs.collect_config_sync(_device(22, did))
    assert not res.success and "保存に失敗しました" in res.error and "書き直します" in caplog.text
    assert f.read_bytes() == b"broken"
    assert cs.collect_config_sync(_device(22, did)).success


@pytest.mark.parametrize("damage", ["broken", "missing"])
def test_unreadable_head_content_does_not_block_saving(did, damage, caplog):
    """最新の世代の中身だけが読めないとき、警告を残して、今の世代の続き（初回ではない）に保存する"""
    first = cs.save_config(did, "hostname a\n", "manual").commit_hash
    _damage(did, "hostname a\n", damage)
    with caplog.at_level("WARNING"):
        res = cs.save_config(did, "hostname a\nvlan 10\n", "manual")
    assert res.commit_hash and not res.first and (res.added, res.removed) == (1, 0)
    assert "最新の世代の中身を読めない" in caplog.text
    assert [h["full_hash"] for h in cs.get_config_history(did)] == [res.commit_hash, first]
    assert cs.get_config_version(did)["content"] == "hostname a\nvlan 10\n"
    assert cs.save_config(did, "hostname a\nvlan 10\n", "manual").commit_hash is None
