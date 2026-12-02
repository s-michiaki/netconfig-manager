"""CHANGELOG.md（版ごとの変更の記録）の足し忘れを検出する

版を上げたのに（backend/app/main.py の version）、CHANGELOG.md にその版の見出しが無い、を見つける。
まとめて書いた古い版の見出し（「v1.55〜v1.59」など）は数えず、「## v1.69.0（日付）」の形の見出しだけを見る。
コミット ID（「## v1.69.0（日付、8e9197b）」）は省略できる（版を上げるコミット自身の ID は、コミットの前には分からないため。
次に CHANGELOG.md を触るときに補う）
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CHANGELOG = ROOT / "CHANGELOG.md"
MAIN = ROOT / "backend" / "app" / "main.py"

# backend だけをマウントしたコンテナで pytest を実行した場合は CHANGELOG.md が無いので飛ばす
pytestmark = pytest.mark.skipif(not CHANGELOG.is_file(), reason="CHANGELOG.md が見つからない")

HEADING = re.compile(r"^## v(\d+\.\d+\.\d+)（\d{4}-\d{2}-\d{2}(?:、[0-9a-f]{7,})?）$", re.M)


def _version() -> str:
    m = re.search(r'^\s*version="(\d+\.\d+\.\d+)"', MAIN.read_text(encoding="utf-8"), re.M)
    assert m, "backend/app/main.py に version=... が見つからない"
    return m.group(1)


def _versions() -> list[str]:
    return HEADING.findall(CHANGELOG.read_text(encoding="utf-8"))


def test_current_version_has_a_heading():
    # 版を上げるコミットで、その版の見出しを CHANGELOG.md の先頭に足す
    assert _version() in _versions(), f"CHANGELOG.md に v{_version()} の見出し（## v{_version()}（日付））がありません"


def test_newest_heading_is_first_and_versions_descend():
    versions = _versions()
    assert versions, "CHANGELOG.md に版の見出しが無い"
    key = [tuple(int(x) for x in v.split(".")) for v in versions]
    assert key == sorted(key, reverse=True), "新しい版が上になる並びにしてください"
    assert len(set(versions)) == len(versions), "同じ版の見出しが重複している"
    # 先頭は、いまの版（main.py）か、それより新しい版を足している途中のもの
    assert key[0] >= tuple(int(x) for x in _version().split("."))


def test_no_personal_data_or_session_urls():
    text = CHANGELOG.read_text(encoding="utf-8")
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text), "メールアドレスは書かない"
    assert "claude.ai/code/session" not in text and "noreply" not in text


def test_heading_accepts_date_only_and_with_commit_id():
    assert HEADING.findall("## v1.70.0（2026-12-01）\n## v1.69.0（2026-11-28、8e9197b）\n## v1.55〜v1.59（2026-11-25）\n") == [
        "1.70.0", "1.69.0"]
