"""TIMEZONE の起動時の検査（本番の compose が .env の値を渡すようになったため、書き間違いを起動時に止める）"""
import pytest
from pydantic import ValidationError

from app.core.config import Settings


@pytest.mark.parametrize("name", ["Asia/Tokyo", "UTC", "America/New_York", " Europe/London "])
def test_valid_timezone_is_accepted(name):
    tz = Settings(TIMEZONE=name).TIMEZONE
    assert tz == name.strip()


@pytest.mark.parametrize("name", ["", "  "])
def test_empty_timezone_is_default(name):
    assert Settings(TIMEZONE=name).TIMEZONE == "Asia/Tokyo"


@pytest.mark.parametrize("name", ["Asia/Tokio", "JST+9", "../etc/passwd", "/usr/share/zoneinfo/UTC", "Asia/Tokyo\x00"])
def test_invalid_timezone_stops_with_clear_message(name):
    with pytest.raises(ValidationError) as e:
        Settings(TIMEZONE=name)
    assert "TIMEZONE はタイムゾーンの名前" in str(e.value)
