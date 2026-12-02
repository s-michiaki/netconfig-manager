"""compose（docker-compose.yml・docker-compose.prod.yml）の Redis の認証（REDIS_PASSWORD）と HTTPS_REQUIRED の書き方

podman・podman-compose はこの環境に無いので、compose の変数の展開（$$ → $、${VAR:-既定}）を同じ規則で行ってから、
redis の command と healthcheck を、偽の docker-entrypoint.sh・redis-server・redis-cli で sh に実行させて確かめる:
- REDIS_PASSWORD が空 → 今までどおり redis-server を引数なしで起動し、redis-cli に認証を渡さない
- 設定あり → redis-server --requirepass <値>。healthcheck は値を引数に出さず REDISCLI_AUTH で渡す
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
FILES = ["docker-compose.yml", "docker-compose.prod.yml"]
pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="sh が必要")

# compose の変数の展開（podman-compose 1.0.6 の rec_subs と同じ規則: $$ は $、${VAR}・${VAR:-x}・${VAR:?err}）
_VAR = re.compile(r"\$(?:(?P<esc>\$)|(?P<named>[_a-zA-Z][_a-zA-Z0-9]*)|\{(?P<braced>[_a-zA-Z][_a-zA-Z0-9]*)"
                  r"(?:(?P<empty>:)?(?:-(?P<default>[^}]*)|\?(?P<err>[^}]*)))?\})")


def subs(value, env: dict):
    if isinstance(value, dict):
        return {k: subs(v, env) for k, v in value.items()}
    if isinstance(value, list):
        return [subs(v, env) for v in value]
    if not isinstance(value, str):
        return value

    def conv(m):
        if m.group("esc"):
            return "$"
        v = env.get(m.group("named") or m.group("braced"))
        if v == "" and m.group("empty"):
            v = None
        if v is not None:
            return v
        if m.group("err") is not None:
            raise RuntimeError(m.group("err"))
        return m.group("default") or ""
    return _VAR.sub(conv, value)


def service(file: str, name: str, env: dict) -> dict:
    return subs(yaml.safe_load((REPO / file).read_text(encoding="utf-8"))["services"][name], env)


def fake_bin(tmp: Path) -> Path:
    b = tmp / "bin"
    b.mkdir(exist_ok=True)
    log = tmp / "log"
    for name, body in {
        "docker-entrypoint.sh": 'exec "$@"',
        "redis-server": f'printf "redis-server %s\\n" "$*" >> {log}',
        "redis-cli": f'printf "redis-cli %s auth=%s\\n" "$*" "${{REDISCLI_AUTH-unset}}" >> {log}; echo PONG',
    }.items():
        (b / name).write_text(f"#!/bin/sh\n{body}\n")
        (b / name).chmod(0o755)
    return b


@pytest.mark.parametrize("file", FILES)
@pytest.mark.parametrize("password", ["", "RedisPw0123456789abcdef"])
def test_redis_command_and_healthcheck(tmp_path, file, password):
    env = {"REDIS_PASSWORD": password, "POSTGRES_PASSWORD": "x", "SECRET_KEY": "x", "DEVICE_ENCRYPTION_KEY": "x"}
    redis = service(file, "redis", env)
    assert redis["environment"]["REDIS_PASSWORD"] == password
    # コマンド・healthcheck の定義そのものには値が入らない（コンテナの中で展開する）
    assert password == "" or password not in str(redis["command"]) + str(redis["healthcheck"])
    b = fake_bin(tmp_path)
    run_env = {"PATH": f"{b}:/usr/bin:/bin", "REDIS_PASSWORD": password}
    r = subprocess.run(redis["command"], env=run_env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    kind, script = redis["healthcheck"]["test"]
    assert kind == "CMD-SHELL"
    r = subprocess.run(["sh", "-c", script], env=run_env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    log = (tmp_path / "log").read_text().splitlines()
    if password:
        assert log == [f"redis-server --requirepass {password}", f"redis-cli ping auth={password}"]
    else:
        # 今までどおり（引数なし・認証なし。REDISCLI_AUTH は空でも渡さない＝空の AUTH を送らない）
        assert log == ["redis-server ", "redis-cli ping auth=unset"]


@pytest.mark.parametrize("file", FILES)
def test_app_containers_get_redis_password_and_wait(file):
    env = {"REDIS_PASSWORD": "abc123", "POSTGRES_PASSWORD": "x", "SECRET_KEY": "x", "DEVICE_ENCRYPTION_KEY": "x"}
    for name in ("backend", "worker", "beat"):
        e = service(file, name, env)["environment"]
        assert e["REDIS_PASSWORD"] == "abc123" and e["REDIS_URL"] == "redis://redis:6379/0"
        assert e["STARTUP_DB_WAIT_SEC"] == "180"
    env["REDIS_PASSWORD"] = ""
    assert service(file, "worker", env)["environment"]["REDIS_PASSWORD"] == ""


def test_frontend_https_required_defaults_to_false():
    env = {"POSTGRES_PASSWORD": "x", "SECRET_KEY": "x", "DEVICE_ENCRYPTION_KEY": "x"}
    assert service("docker-compose.prod.yml", "frontend", env)["environment"]["HTTPS_REQUIRED"] == "false"
    env["HTTPS_REQUIRED"] = "true"
    assert service("docker-compose.prod.yml", "frontend", env)["environment"]["HTTPS_REQUIRED"] == "true"


def test_admin_must_change_is_not_passed_in_production():
    """ADMIN_MUST_CHANGE_PASSWORD（テストだけが false にする）は本番の compose から渡さない"""
    assert "ADMIN_MUST_CHANGE_PASSWORD" not in (REPO / "docker-compose.prod.yml").read_text(encoding="utf-8")
