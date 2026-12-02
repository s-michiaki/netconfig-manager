"""frontend/nginx/40-netconfig-tls.sh（nginx の起動時に HTTP / HTTPS を選ぶ）を、偽の nginx で動かすテスト

HTTPS_REQUIRED（#39 の 6）: 既定（false）は今までどおり、証明書が無い・読めないときは HTTP で起動する。
true なら、証明書が無い・読めない（nginx -t の失敗＝壊れている・鍵と合わない）ときに、エラーの文を出して終了コード 1 で止まる
"""
import shutil
import subprocess
from pathlib import Path

import pytest

NGINX = Path(__file__).resolve().parents[2] / "frontend" / "nginx"
pytestmark = pytest.mark.skipif(not NGINX.is_dir() or shutil.which("sh") is None, reason="frontend/nginx と sh が必要")

FAKE_NGINX = """#!/bin/sh
# nginx -t の代わり: 証明書のファイルに BROKEN と書いてあれば失敗する
if grep -q BROKEN "$NCM_NGINX_CERT_DIR/server.crt" "$NCM_NGINX_CERT_DIR/server.key" 2>/dev/null; then
  echo "nginx: [emerg] SSL_CTX_use_PrivateKey failed (key values mismatch)" >&2; exit 1
fi
exit 0
"""


def run(tmp_path: Path, cert: str | None, required: str | None):
    certs, src, conf, bin_ = (tmp_path / n for n in ("certs", "src", "conf", "bin"))
    for d in (certs, src, conf, bin_):
        d.mkdir(exist_ok=True)
    for name in ("http.conf", "https.conf"):
        shutil.copy(NGINX / name, src / name)
    if cert is not None:
        (certs / "server.crt").write_text(cert)
        (certs / "server.key").write_text("KEY")
    (bin_ / "nginx").write_text(FAKE_NGINX)
    (bin_ / "nginx").chmod(0o755)
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "NCM_NGINX_CERT_DIR": str(certs), "NCM_NGINX_SRC": str(src),
           "NCM_NGINX_DEST": str(conf / "default.conf"), "NCM_NGINX_TEST_LOG": str(tmp_path / "t.log"), "HTTPS_PORT": "443"}
    if required is not None:
        env["HTTPS_REQUIRED"] = required
    r = subprocess.run(["sh", str(NGINX / "40-netconfig-tls.sh")], env=env, capture_output=True, text=True, timeout=30)
    dest = conf / "default.conf"
    return r, dest.read_text() if dest.exists() else None


def is_http(conf: str | None) -> bool:
    return conf == (NGINX / "http.conf").read_text()


@pytest.mark.parametrize("required", [None, "false", "FALSE", "0"])
def test_default_keeps_falling_back_to_http(tmp_path, required):
    r, conf = run(tmp_path, None, required)
    assert r.returncode == 0 and is_http(conf) and "証明書が無いため HTTP で起動します" in r.stdout
    r, conf = run(tmp_path, "BROKEN", required)
    assert r.returncode == 0 and is_http(conf) and "証明書を読み込めないため HTTP で起動します" in r.stderr
    r, conf = run(tmp_path, "CERT", required)
    assert r.returncode == 0 and "listen 443" in conf and "HTTPS で起動します" in r.stdout


@pytest.mark.parametrize("required", ["true", "TRUE", "1", "yes"])
def test_required_stops_without_certificate(tmp_path, required):
    r, conf = run(tmp_path, None, required)
    assert r.returncode == 1 and conf is None
    assert "HTTPS_REQUIRED=true ですが、証明書" in r.stderr and "import_cert.sh" in r.stderr


def test_required_stops_with_broken_or_mismatched_certificate(tmp_path):
    r, _ = run(tmp_path, "BROKEN", "true")
    assert r.returncode == 1 and "証明書を読み込めません" in r.stderr and "key values mismatch" in r.stderr
    assert "HTTP で起動します" not in r.stderr + r.stdout


def test_required_starts_https_with_valid_certificate(tmp_path):
    r, conf = run(tmp_path, "CERT", "true")
    assert r.returncode == 0 and "listen 443" in conf and "HTTPS で起動します" in r.stdout


def test_invalid_value_warns_and_keeps_old_behavior(tmp_path):
    r, conf = run(tmp_path, None, "ture")
    assert r.returncode == 0 and is_http(conf) and "HTTPS_REQUIRED の値が不正です" in r.stderr
