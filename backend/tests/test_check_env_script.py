"""scripts/check_env.sh の宛先の扱い（#39: コマンドインジェクション）のテスト

以前は -d・-j・-f のファイルから受け取った宛先を `bash -c "exec 3<>/dev/tcp/$host/$port"` の文字列に埋め込んでいたため、
他人が作った機器の一覧に `$(...)` があると動いた（sudo を付けていれば root で）。いまは形を検査し、引数として渡す。
偽の curl（test_proxy_scripts.py の check）で実行し、外部へは通信しない。TCP の接続は 127.0.0.1 の閉じたポートだけ
"""
import socket
from pathlib import Path

import pytest
from test_proxy_scripts import check, osb  # noqa: F401  （osb はフィクスチャ）


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.parametrize("bad", [
    "$(touch {m})", "`touch {m}`", "127.0.0.1/1;touch {m}", "127.0.0.1:22$(touch {m})", "x;touch {m}", "[::1]:22$(touch {m})",
    "-x", "127.0.0.1:99999", "127.0.0.1:0",
])
def test_targets_are_never_executed_and_bad_forms_are_reported(osb, tmp_path, bad):  # noqa: F811
    marker = tmp_path / "pwned"
    target = bad.format(m=marker)
    lst = tmp_path / "devices.txt"
    lst.write_text(f"{target}\n")
    for args in (["-f", str(lst)], ["-d", target], ["-j", target]):
        r = check(osb, args=args)
        assert not marker.exists(), (args, r.stdout)
        assert "の宛先の形式が正しくありません" in r.stdout, (args, r.stdout)
        assert r.returncode == 1


def test_valid_targets_are_still_probed(osb, tmp_path):  # noqa: F811
    port = closed_port()
    lst = tmp_path / "devices.txt"
    lst.write_text(f"# コメント\n127.0.0.1:{port}  # 末尾のコメント\nlocalhost:{port}\n[::1]:{port}\n")
    r = check(osb, args=["-f", str(lst), "-j", f"127.0.0.1:{port}"])
    assert "の宛先の形式が正しくありません" not in r.stdout, r.stdout
    assert f"踏み台 127.0.0.1:{port} に TCP 接続できません" in r.stdout
    # 踏み台を使う構成では、直接届かない機器は「踏み台経由で使う想定なら問題なし」
    assert f"機器 127.0.0.1:{port}: サーバーからは直接届きません" in r.stdout
    r = check(osb, args=["-d", f"[::1]:{port}"])
    assert f"機器 [::1]:{port} に TCP 接続できません" in r.stdout


def test_ipv6_zone_and_line_numbers(osb, tmp_path):  # noqa: F811
    """IPv6 のゾーンつき（fe80::1%lo）を受け付ける。形式の誤りは値ではなく出どころ（ファイルの何行目・-d の何個目）で示す"""
    port = closed_port()
    lst = tmp_path / "devices.txt"
    lst.write_text(f"fe80::1%lo\n# c\n[fe80::1%lo]:{port}\n\x1b[31mred\x1b[0m\nhost%x\n")
    r = check(osb, args=["-f", str(lst), "-d", "$(id)"])
    out = r.stdout
    assert "[fe80::1%lo]:22 に TCP 接続できません" in out and f"[fe80::1%lo]:{port} に TCP 接続できません" in out
    assert "機器（devices.txt の 4 行目）の宛先の形式が正しくありません" in out
    assert "機器（devices.txt の 5 行目）の宛先の形式が正しくありません" in out   # IPv6 でないものにゾーンは付けられない
    assert "機器（-d の 1 個目）の宛先の形式が正しくありません" in out
    assert "\x1b" not in out and "$(id)" not in out


def test_env_with_export_lines_is_reported_with_keys(osb, tmp_path):  # noqa: F811
    """.env の「export KEY=値」の行は、検査をすり抜けさせずに NG にする（キー名だけを示す。値は出さない。.env は書き換えない）"""
    text = "export OUTBOUND_PROXY=http://user01:Zq9Pw@proxy.example.test:3128\nHTTP_PORT=80\n  export HTTPS_PORT=443\n# export X=1\n"
    r = check(osb, env_text=text)
    assert "[ NG ] .env に export 付きの行があります（キー: OUTBOUND_PROXY, HTTPS_PORT）" in r.stdout, r.stdout
    assert "Zq9Pw" not in r.stdout + r.stderr and "X=1" not in r.stdout
    assert r.returncode == 1
    assert (osb.dir / "repo" / ".env").read_text() == text
    # export の無い .env なら出ない
    r = check(osb, env_text="OUTBOUND_PROXY=http://proxy.example.test:3128\n")
    assert "export 付きの行" not in r.stdout


# ---- 導入済みのサーバー（自分のコンテナが 80・443 を使っている）で流したとき
FAKE_SS = r"""#!/bin/bash
# 偽の ss: 80・443 を conmon が待ち受けている
[[ "$*" == *"sport = :80"* || "$*" == *"sport = :443"* ]] && echo 'LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("conmon",pid=1,fd=5))'
exit 0
"""
FAKE_PODMAN = r"""#!/bin/bash
# 偽の podman: ps の公開ポートを FAKE_PORTS で返す。FAKE_PS_RC があれば失敗する。引数は FAKE_LOG に記録
printf 'podman %s\n' "$*" >> "$FAKE_LOG"
if [ "$1" = ps ]; then
  [ -n "${FAKE_PS_RC:-}" ] && exit "$FAKE_PS_RC"
  [[ "$*" == *"label=com.docker.compose.project=netconfig-manager"* ]] || exit 0
  [ -n "${FAKE_PORTS:-}" ] && echo "$FAKE_PORTS"
fi
exit 0
"""
FAKE_ID = '#!/bin/bash\n[ "$1" = -u ] && { echo "${FAKE_UID:-0}"; exit 0; }\nexec /usr/bin/id "$@"\n'
PORTS = "0.0.0.0:80->8080/tcp, 0.0.0.0:443->8443/tcp"


def installed_env(osb, tmp_path, **kw):  # noqa: F811
    from test_proxy_scripts import stub
    for n, body in (("ss", FAKE_SS), ("podman", FAKE_PODMAN), ("id", FAKE_ID)):
        stub(osb.dir / "stubs" / n, body)
    if kw.pop("no_sudo", False):
        stub(osb.dir / "stubs" / "sudo", "#!/bin/bash\nexit 1\n")  # sudo -n true が失敗する（パスワードが要る）
    inst = tmp_path / "netconfig-manager"
    inst.mkdir(exist_ok=True)
    if kw.pop("env_file", True):
        (inst / ".env").write_text("X=1\n")  # 導入済み（setup.sh が .env を作った）
    return check(osb, INSTALL_DIR=str(inst), PROJECT_NAME="netconfig-manager", **kw)


def test_own_containers_on_ports_are_ok(osb, tmp_path):  # noqa: F811
    r = installed_env(osb, tmp_path, FAKE_PORTS=PORTS)
    assert "[ OK ] ポート 80 は NetConfig Manager が使っています（導入済み）" in r.stdout, r.stdout
    assert "[ OK ] ポート 443 は NetConfig Manager が使っています（導入済み）" in r.stdout
    assert "ポート 80 は使用中です" not in r.stdout and "[ NG ] ポート" not in r.stdout


def test_only_the_published_port_is_ok(osb, tmp_path):  # noqa: F811
    """自分のコンテナが 80 だけ公開しているとき、443 を使っているのは別のもの（NG のまま）"""
    r = installed_env(osb, tmp_path, FAKE_PORTS="0.0.0.0:80->8080/tcp")
    assert "[ OK ] ポート 80 は NetConfig Manager" in r.stdout
    assert "[ NG ] ポート 443 は使用中です（conmon）" in r.stdout
    assert "sudo を付けて流すと判定できます" not in r.stdout  # 調べられた結果なので、案内は付けない


def test_other_service_is_still_ng(osb, tmp_path):  # noqa: F811
    """自分のコンテナが無い（別のサービスが使っている）と調べられたら NG"""
    r = installed_env(osb, tmp_path, FAKE_PORTS="")
    assert "[ NG ] ポート 80 は使用中です（conmon）" in r.stdout and "[ NG ] ポート 443" in r.stdout
    assert "NG の項目を解消してから" in r.stdout


def test_unknown_when_cannot_query_keeps_ng_with_hint(osb, tmp_path):  # noqa: F811
    """一般利用者で sudo も使えないと、root のコンテナは見えない: NG のまま、可能性と sudo の案内を添える"""
    r = installed_env(osb, tmp_path, FAKE_PORTS="", FAKE_UID="1000", no_sudo=True)
    assert "[ NG ] ポート 80 は使用中です" in r.stdout
    assert "導入済みのサーバーなら、これは NetConfig Manager 自身の可能性があります（sudo を付けて流すと判定できます）" in r.stdout


def test_failed_listing_does_not_recommend_sudo(osb, tmp_path):  # noqa: F811
    """root・sudo ありでコンテナの一覧の取得に失敗したとき（sudo を勧めても意味が無い）"""
    r = installed_env(osb, tmp_path, FAKE_PS_RC="125", FAKE_UID="0")
    assert "[ NG ] ポート 80 は使用中です" in r.stdout
    assert "コンテナの一覧を取得できませんでした" in r.stdout and "sudo を付けて流すと" not in r.stdout


def test_no_hint_before_install_without_env_file(osb, tmp_path):  # noqa: F811
    """導入前（.env が無い）のサーバーでは、案内を出さない・コンテナのコマンドも呼ばない"""
    r = installed_env(osb, tmp_path, FAKE_PORTS=PORTS, FAKE_UID="1000", no_sudo=True, env_file=False)
    assert "[ NG ] ポート 80 は使用中です" in r.stdout
    assert "NetConfig Manager 自身の可能性" not in r.stdout and "取得できませんでした" not in r.stdout
    assert not [c for c in osb.calls() if c.startswith("podman ps")]


def test_ps_is_called_with_timeout(osb, tmp_path):  # noqa: F811
    from test_proxy_scripts import stub
    stub(osb.dir / "stubs" / "timeout", '#!/bin/bash\necho "timeout $*" >> "$FAKE_LOG"\nshift\nexec "$@"\n')
    installed_env(osb, tmp_path, FAKE_PORTS=PORTS)
    assert any(c.startswith("timeout 15 ") and " ps " in c for c in osb.calls())


def test_not_installed_dir_gives_plain_ng(osb, tmp_path):  # noqa: F811
    from test_proxy_scripts import stub
    for n, body in (("ss", FAKE_SS), ("podman", FAKE_PODMAN)):
        stub(osb.dir / "stubs" / n, body)
    r = check(osb, INSTALL_DIR=str(tmp_path / "nothing-here"), FAKE_PORTS=PORTS)
    assert "[ NG ] ポート 80 は使用中です（conmon）" in r.stdout and "NetConfig Manager が使っています" not in r.stdout


@pytest.mark.skipif(int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text() or 1024) <= 80
                    if Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").exists() else False,
                    reason="ホストが 80 番以下を一般利用者に開けている（コンテナの中など）と、この WARN は出ない")
def test_rootless_warning(osb, tmp_path):  # noqa: F811
    """rootless の WARN: 導入済みで自分のコンテナがポートを使っていれば出さない。出すときは setup.sh は root で導入すると添える"""
    r = installed_env(osb, tmp_path, FAKE_PORTS=PORTS, FAKE_UID="1000")
    assert "NetConfig Manager が使っています" in r.stdout and "rootless Podman は既定で" not in r.stdout
    r = installed_env(osb, tmp_path, FAKE_PS_RC="125", FAKE_UID="1000", no_sudo=True)
    assert "[WARN] rootless Podman は既定で" in r.stdout
    assert "setup.sh は root で導入するので、setup.sh を使う場合は関係ありません" in r.stdout


def test_checks_ports_from_env_and_options(osb, tmp_path):  # noqa: F811
    """選んだポートを調べる: -p・-s、無ければ .env、どちらも無ければ 80・443"""
    from test_proxy_scripts import stub
    for n, body in (("ss", FAKE_SS), ("podman", FAKE_PODMAN), ("id", FAKE_ID)):
        stub(osb.dir / "stubs" / n, body)
    inst = tmp_path / "netconfig-manager"
    inst.mkdir()
    (inst / ".env").write_text('HTTP_PORT="8080"\r\nHTTPS_PORT=8443\n')
    kw = {"INSTALL_DIR": str(inst), "PROJECT_NAME": "netconfig-manager"}
    out = check(osb, **kw).stdout
    assert "ポート 8080 " in out and "ポート 8443 " in out and "ポート 80 " not in out
    out = check(osb, args=("-p", "9080", "-s", "9443"), **kw).stdout
    assert "ポート 9080 " in out and "ポート 9443 " in out and "8080" not in out
