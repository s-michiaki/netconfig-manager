"""閲覧者へのパスワードの伏せ字（app/services/config_redact.py と、それを使う API）のテスト

- 規則の単体テスト: 機種ごとに伏せる例・伏せない例（SNMP コミュニティ・事前共有鍵・RADIUS / TACACS+ の鍵・
  BGP のパスワード・password を含むが値ではない行・コメント・説明）
- 差分の行頭（+ / - / 空白）と @@ が保たれること、パスワードだけが変わった差分も伏せた形で残ること
- 差分の行を、本文と同じ伏せ方（redact_diff_texts）にすること。行の対応が取れないときは行ごとに伏せる（安全側）こと
- MikroTik の見出しの追跡（省略形・v7 の /a/b の形・行の中のコマンド・折り返しの続きの行）
- API: 閲覧者・オペレーター・管理者・それぞれの閲覧だけの API トークンで、各経路の応答に元の値が含まれない／含まれること
- 伏せる処理が失敗したときに本文が返らないこと、処理時間が暴走しないこと
"""
import asyncio
import io
import json
import time
import zipfile
from unittest import mock

import pytest
from compliance_wait import wait_checks
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.core.database import AsyncSessionLocal
from app.core.permissions import ROLE_PERMISSIONS, Perm, Role, token_permissions
from app.main import app
from app.models.activity import ActivityLog
from app.models.device import Device
from app.services import config_redact as cr
from app.services import config_service as cs
from app.services.config_redact import (
    REDACTED,
    redact_detail,
    redact_diff,
    redact_diff_texts,
    redact_line,
    redact_pattern,
    redact_text,
    rules_for,
)

SECRET = "ExamplePass123"

# ---------------------------------------------------------------- 規則（伏せる例）

# (機種, 行, 伏せたあとの行)
REDACT_CASES = [
    # Cisco IOS / IOS-XE（種類番号も伏せる。level は残す）
    ("cisco_ios", f"enable secret 5 $1$abcd${SECRET}", f"enable secret {REDACTED}"),
    ("cisco_ios", f"enable secret level 15 9 $9${SECRET}", f"enable secret level 15 {REDACTED}"),
    ("cisco_xe", f"enable algorithm-type scrypt secret {SECRET}", f"enable algorithm-type scrypt secret {REDACTED}"),
    ("cisco_ios", f"enable password 7 {SECRET}", f"enable password {REDACTED}"),
    ("cisco_ios", f"username netops privilege 15 secret 9 $9${SECRET}", f"username netops privilege 15 secret {REDACTED}"),
    ("cisco_ios", f"username admin password 0 {SECRET} with space", f"username admin password {REDACTED}"),
    ("cisco_ios", f" password 7 {SECRET}", f" password {REDACTED}"),
    ("cisco_asa", f"passwd {SECRET} encrypted", f"passwd {REDACTED}"),
    ("cisco_asa", f"username admin password {SECRET} pbkdf2 privilege 15", f"username admin password {REDACTED}"),
    ("cisco_nxos", f"username admin password 5 $5${SECRET}  role network-admin", f"username admin password {REDACTED}"),
    ("cisco_xr", f" secret 10 $6${SECRET}", f" secret {REDACTED}"),
    ("cisco_wlc", f"config mgmtuser add admin {SECRET} read-write", f"config mgmtuser add admin {REDACTED}"),
    # Arista EOS・AlliedWare Plus（Cisco に近い）
    ("arista_eos", f"username admin privilege 15 role network-admin secret sha512 $6${SECRET}",
     f"username admin privilege 15 role network-admin secret {REDACTED}"),
    ("arista_eos", f"enable password sha512 $6${SECRET}", f"enable password {REDACTED}"),
    ("arista_eos", f"aaa root secret sha512 $6${SECRET}", f"aaa root secret {REDACTED}"),
    ("allied_telesis_awplus", f"username manager privilege 15 password 8 $1${SECRET}",
     f"username manager privilege 15 password {REDACTED}"),
    # Junos（set 形式・波かっこ形式）
    ("juniper_junos", f'set system root-authentication encrypted-password "$6${SECRET}"',
     f"set system root-authentication encrypted-password {REDACTED}"),
    ("juniper_junos", f'set system login user netops authentication encrypted-password "$6${SECRET}"',
     f"set system login user netops authentication encrypted-password {REDACTED}"),
    ("juniper_junos", f'                encrypted-password "$6${SECRET}"; ## SECRET-DATA',
     f"                encrypted-password {REDACTED}; ## SECRET-DATA"),
    # FortiGate
    ("fortinet", f"        set password ENC SH2{SECRET}", f"        set password {REDACTED}"),
    ("fortinet", f"        set passwd ENC {SECRET}", f"        set passwd {REDACTED}"),
    # PAN-OS（set 形式・XML 形式）
    ("paloalto_panos", f"set mgt-config users admin phash $5${SECRET}", f"set mgt-config users admin phash {REDACTED}"),
    ("paloalto_panos", f"      <phash>$5${SECRET}</phash>", f"      <phash>{REDACTED}</phash>"),
    # Yamaha
    ("yamaha", f"login password {SECRET}", f"login password {REDACTED}"),
    ("yamaha", f"login password encrypted {SECRET}", f"login password {REDACTED}"),
    ("yamaha", f"administrator password encrypted {SECRET}", f"administrator password {REDACTED}"),
    ("yamaha", f"login user netops encrypted {SECRET}", f"login user netops {REDACTED}"),
    # HPE Comware / Huawei VRP
    ("hp_comware", f" password hash $h$6${SECRET}", f" password {REDACTED}"),
    ("hp_comware", f"super password role network-admin hash $h$6${SECRET}", f"super password role network-admin {REDACTED}"),
    ("huawei", f" local-user admin password irreversible-cipher $1a${SECRET}", f" local-user admin password {REDACTED}"),
    ("huawei_vrpv8", f" local-user netops password cipher %^%#{SECRET}", f" local-user netops password {REDACTED}"),
    ("huawei", f"super password level 15 cipher {SECRET}", f"super password level 15 {REDACTED}"),
    ("huawei", f" set authentication password cipher {SECRET}", f" set authentication password {REDACTED}"),
    # MikroTik・VyOS・EdgeRouter
    ("mikrotik_routeros", f"add group=full name=netops password={SECRET}", f"add group=full name=netops password={REDACTED}"),
    ("mikrotik_routeros", f'add name=netops password="{SECRET} x" group=full',
     f"add name=netops password={REDACTED} group=full"),
    ("vyos", f"set system login user vyos authentication encrypted-password '$6${SECRET}'",
     f"set system login user vyos authentication encrypted-password {REDACTED}"),
    ("vyos", f"set system login user vyos authentication plaintext-password '{SECRET}'",
     f"set system login user vyos authentication plaintext-password {REDACTED}"),
    ("ubiquiti_edgerouter", f"                encrypted-password $6${SECRET}", f"                encrypted-password {REDACTED}"),
    # そのほか
    ("aruba_aoscx", f"user admin group administrators password ciphertext AQB{SECRET}",
     f"user admin group administrators password {REDACTED}"),
    ("hp_procurve", f'password manager user-name "admin" sha1 "{SECRET}"', f'password manager user-name "admin" {REDACTED}'),
    ("checkpoint_gaia", f"set user admin password-hash $6${SECRET}", f"set user admin password-hash {REDACTED}"),
    ("netscaler", f"add system user nsroot {SECRET} -encrypted -hashmethod SHA512",
     f"add system user nsroot {REDACTED} -encrypted -hashmethod SHA512"),
    ("juniper_screenos", f'set admin password "{SECRET}"', f"set admin password {REDACTED}"),
    ("extreme_exos", f'create account admin netops encrypted "{SECRET}"', f"create account admin netops encrypted {REDACTED}"),
    ("dell_os10", f"username admin password $6${SECRET} role sysadmin", f"username admin password {REDACTED}"),
    # Dell OS10 の OS の利用者（root 相当の linuxadmin）
    ("dell_os10", f"system-user linuxadmin password $6$rounds=656000${SECRET}", f"system-user linuxadmin password {REDACTED}"),
    ("dell_os10", f"system-user linuxadmin disable password $6${SECRET}", f"system-user linuxadmin disable password {REDACTED}"),
    ("nokia_sros", f'            password "$2y$10${SECRET}"', f"            password {REDACTED}"),
    ("ruckus_fastiron", f"enable super-user-password 8 {SECRET}", f"enable super-user-password {REDACTED}"),
    # 実機未確認の書式（Zyxel・D-Link・Junos の display xml / json）
    ("zyxel_os", f"admin-password {SECRET} cipher", f"admin-password {REDACTED}"),
    ("zyxel_os", f"logins username netops password {SECRET} cipher privilege 100",
     f"logins username netops password {REDACTED} cipher privilege 100"),
    ("dlink_ds", f"config account netops encrypt sha_1 *@&{SECRET}", f"config account netops encrypt {REDACTED}"),
    ("dlink_ds", f"create account admin netops encrypt sha_1 {SECRET}", f"create account admin netops encrypt {REDACTED}"),
    ("juniper_junos", f"        <encrypted-password>$6${SECRET}</encrypted-password>",
     f"        <encrypted-password>{REDACTED}</encrypted-password>"),
    ("juniper_junos", f'        "encrypted-password" : "$6${SECRET}\\"x",', f'        "encrypted-password" : "{REDACTED}",'),
    ("vyos", f'  "plaintext-password": "{SECRET}"', f'  "plaintext-password": "{REDACTED}"'),
    # 閉じていない引用符（折り返し・切り詰め）も、行末までを値とみなす
    ("juniper_junos", f'set system root-authentication encrypted-password "$6${SECRET}',
     f"set system root-authentication encrypted-password {REDACTED}"),
    # 引用符なしの値は空白まで（途中の ' " ; も値に含める）。末尾の ; だけは残す
    ("vyos", f"set system login user a authentication plaintext-password Exam'ple\"Pa;ss{SECRET}",
     f"set system login user a authentication plaintext-password {REDACTED}"),
    ("juniper_junos", f"                encrypted-password $6$Ex;am'{SECRET}; ## SECRET-DATA",
     f"                encrypted-password {REDACTED}; ## SECRET-DATA"),
    ("mikrotik_routeros", f'add name=netops password=Exa"m;{SECRET} group=full', f"add name=netops password={REDACTED} group=full"),
    ("mikrotik_routeros", f'add name=netops password="Ex\\"{SECRET}" group=full', f"add name=netops password={REDACTED} group=full"),
    ("mikrotik_routeros", f"/user add name=netops password={SECRET}", f"/user add name=netops password={REDACTED}"),
    # PAN-OS の閉じタグが無い行（途中で折り返し・切り詰め）
    ("paloalto_panos", f"      <phash>$1${SECRET}", f"      <phash>{REDACTED}"),
    # 機種が分からないときは共通の規則（全部）
    (None, f"enable secret 5 {SECRET}", f"enable secret {REDACTED}"),
    ("unknown_os", f" secret 5 {SECRET}", f" secret {REDACTED}"),
]


@pytest.mark.parametrize(("platform", "line", "expected"), REDACT_CASES)
def test_redacts_login_passwords(platform, line, expected):
    out = redact_line(line, platform)
    assert out == expected
    assert SECRET not in out


# ---------------------------------------------------------------- 規則（伏せない例）

KEEP_CASES = [
    ("cisco_ios", f"snmp-server community {SECRET} RO"),
    ("cisco_ios", f"crypto isakmp key {SECRET} address 0.0.0.0"),
    ("cisco_ios", f"tacacs-server key 7 {SECRET}"),
    ("cisco_ios", f" key 7 {SECRET}"),
    ("cisco_ios", f"radius-server key {SECRET}"),
    ("cisco_ios", f" neighbor 192.0.2.1 password 7 {SECRET}"),
    ("cisco_ios", f" ip ospf message-digest-key 1 md5 {SECRET}"),
    ("cisco_ios", f" key-string {SECRET}"),
    ("cisco_ios", "service password-encryption"),
    ("cisco_ios", "password encryption aes"),
    ("cisco_ios", "security passwords min-length 8"),
    ("cisco_ios", " password-policy SW-01"),
    ("cisco_ios", f"! enable secret 5 {SECRET}"),
    ("cisco_ios", " description password reset for netops"),
    ("cisco_ios", "username admin nopassword"),
    ("juniper_junos", "    password {"),
    ("juniper_junos", f'            secret "$9${SECRET}"; ## SECRET-DATA'),  # RADIUS の鍵
    ("juniper_junos", f'set protocols bgp group ext authentication-key "$9${SECRET}"'),
    ("juniper_junos", "set system login password minimum-length 8"),
    ("juniper_junos", 'set interfaces ge-0/0/0 description "password reset"'),
    ("fortinet", f"        set psksecret ENC {SECRET}"),
    ("fortinet", f"        set passphrase ENC {SECRET}"),
    ("fortinet", f"        set secret ENC {SECRET}"),
    ("fortinet", "    set password-expire 2026-12-31 00:00:00"),
    ("huawei", " authentication-mode password"),
    ("huawei", f" peer 192.0.2.1 password cipher {SECRET}"),
    ("huawei", f"snmp-agent community read cipher {SECRET}"),
    ("hp_comware", "local-user admin class manage"),
    ("hp_comware", " password-control enable"),
    ("yamaha", f"ipsec ike pre-shared-key 1 text {SECRET}"),
    ("mikrotik_routeros", f"add authentication-types=wpa2-psk name=office wpa2-pre-shared-key={SECRET}"),
    ("vyos", f"set protocols bgp 65001 neighbor 192.0.2.1 password '{SECRET}'"),
    ("paloalto_panos", f"set network ike gateway gw1 authentication pre-shared-key key {SECRET}"),
    # PPP の認証はプロトコルの認証として伏せない（伏せるのは機器へログインするためのパスワードだけ）
    ("cisco_ios", f" ppp chap password 7 {SECRET}"),
    ("cisco_ios", " ppp chap hostname netops"),
    ("cisco_ios", f" ppp pap sent-username netops password 7 {SECRET}"),
    ("yamaha", f"pp auth myname netops {SECRET}"),
    ("yamaha", f"pp auth username netops {SECRET}"),
    # MikroTik: 行そのものが /user 以外の見出しで始まるときは、password= を伏せない（PPP の認証など）
    ("mikrotik_routeros", f"/ppp secret add name=netops password={SECRET} service=pppoe"),
    ("mikrotik_routeros", f"/interface pppoe-client add name=wan user=netops password={SECRET}"),
    ("cisco_ios", "hostname SW-01"),
    ("cisco_ios", ""),
]


@pytest.mark.parametrize(("platform", "line"), KEEP_CASES)
def test_keeps_other_secrets_and_non_values(platform, line):
    assert redact_line(line, platform) == line


def test_rule_shortcuts_do_not_skip_matches():
    """速さのための絞り込み（value の needs・rest の最初の語）が、規則の一致を落とさないこと"""
    lines = [line for _, line, _ in REDACT_CASES] + [line.upper() for _, line, _ in REDACT_CASES]
    for r in cr.RULES:
        if r.kind == "value":
            for line in lines:
                if r.pattern.search(line):
                    assert r.needs_re is not None and r.needs_re.search(line.lower()), (r.name, line)
        else:
            assert r.first, r.name  # 最初の語を読めない規則は常に当てる（遅くなるだけ）が、いまはすべて読める
            for line in lines:
                if r.pattern.match(line):
                    assert cr._FIRST_TOKEN.match(line.lower()).group(1) in r.first, (r.name, line)
    # 大文字の行も伏せる
    for platform, line, _ in REDACT_CASES:
        assert SECRET.upper() not in redact_line(line.upper(), platform), line


def test_rules_per_platform():
    names = lambda p: {r.name for r in rules_for(p)}  # noqa: E731
    assert "secret" in names("cisco_xr") and "secret" not in names("juniper_junos") and "secret" not in names("cisco_ios")
    assert names(None) == names("unknown_os") == {r.name for r in cr.RULES}  # 共通の規則（全部）


def test_redact_text_keeps_lines_and_newlines():
    text = f"hostname SW-01\r\nenable secret 5 {SECRET}\n!\nusername admin password 7 {SECRET}"
    out = redact_text(text, "cisco_ios")
    assert out == f"hostname SW-01\r\nenable secret {REDACTED}\n!\nusername admin password {REDACTED}"
    assert out.count("\n") == text.count("\n")


# ---------------------------------------------------------------- 差分

def test_redact_diff_keeps_markers_and_changed_lines():
    old = f"hostname SW-01\nenable secret 5 {SECRET}A\nvlan 10\n"
    new = f"hostname SW-01\nenable secret 5 {SECRET}B\nvlan 10\n"
    diff, _ = cs.compare_texts(old, new, "a", "b")
    out = redact_diff(diff, "cisco_ios")
    lines = out.split("\n")
    assert lines[0].startswith("--- ") and lines[1].startswith("+++ ") and lines[2].startswith("@@")
    # パスワードだけが変わった差分でも、変更の行は（伏せた形で）残る
    assert f"-enable secret {REDACTED}" in lines and f"+enable secret {REDACTED}" in lines
    assert " hostname SW-01" in lines and " vlan 10" in lines
    assert SECRET not in out


def test_redact_diff_does_not_treat_removed_dash_lines_as_header():
    # @@ のあとの「---」「+++」で始まる行は、ヘッダーではなく本文の行（行頭の - / + と、- / + で始まる本文）
    diff = (f"--- a\n+++ b\n@@ -1,2 +1,1 @@\n--- password={SECRET}\n+++ password={SECRET}\n"
            f"-username x password 7 {SECRET}\n\\ No newline at end of file")
    out = redact_diff(diff, None)
    assert SECRET not in out
    assert out.split("\n")[:5] == ["--- a", "+++ b", "@@ -1,2 +1,1 @@", f"--- password={REDACTED}", f"+++ password={REDACTED}"]
    assert f"-username x password {REDACTED}" in out and out.endswith("\\ No newline at end of file")


def _git_diff(tmp_path, before: str, after: str) -> str:
    """本物の git diff（ハンクの見出しの後ろに、ハンクより前の近い行が付く）"""
    import git
    repo = git.Repo.init(tmp_path)
    f = tmp_path / "c.txt"
    f.write_text(before)
    repo.index.add(["c.txt"])
    c1 = repo.index.commit("1", author=git.Actor("a", "a@example.test"))
    f.write_text(after)
    repo.index.add(["c.txt"])
    c2 = repo.index.commit("2", author=git.Actor("a", "a@example.test"))
    return repo.git.diff(c1.hexsha, c2.hexsha)


def test_git_hunk_header_context_is_redacted(tmp_path):
    before = f"hostname x\nusername admin privilege 15 secret 9 $9${SECRET}\n!\n!\n!\ninterface Gi1\n description a\n"
    diff = _git_diff(tmp_path, before, before.replace(" description a", " description b"))
    assert f"@@ -4,4 +4,4 @@ username admin privilege 15 secret 9 $9${SECRET}" in diff  # git が文脈の行を付ける
    out = redact_diff(diff, "cisco_ios")
    assert SECRET not in out
    # 文脈の部分は捨てる（範囲だけを残す）
    assert [x for x in out.split("\n") if x.startswith("@@")] == ["@@ -4,4 +4,4 @@"] and "username" not in out
    assert "- description a" in out and "+ description b" in out


@pytest.mark.parametrize(("platform", "context"), [
    ("juniper_junos", f'set system root-authentication encrypted-password "$6${SECRET}"'),
    ("yamaha", f"login password {SECRET}"),
    ("vyos", f"set system login user vyos authentication encrypted-password '$6${SECRET}'"),
])
def test_hunk_header_context_other_platforms(platform, context):
    out = redact_diff(f"--- a/c\n+++ b/c\n@@ -3,2 +3,2 @@ {context}\n-x\n+y", platform)
    assert out.split("\n")[2] == "@@ -3,2 +3,2 @@" and SECRET not in out and context.split()[0] not in out


def test_no_line_type_is_passed_through():
    # ヘッダー・「\\ No newline」・想定外の形の行も、行として伏せる処理を通す
    diff = (f"diff --git a/c b/c\nindex 1..2 100644\n--- a/password={SECRET}\n+++ b/c\n@@ -1 +1 @@\n-x\n+y\n"
            f"\\ No newline at end of file\nBinary files password={SECRET} differ\n@@@ -1 +1 @@@ password={SECRET}")
    out = redact_diff(diff, None)
    assert SECRET not in out
    assert out.startswith("diff --git a/c b/c\nindex 1..2 100644\n") and "\\ No newline at end of file" in out


def test_mikrotik_sections():
    """/export の見出しを追う。/user の下は伏せ、/ppp secret などの下は伏せない（PPP の認証は伏せない仕様）"""
    text = (f"/ppp secret\nadd name=ppp1 password=Ppp{SECRET} service=pppoe\n/user\n"
            f"add group=full name=netops password={SECRET}\n/interface pppoe-client\nadd name=wan password=Isp{SECRET}\n")
    lines = redact_text(text, "mikrotik_routeros").split("\n")
    assert lines[1] == f"add name=ppp1 password=Ppp{SECRET} service=pppoe"
    assert lines[3] == f"add group=full name=netops password={REDACTED}"
    assert lines[5] == f"add name=wan password=Isp{SECRET}"
    # 文脈が分からない（1 行だけ・差分）ときは伏せる
    assert redact_line(f"add name=ppp1 password={SECRET}", "mikrotik_routeros") == f"add name=ppp1 password={REDACTED}"
    assert SECRET not in redact_diff(f"--- a\n+++ b\n@@ -1 +1 @@\n-add name=ppp1 password={SECRET}\n+x", "mikrotik_routeros")


def test_mikrotik_continuation_lines():
    text = f'/user\nadd group=full name=netops password="{SECRET[:4]}\\\n    {SECRET[4:]}" comment=x\nadd name=y\n'
    out = redact_text(text, "mikrotik_routeros")
    assert SECRET[4:] not in out and SECRET[:4] not in out
    assert out.split("\n")[2] == f"    {REDACTED}" and out.split("\n")[3] == "add name=y"
    # 値が終わってから折り返した行も、続きは行ごと伏せる（多めに伏せる側）
    out = redact_text(f"add name=netops password={SECRET} \\\n    group=full\n", "mikrotik_routeros")
    assert out == f"add name=netops password={REDACTED} \\\n    {REDACTED}\n"
    # 差分でも、同じ側の続きの行を伏せる
    diff = f"--- a\n+++ b\n@@ -1,2 +1,2 @@\n-add password=\"{SECRET[:4]}\\\n-    {SECRET[4:]}\"\n+add name=z\n+    group=full"
    out = redact_diff(diff, "mikrotik_routeros")
    assert SECRET[4:] not in out and SECRET[:4] not in out
    assert out.split("\n")[-2:] == ["+add name=z", "+    group=full"]


MK = "mikrotik_routeros"


@pytest.mark.parametrize(("text", "hidden", "shown"), [
    # 省略形の見出し（/us は /user）・v7 の「/user/…」の形・/user group の下
    (f"/us\nadd name=a password=U{SECRET}\n", [f"U{SECRET}"], []),
    (f"/user/add name=a password=U{SECRET}\n", [f"U{SECRET}"], []),
    (f"/ppp/secret\nadd name=a password=P{SECRET}\n/user/group\nadd name=g\n/user\nadd name=b password=U{SECRET}\n",
     [f"U{SECRET}"], [f"P{SECRET}"]),
    # set [ find … ] の形・コメントの行は直前の見出しの下
    (f"/user\nset [ find name=admin ] password=U{SECRET}\n# password=C{SECRET}\n", [f"U{SECRET}", f"C{SECRET}"], []),
    (f"/ppp secret\nset [ find name=a ] password=P{SECRET}\n# x\nadd name=b password=Q{SECRET}\n",
     [], [f"P{SECRET}", f"Q{SECRET}"]),
    # 見出しにコマンドが続く行のあとは、見出しが分からない（伏せる側）
    (f"/ppp secret add name=a password=P{SECRET}\nadd name=b password=Q{SECRET}\n", [f"Q{SECRET}"], [f"P{SECRET}"]),
    # スクリプトの中の /user … password= は、見出しが /user 以外でも伏せる
    (f'/system script\nadd name=s source="/user set admin password=U{SECRET}"\n', [f"U{SECRET}"], []),
    # 折り返しの続きの行が「/」で始まっても見出しにしない（/user の下のまま）
    (f'/user\nadd comment="see \\\n    /ppp secret" name=a password=U{SECRET}\nadd name=b password=V{SECRET}\n',
     [f"U{SECRET}", f"V{SECRET}"], []),
    # 字下げした「/」の行（スクリプトの { } の中など）は見出しにしない。次の行からは分からない扱い（伏せる側）
    (f"/ppp secret\n{{\n    /user\n    add name=a password=U{SECRET}\n}}\n", [f"U{SECRET}"], []),
    # 値が折り返しの続きの行にだけある（/user の下は伏せ、/ppp secret の下は伏せない）
    (f"/user\nadd name=a \\\n    password=U{SECRET}\n/ppp secret\nadd name=b \\\n    password=P{SECRET}\n",
     [f"U{SECRET}"], [f"P{SECRET}"]),
])
def test_mikrotik_section_tracking(text, hidden, shown):
    out = redact_text(text, MK)
    assert out.count("\n") == text.count("\n")
    for x in hidden:
        assert x not in out, x
    for x in shown:
        assert x in out, x
    # 1 行ずつ（文脈なし: コンプライアンスの違反箇所など）では、どの値も伏せる（行頭が「/」で、行そのものが
    # /user 以外の見出しを含む行（/ppp secret add …）だけは別。字下げした折り返しの続きの行は伏せる）
    for line in text.split("\n"):
        if line.startswith("/"):
            continue
        for x in hidden + shown:
            assert x not in redact_line(line, MK), line
            assert x not in redact_detail(f"3行目: /ppp secret → {line}", MK), line


def test_mikrotik_header_after_backslash_line():
    """伏せていない行が「\\」で終わっても、次の字下げなしの「/」の行のあとを見出しの下として伏せない（分からない扱い）"""
    text = "/ppp secret\nadd name=a comment=x\\\n/user\nadd name=admin password=ExamplePass18\n"
    out = redact_text(text, MK)
    assert "ExamplePass18" not in out and out.count("\n") == text.count("\n")
    # 差分（本文と同じ伏せ方）でも同じ
    new = text.replace("ExamplePass18", "ExamplePass19")
    diff = cs.compare_texts(text, new, "a", "b")[0]
    assert "ExamplePass1" not in redact_diff_texts(diff, text, new, MK)


@pytest.mark.parametrize("text", [
    f'/system script\nadd name=s source="/us set admin password=U{SECRET}"\n',
    f'/system script\nadd name=s source=":log info x; \\\n    :put y; /user set admin password=U{SECRET}"\n',
    f'/system script\nadd name=s source=":log info x; \\\n    password=U{SECRET}"\n',
    f'/system scheduler\nadd name=t on-event="/us set admin password=U{SECRET}"\n',
    f'/system/scheduler\nadd name=t on-event="/us/set admin password=U{SECRET}"\n',
    f'/sys sch\nadd name=t on-event=":do {{ \\\n    /us set admin password=U{SECRET} }}"\n',
    f'/tool netwatch\nadd host=192.0.2.1 down-script="/us set admin password=U{SECRET}"\n',
    f'/ppp profile\nadd name=p on-up="/us set admin password=U{SECRET}"\n',
    f'/ip dhcp-server\nadd name=d lease-script="/us set admin password=U{SECRET}"\n',
    f'/ip dhcp-client\nadd interface=ether1 script="/us set admin password=U{SECRET}"\n',
    f'/interface vrrp\nadd name=v on-master="/us set admin password=U{SECRET}"\n',
    f'/ip hotspot user profile\nadd name=h on-login="/us set admin password=U{SECRET}"\n',
    f'/ppp secret\nadd name=a password=P{SECRET} comment="/us"\n',  # 行の中の /us（省略形）
])
def test_mikrotik_script_sections_always_redact(text):
    """値の中にコマンドを書ける見出し（/system script・/system scheduler など）の下は、password= を常に伏せる"""
    out = redact_text(text, MK)
    assert SECRET not in out and out.count("\n") == text.count("\n")
    # 同じ本文の /ppp secret の下は今までどおり伏せない
    keep = text + f"/ppp secret\nadd name=k password=K{SECRET[:5]}\n"
    assert f"password=K{SECRET[:5]}" in redact_text(keep, MK)


def _apply_all(line: str, rules) -> str:
    """速さのための絞り込み（needs・first）を使わずに、規則の正規表現をすべて当てる（比べる基準）"""
    for r in rules:
        if r.kind == "value":
            line = r.pattern.sub(lambda m: m.group(1) + REDACTED, line)
    for r in rules:
        if r.kind == "rest":
            m = r.pattern.match(line)
            if m:
                return m.group(1) + REDACTED
    return line


@pytest.mark.parametrize(("platform", "line", "expected"), REDACT_CASES)
def test_unicode_case_does_not_skip_rules(platform, line, expected):
    """正規表現の大文字小文字の一致で英字と一致する文字（ſ・ı・İ・K）に変えた行でも、絞り込みあり・なしの結果が同じ"""
    rules = rules_for(platform)
    for v in (line.replace("s", "\u017f"), line.replace("i", "\u0131"), line.replace("I", "\u0130"),
              line.replace("S", "\u017f").replace("k", "\u212a"), "uſername admin paſſword 7 X"):
        ref = _apply_all(v, rules)
        assert cr._apply(v, rules) == ref, v
        if ref != v and not v.lstrip().startswith("/"):
            assert redact_line(v, platform) != v, v  # 行の絞り込み（TRIGGERS）でも外れない
    assert redact_line("uſername admin paſſword 7 X", "cisco_ios") == f"uſername admin paſſword {REDACTED}"


def test_section_tracking_only_for_mikrotik():
    """MikroTik 以外（機種が分からないときも）は見出しを追わず、password= をどこでも伏せる"""
    text = f"/ppp secret\nadd name=a password=P{SECRET}\n"
    for platform in (None, "unknown_os", "cisco_ios"):
        assert f"P{SECRET}" not in redact_text(text, platform)
    assert f"P{SECRET}" in redact_text(text, MK)


# ---------------------------------------------------------------- 差分を本文と同じ伏せ方にする（redact_diff_texts）

def _same_as_body(diff_out: str, old_red: str, new_red: str):
    """差分の各行が、伏せた本文の対応する行と同じこと（@@ の範囲で行番号を追う）"""
    old_l, new_l = old_red.splitlines(), new_red.splitlines()
    o = n = 0
    for line in diff_out.split("\n"):
        if line.startswith("@@"):
            m = cr._HUNK_RANGE.match(line)
            a, b, c, d = int(m.group(2)), int(m.group(3) or 1), int(m.group(4)), int(m.group(5) or 1)
            o, n = (a - 1 if b else a), (c - 1 if d else c)
            assert line == m.group(1)  # 後ろの文脈は残さない
        elif line[:1] == "-" and not line.startswith("--- "):
            assert line[1:] == old_l[o], line
            o += 1
        elif line[:1] == "+" and not line.startswith("+++ "):
            assert line[1:] == new_l[n], line
            n += 1
        elif line[:1] == " ":
            assert line[1:] in (old_l[o], new_l[n]), line
            o, n = o + 1, n + 1


MK_OLD = (f"# 2026-01-01 by RouterOS 7.15\n/interface pppoe-client\nadd name=wan password=I{SECRET} user=isp\n"
          f"/ppp secret\nadd name=ppp1 password=P{SECRET}1 service=pppoe\n"
          f"/user\nadd group=full name=netops password=\"U{SECRET[:4]}\\\n    {SECRET[4:]}U\" comment=ops\n"
          + "".join(f"add name=u{i} group=read\n" for i in range(8))
          + "/system identity\nset name=rd-mk1\n")
MK_NEW = MK_OLD.replace(f"P{SECRET}1", f"P{SECRET}2").replace(f"{SECRET[4:]}U\" comment=ops", f"{SECRET[4:]}U\" comment=ops2") \
    .replace("set name=rd-mk1", "set name=rd-mk2")


def test_diff_texts_same_as_body(tmp_path):
    old_red, new_red = redact_text(MK_OLD, MK), redact_text(MK_NEW, MK)
    for diff in (cs.compare_texts(MK_OLD, MK_NEW, "a", "b")[0], _git_diff(tmp_path, MK_OLD, MK_NEW)):
        out = redact_diff_texts(diff, MK_OLD, MK_NEW, MK)
        _same_as_body(out, old_red, new_red)
        lines = out.split("\n")
        # /ppp secret の下の password= は、本文と同じく伏せない（今までは差分では伏せていた）
        assert f"-add name=ppp1 password=P{SECRET}1 service=pppoe" in lines
        assert f"+add name=ppp1 password=P{SECRET}2 service=pppoe" in lines
        # /user の下は伏せる。折り返しの続きの行がハンクの先頭（ハンクの中で最初の本文の行）に来ても伏せる
        assert f"U{SECRET[:4]}" not in out and f"{SECRET[4:]}U" not in out
        assert f"-    {REDACTED}" in lines and f"+    {REDACTED}" in lines


def test_diff_texts_continuation_at_hunk_start():
    """折り返しの続きの行だけが変わり、ハンクがその行から始まる（今までの行ごとの方法では伏せられなかった形）"""
    head = "/user\n" + f'add name=a password="U{SECRET[:4]}\\\n'
    old, new = head + f'    {SECRET[4:]}A"\n', head + f'    {SECRET[4:]}B"\n'
    diff = "--- a\n+++ b\n@@ -3 +3 @@\n" + f'-    {SECRET[4:]}A"\n+    {SECRET[4:]}B"'
    out = redact_diff_texts(diff, old, new, MK)
    assert SECRET[4:] not in out
    assert out.split("\n")[3:] == [f"-    {REDACTED}", f"+    {REDACTED}"]  # 変わったことは見える


def test_diff_texts_password_only_change_and_hunk_context(tmp_path):
    old = f"hostname x\nusername admin privilege 15 secret 9 $9${SECRET}A\n!\n!\n!\ninterface Gi1\n description a\n"
    new = old.replace(f"{SECRET}A", f"{SECRET}B").replace(" description a", " description b")
    diff = _git_diff(tmp_path, old, new)
    out = redact_diff_texts(diff, old, new, "cisco_ios")
    assert SECRET not in out
    lines = out.split("\n")
    assert f"-username admin privilege 15 secret {REDACTED}" in lines and f"+username admin privilege 15 secret {REDACTED}" in lines
    assert all(x == cr._HUNK_RANGE.match(x).group(1) for x in lines if x.startswith("@@"))
    # パスワードだけが変わった差分（伏せた行は同じでも、変更の行は残る）
    only = old.replace(f"{SECRET}A", f"{SECRET}B")
    out = redact_diff_texts(cs.compare_texts(old, only, "a", "b")[0], old, only, "cisco_ios")
    assert f"-username admin privilege 15 secret {REDACTED}" in out.split("\n") and SECRET not in out


@pytest.mark.parametrize("case", ["shifted", "other_text", "broken_range", "garbage", "extra_lines", "multi_file"])
def test_diff_texts_mismatch_falls_back_to_line_by_line(case):
    """行の対応が取れない入力でも、伏せていない行を返さない（行ごとの方法に戻る。/ppp secret の下も伏せる側）"""
    old = f"/ppp secret\nadd name=a password=P{SECRET}A\n/user\nadd name=u password=U{SECRET}A\n"
    new = old.replace("A\n", "B\n")
    diff = cs.compare_texts(old, new, "a", "b")[0]
    if case == "shifted":
        diff = diff.replace("@@ -1,4 +1,4 @@", "@@ -2,4 +2,4 @@")
    elif case == "other_text":
        old = "x\n" + old
    elif case == "broken_range":
        diff = diff.replace("@@ -1,4 +1,4 @@", "@@ -1,x +1,4 @@")
    elif case == "garbage":
        diff += f"\nadd name=z password=Z{SECRET}"
    elif case == "extra_lines":
        diff += f"\n-add name=z password=Z{SECRET}"
    elif case == "multi_file":
        diff += f"\ndiff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-add password=Z{SECRET}\n+y"
    out = redact_diff_texts(diff, old, new, MK)
    assert SECRET not in out
    assert out == redact_diff(diff, MK)


def test_diff_texts_without_body_falls_back():
    diff = f"--- a\n+++ b\n@@ -1 +1 @@\n-add name=a password=P{SECRET}\n+x"
    for old, new in ((None, "x\n"), (f"add name=a password=P{SECRET}\n", None)):
        assert redact_diff_texts(diff, old, new, MK) == redact_diff(diff, MK)
    # 改行以外の区切り（\x0c・単独の \r など）を含む本文も、行ごとの方法に戻る
    odd = f"/ppp secret\x0cadd name=a password=P{SECRET}\n"
    assert redact_diff_texts(diff, odd, "x\n", MK) == redact_diff(diff, MK)


def test_diff_texts_no_newline_first_generation_empty_crlf(tmp_path):
    # 末尾に改行の無い本文（「\ No newline at end of file」）
    old = f"hostname a\nenable secret 5 {SECRET}A"
    new = f"hostname a\nenable secret 5 {SECRET}B\n"
    diff = _git_diff(tmp_path / "1", old, new)
    assert "\\ No newline at end of file" in diff
    out = redact_diff_texts(diff, old, new, "cisco_ios")
    assert SECRET not in out and "\\ No newline at end of file" in out
    _same_as_body(out, redact_text(old, "cisco_ios"), redact_text(new, "cisco_ios"))
    # 最初の世代（空の本文から）・空のファイルへ
    for a, b in (("", new), (new, ""), ("", f"/user\nadd name=a password={SECRET}\n")):
        for diff in (cs.compare_texts(a, b, "a", "b")[0], _git_diff(tmp_path / str(len(a) + len(b)), a, b)):
            out = redact_diff_texts(diff, a, b, MK if "/user" in b else "cisco_ios")
            assert SECRET not in out
            assert "@@ -0,0 +1," in out or "@@ -1,2 +0,0 @@" in out
    # CRLF の本文（git の差分の行末の \r）
    crlf_old = f"/ppp secret\r\nadd name=a password=P{SECRET}\r\n/user\r\nadd name=u password=U{SECRET}A\r\n"
    crlf_new = crlf_old.replace("A\r\n", "B\r\n")
    import git  # noqa: F401 - _git_diff が使う
    (tmp_path / "c").mkdir()
    diff = _git_diff(tmp_path / "c", crlf_old, crlf_new)
    out = redact_diff_texts(diff, crlf_old, crlf_new, MK)
    assert f"U{SECRET}" not in out and f" add name=a password=P{SECRET}\r" in out.split("\n")  # 本文と同じ（伏せない）
    assert out != redact_diff(diff, MK)  # 行の対応が取れている（行ごとの方法に戻っていない）


def test_diff_texts_two_platforms():
    """2 台の比較（機種が違う）。- は元の機種、+ は先の機種、共通の行はどちらかで伏せれば伏せる"""
    a = f"/ppp secret\nadd name=a password=P{SECRET}\nhostname x\n"
    b = f"add name=a password=P{SECRET}\nhostname y\nenable secret 5 {SECRET}\n"
    for pa, pb in ((MK, "cisco_ios"), ("cisco_ios", MK)):
        diff = cs.compare_texts(a, b, "A", "B")[0]
        out = redact_diff_texts(diff, a, b, pa, pb)
        # 共通の行「add name=a password=…」: MikroTik の /ppp secret の下では伏せないが、Cisco 側（または見出しの無い側）で伏せる
        assert f" add name=a password={REDACTED}" in out.split("\n") and f"+enable secret {REDACTED}" in out.split("\n")
        assert SECRET not in out
    # 同じ機種でも、共通の行の文脈が古い側と新しい側で違うとき（/ppp secret → /user）は、伏せた側に倒す
    a, b = f"/ppp secret\nadd name=a password=P{SECRET}\n", f"/user\nadd name=a password=P{SECRET}\n"
    out = redact_diff_texts(cs.compare_texts(a, b, "A", "B")[0], a, b, MK)
    assert f" add name=a password={REDACTED}" in out.split("\n") and SECRET not in out


def test_diff_texts_failure_raises(monkeypatch):
    monkeypatch.setattr(cr, "_apply", mock.Mock(side_effect=RuntimeError("boom")))
    with pytest.raises(cr.RedactionError):
        redact_diff_texts(f"@@ -1 +1 @@\n-enable secret 5 {SECRET}\n+x", f"enable secret 5 {SECRET}\n", "x\n", "cisco_ios")


def test_diff_texts_50k_lines_is_fast():
    """5 万行のコンフィグの差分（古い本文・新しい本文の全体を伏せる）が 1 秒以内"""
    cisco = "\n".join(f"interface Gi1/0/{i}\n description user port {i}\n username u{i} password 7 {SECRET}"
                       for i in range(17000)) + "\n"
    mk = "/user\n" + "".join(f'add name=u{i} password={SECRET} group=full comment="user {i}"\n' for i in range(50000))
    for platform, old in (("cisco_ios", cisco), (MK, mk)):
        new = old.replace("u5 ", "u5x ", 1).replace("u49990 ", "u49990x ", 1)
        diff = cs.compare_texts(old, new, "a", "b")[0]
        t0 = time.monotonic()
        out = redact_diff_texts(diff, old, new, platform)
        assert time.monotonic() - t0 < 1.0, platform
        assert SECRET not in out and out.count("\n") == diff.count("\n")


def test_redact_diff_two_platforms():
    diff = (f"--- A\n+++ B\n@@ -1,2 +1,2 @@\n-enable secret 5 {SECRET}\n"
            f"+set system root-authentication encrypted-password \"{SECRET}\"\n  secret 9 {SECRET}")
    out = redact_diff(diff, "cisco_ios", "cisco_xr")
    assert SECRET not in out  # 共通の行は両方の機種の規則を当てる（IOS-XR の secret）


def test_redact_detail():
    assert redact_detail(f"12行目: enable secret 5 {SECRET}", "cisco_ios") == f"12行目: enable secret {REDACTED}"
    assert redact_detail(f"除外: 3行目: username a password 7 {SECRET}", "cisco_ios") == \
        f"除外: 3行目: username a password {REDACTED}"
    assert redact_detail(f"3行目: line vty 0 4 →  password 7 {SECRET}", "cisco_ios") == \
        f"3行目: line vty 0 4 →  password {REDACTED}"
    assert redact_detail("一致する行がありません", "cisco_ios") == "一致する行がありません"


def test_redact_detail_password_with_arrow():
    """パスワードそのものに「 → 」を含んでも、後ろの部分を残さない（分けた各部分と、つないだ全体の両方で伏せる）"""
    assert redact_detail(f"3行目: username a password 7 ab → {SECRET}", "cisco_ios") == \
        f"3行目: username a password {REDACTED}"
    assert redact_detail(f"3行目: line vty 0 4 →  password 7 ab → {SECRET} → x", "cisco_ios") == \
        f"3行目: line vty 0 4 →  password {REDACTED}"
    assert redact_detail(f'3行目: set system root-authentication encrypted-password "$6$a → {SECRET}"',
                         "juniper_junos") == f"3行目: set system root-authentication encrypted-password {REDACTED}"
    # 区切りをまたがない普通の形は今までどおり（見出しは残す）
    assert redact_detail("3行目: interface Gi0/2 → 期待: shutdown", "cisco_ios") == "3行目: interface Gi0/2 → 期待: shutdown"
    assert redact_detail("12行目: ip http server", "cisco_ios") == "12行目: ip http server"


# ---------------------------------------------------------------- username のブロックの下の secret（文脈つき）

XR_BLOCK = f"username user01\n group root-lr\n secret 10 $6${SECRET}\n password 7 {SECRET}\n!\n" \
           f"radius-server host 192.0.2.5\n secret RadiusKey01\n"


@pytest.mark.parametrize("platform", ["cisco_ios", "cisco_xe", "cisco_xr", None])
def test_secret_under_username_block_any_platform(platform):
    """IOS-XR の機器を cisco_ios などで登録しても、username のブロックの下の secret を伏せる（本文・差分・違反箇所）"""
    out = redact_text(XR_BLOCK, platform)
    assert SECRET not in out
    assert f" secret {REDACTED}\n" in out and f" password {REDACTED}\n" in out
    if platform != "cisco_xr" and platform is not None:
        assert " secret RadiusKey01\n" in out  # username のブロックの外の secret は今までどおり伏せない
    # 本文で作った差分（本文と同じ伏せ方）・本文の無い差分（ハンクの中で前の行を追う）
    new = XR_BLOCK.replace(f"$6${SECRET}", f"$6${SECRET}X")
    diff = ("@@ -1,4 +1,4 @@\n username user01\n  group root-lr\n"
            f"-  secret 10 $6${SECRET}\n+  secret 10 $6${SECRET}X\n  password 7 {SECRET}\n")
    for d in (redact_diff_texts(diff, XR_BLOCK, new, platform), redact_diff(diff, platform)):
        assert SECRET not in d and f"-  secret {REDACTED}" in d.split("\n") and f"+  secret {REDACTED}" in d.split("\n")
    # コンプライアンスの「見出し → 行」（evaluate の出力そのまま。行は strip() してあり、全体に当てる username の規則で伏せる）
    from app.services.compliance import RuleSpec, evaluate

    ev = evaluate(RuleSpec("contains", "absent", "secret", "section", "^username"), XR_BLOCK)
    assert ev.details == [f"1行目: username user01 → secret 10 $6${SECRET}"]
    assert redact_detail(ev.details[0], platform) == f"1行目: username user01 → secret {REDACTED}"


def test_secret_without_username_context_is_kept():
    """username のブロックの外と分かる字下げした secret は、IOS-XR 以外では今までどおり伏せない。
    1 行だけの入力（文脈なし）は、Cisco の機種以外では伏せない"""
    junos = f'radius-server {{\n    192.0.2.5 {{\n        secret "$9${SECRET}"; ## SECRET-DATA\n    }}\n}}\n'
    assert redact_text(junos, "juniper_junos") == junos
    assert redact_line(f" secret 10 $6${SECRET}", "arista_eos") == f" secret 10 $6${SECRET}"  # 1 行だけ（文脈なし）
    text = f"username user01 privilege 15 secret 9 $9${SECRET}\ninterface Gi1\n secret-x 1\n"
    assert redact_text(text, "cisco_ios").split("\n")[1:] == ["interface Gi1", " secret-x 1", ""]


CISCO_SAMPLE = ["cisco_ios", "cisco_xe", "cisco_xr", "cisco_nxos", "cisco_asa"]
JUNIPER_AND_OTHERS = ["juniper_junos", "juniper_screenos", "arista_eos", "huawei", "nokia_sros"]


@pytest.mark.parametrize("platform", [*CISCO_SAMPLE, None])
def test_contextless_secret_is_redacted_on_cisco(platform):
    """IOS-XR の機器を Cisco のほかの機種で登録したとき、前後の行が分からない入力（違反箇所・例外のパターン）の
    行頭の secret を伏せる（伏せる側に倒す）"""
    for detail in (f"12行目: secret 10 $6${SECRET}", f"12行目: secret {SECRET}", f"除外: 3行目: secret 5 {SECRET}"):
        out = redact_detail(detail, platform)
        assert SECRET not in out and out.endswith(f"secret {REDACTED}")
    assert redact_line(f" secret 10 $6${SECRET}", platform) == f" secret {REDACTED}"
    for pattern in (rf"^secret 10 \$6\${SECRET}$", rf"^\s*secret 10 \$6\${SECRET}$", rf"^ secret {SECRET}$"):
        out = redact_pattern(pattern, platform)
        assert SECRET not in out and REDACTED in out, pattern
    # 伏せすぎない形（secret で始まるが値ではない語・コメント・説明の行）
    for line in ("secret-key-encryption", " secret-key-encryption on", "! secret 5 は使わない", "description secret 1 room"):
        assert redact_line(line, platform) == line, line
        assert redact_detail(f"3行目: {line.strip()}", platform) == f"3行目: {line.strip()}", line


@pytest.mark.parametrize("platform", JUNIPER_AND_OTHERS)
def test_contextless_secret_is_kept_on_other_platforms(platform):
    """Cisco 以外の機種（Juniper の RADIUS の secret など）は、1 行だけの入力の行頭の secret を今までどおり伏せない"""
    assert redact_detail(f"12行目: secret 10 $6${SECRET}", platform) == f"12行目: secret 10 $6${SECRET}"
    assert redact_pattern(rf"^\s*secret 10 \$6\${SECRET}$", platform) == rf"^\s*secret 10 \$6\${SECRET}$"


@pytest.mark.parametrize("platform", [*CISCO_SAMPLE, "arista_eos", "allied_telesis_awplus", None])
def test_line_diff_hunk_starting_inside_username_block(platform):
    """本文の無い差分でハンクが username のブロックの途中から始まるとき（前の行が分からない）も secret を伏せる"""
    diff = (f"@@ -3,4 +3,4 @@\n   group root-lr\n-  secret 10 $6${SECRET}\n+  secret 10 $6${SECRET}X\n"
            f"   password 7 {SECRET}\n !\n radius-server host 192.0.2.5\n  secret RadiusKey01\n")
    out = redact_diff(diff, platform)
    assert SECRET not in out
    assert f"-  secret {REDACTED}" in out.split("\n") and f"+  secret {REDACTED}" in out.split("\n")
    if platform not in ("cisco_xr", None):  # ブロックの外と分かった後の secret は本文と同じく残す
        assert "  secret RadiusKey01" in out.split("\n")
    # 2 台の比較（機種が違う）の共通の行も
    out2 = redact_diff(diff, platform, "juniper_junos")
    assert f"-  secret {REDACTED}" in out2.split("\n")


@pytest.mark.parametrize("platform", ["juniper_junos", "juniper_screenos", "nokia_sros"])
def test_line_diff_hunk_start_keeps_key_secret(platform):
    """RADIUS などの鍵を字下げした secret で書く機種は、ハンクの先頭が分からなくても伏せない（今までどおり）"""
    diff = '@@ -3,3 +3,3 @@\n         secret "$9$abc"; ## SECRET-DATA\n-    }\n+    }}\n'
    assert redact_diff(diff, platform) == diff


@pytest.mark.parametrize(("old", "new"), [("juniper_junos", "cisco_ios"), ("cisco_ios", "juniper_junos"),
                                          ("juniper_screenos", "arista_eos")])
def test_line_diff_common_line_at_hunk_start_two_platforms(old, new):
    """2 台の比較で、ハンクの先頭の共通の行は、どちらかの機種でブロックの中とみなせば伏せる（片方が Juniper の形でも）"""
    diff = f"@@ -3,2 +3,2 @@\n  secret 10 $6${SECRET}\n-!\n+!x\n"
    out = redact_diff(diff, old, new)
    assert SECRET not in out and f"  secret {REDACTED}" in out.split("\n")


def test_contextless_rules_touch_only_cisco_platforms():
    """1 行だけの入力の規則を変えるのは Cisco の機種だけ（対応機種の一覧で確かめる）"""
    changed = [p for p in cs.PLATFORMS if cr._contextless_rules(p, rules_for(p)) is not rules_for(p)]
    assert set(changed) == {p for p, s in cs.PLATFORMS.items() if s.vendor == "Cisco"} - {"cisco_xr"}
    assert not any(p.startswith("juniper") for p in changed)


# ---------------------------------------------------------------- コンプライアンスの例外のパターン

PATTERN_CASES = [
    # (機種, パターン, 伏せたあと)。画面が違反箇所から作る「^行$」（記号は \ でエスケープ）
    ("cisco_ios", rf"^username user01 privilege 15 secret 9 \$9\${SECRET}$", rf"^username user01 privilege 15 secret {REDACTED}$"),
    ("cisco_ios", rf"^enable secret 5 \$1\${SECRET}$|^ip http server$", rf"^enable secret {REDACTED}$|^ip http server$"),
    ("cisco_ios", rf"^ password 7 {SECRET}$", rf"^ password {REDACTED}$"),
    ("cisco_ios", rf"^username user01 password 7 ab\.c\(d\)\|{SECRET}$", rf"^username user01 password {REDACTED}$"),
    (None, rf"^username\ user01\ secret\ 5\ {SECRET}$", rf"^username\ user01\ secret\ {REDACTED}$"),
    ("dell_os10", rf"^system-user linuxadmin password \$6\${SECRET}$", rf"^system-user linuxadmin password {REDACTED}$"),
    ("juniper_junos", rf'^set system root-authentication encrypted-password "\$6\${SECRET}"$',
     rf"^set system root-authentication encrypted-password {REDACTED}$"),
    ("mikrotik_routeros", rf"^add name=user01 password={SECRET} group=full$", rf"^add name=user01 password={REDACTED} group=full$"),
    ("cisco_ios", rf"^username\s+user01\s+password\s+7\s+{SECRET}$", rf"^username\s+user01\s+password\s+{REDACTED}$"),
    ("cisco_ios", rf"^username user01 password 7 {SECRET}.*$", rf"^username user01 password {REDACTED}$"),
    # 行に戻せない書き方（グループ・文字クラス・途中の ^ $）でキーワードを含むものは、全体を伏せる
    ("cisco_ios", rf"^(enable) secret {SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable secret [a-z]{SECRET}$|^ip http server$", rf"{REDACTED}|^ip http server$"),
    ("cisco_ios", rf"^enable secret 5 ${SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable secret 5 \b{SECRET}$", REDACTED),
    ("cisco_ios", rf"^username user01 pa\ss{SECRET}(x)$", REDACTED),
    # 手で書いたパターンの途中の .* など（どこにでも一致する部分を 1 文字・空・空白の 3 とおりで行に戻して伏せる）
    # （伏せた範囲の外の .* があり、その後ろにキーワードのあとの語（admin など）が残る形は、全体を伏せる側に倒す）
    ("cisco_ios", rf"^username admin .*secret 9 \$9\${SECRET}$", REDACTED),
    ("cisco_ios", rf"^username admin.*secret 9 \$9\${SECRET}$", REDACTED),
    ("cisco_ios", rf"^.*enable secret 5 \$1\$abcd\${SECRET}$", rf"^.*enable secret {REDACTED}$"),
    ("cisco_ios", rf"^enable.*secret.*5.*\$1\$abcd\${SECRET}$", rf"^enable.*secret.*{REDACTED}$"),
    ("juniper_junos", rf'^\s*encrypted-password .* "\$6\${SECRET}";$', rf"^\s*encrypted-password {REDACTED};$"),
    ("paloalto_panos", rf"^set mgt-config users admin phash \S+ \$5\${SECRET}$", rf"^set mgt-config users admin phash {REDACTED}$"),
    # .* がキーワードの前の語・引用符をのみ込んで規則が当たらない形は、全体を伏せる
    ("arista_eos", rf"^.*secret.*5 \$1\$abcd\${SECRET}$", REDACTED),
    # Cisco の機種は 1 行だけの入力で行頭の secret も伏せるが、足す前に全体を伏せていた形は全体のまま（伏せ漏れを増やさない）
    ("cisco_ios", rf"^.*secret.*5 \$1\$abcd\${SECRET}$", REDACTED),
    ("juniper_junos", rf'^.*encrypted-password.*" : "\$6\${SECRET}",$', REDACTED),
    # キーワードを正規表現で割った形は、読めない書き方として全体を伏せる
    ("cisco_ios", rf"^username user01 p.ssword 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable s.cret 5 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^username user01 p[a]ssword 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^username user01 \x70assword 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^username user01 \u0070assword 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^username user01 (?:pass)word 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^username user01 pas{{2}}word 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^username user01 pa?ssword 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable p.{{3}}word 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable p...word 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable p\w+word 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable p\S{{3}}word 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable s\w+t 5 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^enable s.{{4}}t 5 {SECRET}$", REDACTED),
    # | をまたぐキーワード・キーワードで終わるつなぎのあとのつなぎ
    ("cisco_ios", rf"^enable pass|word 7 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^username admin password|7 {SECRET}$", REDACTED),
    # 0 個でもよい空白（\s* \s? 「 *」）を、空と空白 1 つの両方で行に戻す
    ("mikrotik_routeros", rf"^add name=netops password=\s*{SECRET} group=full$", rf"^add name=netops password={REDACTED} group=full$"),
    (None, rf"^add name=netops password=\s*{SECRET} group=full$", rf"^add name=netops password={REDACTED} group=full$"),
    ("cisco_ios", rf"password=\s?{SECRET}$", rf"password={REDACTED}$"),
    ("mikrotik_routeros", rf"password= *{SECRET}$", rf"password={REDACTED}$"),
    ("mikrotik_routeros", rf"^/user add\s*name=netops\s*password=\s*{SECRET}\s*$", REDACTED),
    # 先頭の (?i) は読む
    ("cisco_ios", rf"(?i)^username user01 password 7 {SECRET}$", rf"(?i)^username user01 password {REDACTED}$"),
    # 語 1 つぶんのワイルドカード（利用者名を \S+ にした形）は、値をのみ込んだとみなさない（値の部分だけ伏せる）
    ("cisco_ios", r"^username \S+ privilege 15 secret 9 .*$", rf"^username \S+ privilege 15 secret {REDACTED}$"),
    ("cisco_ios", r"^username \S+ password 0 .*$", rf"^username \S+ password {REDACTED}$"),
    ("yamaha", r"^login user \S+ encrypted .*$", rf"^login user \S+ {REDACTED}$"),
    # どの戻し方でも規則が当たらないときは、語 1 つぶんのワイルドカードも規則の語（enable・add など）をのみ込んだとみなす
    ("arista_eos", rf"^\S+ secret 5 \$1\${SECRET}$", REDACTED),
    ("cisco_ios", rf"^\S+ secret 5 \$1\${SECRET}$", REDACTED),  # 規則を足す前と同じく全体を伏せる
    # 左のつなぎの最後の語がキーワードなら、左のつなぎの中で別の所を伏せても、次のつなぎ（値かもしれない）ごと全体を伏せる
    ("cisco_ios", rf"^ secret 10 x secret|9 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^ secret 10 x password|9 {SECRET}$", REDACTED),
    (None, rf"^ secret 10 x secret|9 {SECRET}$", REDACTED),
    # 最後の語がキーワードを含むがキーワードそのものではない形（Cisco の secret の規則を足す前と同じく全体を伏せる）
    ("cisco_ios", rf"^ secret 10 x secret5|9 {SECRET}$", REDACTED),
    ("cisco_ios", rf"^ secret 10 x enable-secret|{SECRET}$", REDACTED),
    ("cisco_ios", rf"^ secret 10 x password:|{SECRET}$", REDACTED),
    ("cisco_ios", rf"^ secret 10 x secret:|9 {SECRET}$", REDACTED),
    ("cisco_xe", rf"^ secret 10 x secret-1|^x$|9 {SECRET}$", REDACTED),
    ("cisco_nxos", rf"^a|^\s*secret password:|9 {SECRET}$|^b$", REDACTED),
    ("cisco_asa", rf"^ secret 10 x (secret)|9 {SECRET}$", REDACTED),
    ("cisco_ios", rf"(?:^ secret 10 x secret|9 {SECRET})$", REDACTED),
    ("arista_eos", rf"^username a secret 5 x password|9 {SECRET}$", REDACTED),
    ("cisco_wlc", rf"^config mgmtuser \S+ admin {SECRET} read-write$", REDACTED),
    # （伏せすぎ: 値が無くても、規則の当たらないパターンで \S+ の後ろに語が残ると全体を伏せる）
    ("juniper_junos", r"^set system login user \S+ class super-user$", REDACTED),
    ("cisco_ios", r"^snmp-server user \S+ \S+ v3 auth sha .*$", REDACTED),
]

PATTERN_KEEP = [
    ("cisco_ios", "^ip http server$"),
    ("cisco_ios", r"^interface Gi0/2 \(a\.b\)$"),
    ("cisco_ios", r"^username user01 privilege 15 secret .*$"),  # 値を .* にした例外（画面が提案する形）
    ("cisco_ios", r"^username\s+user01\s+secret\s+\S+$"),
    ("cisco_ios", r"^enable secret .+$|^ip http server$"),
    ("mikrotik_routeros", r"^add name=user01 password=.* group=full$"),
    ("cisco_ios", "^(no )?ip http server$"),  # 書き方は読めないが、キーワードを含まない
    ("cisco_ios", "service password-encryption"),
    (None, r"^\s*username user01 privilege 15 secret .*$"),  # 画面が提案する形（^\s* で始まる）
    (None, r"^\s*password .*$"),
    # キーワードと関係の無い普通のパターン（正規表現の書き方を含んでも伏せない）
    (None, r"^ntp server .*$"),
    (None, r"^snmp-server location .*$"),
    (None, r"^logging host 192\.0\.2\.\d+$"),
    (None, r"^interface .*\.\d+$"),
    (None, r"^hostname [A-Z]+-\d{2}$"),
    (None, r"^line vty \d+ \d+$"),
    (None, r"^(.*)(.*)(.*)(.*)$"),
    (None, r".{4}"),
    (None, r"^ip access-list (standard|extended) .*$"),
    ("mikrotik_routeros", r"^add name=\S+ password=.* group=full$"),  # 利用者名を \S+ にした手書きの形
    (None, r"(?i)^username \S+ privilege 15 secret .*$"),
    (None, r"^banner login \^C.*$"),  # 最後の .* は値の前の語・引用符をのみ込まない
    (None, r"^username user01 password .*$|^ip http server$"),
    (None, None),
    (None, ""),
]


@pytest.mark.parametrize(("platform", "pattern", "expected"), PATTERN_CASES)
def test_redact_pattern(platform, pattern, expected):
    out = redact_pattern(pattern, platform)
    assert out == expected
    assert SECRET not in out


@pytest.mark.parametrize(("platform", "pattern"), PATTERN_KEEP)
def test_redact_pattern_keeps(platform, pattern):
    assert redact_pattern(pattern, platform) == pattern


def test_redact_pattern_from_suggestion_still_matches():
    """画面の提案（伏せた違反箇所の伏せ字を .* にしたもの）は、元の行に一致し、閲覧者にもそのまま見せてよい"""
    import re as _re

    line = f"username user01 privilege 15 secret 9 $9${SECRET}"
    masked = redact_detail(f"2行目: {line}", "cisco_ios")[len("2行目: "):]
    suggestion = _suggest(masked)
    assert _re.search(suggestion, line) and SECRET not in suggestion
    assert redact_pattern(suggestion, "cisco_ios") == suggestion


def _js_escape(text: str) -> str:
    """画面の escapeRe（frontend/src/complianceFix.ts）と同じエスケープ"""
    import re as _re
    return _re.sub(r"[.*+?^${}()|[\]\\]", lambda m: "\\" + m.group(0), text)


def _suggest(masked: str) -> str:
    """画面の patternFromDetail と同じ形の提案（^\\s* で始め、伏せ字を .* にする）"""
    return r"^\s*" + _js_escape(masked.strip()).replace(REDACTED, ".*") + "$"


def test_suggestion_matches_indented_line_and_exempts():
    """違反箇所は strip() した行。提案（^\\s* で始まる）は字下げした元の行に一致し、例外にすると違反が消える"""
    from app.services.compliance import ExceptionSpec, RuleSpec, evaluate, evaluate_with_exceptions

    config = f"hostname rd-sw9\nline vty 0 4\n password 7 {SECRET}\n login\n"
    spec = RuleSpec("regex", "absent", r"^\s*password ")
    ev = evaluate(spec, config)
    assert ev.status == "fail" and ev.details == [f"3行目: password 7 {SECRET}"]
    masked = redact_detail(ev.details[0], "cisco_ios")
    suggestion = _suggest(masked[len("3行目: "):])
    assert suggestion == r"^\s*password .*$" and SECRET not in suggestion
    got = evaluate_with_exceptions(spec, config, [ExceptionSpec("rd", suggestion)])
    assert got.status == "exempt" and got.ignored == [f"3行目: password 7 {SECRET}"]
    # 以前の形（^行$）は字下げした行に一致しない（既存の例外の扱いは変えない）
    assert evaluate_with_exceptions(spec, config, [ExceptionSpec("rd", r"^password .*$")]).status == "fail"


# ---------------------------------------------------------------- 例外のパターンの機械的な確認
# REDACT_CASES の各行（値を目印 3 種に差し替え）× 機種 3 とおり × 手で書きそうな書き方（1 つずつと、2〜4 個の組み合わせ）で、
# 行そのものなら伏せる値の 6 文字以上の連続した部分が、パターンの伏せ字から漏れないこと。
# 常時のテストは時間のため、書き方の種類ごとに件数を絞る（絞らない確認は 85,715 件で漏れ 0 件）

_MARKERS = ("Qz7Kx9Wv4Mj2", "Qz7passWv4Mj2", "Qz7secretWv4Mj2")  # キーワードを含まない値・pass を含む値・secret を含む値
_M_SEPS = (r"\s+", ".*", ".+", " +", r"\s*", ".*?", " .*", ".* ", r"\s", r"\ ", "[ ]+", r"\s{1,}", ".", r"\s?", " *",
           r"\s{0,3}")
_M_OWS = (r"\s*", r"\s?", " *", r"\s{0,2}")
_M_WORD = (r"\S+", r"\w+", "[^ ]+", ".+?")
_M_KWS = ("encrypted-password", "plaintext-password", "password=", "password", "passwd", "secret", "phash", "username",
          "user", "hash", "login", "account", "encrypted")
_M_SPLITS = {"password": ("p.{3}word", "p...word", r"p\w+word", r"p\S{3}word", "p.ssword", "p[a]ssword", r"\x70assword",
                          "(?:pass)word", "pas{2}word", "pass|word"),
             "secret": (r"s\w+t", "s.{4}t", "s.cret", "se[c]ret", "sec|ret", r"\x73ecret", "secre?t"),
             "passwd": ("p.sswd", r"p\w+d"), "encrypted": ("encr.pted", r"e\w+d"), "phash": ("ph.sh",),
             "username": (r"u\w+e", "us.rname"), "user": ("us.r",), "login": ("l.gin",)}


class _Form:
    """パターンの組み立て（語・区切り・両端・先頭のフラグ・| でつなぐ別の行）"""

    def __init__(self, line: str):
        self.words = line.split(" ")
        self.esc = [_js_escape(w) for w in self.words]
        self.seps = [" "] * (len(self.words) - 1)
        self.head, self.tail, self.flags, self.alt = "^", "$", "", ""

    def render(self) -> str:
        body = self.esc[0] + "".join(sep + w for sep, w in zip(self.seps, self.esc[1:], strict=True))
        p = self.head + body + self.tail
        p = "^ip http server$|" + p if self.alt == "before" else p + "|^ip http server$" if self.alt == "after" else p
        return self.flags + p


def _form_steps(line: str, marker: str):
    """（書き方の種類, _Form を変える関数）の一覧"""
    import re as _re

    words = line.split(" ")
    gaps = [k for k in range(len(words) - 1) if words[k] and words[k + 1]]
    steps = []

    def set_sep(k, sep):
        return lambda f: f.seps.__setitem__(k, sep)

    def set_all(sep):
        return lambda f: [f.seps.__setitem__(k, sep) for k in gaps]

    def set_word(k, text):
        return lambda f: f.esc.__setitem__(k, text)

    for sep in _M_SEPS:
        steps.append(("sep_all", set_all(sep)))
        steps += [("sep_one", set_sep(k, sep)) for k in gaps]
    for k, w in enumerate(words):
        low = w.lower()
        for kw in _M_KWS:
            i = low.find(kw)
            if i < 0:
                continue
            e = i + len(kw)
            head, tail = _js_escape(w[:e]), _js_escape(w[e:])
            steps += [("ows_after_keyword", set_word(k, head + o + tail)) for o in _M_OWS]
            steps.append(("wild_after_keyword", set_word(k, head + ".*" + tail)))
            steps.append(("wild_before_keyword", set_word(k, _js_escape(w[:i]) + ".*" + _js_escape(w[i:]))))
            steps += [("keyword_split", set_word(k, _js_escape(w[:i]) + sp + tail)) for sp in _M_SPLITS.get(kw, ())]
            break
        if w and marker not in w and not _re.search("|".join(cr.TRIGGERS), low):
            steps += [("word_wild", set_word(k, u)) for u in _M_WORD]
        if marker in w:
            steps.append(("value_mid_wild", set_word(k, _js_escape(w).replace(marker, marker[:6] + ".*" + marker[-6:]))))
            steps.append(("value_head_wild", set_word(k, _js_escape(w).replace(marker, ".*" + marker[3:]))))
    steps += [("alt_before", lambda f: setattr(f, "alt", "before")), ("alt_after", lambda f: setattr(f, "alt", "after")),
              ("flags_i", lambda f: setattr(f, "flags", "(?i)")),
              ("no_anchor", lambda f: (setattr(f, "head", ""), setattr(f, "tail", ""))),
              ("tail_ws", lambda f: setattr(f, "tail", r"\s*$")), ("tail_wild", lambda f: setattr(f, "tail", ".*$")),
              ("head_ws", lambda f: setattr(f, "head", r"^\s*")), ("head_wild", lambda f: setattr(f, "head", "^.*")),
              ("head_wild_no_anchor", lambda f: setattr(f, "head", ".*"))]
    return steps


def _leaks(text: str, marker: str = SECRET) -> bool:
    """値の 6 文字以上の連続した部分が残っているか（大文字小文字は区別しない）"""
    low, m = text.lower(), marker.lower()
    return any(m[i:i + 6] in low for i in range(len(m) - 5))


def _mechanical(per_kind: int, combos: int, seed: int = 7):
    """（種類ごとの件数, 種類ごとの漏れ, 漏れの例）。per_kind: 行・機種・目印ごとに種類から選ぶ数（0 は全部）"""
    import random
    from collections import Counter, defaultdict

    rnd = random.Random(seed)
    total, leaks, examples = Counter(), Counter(), []
    for plat, line, _ in REDACT_CASES:
        if SECRET not in line:
            continue
        for marker in _MARKERS:
            text = line.replace(SECRET, marker)
            for p in dict.fromkeys((plat, None, "cisco_ios" if plat != "cisco_ios" else "juniper_junos")):
                if _leaks(redact_line(text, p), marker):
                    continue  # 行そのものでも伏せない組（機種を取り違えた IOS-XR の 1 行の secret など）
                steps = _form_steps(text, marker)
                by_kind = defaultdict(list)
                for step in steps:
                    by_kind[step[0]].append(step)
                plans = []
                for group in by_kind.values():
                    plans += [[x] for x in (rnd.sample(group, min(per_kind, len(group))) if per_kind else group)]
                plans += [rnd.sample(steps, rnd.randint(2, min(4, len(steps)))) for _ in range(combos)]
                for plan in plans:
                    form = _Form(text)
                    for _, fn in plan:
                        fn(form)
                    pattern = form.render()
                    if len(pattern) > 500:
                        continue
                    kind = plan[0][0] if len(plan) == 1 else f"combo{len(plan)}"
                    total[kind] += 1
                    if _leaks(redact_pattern(pattern, p), marker):
                        leaks[kind] += 1
                        examples.append((p, pattern))
    return total, leaks, examples


def test_redact_pattern_mechanical():
    """書き方の種類ごとの漏れが 0 件（限界として docs に書いた「キーワードそのものを .* などにした形」は書き方に含めない）"""
    total, leaks, examples = _mechanical(per_kind=3, combos=6)
    assert sum(total.values()) > 15000
    assert set(total) >= {"sep_all", "sep_one", "ows_after_keyword", "wild_after_keyword", "wild_before_keyword",
                          "keyword_split", "word_wild", "value_mid_wild", "alt_before", "flags_i", "no_anchor",
                          "tail_ws", "head_wild", "combo2", "combo3", "combo4"}
    assert not leaks, (dict(leaks), examples[:5])


def test_suggestions_never_leak_and_rarely_over_redact():
    """画面の提案（伏せた違反箇所 → .*）は値を含まず、閲覧者へ返すときに伏せすぎになるのは一部だけ"""
    over = []
    for plat, line, _ in REDACT_CASES:
        masked = redact_detail(f"1行目: {line.strip()}", plat)[len("1行目: "):]
        if REDACTED not in masked:
            continue
        suggestion = _suggest(masked)
        got = redact_pattern(suggestion, plat)
        assert not _leaks(suggestion) and not _leaks(got)
        if got != suggestion:
            over.append((suggestion, got))
    # 例: ^\s*enable secret level 15 .*$ → ^\s*enable secret <伏せ字>$（level 15 も伏せる。閲覧者向けは伏せすぎの側）
    assert len(over) <= 7, over


def test_redact_pattern_failure_raises(monkeypatch):
    monkeypatch.setattr(cr, "_apply", mock.Mock(side_effect=RuntimeError("boom")))
    with pytest.raises(cr.RedactionError):
        redact_pattern(rf"^enable secret 5 {SECRET}$", "cisco_ios")


_SLOW_PATTERNS = ("\\" * 250, "a|" * 250, "secret " + "\\ " * 240, "^username " + ".*" * 245 + "$", "password=" * 55,
                  "a?" * 250, "(" * 500, "[a]" * 166, "p.s" * 166, "x{3}" * 125, "s?" * 245 + "ecret", "p" + ".?" * 249,
                  "^username " + r"\S+ " * 98 + "$", "^password=" + r"\s*" * 163, "^username " + "a.*" * 163,
                  "^" + ". " * 249, "^" + "x\\s*" * 124 + "$", "^username " + "\\S+\\s*" * 60, "^" + "u.s.e.r." * 62,
                  "^secret " + "(?:a)" * 98, "^enable s" + "\\w+" * 160 + "t")


def test_redact_pattern_is_fast():
    """500 文字以内の意地悪なパターンでも 1 件 100 ms 未満（いまは最悪で 10 ms 前後。余裕を 10 倍以上取る）。
    長いパターン（保存の上限を超えるもの）でも例外にならない"""
    for p in _SLOW_PATTERNS:
        p = p[:500]
        cr._split_trigger.cache_clear()
        t0 = time.perf_counter()
        redact_pattern(p, None)
        assert time.perf_counter() - t0 < 0.1, p[:30]
    t0 = time.perf_counter()
    for k in range(200):
        redact_pattern(_SLOW_PATTERNS[k % len(_SLOW_PATTERNS)][:495] + str(k), None)
    assert time.perf_counter() - t0 < 10
    for p in ("p.s" * 2000, "a?" * 5000, "(" * 5000, "^username " + ".*" * 3000):
        redact_pattern(p, None)  # RecursionError などにならない


# ---------------------------------------------------------------- 処理時間・失敗

def test_large_and_adversarial_input_is_fast():
    big = "\n".join(f"interface Gi1/0/{i}\n description user port {i}\n username u{i} password 7 {SECRET}"
                    for i in range(20000))  # 6 万行
    t0 = time.monotonic()
    out = redact_text(big, "cisco_ios")
    assert time.monotonic() - t0 < 2.0 and SECRET not in out
    for n in (19_000, 300_000):
        for line in ("username " + " " * n + "x", "username a " + "a " * (n // 2), "user x" + " password" * (n // 9),
                     "set " + " " * n, "a" * n + "password", "encrypted-password " * (n // 19), "<phash>" * (n // 7),
                     "local-user a" + " \t" * (n // 2), "password=" * (n // 9), '"' * n + "secret"):
            t0 = time.monotonic()
            redact_line(line, None)
            assert time.monotonic() - t0 < 1.0, (n, line[:30])
    # 長すぎる行は、キーワードを含めば行ごと伏せる
    assert redact_line("  username a password " + "x" * 300_000, None) == "  " + cr.REDACTED_LONG_LINE


def test_failure_raises_redaction_error(monkeypatch):
    monkeypatch.setattr(cr, "_apply", mock.Mock(side_effect=RuntimeError("boom")))
    with pytest.raises(cr.RedactionError):
        redact_text(f"enable secret 5 {SECRET}", "cisco_ios")
    with pytest.raises(cr.RedactionError):
        redact_diff(f"@@ -1 +1 @@\n-enable secret 5 {SECRET}", "cisco_ios")


# ---------------------------------------------------------------- 権限

def test_permission_assignment():
    assert Perm.CONFIG_READ_SECRET not in ROLE_PERMISSIONS[Role.VIEWER]
    assert Perm.CONFIG_READ_SECRET in ROLE_PERMISSIONS[Role.OPERATOR] and Perm.CONFIG_READ_SECRET in ROLE_PERMISSIONS[Role.ADMIN]
    # 閲覧だけのトークン: オペレーター・管理者は全文のまま、閲覧者は伏せ字
    assert Perm.CONFIG_READ_SECRET in token_permissions("operator", "read")
    assert Perm.CONFIG_READ_SECRET in token_permissions("admin", "read")
    assert Perm.CONFIG_READ_SECRET not in token_permissions("viewer", "read")
    assert Perm.CONFIG_READ_SECRET not in token_permissions("viewer", "full")


def test_routes_outside_redaction_are_not_for_viewers():
    """伏せる対象にしていない経路（コマンド実行・ターミナル・監査ログ・無視する行の試し・FW の生出力・外部 Git への push・
    ルールの試し・タスクの結果）の権限を持つロールは、どれも伏せない閲覧の権限も持つ"""
    others = {Perm.COMMAND_RUN, Perm.TERMINAL, Perm.AUDIT_READ, Perm.CONFIG_IGNORE, Perm.DEVICE_WRITE, Perm.SYSTEM_READ,
              Perm.COMPLIANCE_WRITE, Perm.COLLECT}
    for role, perms in ROLE_PERMISSIONS.items():
        if perms & others:
            assert Perm.CONFIG_READ_SECRET in perms, role
    for scope in ("read", "full"):
        for role in ROLE_PERMISSIONS:
            perms = token_permissions(role.value, scope)
            if perms & others:
                assert Perm.CONFIG_READ_SECRET in perms, (role, scope)


# ---------------------------------------------------------------- API

PW = "password-1234"
CISCO_V1 = f"hostname rd-sw1\nenable secret 5 $1${SECRET}A\nusername netops privilege 15 secret 9 $9${SECRET}\n" \
           "snmp-server community rd-public RO\ninterface Gi1/0/1\n description password reset\n"
CISCO_V2 = CISCO_V1.replace(f"{SECRET}A", f"{SECRET}B")
JUNOS = f'set system host-name rd-mx1\nset system root-authentication encrypted-password "$6${SECRET}J"\n'


def _login(c, username, password=PW):
    r = c.post("/api/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _token(c, headers) -> dict:
    r = c.post("/api/auth/tokens", json={"name": "rd", "scope": "read", "days": 1, "password": PW}, headers=headers)
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _db(fn):
    async def run():
        async with AsyncSessionLocal() as db:
            out = await fn(db)
            await db.commit()
            return out
    return asyncio.run(run())


@pytest.fixture(scope="module")
def env():
    with (
        mock.patch("app.api.devices.collect_device_config"),
        mock.patch("app.api.devices.collect_all_devices"),
        TestClient(app) as c,
    ):
        admin0 = _login(c, "admin", "initial-pass-123")
        for name, role in [("rd-view", "viewer"), ("rd-op", "operator"), ("rd-adm", "admin")]:
            r = c.post("/api/users/", json={"username": name, "password": PW, "role": role,
                                             "confirm_password": "initial-pass-123"}, headers=admin0)
            assert r.status_code == 201, r.text
        grp = c.post("/api/device-groups/", json={"name": "rd-group"}, headers=admin0).json()["id"]

        def dev(name, host, platform):
            r = c.post("/api/devices/", json=dict(name=name, hostname=host, platform=platform, username="u", password="p",
                                                  group_id=grp), headers=admin0)
            assert r.status_code == 201, r.text
            return r.json()["id"]

        sw, mx = dev("rd-sw1", "192.0.2.61", "cisco_ios"), dev("rd-mx1", "192.0.2.62", "juniper_junos")
        h1 = cs.save_config(sw, CISCO_V1, "test").commit_hash
        h2 = cs.save_config(sw, CISCO_V2, "test").commit_hash
        hj = cs.save_config(mx, JUNOS, "test").commit_hash
        view, op, adm = _login(c, "rd-view"), _login(c, "rd-op"), _login(c, "rd-adm")
        e = {"c": c, "admin0": admin0, "viewer": view, "operator": op, "admin": adm,
             "viewer_tok": _token(c, view), "operator_tok": _token(c, op), "admin_tok": _token(c, adm),
             "sw": sw, "mx": mx, "h1": h1, "h2": h2, "hj": hj, "group": grp}
        yield e
        for did in (sw, mx):
            c.delete(f"/api/devices/{did}", headers=admin0)
        c.delete(f"/api/device-groups/{grp}", headers=admin0)


FULL = ("operator", "admin", "operator_tok", "admin_tok")
REDACTED_WHO = ("viewer", "viewer_tok")


def _assert_hidden(text: str):
    assert SECRET not in text and REDACTED in text


@pytest.mark.parametrize("who", FULL + REDACTED_WHO)
def test_content_and_download(env, who):
    c = env["c"]
    r = c.get(f"/api/configs/{env['sw']}/content/{env['h2']}", headers=env[who])
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    d = c.get(f"/api/configs/{env['sw']}/download/{env['h2']}", headers=env[who])
    assert d.status_code == 200
    assert d.headers["content-disposition"].endswith(f'_{env["h2"][:8]}.txt"')  # ファイル名は変えない
    if who in REDACTED_WHO:
        _assert_hidden(r.text)
        _assert_hidden(d.text)
        assert "snmp-server community rd-public RO" in r.text and " description password reset" in r.text
        assert r.headers["x-config-redacted"] == "true" and d.headers["x-config-redacted"] == "true"
        assert r.text.count("\n") == CISCO_V2.count("\n")
    else:
        assert r.text == CISCO_V2 and d.text == CISCO_V2
        assert "x-config-redacted" not in r.headers and "x-config-redacted" not in d.headers


def test_download_audit_records_redaction(env):
    c = env["c"]
    c.get(f"/api/configs/{env['sw']}/download/{env['h1']}", headers=env["viewer"])
    c.get(f"/api/configs/{env['sw']}/download/{env['h1']}", headers=env["operator"])
    logs = c.get("/api/audit/logs", params={"action": "config.download"}, headers=env["admin0"]).json()["items"]
    by = {x["username"]: json.loads(x["detail"])["redacted"] for x in logs if x["target_id"] == env["sw"]}
    assert by["rd-view"] is True and by["rd-op"] is False


@pytest.mark.parametrize("who", FULL + REDACTED_WHO)
def test_diff_and_compare(env, who):
    c = env["c"]
    r = c.get(f"/api/configs/{env['sw']}/diff", params={"from_hash": env["h1"], "to_hash": env["h2"]}, headers=env[who])
    assert r.status_code == 200, r.text
    cmp = c.get("/api/configs/compare", params={"device_a": env["sw"], "device_b": env["mx"]}, headers=env[who])
    assert cmp.status_code == 200, cmp.text
    if who in REDACTED_WHO:
        d = r.json()
        assert d["redacted"] is True and SECRET not in d["diff"]
        # パスワードだけが変わった差分でも、変更の行は伏せた形で残る
        assert f"-enable secret {REDACTED}" in d["diff"].split("\n") and f"+enable secret {REDACTED}" in d["diff"].split("\n")
        assert cmp.json()["redacted"] is True
        _assert_hidden(cmp.json()["diff"])
        assert f'+set system root-authentication encrypted-password {REDACTED}' in cmp.json()["diff"].split("\n")
    else:
        assert f"{SECRET}A" in r.json()["diff"] and f"{SECRET}B" in r.json()["diff"] and "redacted" not in r.json()
        assert f"{SECRET}J" in cmp.json()["diff"] and "redacted" not in cmp.json()


PPP_VAL = "PppShared77"  # /ppp secret の値（伏せない仕様。SECRET とは別の文字列にする）
MK_API_V1 = (f"/ppp secret\nadd name=ppp1 password={PPP_VAL}A service=pppoe\n/user\n"
             f'add group=full name=netops password="{SECRET[:4]}\\\n    {SECRET[4:]}" comment=ops\n'
             + "".join(f"add name=u{i} group=read\n" for i in range(6)) + "/system identity\nset name=rd-mk1\n")
MK_API_V2 = MK_API_V1.replace(f"{PPP_VAL}A", f"{PPP_VAL}B").replace(f'{SECRET[4:]}" comment=ops', f'{SECRET[4:]}" comment=ops2')


@pytest.mark.parametrize("who", ["viewer", "viewer_tok", "operator"])
def test_diff_and_compare_same_as_body_mikrotik(env, who):
    """/diff・/compare の差分を、本文の表示と同じ伏せ方にする（MikroTik の /ppp secret は伏せず、/user は伏せる）"""
    c = env["c"]
    did = c.post("/api/devices/", json=dict(name="rd-mk1", hostname="192.0.2.64", platform="mikrotik_routeros", username="u",
                                            password="p"), headers=env["admin0"]).json()["id"]
    try:
        h1 = cs.save_config(did, MK_API_V1, "test").commit_hash
        h2 = cs.save_config(did, MK_API_V2, "test").commit_hash
        r = c.get(f"/api/configs/{did}/diff", params={"from_hash": h1, "to_hash": h2}, headers=env[who])
        assert r.status_code == 200, r.text
        body = c.get(f"/api/configs/{did}/content/{h2}", headers=env[who]).text
        cmp = c.get("/api/configs/compare", params={"device_a": did, "device_b": env["sw"], "hash_a": h1},
                    headers=env[who])
        assert cmp.status_code == 200, cmp.text
        diff, cdiff = r.json()["diff"], cmp.json()["diff"]
        if who == "operator":
            assert SECRET[4:] in diff and f"{PPP_VAL}B" in diff and "redacted" not in r.json()
            assert SECRET[4:] in cdiff and f"{SECRET}B" in cdiff
            return
        assert r.json()["redacted"] is True and cmp.json()["redacted"] is True
        for text in (diff, cdiff, body):
            assert SECRET not in text and SECRET[4:] not in text and SECRET[:4] not in text
        lines = diff.split("\n")
        # 本文と同じ: /ppp secret の値は見え、/user の折り返しの続きの行（ハンクの先頭）は伏せる
        assert f"-add name=ppp1 password={PPP_VAL}A service=pppoe" in lines and f"+add name=ppp1 password={PPP_VAL}B service=pppoe" in lines
        assert f"add name=ppp1 password={PPP_VAL}B service=pppoe" in body.split("\n")
        assert f'-    {REDACTED}' in lines and f'+    {REDACTED}' in lines
        assert all(not x.startswith("@@") or x.endswith("@@") for x in lines)  # @@ の後ろの文脈は返さない
        assert f"-add name=ppp1 password={PPP_VAL}A service=pppoe" in cdiff.split("\n")
        assert f"+enable secret {REDACTED}" in cdiff.split("\n")
    finally:
        c.delete(f"/api/devices/{did}", headers=env["admin0"])


@pytest.mark.parametrize("who", ["viewer", "viewer_tok", "operator"])
def test_diff_hunk_header_context(env, who):
    """git の差分の @@ の行に付く「ハンクより前の近い行」も伏せる"""
    c = env["c"]
    before = f"hostname rd-sw3\nusername admin privilege 15 secret 9 $9${SECRET}\n!\n!\n!\ninterface Gi1\n description a\n"
    did = c.post("/api/devices/", json=dict(name="rd-sw3", hostname="192.0.2.63", platform="cisco_ios", username="u",
                                            password="p"), headers=env["admin0"]).json()["id"]
    try:
        h1 = cs.save_config(did, before, "test").commit_hash
        h2 = cs.save_config(did, before.replace(" description a", " description b"), "test").commit_hash
        r = c.get(f"/api/configs/{did}/diff", params={"from_hash": h1, "to_hash": h2}, headers=env[who])
        assert r.status_code == 200, r.text
        hunk = next(x for x in r.json()["diff"].split("\n") if x.startswith("@@"))
        if who == "operator":
            assert hunk.endswith(f"secret 9 $9${SECRET}")
        else:
            assert hunk == "@@ -4,4 +4,4 @@" and SECRET not in r.text and "username" not in r.text
    finally:
        c.delete(f"/api/devices/{did}", headers=env["admin0"])


@pytest.mark.parametrize("who", ["viewer", "operator", "admin"])
def test_export_zip(env, who):
    c = env["c"]
    r = c.post("/api/configs/export", json={"scope": "devices", "device_ids": [env["sw"], env["mx"]]}, headers=env[who])
    assert r.status_code == 200, r.text
    zf = zipfile.ZipFile(io.BytesIO(r.content))
    cfgs = {n: zf.read(n).decode("utf-8") for n in zf.namelist() if n.endswith(".cfg")}
    notice = zf.read("_注意.txt").decode("utf-8")
    assert len(cfgs) == 2
    if who == "viewer":
        assert r.headers["x-config-redacted"] == "true"
        for body in cfgs.values():
            _assert_hidden(body)
        assert "パスワードは伏せてあります" in notice
    else:
        assert "x-config-redacted" not in r.headers
        assert any(f"{SECRET}B" in b for b in cfgs.values()) and any(f"{SECRET}J" in b for b in cfgs.values())
        assert "伏せてあります" not in notice
    log = c.get("/api/audit/logs", params={"action": "config.export"}, headers=env["admin0"]).json()["items"][0]
    assert json.loads(log["detail"])["redacted"] is (who == "viewer")


def _search(env, who, query, scope="latest", export=False):
    body = {"query": query, "mode": "contains", "group_id": env["group"], "scope": scope, "context": 1}
    return env["c"].post("/api/configs/search" + ("/export" if export else ""), json=body, headers=env[who])


@pytest.mark.parametrize("scope", ["latest", "history"])
def test_search_cannot_confirm_hidden_values(env, scope):
    # 閲覧者: 伏せた値そのものを検索語にしても一致しない（大文字小文字を変えても）
    for q in (SECRET, SECRET.lower(), f"$1${SECRET}"):
        r = _search(env, "viewer", q, scope)
        assert r.status_code == 200, r.text
        assert r.json()["matched"] == 0 and r.json()["redacted"] is True, q
        csv = _search(env, "viewer", q, scope, export=True)
        assert csv.status_code == 200 and SECRET not in csv.text and csv.headers["x-config-redacted"] == "true"
    # 伏せ字の文字列・キーワードでは一致し、行は伏せた形
    for q in (REDACTED, "enable secret"):
        r = _search(env, "viewer", q, scope).json()
        assert r["matched"] >= 1, q
        assert SECRET not in json.dumps(r, ensure_ascii=False)
    csv = _search(env, "viewer", "enable secret", scope, export=True)
    assert f"enable secret {REDACTED}" in csv.text and SECRET not in csv.text
    # オペレーター（とその閲覧だけのトークンは POST の検索を使えないのでセッションだけ）: 全文
    r = _search(env, "operator", SECRET, scope).json()
    assert r["matched"] >= 1 and "redacted" not in r
    assert SECRET in _search(env, "operator", SECRET, scope, export=True).text


def test_search_context_lines_are_redacted(env):
    r = _search(env, "viewer", "hostname rd-sw1").json()
    dev = next(d for d in r["devices"] if d["id"] == env["sw"])
    assert dev["lines"][0]["after"] == [f"enable secret {REDACTED}"]


@pytest.mark.parametrize("who", FULL + REDACTED_WHO)
def test_startup_diff(env, who):
    diff = f"--- startup-config\n+++ running-config\n@@ -1 +1 @@\n-enable secret 5 {SECRET}X\n+enable secret 5 {SECRET}Y"

    async def set_diff(db):
        d = await db.get(Device, env["sw"])
        d.startup_state, d.startup_added, d.startup_removed, d.startup_diff = "unsaved", 1, 1, diff

    _db(set_diff)
    r = env["c"].get(f"/api/devices/{env['sw']}/startup-diff", headers=env[who])
    assert r.status_code == 200, r.text
    if who in REDACTED_WHO:
        assert r.json()["redacted"] is True and r.headers["x-config-redacted"] == "true"
        assert r.json()["diff"].split("\n")[3:] == [f"-enable secret {REDACTED}", f"+enable secret {REDACTED}"]
    else:
        assert r.json()["diff"] == diff and "redacted" not in r.json()


@pytest.fixture(scope="module")
def violation(env):
    """「enable secret」が無いことを求めるルールで、rd-sw1 を違反にする（違反箇所・アクティビティに行の内容が入る）"""
    c = env["c"]
    r = c.post("/api/compliance/rules", json={"name": "rd-no-enable-secret", "platforms": ["cisco_ios"], "match_type": "regex",
                                              "expect": "absent", "pattern": r"^enable secret", "severity": "low"},
               headers=env["operator"])
    assert r.status_code == 201, r.text
    wait_checks(c, env["operator"], [r.json()["id"]])  # 検査は応答のあとに走る
    yield r.json()["id"]
    c.delete(f"/api/compliance/rules/{r.json()['id']}", headers=env["operator"])

    async def cleanup(db):
        await db.execute(delete(ActivityLog).where(ActivityLog.device_id == env["sw"]))
    _db(cleanup)


@pytest.mark.parametrize("who", FULL + REDACTED_WHO)
def test_compliance_results_and_activity(env, violation, who):
    c = env["c"]
    res = c.get("/api/compliance/results", params={"rule_id": violation, "device_id": env["sw"]}, headers=env[who])
    assert res.status_code == 200, res.text
    details = res.json()[0]["details"]
    logs = c.get("/api/activity/logs", params={"device_id": env["sw"], "event": "compliance.violation"}, headers=env[who])
    assert logs.status_code == 200, logs.text
    detail = json.loads(logs.json()["items"][0]["detail"])
    assert res.headers["cache-control"] == "no-store" and logs.headers["cache-control"] == "no-store"
    if who in REDACTED_WHO:
        assert details == [f"2行目: enable secret {REDACTED}"] and res.headers["x-config-redacted"] == "true"
        assert detail["matches"] == [f"2行目: enable secret {REDACTED}"] and logs.headers["x-config-redacted"] == "true"
    else:
        assert details == [f"2行目: enable secret 5 $1${SECRET}B"]
        assert detail["matches"] == [f"2行目: enable secret 5 $1${SECRET}B"]


def test_activity_csv_and_stored_records_unchanged(env, violation):
    c = env["c"]
    csv = c.get("/api/activity/logs/export", params={"device_id": env["sw"]}, headers=env["viewer"])
    assert csv.status_code == 200 and SECRET not in csv.text and REDACTED in csv.text
    assert csv.headers["x-config-redacted"] == "true" and csv.headers["cache-control"] == "no-store"
    assert SECRET in c.get("/api/activity/logs/export", params={"device_id": env["sw"]}, headers=env["operator"]).text

    # 保存してある記録は変えない
    async def stored(db):
        return (await db.execute(select(ActivityLog.detail).where(ActivityLog.device_id == env["sw"],
                                                                  ActivityLog.event == "compliance.violation"))).scalar()
    assert SECRET in _db(stored)


@pytest.fixture(scope="module")
def exception_with_secret(env, violation):
    """違反箇所から作った例外（パターンに平文のパスワードが入る）。いまの本文（…B）には一致しない値にして、違反は残す"""
    c = env["c"]
    pattern = rf"^enable secret 5 \$1\${SECRET}A$|^ip http server$"
    r = c.post("/api/compliance/exceptions", params={"wait": "true"}, headers=env["operator"],
               json={"rule_id": violation, "device_id": env["sw"], "ignore_pattern": pattern, "reason": "rd 検証"})
    assert r.status_code == 201, r.text
    assert r.json()["ignore_pattern"] == pattern  # 登録した本人（オペレーター）にはそのまま返す
    yield r.json()["id"], pattern
    c.delete(f"/api/compliance/exceptions/{r.json()['id']}", headers=env["operator"])


@pytest.mark.parametrize("who", FULL + REDACTED_WHO)
def test_exception_pattern_list(env, violation, exception_with_secret, who):
    """例外の一覧のパターンは、閲覧者（閲覧者の API トークンも）には値を伏せ、オペレーター以上にはそのまま返す"""
    xid, pattern = exception_with_secret
    r = env["c"].get("/api/compliance/exceptions", params={"rule_id": violation}, headers=env[who])
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    got = next(x for x in r.json() if x["id"] == xid)
    if who in REDACTED_WHO:
        assert SECRET not in r.text and r.headers["x-config-redacted"] == "true"
        assert got["ignore_pattern"] == rf"^enable secret {REDACTED}$|^ip http server$"
    else:
        assert got["ignore_pattern"] == pattern and "x-config-redacted" not in r.headers


@pytest.mark.parametrize("who", FULL + REDACTED_WHO)
def test_results_masked_details_for_suggestions(env, violation, who):
    """例外の提案用の masked_details: 例外を作れる利用者の違反にだけ、値を伏せた違反箇所を付ける（details は平文のまま）"""
    res = env["c"].get("/api/compliance/results", params={"rule_id": violation, "device_id": env["sw"]},
                       headers=env[who]).json()[0]
    if who in ("operator", "admin"):
        assert res["details"] == [f"2行目: enable secret 5 $1${SECRET}B"]
        assert res["masked_details"] == [f"2行目: enable secret {REDACTED}"]
    else:  # 閲覧だけのトークン（例外を作れない）・閲覧者（details が伏せてある）
        assert res["masked_details"] is None


def test_exception_expired_activity_is_redacted(env, violation):
    """例外の期限切れのアクティビティ（detail の ignore_pattern）は、閲覧者には一覧・CSV とも伏せる。保存してある記録は変えない"""
    from datetime import timedelta

    from app.core.timeutil import utcnow
    from app.models.compliance import ComplianceException
    from app.services.compliance import recheck_expired_exceptions

    c, sw = env["c"], env["sw"]
    pattern = rf"^enable secret 5 \$1\${SECRET}E$"

    async def add_and_expire(db):
        db.add(ComplianceException(rule_id=violation, device_id=sw, ignore_pattern=pattern, reason="rd 期限切れ",
                                   expires_at=utcnow() - timedelta(minutes=1), created_by="rd-op"))
        await db.commit()
        await recheck_expired_exceptions(db)
    _db(add_and_expire)
    try:
        params = {"device_id": sw, "event": "compliance.exception_expired"}
        for who in ("viewer", "viewer_tok", "operator"):
            logs = c.get("/api/activity/logs", params=params, headers=env[who])
            csv = c.get("/api/activity/logs/export", params=params, headers=env[who])
            assert logs.status_code == 200 and csv.status_code == 200, (logs.text, csv.text)
            detail = json.loads(logs.json()["items"][0]["detail"])
            if who == "operator":
                assert detail["ignore_pattern"] == pattern and SECRET in csv.text
            else:
                assert detail == {"rule": "rd-no-enable-secret", "ignore_pattern": rf"^enable secret {REDACTED}$"}
                assert SECRET not in logs.text and SECRET not in csv.text and REDACTED in csv.text
                assert logs.headers["x-config-redacted"] == "true" and csv.headers["x-config-redacted"] == "true"

        async def stored(db):
            return (await db.execute(select(ActivityLog.detail).where(
                ActivityLog.device_id == sw, ActivityLog.event == "compliance.exception_expired"))).scalar()
        assert SECRET in _db(stored)
    finally:
        async def cleanup(db):
            await db.execute(delete(ComplianceException).where(ComplianceException.reason == "rd 期限切れ"))
        _db(cleanup)


def test_unreadable_activity_detail_is_hidden():
    from app.api.activity import UNREADABLE_DETAIL, _redact_detail_json

    cut = json.dumps({"matches": [f"2行目: enable secret 5 {SECRET}"]}, ensure_ascii=False)[:-5]
    assert _redact_detail_json(cut, "cisco_ios") == UNREADABLE_DETAIL
    assert _redact_detail_json('{"commit": "abc"}', "cisco_ios") == '{"commit": "abc"}'
    cut = json.dumps({"rule": "r", "ignore_pattern": f"^enable secret 5 {SECRET}$"}, ensure_ascii=False)[:-5]
    assert _redact_detail_json(cut, None) == UNREADABLE_DETAIL


def test_me_lists_secret_permission_for_tokens(env):
    c = env["c"]
    assert "config:read_secret" in c.get("/api/auth/me", headers=env["operator_tok"]).json()["permissions"]
    assert "config:read_secret" not in c.get("/api/auth/me", headers=env["viewer_tok"]).json()["permissions"]
    assert "config:read_secret" not in c.get("/api/auth/me", headers=env["viewer"]).json()["permissions"]
    roles = {r["role"]: r["permissions"] for r in c.get("/api/users/roles", headers=env["admin0"]).json()}
    assert "config:read_secret" in roles["operator"] and "config:read_secret" not in roles["viewer"]


def test_failure_returns_no_content(env, violation, exception_with_secret, monkeypatch):
    """伏せる処理が失敗したら、本文を返さずに 500（閲覧者）。オペレーターは伏せないので影響しない"""
    monkeypatch.setattr(cr, "_apply", mock.Mock(side_effect=RuntimeError("boom")))
    c, sw = env["c"], env["sw"]
    resps = [
        c.get(f"/api/configs/{sw}/content/{env['h2']}", headers=env["viewer"]),
        c.get(f"/api/configs/{sw}/download/{env['h2']}", headers=env["viewer"]),
        c.get(f"/api/configs/{sw}/diff", params={"from_hash": env["h1"], "to_hash": env["h2"]}, headers=env["viewer"]),
        c.get("/api/configs/compare", params={"device_a": sw, "device_b": env["mx"]}, headers=env["viewer"]),
        c.post("/api/configs/export", json={"scope": "devices", "device_ids": [sw]}, headers=env["viewer"]),
        _search(env, "viewer", "hostname"),
        _search(env, "viewer", "hostname", "history"),
        _search(env, "viewer", "hostname", export=True),
        c.get("/api/compliance/results", params={"rule_id": violation}, headers=env["viewer"]),
        c.get("/api/compliance/exceptions", params={"rule_id": violation}, headers=env["viewer"]),
        c.get("/api/compliance/rules", headers=env["viewer"]),
        c.get("/api/activity/logs", params={"device_id": sw}, headers=env["viewer"]),
        c.get("/api/activity/logs/export", params={"device_id": sw}, headers=env["viewer"]),
    ]
    for r in resps:
        assert r.status_code == 500, (r.request.url, r.status_code)
        assert SECRET not in r.text and "enable secret" not in r.text
    assert c.get(f"/api/configs/{sw}/content/{env['h2']}", headers=env["operator"]).text == CISCO_V2
    # まとめて保存の枠は返されている（次の保存ができる）
    monkeypatch.undo()
    assert c.post("/api/configs/export", json={"scope": "devices", "device_ids": [sw]},
                  headers=env["viewer"]).status_code == 200


@pytest.mark.parametrize("who", FULL + REDACTED_WHO)
def test_差分の保存は伏せ字と監査ログとファイル名が本文の差分と同じ(env, who):
    c = env["c"]
    p = {"from_hash": env["h1"], "to_hash": env["h2"]}
    shown = c.get(f"/api/configs/{env['sw']}/diff", params=p, headers=env[who]).json()["diff"]
    d = c.get(f"/api/configs/{env['sw']}/diff", params={**p, "download": "true"}, headers=env[who])
    assert d.status_code == 200, d.text
    assert d.text == shown + "\n"  # 画面の差分と同じ内容（末尾の改行だけ足す）
    assert d.headers["cache-control"] == "no-store"
    assert d.headers["content-disposition"] == f'attachment; filename="rd-sw1_{env["h1"][:8]}_{env["h2"][:8]}.diff"'
    cmp = c.get("/api/configs/compare", params={"device_a": env["sw"], "device_b": env["mx"], "download": "true"},
                headers=env[who])
    assert cmp.status_code == 200, cmp.text
    assert cmp.headers["content-disposition"].startswith('attachment; filename="rd-sw1_')
    assert cmp.headers["content-disposition"].endswith('.diff"')
    if who in REDACTED_WHO:
        _assert_hidden(d.text)
        _assert_hidden(cmp.text)
        assert d.headers["x-config-redacted"] == "true" and cmp.headers["x-config-redacted"] == "true"
    else:
        assert f"{SECRET}A" in d.text and f"{SECRET}J" in cmp.text
        assert "x-config-redacted" not in d.headers and "x-config-redacted" not in cmp.headers


def test_差分の保存は監査ログに残る(env):
    c = env["c"]
    c.get(f"/api/configs/{env['sw']}/diff", params={"from_hash": env["h1"], "to_hash": env["h2"], "download": "true"},
          headers=env["viewer"])
    c.get("/api/configs/compare", params={"device_a": env["sw"], "device_b": env["mx"], "download": "true"},
          headers=env["operator"])
    # 画面での表示（download なし）は残さない
    c.get(f"/api/configs/{env['sw']}/diff", params={"from_hash": env["h1"], "to_hash": env["h2"]}, headers=env["admin"])
    logs = c.get("/api/audit/logs", params={"action": "config.download"}, headers=env["admin0"]).json()["items"]
    items = [(x["username"], json.loads(x["detail"])) for x in logs if json.loads(x["detail"]).get("kind") == "diff"]
    assert any(u == "rd-view" and d["redacted"] is True and d["to"] == env["h2"] for u, d in items)
    assert any(u == "rd-op" and d["redacted"] is False and d["device_b"] == "rd-mx1" for u, d in items)


def test_差分の保存は権限が無いと使えない(env):
    c = env["c"]
    assert c.get(f"/api/configs/{env['sw']}/diff",
                 params={"from_hash": env["h1"], "to_hash": env["h2"], "download": "true"}).status_code == 401
    assert c.get(f"/api/configs/{env['sw']}/diff",
                 params={"from_hash": "0" * 40, "to_hash": env["h2"], "download": "true"},
                 headers=env["admin"]).status_code == 404


# ---------------------------------------------------------------- コンプライアンスのルールの本体（pattern・直し方）


@pytest.fixture(scope="module")
def rules_with_secret(env):
    """ハッシュ値まで書いたルール（regex・contains・セクションの見出し・直し方）と、ひな形のままのルール"""
    from app.services.compliance import TEMPLATES

    c = env["c"]
    tpl = next(t for t in TEMPLATES if t["name"] == "ログイン失敗の制限（login block-for）")
    bodies = {
        "regex": {"name": "rd-rule-regex", "platforms": ["cisco_ios"], "match_type": "regex", "expect": "absent",
                  "pattern": rf"^username netops privilege 15 secret 9 \$9\${SECRET}$",
                  "remediation": f"# 値を変える\nusername netops privilege 15 secret 9 $9${SECRET}\nenable secret 5 $1${SECRET}"},
        "contains": {"name": "rd-rule-contains", "platforms": ["cisco_ios"], "match_type": "contains",
                     "expect": "absent", "pattern": f"enable secret 5 $1${SECRET}A"},
        "section": {"name": "rd-rule-section", "platforms": [], "match_type": "regex", "expect": "present",
                    "scope": "section", "section_pattern": rf"^username netops secret 9 \$9\${SECRET}$",
                    "pattern": "privilege"},
        "template": {**{k: v for k, v in tpl.items() if k != "reference"}, "name": "rd-rule-template"},
    }
    ids = {}
    for key, body in bodies.items():
        r = c.post("/api/compliance/rules", json=body, headers=env["operator"])
        assert r.status_code == 201, r.text
        ids[key] = r.json()["id"]
    wait_checks(c, env["operator"], list(ids.values()))
    yield ids, bodies, tpl
    for rid in ids.values():
        c.delete(f"/api/compliance/rules/{rid}", headers=env["operator"])


@pytest.mark.parametrize("who", FULL + REDACTED_WHO)
def test_rule_body_is_redacted_for_viewers(env, rules_with_secret, who):
    """ルールの pattern・section_pattern・remediation も、閲覧者には例外のパターンと同じく伏せる"""
    ids, bodies, tpl = rules_with_secret
    r = env["c"].get("/api/compliance/rules", headers=env[who])
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    got = {x["id"]: x for x in r.json()}
    rx, ct, sec, tp = (got[ids[k]] for k in ("regex", "contains", "section", "template"))
    # ひな形のままのルールは、誰にもそのまま返す（ひな形は値を含まない。閲覧者に不必要に伏せ字だらけにしない）
    assert tp["pattern"] == tpl["pattern"] and tp["remediation"] == tpl["remediation"]
    if who in REDACTED_WHO:
        assert SECRET not in r.text and r.headers["x-config-redacted"] == "true"
        assert rx["pattern"] == rf"^username netops privilege 15 secret {REDACTED}$"
        assert rx["remediation"] == f"# 値を変える\nusername netops privilege 15 secret {REDACTED}\nenable secret {REDACTED}"
        assert ct["pattern"] == f"enable secret {REDACTED}"
        assert sec["section_pattern"] == rf"^username netops secret {REDACTED}$" and sec["pattern"] == "privilege"
    else:
        assert "x-config-redacted" not in r.headers
        assert rx["pattern"] == bodies["regex"]["pattern"] and rx["remediation"] == bodies["regex"]["remediation"]
        assert ct["pattern"] == bodies["contains"]["pattern"]
        assert sec["section_pattern"] == bodies["section"]["section_pattern"]


def test_template_rules_are_not_redacted():
    """ひな形（108 件）は、ひな形のままなら伏せない。ひな形をもとに書き換えたもの（ひな形と違う文字列）は伏せる対象"""
    from app.api.compliance import redact_rule_fields
    from app.services.compliance import TEMPLATES

    for t in TEMPLATES:
        got = redact_rule_fields(t["match_type"], t["pattern"], t.get("section_pattern"), t.get("remediation"),
                                 t.get("platforms") or [])
        assert got == (t["pattern"], t.get("section_pattern"), t.get("remediation")), t["name"]
    # ひな形のパターンを含むだけ（部分一致）のものは伏せる対象
    base = next(t for t in TEMPLATES if t["name"] == "ログイン失敗の制限（login block-for）")
    pat, _, _ = redact_rule_fields("regex", base["pattern"] + rf"|^enable secret 5 \$1\${SECRET}$", None, None, ["cisco_ios"])
    assert SECRET not in pat
    tpl = next(t for t in TEMPLATES if t["name"] == "enable secret を使う")
    _, _, rem = redact_rule_fields("regex", "x", None, tpl["remediation"] + f"\nenable secret 5 {SECRET}", ["cisco_ios"])
    assert SECRET not in rem


def _narrow(monkeypatch, drop: set, scope_only: bool = False):
    """実効の権限（API トークンの範囲を含む）から drop を外す。scope_only なら API トークンのときだけ"""
    import app.api.deps as deps

    real = deps.token_permissions

    def narrowed(role, scope):
        perms = real(role, scope)
        return perms - drop if (scope is not None or not scope_only) else perms
    monkeypatch.setattr(deps, "token_permissions", narrowed)


def test_rules_redacted_by_effective_permissions(env, rules_with_secret, monkeypatch):
    """管理者が発行した閲覧だけの API トークンでも、実効の権限に伏せない閲覧の権限が無ければ伏せて返す
    （いまの割り当てでは read の範囲は config:read_secret を含むので全文。範囲から外した場合を確かめる）"""
    assert rules_with_secret
    c = env["c"]
    assert SECRET in c.get("/api/compliance/rules", headers=env["admin_tok"]).text
    _narrow(monkeypatch, {Perm.CONFIG_READ_SECRET}, scope_only=True)
    r = c.get("/api/compliance/rules", headers=env["admin_tok"])
    assert r.status_code == 200 and SECRET not in r.text and r.headers["x-config-redacted"] == "true"
    assert SECRET in c.get("/api/compliance/rules", headers=env["admin"]).text  # ログインのセッションはそのまま


def test_rule_test_and_create_redacted_without_secret_permission(env, monkeypatch):
    """ルールの試し・作成・変更の応答も、伏せない閲覧の権限が無ければ伏せる（いまの割り当てでは起きない。念のため）"""
    c = env["c"]
    body = {"name": "rd-rule-try", "platforms": ["cisco_ios"], "match_type": "regex", "expect": "absent",
            "pattern": r"^enable secret"}
    full = c.post("/api/compliance/rules/test", json={"rule": body, "device_id": env["sw"]}, headers=env["operator"])
    assert full.status_code == 200 and SECRET in full.text and "x-config-redacted" not in full.headers
    assert full.headers["cache-control"] == "no-store"
    _narrow(monkeypatch, {Perm.CONFIG_READ_SECRET})
    r = c.post("/api/compliance/rules/test", json={"rule": body, "device_id": env["sw"]}, headers=env["operator"])
    assert r.status_code == 200, r.text
    assert r.json()["details"] == [f"2行目: enable secret {REDACTED}"] and r.headers["x-config-redacted"] == "true"
    created = c.post("/api/compliance/rules", headers=env["operator"],
                     json={**body, "name": "rd-rule-try2", "pattern": rf"^enable secret 5 \$1\${SECRET}A$"})
    try:
        assert created.status_code == 201, created.text
        assert SECRET not in created.text and created.headers["x-config-redacted"] == "true"
        upd = c.put(f"/api/compliance/rules/{created.json()['id']}", headers=env["operator"],
                    json={**body, "name": "rd-rule-try2", "pattern": rf"^enable secret 5 \$1\${SECRET}B$"})
        assert upd.status_code == 200 and SECRET not in upd.text and upd.headers["x-config-redacted"] == "true"
    finally:
        monkeypatch.undo()
        if created.status_code == 201:
            c.delete(f"/api/compliance/rules/{created.json()['id']}", headers=env["operator"])


def test_redacted_patterns_cannot_be_saved(env, violation):
    """伏せて返したパターン（<伏せ字>）をそのまま保存させない（ルールの pattern・section_pattern・例外の ignore_pattern）"""
    c = env["c"]
    base = {"name": "rd-rule-redacted", "platforms": ["cisco_ios"], "match_type": "regex", "expect": "absent",
            "pattern": rf"^enable secret {REDACTED}$"}
    for body in (base, {**base, "pattern": "privilege", "scope": "section", "section_pattern": rf"^username {REDACTED}"},
                 {**base, "match_type": "contains", "pattern": f"enable secret {cr.REDACTED_LONG_LINE}"}):
        r = c.post("/api/compliance/rules", json=body, headers=env["operator"])
        assert r.status_code == 422 and "伏せ字を含むパターンは保存できません" in r.text, r.text
    r = c.put(f"/api/compliance/rules/{violation}", json=base, headers=env["operator"])
    assert r.status_code == 422
    r = c.post("/api/compliance/exceptions", headers=env["operator"],
               json={"rule_id": violation, "ignore_pattern": rf"^enable secret {REDACTED}$", "reason": "rd"})
    assert r.status_code == 422 and "伏せ字を含むパターンは保存できません" in r.text
    # 直し方（説明の文）は対象外
    r = c.post("/api/compliance/rules", json={**base, "pattern": r"^rd-no-such-line", "remediation": f"enable secret {REDACTED}"},
               headers=env["operator"])
    assert r.status_code == 201, r.text
    c.delete(f"/api/compliance/rules/{r.json()['id']}", headers=env["operator"])


def test_ignore_rule_pattern_in_activity_is_redacted():
    """「無視する行」の正規表現を使えなかった記録（detail の pattern）も、閲覧者には伏せる"""
    from app.api.activity import UNREADABLE_DETAIL, _redact_detail_json

    detail = json.dumps({"pattern": rf"^username user01 secret 9 \$9\${SECRET}(", "reason": "invalid"})
    got = json.loads(_redact_detail_json(detail, "cisco_ios"))
    assert SECRET not in json.dumps(got) and got["reason"] == "invalid"
    plain = json.dumps({"pattern": r"^ntp clock-period \d+", "reason": "invalid"})
    assert json.loads(_redact_detail_json(plain, "cisco_ios"))["pattern"] == r"^ntp clock-period \d+"
    assert _redact_detail_json(detail[:-5], "cisco_ios") == UNREADABLE_DETAIL


def test_rule_with_stored_marker_can_still_be_renamed(env):
    """以前に保存した、伏せ字の印を含むルールでも、パターンを変えない変更（名前・有効／無効）はできる"""
    from app.models.compliance import ComplianceRule

    c = env["c"]
    body = {"name": "rd-rule-marker", "platforms": ["cisco_ios"], "match_type": "regex", "expect": "absent",
            "pattern": r"^rd-marker-line"}
    r = c.post("/api/compliance/rules", json=body, headers=env["operator"])
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    stored = rf"^enable secret {REDACTED}$"

    async def put_marker(db):
        rule = await db.get(ComplianceRule, rid)
        rule.pattern = stored
    _db(put_marker)
    try:
        same = {**body, "pattern": stored}
        r = c.put(f"/api/compliance/rules/{rid}", json={**same, "name": "rd-rule-marker2", "enabled": False},
                  headers=env["operator"])
        assert r.status_code == 200, r.text
        # パターンを（別の）印を含むものに変えるのは 422
        r = c.put(f"/api/compliance/rules/{rid}", json={**same, "pattern": rf"^username {REDACTED}$"},
                  headers=env["operator"])
        assert r.status_code == 422 and "伏せ字を含むパターンは保存できません" in r.text
    finally:
        c.delete(f"/api/compliance/rules/{rid}", headers=env["operator"])


@pytest.mark.parametrize("platform", ["cisco_ios", "cisco_xe"])
def test_parser_view_secret_is_redacted(platform):
    """IOS / IOS-XE の parser view の下の secret（CLI ビューへ入るパスワード）を本文・差分で伏せる"""
    old = f"parser view NOC\n secret 5 $1$abcd${SECRET}A\n commands exec include show\n!\n"
    new = old.replace(f"{SECRET}A", f"{SECRET}B")
    assert f" secret {REDACTED}" in redact_text(old, platform).split("\n")
    diff, _ = cs.compare_texts(old, new, "a", "b")
    for out in (redact_diff_texts(diff, old, new, platform), redact_diff(diff, platform)):
        assert SECRET not in out
        assert f"- secret {REDACTED}" in out.split("\n") and f"+ secret {REDACTED}" in out.split("\n")
    # 見出しがハンクの中にある行ごとの差分で、直前が別のブロックでも伏せる
    diff = f"@@ -1,3 +1,3 @@\n interface Gi1\n parser view NOC\n  secret 5 {SECRET}\n"
    assert SECRET not in redact_diff(diff, platform)


@pytest.mark.parametrize("platform", ["cisco_ios", "juniper_junos", "hp_procurve", None])
def test_parser_view_detail_is_redacted(platform):
    """違反箇所の「見出し → 行」の parser view の secret は、username と同じく機種に関係なく伏せる"""
    out = redact_detail(f"3行目: parser view NOC → secret 5 $1$abcd${SECRET}", platform)
    assert SECRET not in out and out.startswith("3行目: parser view NOC → secret ") and out.endswith(REDACTED)
