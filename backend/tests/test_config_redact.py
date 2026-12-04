"""閲覧者へのパスワードの伏せ字（app/services/config_redact.py と、それを使う API）のテスト

- 規則の単体テスト: 機種ごとに伏せる例・伏せない例（SNMP コミュニティ・事前共有鍵・RADIUS / TACACS+ の鍵・
  BGP のパスワード・password を含むが値ではない行・コメント・説明）
- 差分の行頭（+ / - / 空白）と @@ が保たれること、パスワードだけが変わった差分も伏せた形で残ること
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
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.core.database import AsyncSessionLocal
from app.core.permissions import ROLE_PERMISSIONS, Perm, Role, token_permissions
from app.main import app
from app.models.activity import ActivityLog
from app.models.device import Device
from app.services import config_redact as cr
from app.services import config_service as cs
from app.services.config_redact import REDACTED, redact_detail, redact_diff, redact_line, redact_text, rules_for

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


def test_unreadable_activity_detail_is_hidden():
    from app.api.activity import UNREADABLE_DETAIL, _redact_detail_json

    cut = json.dumps({"matches": [f"2行目: enable secret 5 {SECRET}"]}, ensure_ascii=False)[:-5]
    assert _redact_detail_json(cut, "cisco_ios") == UNREADABLE_DETAIL
    assert _redact_detail_json('{"commit": "abc"}', "cisco_ios") == '{"commit": "abc"}'


def test_me_lists_secret_permission_for_tokens(env):
    c = env["c"]
    assert "config:read_secret" in c.get("/api/auth/me", headers=env["operator_tok"]).json()["permissions"]
    assert "config:read_secret" not in c.get("/api/auth/me", headers=env["viewer_tok"]).json()["permissions"]
    assert "config:read_secret" not in c.get("/api/auth/me", headers=env["viewer"]).json()["permissions"]
    roles = {r["role"]: r["permissions"] for r in c.get("/api/users/roles", headers=env["admin0"]).json()}
    assert "config:read_secret" in roles["operator"] and "config:read_secret" not in roles["viewer"]


def test_failure_returns_no_content(env, violation, monkeypatch):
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
