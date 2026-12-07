"""閲覧者へ返すコンフィグの伏せ字（ログインのパスワードとそのハッシュ）

閲覧者（権限 config:read_secret を持たない呼び出し元）にコンフィグの本文・差分・行を返すときに、
機器へログインするためのパスワード・そのハッシュの値だけを固定の文字列（REDACTED）に置き換える。

- 伏せるのは「返すとき」だけ。Git に保存する内容・収集・変更の検出・コンプライアンスの検査は変えない
- 伏せないもの（利用者の決定）: SNMP のコミュニティ名、IPsec などの事前共有鍵、RADIUS / TACACS+ の鍵、
  BGP・OSPF などプロトコルの認証のパスワード、無線の PSK
- キーワードと利用者名は残し、値の部分（種類番号 5 / 7・cipher / hash などの種別を含む）を置き換える。
  値の長さ・種別も分からないよう、置き換える文字列は 1 つに固定する
- 差分は本物の本文で作ってから、古い本文・新しい本文を本文と同じ方法で伏せた行に差し替える（redact_diff_texts）。
  伏せてから差分を取ると、パスワードの変更が見えなくなるため。本文が無い差分は行ごとに伏せる（redact_diff。安全側）
- 機種ごとの書式が多いため、伏せ漏れはありうる（docs/security.md）

処理時間が入力で暴走しないよう、次のように書く:
- 1 行ずつ処理する。規則は行頭に固定（re.match）するか、固定の語から始まる形にする
- 量指定子の入れ子は使わない。区切りの空白・値は所有的な量指定子（++ / *+）で後戻りさせない
- 先に安い絞り込み（TRIGGERS の語を含むか）をして、含まない行は正規表現を当てない
- MAX_LINE_LENGTH を超える行は、絞り込みの語を含むなら行ごと置き換える（含まなければそのまま）
"""
import re
from dataclasses import dataclass

from app.services.config_service import PLATFORMS

REDACTED = "<伏せ字>"
REDACTED_LONG_LINE = "<伏せ字（長い行のため行ごと伏せました）>"
MAX_LINE_LENGTH = 20_000  # これより長い行は正規表現を当てない

# 応答の目印（テキスト・ファイルの応答のヘッダー）
REDACTED_HEADER = "X-Config-Redacted"

# 規則を当てる前の絞り込み（小文字にした行に、どれかが含まれるときだけ規則を当てる）
TRIGGERS = ("pass", "secret", "hash", "login", "encrypted", "user", "account")  # 規則のキーワードをすべて含む
_TRIGGERS_RE = re.compile("|".join(TRIGGERS))
# 正規表現の大文字小文字を区別しない一致（re.IGNORECASE）で ASCII の英字と一致する、ASCII でない文字
# （ſ → s・K（ケルビン）→ k・İ / ı → i）。lower() ではこれらが英字にならないので、絞り込みの前にこの表で直す
_FOLD = {0x17F: "s", 0x212A: "k", 0x130: "i", 0x131: "i"}


def _fold(text: str) -> str:
    """絞り込み（語を含むか）用の小文字。ASCII でない文字を含む行は、正規表現で英字と一致する文字を英字に直す"""
    return text.lower() if text.isascii() else text.translate(_FOLD).lower()


class RedactionError(Exception):
    """伏せ字の処理に失敗した（呼び出し側は本文を返さずにエラーにする）"""


_I = re.IGNORECASE
# 値: 引用符で囲んだもの、または空白までの 1 語（所有的にして後戻りさせない）
# 閉じていない引用符（行末で折り返した値など）は行末までを値とみなす
# 引用符なしの値は空白までの 1 語（途中の ' " ; も値に含める）。末尾の ; だけは値に含めない（Junos の「値;」）
_QUOTED = r"""(?:"(?:[^"\\\n]|\\.)*+"?|'[^'\n]*+'?)"""
_VAL = rf"""(?:{_QUOTED}|[^\s"'](?:\S*?)(?=;?(?:\s|$)))"""
_NAME = r"""(?:"[^"\n]*+"|\S++)"""


@dataclass(frozen=True)
class Rule:
    name: str  # 規則の名前（テスト・ドキュメント用）
    pattern: re.Pattern
    # "rest": 行頭に固定。group(1) を残し、そのあと行末までを伏せる
    # "value": 行の中を探す（何か所でも）。group(1) を残し、group(2)（値）を伏せ、そのあとは残す
    kind: str
    only: frozenset[str] | None = None  # この機種だけに当てる（None は全機種）。機種が分からないときはすべて当てる
    note: str = ""  # ドキュメント用の説明
    # "value" の規則の速さのため: 小文字にした行に、どれかの語を含むときだけ正規表現を当てる（空は常に当てる）。
    # 規則が一致する行は必ずどれかを含むように書く（test_value_rule_needs で確かめる）
    needs: tuple[str, ...] = ()
    anchored: bool = False  # "value" で行頭に固定した規則（1 か所だけ。search ではなく match で当てる）
    # "rest" の規則の速さのため: 行の最初の語（小文字）がこのどれかのときだけ当てる。None は常に当てる（_rest が作る）
    first: frozenset[str] | None = None
    needs_re: re.Pattern | None = None  # needs を 1 つにまとめた正規表現（_value が作る）


_FIRST_WORDS = re.compile(r"(?:\(\?:([\w|-]++)\)|([\w-]++))")


def _first_words(prefix: str) -> frozenset[str] | None:
    """prefix（_LEAD のあとに語、または (?:語|語) と区切りの空白が続く形）の最初の語。読めない形は None（常に当てる）"""
    if not prefix.startswith(_LEAD):
        return None
    rest = prefix[len(_LEAD):]
    m = _FIRST_WORDS.match(rest)
    if not m or not rest[m.end():].startswith(_S):
        return None
    return frozenset(w.lower() for w in (m.group(1) or m.group(2)).split("|"))


def _rest(name: str, prefix: str, note: str, only: set[str] | None = None) -> Rule:
    # prefix のあとに値（空白以外で始まる）が続く行。値から行末までを伏せる
    return Rule(name, re.compile(rf"({prefix})\S.*+", _I), "rest", frozenset(only) if only else None, note,
                first=_first_words(prefix))


def _value(name: str, regex: str, note: str, only: set[str] | None = None, needs: tuple[str, ...] = (),
           anchored: bool = False) -> Rule:
    needs_re = re.compile("|".join(re.escape(w) for w in needs)) if needs else None
    return Rule(name, re.compile(regex, _I), "value", frozenset(only) if only else None, note, needs, anchored,
                needs_re=needs_re)


_S = r"[ \t]++"  # 区切りの空白（所有的）
_LEAD = r"[ \t]*+"

RULES: tuple[Rule, ...] = (
    # ---------------------------------------------------------------- 行頭の形（行末まで伏せる）
    _rest("enable", rf"{_LEAD}enable{_S}(?:algorithm-type{_S}\S++{_S})?"
                    rf"(?:secret|password|super-user-password|read-only-password|port-config-password){_S}"
                    rf"(?:level{_S}\d++{_S})?",
          "enable secret / enable password（Cisco IOS・IOS-XE・ASA・NX-OS・Arista・AlliedWare Plus・Dell・Yamaha SWX など）、"
          "enable super-user-password など（Ruckus FastIron）"),
    _rest("username", rf"{_LEAD}username{_S}{_NAME}{_S}(?:[^\n]*?[ \t])??(?:password|secret){_S}",
          "username 利用者名 … password / secret …（Cisco 系・Arista・AlliedWare Plus・Dell・Mellanox など。"
          "IOS では値が行の最後なので、値から行末までを伏せる）"),
    _rest("procurve", rf"{_LEAD}password{_S}(?:manager|operator){_S}(?:user-name{_S}{_NAME}{_S})?",
          "password manager / operator user-name 利用者名 …（HPE ProCurve / Aruba OS-Switch）"),
    _rest("password", rf"{_LEAD}password{_S}(?![{{;]|encryption\b)",
          "行頭の password …（Cisco の line・IOS-XR の username の下・Comware の local-user の下・Nokia・Hillstone など。"
          "Junos の「password {」・Cisco の「password encryption aes」は除く）"),
    _rest("secret", rf"{_LEAD}secret{_S}", "行頭の secret …（Cisco IOS-XR の username の下）", only={"cisco_xr"}),
    _rest("passwd", rf"{_LEAD}passwd{_S}", "passwd …（Cisco ASA）"),
    _rest("aaa_root", rf"{_LEAD}aaa{_S}root{_S}secret{_S}", "aaa root secret …（Arista EOS）"),
    _rest("user", rf"{_LEAD}user{_S}{_NAME}{_S}(?:[^\n]*?[ \t])??(?:password|secret){_S}",
          "user 利用者名 … password / secret …（Aruba AOS-CX・Alcatel-Lucent AOS・TP-Link JetStream など）"),
    _rest("users_passwd", rf"{_LEAD}users{_S}passwd{_S}{_NAME}{_S}", "users passwd 利用者名 …（NETGEAR・Broadcom ICOS）"),
    _rest("mgmt_user", rf"{_LEAD}mgmt-user{_S}{_NAME}{_S}\S++{_S}", "mgmt-user 利用者名 ロール …（Aruba OS（コントローラー））"),
    _rest("cli_password", rf"{_LEAD}cli{_S}password{_S}",
          "cli password …（Extreme VSP / ERS。アクセスの種類・利用者名も伏せる）"),
    _rest("admin_user", rf"{_LEAD}admin{_S}{_NAME}{_S}(?:[^\n]*?[ \t])??password{_S}", "admin 利用者名 password …（A10）"),
    _rest("local_user", rf"{_LEAD}local-user{_S}{_NAME}{_S}(?:[^\n]*?[ \t])??password{_S}",
          "local-user 利用者名 … password cipher / simple / hash / irreversible-cipher …（Huawei VRP・HPE Comware）"),
    _rest("super", rf"{_LEAD}super{_S}password{_S}(?:(?:level{_S}\d++|role{_S}\S++){_S})?",
          "super password …（Huawei VRP・HPE Comware）"),
    _rest("set_auth_password", rf"{_LEAD}set{_S}authentication{_S}password{_S}",
          "set authentication password …（Huawei VRP・HPE Comware の user-interface）"),
    _rest("fortigate", rf"{_LEAD}set{_S}(?:password|passwd){_S}",
          "set password … / set passwd …（FortiGate。config system admin・config user local など）"),
    _rest("yamaha_login", rf"{_LEAD}(?:login|administrator){_S}password{_S}",
          "login password … / administrator password …（Yamaha RTX。encrypted の形も含む）"),
    _rest("yamaha_user", rf"{_LEAD}login{_S}user{_S}{_NAME}{_S}", "login user 利用者名 …（Yamaha RTX）"),
    _rest("exos", rf"{_LEAD}(?:create|configure){_S}account{_S}(?:(?:admin|user){_S})?{_NAME}{_S}encrypted{_S}",
          "create / configure account … encrypted …（Extreme EXOS）"),
    # 次の 2 つ（Zyxel・D-Link）は実機の出力は未確認（マニュアルの書式から作った規則）。
    # 行の中の zyxel_logins・junos_xml・junos_json も同じ
    _rest("zyxel_admin", rf"{_LEAD}admin-password{_S}", "admin-password …（Zyxel。実機未確認）"),
    _rest("dlink", rf"{_LEAD}(?:config|create){_S}account{_S}(?:\S++{_S})?{_NAME}{_S}encrypt{_S}",
          "config account 利用者名 encrypt … / create account 種類 利用者名 encrypt …（D-Link。実機未確認）"),
    _rest("wlc", rf"{_LEAD}config{_S}mgmtuser{_S}(?:add|password){_S}\S++{_S}",
          "config mgmtuser add / password 利用者名 …（Cisco WLC）"),
    # ---------------------------------------------------------------- 行の中の値（値だけ伏せ、後ろは残す）
    _value("keyword", rf"((?<![\w-])(?:encrypted-password|plain-text-password|plaintext-password|phash|"
                      rf"expert-password-hash|password-hash){_S})({_VAL})",
           "encrypted-password / plaintext-password / plain-text-password（Junos・VyOS・EdgeRouter。波かっこ形式・set 形式）、"
           "phash（PAN-OS の set 形式）、password-hash / expert-password-hash（Check Point Gaia）",
           needs=("encrypted-password", "plain-text-password", "plaintext-password", "phash", "password-hash")),
    _value("phash_xml", r"(<phash>)([^<\n]*+)", "<phash>…</phash>（PAN-OS の XML 形式）", needs=("<phash>",)),
    _value("zyxel_logins", rf"(^{_LEAD}logins{_S}username{_S}{_NAME}{_S}password{_S})({_VAL})",
           "logins username 利用者名 password …（Zyxel。値だけ伏せ、cipher・privilege は残す。実機未確認）",
           needs=("logins",), anchored=True),
    _value("junos_xml", r"(<(?:encrypted-password|plain-text-password-value|plaintext-password)>)([^<\n]*+)",
           "<encrypted-password>…</encrypted-password> など（Junos の display xml。実機未確認）",
           needs=("<encrypted-password>", "<plain-text-password-value>", "<plaintext-password>")),
    _value("junos_json", r'("(?:encrypted-password|plain-text-password-value|plaintext-password)"[ \t]*+:[ \t]*+")'
                         r'((?:[^"\\\n]|\\.)*+)',
           '"encrypted-password" : "…" など（Junos の display json。引用符は残す。実機未確認）',
           needs=('"encrypted-password"', '"plain-text-password-value"', '"plaintext-password"')),
    _value("mikrotik", rf"((?<![\w-])password=)({_QUOTED}|\S*+)",
           "password=…（MikroTik RouterOS の /user。見出しの行（/ppp secret など）で /user 以外と分かる行は伏せない。"
           "差分で本文が無い・1 行だけの入力で文脈が分からないときは伏せる）", needs=("password=",)),
    _value("screenos", rf"(^{_LEAD}set{_S}admin{_S}(?:user{_S}{_NAME}{_S})?password{_S})({_VAL})",
           "set admin password … / set admin user 利用者名 password …（Juniper ScreenOS）", needs=("admin",), anchored=True),
    _value("netscaler", rf"(^{_LEAD}(?:add|set){_S}system{_S}user{_S}{_NAME}{_S})(?!-)(\S++)",
           "add / set system user 利用者名 パスワード …（Citrix NetScaler）", needs=("system",), anchored=True),
)


def rules_for(platform: str | None) -> tuple[Rule, ...]:
    """機種に当てる規則。機種が分からない（一覧に無い・空）ときは、すべての規則（共通の規則）を当てる"""
    if not platform or platform not in PLATFORMS:
        return RULES
    got = _BY_PLATFORM.get(platform)
    if got is None:
        got = _BY_PLATFORM[platform] = tuple(r for r in RULES if r.only is None or platform in r.only)
    return got


_BY_PLATFORM: dict[str, tuple[Rule, ...]] = {}


# 規則の組（rules_for などが返す、使い回すタプル）ごとの（行の中の値の規則, 行頭の形の規則）。id で引き、同じ組か確かめる
_SPLIT: dict[int, tuple[tuple[Rule, ...], tuple[Rule, ...], tuple[Rule, ...]]] = {}


def _split(rules: tuple[Rule, ...]) -> tuple[tuple[Rule, ...], tuple[Rule, ...]]:
    got = _SPLIT.get(id(rules))
    if got is None or got[0] is not rules:
        got = (rules, tuple(r for r in rules if r.kind == "value"), tuple(r for r in rules if r.kind == "rest"))
        if len(_SPLIT) < 1000:  # 使い回すタプルだけのはず（念のため上限）
            _SPLIT[id(rules)] = got
    return got[1], got[2]


_FIRST_TOKEN = re.compile(r"[ \t]*+([^ \t]*+)")


def _apply(line: str, rules: tuple[Rule, ...]) -> str:
    """規則を当てる。ASCII でない文字を含む行は、速さのための絞り込み（needs・first）を飛ばして全部の正規表現を当てる
    （ſ・İ などは lower() で英字にならず、絞り込みだけが外れるため）"""
    narrow = line.isascii()
    low = line.lower()
    values, rests = _split(rules)
    for r in values:
        if narrow and r.needs_re is not None and r.needs_re.search(low) is None:
            continue
        if r.anchored:
            m = r.pattern.match(line)
            if m:
                line = m.group(1) + REDACTED + line[m.end():]
                low = line.lower()
        else:
            done = r.pattern.sub(lambda m: m.group(1) + REDACTED, line)
            if done != line:
                line, low = done, done.lower()
    tok = _FIRST_TOKEN.match(low).group(1)
    for r in rests:
        if narrow and r.first is not None and tok not in r.first:
            continue
        m = r.pattern.match(line)
        if m:
            return m.group(1) + REDACTED
    return line


_NO_MIKROTIK: dict[str | None, tuple[Rule, ...]] = {}

MIKROTIK = "mikrotik_routeros"  # 見出し（/user など）の文脈を追う機種
# 見出しの行の中にあればコマンドの行（「/ip address add …」）とみなす語。見出しだけの行（「/ip address」）と分ける
_MIKROTIK_VERBS = frozenset(("add", "set", "remove", "print", "export", "enable", "disable", "comment", "find",
                             "edit", "unset", "reset", "move", "get"))
_PATH_SEP = re.compile(r"[\s/]+")


def _mikrotik_ctx(line: str, section: str | None) -> tuple[str | None, str | None]:
    """MikroTik の行の文脈。（この行の文脈, 次の行からの見出し）を返す。None は「分からない」（伏せる側）

    - 「/」で始まる行は見出し。見出しだけの行（/user・/ppp secret・/ip/service など）は次の行からの見出しになる
    - 見出しにコマンドが続く行（/ppp secret add … password=…）は、その行だけの文脈。次の行からは分からない扱い
      （コンソールではその行のあとも元のメニューのままのため。伏せる側に倒す）
    - 「/」で始まらない行（add …・set [ find … ] …・# のコメント）は直前の見出しの下
    - 字下げした「/」の行（/export では見出しを字下げしない。スクリプトの { } の中・折り返しの続きの行など）は、
      その行も次の行からも分からない扱い（伏せる側）
    """
    stripped = line.lstrip(" \t")
    if not stripped.startswith("/"):
        return section, section
    if len(stripped) != len(line):
        return None, None
    path = stripped[1:]
    if "=" in path or "[" in path or '"' in path or any(w in _MIKROTIK_VERBS for w in _PATH_SEP.split(path.lower())):
        return stripped, None
    return stripped, stripped


def _is_user_section(ctx: str) -> bool:
    """見出しが /user（/user group・/user-manager・省略形の /us・v7 の /user/… を含む）か"""
    first = _PATH_SEP.split(_fold(ctx[1:]).lstrip(" \t/"), maxsplit=1)[0]
    return first.startswith("user") or "user".startswith(first)


# 値の中に RouterOS のコマンド（/user set … password=… など）を書ける見出し。この下（続きの行も）では password= を常に伏せる
# /system script（source）・/system scheduler（on-event）・/tool netwatch（up-script・down-script など）・
# /ppp profile（on-up・on-down）・/ip dhcp-server（lease-script）・/ip dhcp-client・/ipv6 dhcp-client（script）・
# /ipv6 dhcp-server・/interface vrrp（on-master・on-backup）・/ip hotspot user profile（on-login・on-logout）・
# /tool traffic-monitor（on-event）
_SCRIPT_SECTIONS = (
    ("system", "script"), ("system", "scheduler"), ("tool", "netwatch"), ("ppp", "profile"),
    ("ip", "dhcp-server"), ("ip", "dhcp-client"), ("ipv6", "dhcp-client"), ("ipv6", "dhcp-server"),
    ("interface", "vrrp"), ("ip", "hotspot", "user", "profile"), ("tool", "traffic-monitor"),
)


def _is_script_section(ctx: str) -> bool:
    """見出しが、値の中にコマンドを書ける見出し（_SCRIPT_SECTIONS。省略形・v7 の /a/b の形も）か"""
    words = [w for w in _PATH_SEP.split(_fold(ctx[1:])) if w]
    for path in _SCRIPT_SECTIONS:
        if len(words) >= len(path) and all(path[i].startswith(words[i]) for i in range(len(path))):
            return True
    return False


# 行の中の /user（省略形の /us・/use も。/user-manager・/user/… を含む）
_USER_IN_LINE = re.compile(r"/us(?:er?)?(?![\w])")


def _section_of(line: str, section: str | None) -> str | None:
    """MikroTik の次の行からの見出し（互換のため残す）"""
    return _mikrotik_ctx(line, section)[1]


def _redact_in(line: str, platform: str | None, ctx: str | None) -> str:
    """1 行を伏せる。ctx は MikroTik の行の文脈（None は分からない＝伏せる側）"""
    low = _fold(line)
    if _TRIGGERS_RE.search(low) is None:
        return line
    if len(line) > MAX_LINE_LENGTH:
        return line[: len(line) - len(line.lstrip(" \t"))] + REDACTED_LONG_LINE
    rules = rules_for(platform)
    # 見出しが分かって /user 以外なら password= を伏せない（PPP の認証などは伏せない仕様）。
    # ただし、行の中に /user（省略形も）がある行・値の中にコマンドを書ける見出し（/system script など）の下は伏せる
    if (ctx is not None and not _is_user_section(ctx) and not _is_script_section(ctx)
            and _USER_IN_LINE.search(low) is None):
        key = platform if platform in PLATFORMS else None
        got = _NO_MIKROTIK.get(key)
        if got is None:
            got = _NO_MIKROTIK[key] = tuple(r for r in rules if r.name != "mikrotik")
        rules = got
    return _apply(line, rules)


def redact_line(line: str, platform: str | None, section: str | None = None) -> str:
    """1 行を伏せる（改行を含まない行。前後の行が分からない入力: コンプライアンスの違反箇所・差分の行など）

    section: MikroTik の直前の見出し。分からないとき（None）は password= を伏せる（安全側）。
    MikroTik 以外の機種では見出しを追わない（password= はどこでも伏せる）
    """
    ctx = _mikrotik_ctx(line, section)[0] if platform == MIKROTIK else None
    return _redact_in(line, platform, ctx)


def _continued(original: str, redacted: str) -> bool:
    """伏せた行が行末の「\\」で次の行へ続くか（MikroTik の /export は長い行を折り返す。値が次の行に出ることがある）"""
    return redacted != original and original.rstrip().endswith("\\")


def _whole(line: str) -> tuple[str, bool]:
    """折り返しの続きの行を、行ごと伏せる。（伏せた行, さらに続くか）"""
    lead = line[: len(line) - len(line.lstrip(" \t"))]
    more = line.rstrip().endswith("\\")
    return lead + REDACTED + (" \\" if more else ""), more


def _redact_bodies(bodies: list[str], platform: str | None,
                   memo: dict[tuple[str | None, str | None, str], str] | None = None) -> list[str]:
    """本文の行（改行を除いたもの）を先頭から順に伏せる。行数は変えない

    - 伏せた行が「\\」で終わるときは、続きの行も行ごと伏せる（折り返した値の残りを出さないため）
    - MikroTik は見出しを追う。折り返しの続きの行は見出しにせず、最初の行と同じ文脈で伏せる
    - memo: 同じ（機種, 文脈, 行）の結果を使い回す（差分で古い本文と新しい本文の大半が同じ行のため）。
      呼び出しの中だけで使い、伏せた結果だけを入れる（伏せていない版と混ざらない）
    """
    if memo is None:
        memo = {}
    track = platform == MIKROTIK
    out: list[str] = []
    section: str | None = None  # 次の行からの見出し（MikroTik）
    line_ctx: str | None = None  # 折り返した行の、最初の行の文脈
    cont_redact = False  # 前の行を伏せて、その行が「\\」で続く
    cont_raw = False  # 前の行が「\\」で続く（伏せたかどうかに関係なく）
    for body in bodies:
        if cont_redact:
            done, cont_redact = _whole(body)
            cont_raw = cont_redact
            out.append(done)
            continue
        if track and cont_raw and body.startswith("/"):
            # 前の行が「\」で終わっていても、字下げなしの「/」の行は見出しかもしれない（前の行の「\」が値の終わりなど）。
            # 続きの行か見出しか決められないので、この行も次の行からも分からない扱い（伏せる側）
            line_ctx = section = None
        elif not cont_raw and track:
            line_ctx, section = _mikrotik_ctx(body, section)
        elif not track:
            line_ctx = None
        key = (platform, line_ctx, body)
        done = memo.get(key)
        if done is None:
            done = memo[key] = _redact_in(body, platform, line_ctx)
        cont_redact = _continued(body, done)
        cont_raw = body.rstrip().endswith("\\")
        out.append(done)
    if len(out) != len(bodies):  # 念のため（行の対応が崩れたら返さない）
        raise RedactionError("行数が変わりました")
    return out


def redact_text(text: str, platform: str | None) -> str:
    """コンフィグの本文を伏せる（行数・改行は変えない）。失敗したら RedactionError"""
    try:
        raws = text.splitlines(keepends=True)  # 改行（\n・\r\n）を残して分ける
        bodies = [raw.rstrip("\r\n") for raw in raws]
        done = _redact_bodies(bodies, platform)
        return "".join(d + raw[len(b):] for d, raw, b in zip(done, raws, bodies, strict=True))
    except Exception as e:  # noqa: BLE001 - どんな失敗でも、伏せていない本文を返さないよう呼び出し側でエラーにする
        raise RedactionError(str(e)) from e


_HUNK = re.compile(r"^(@@ [^@\n]*+@@)(.*+)$")
_HUNK_RANGE = re.compile(r"^(@@ -(\d++)(?:,(\d++))? \+(\d++)(?:,(\d++))? @@)")


def redact_diff(diff_text: str, platform: str | None, new_platform: str | None = None) -> str:
    """unified diff の行を、前後の本文なしで行ごとに伏せる。行頭の +・-・空白と、@@ の範囲の部分は残す

    元の本文が手元に無い差分（保存し忘れの差分）と、redact_diff_texts で行の対応が取れなかったときに使う。
    文脈（MikroTik の見出し・ハンクをまたぐ折り返し）が分からないので、文脈で伏せない行も伏せる側に倒す。
    new_platform: 2 台の比較で、比べる先（+ の行）の機種が違うとき。共通の行（空白）は両方の機種の規則を当てる

    素通しにする行は作らない（二重の防御）:
    - @@ の行: git diff は「@@ -a,b +c,d @@」のあとに、ハンクより前の近い行（関数名の文脈）を付けるので、後ろは捨てる
    - ヘッダー（diff --git・index・--- / +++）・「\\ No newline at end of file」・想定外の形の行も、行として伏せる処理を通す
    - 伏せた行が「\\」で終わる（MikroTik の折り返し）ときは、同じ側の次の行も行ごと伏せる。ハンクをまたぐ続きは追えない
    """
    def both(line: str) -> str:
        line = redact_line(line, platform)
        return redact_line(line, new_platform) if new_platform and new_platform != platform else line

    def plus(line: str) -> str:
        return redact_line(line, new_platform or platform)

    try:
        out: list[str] = []
        in_hunk = False
        cont_old = cont_new = False  # 元（- と空白）・先（+ と空白）の側で、前の行の続きを伏せる途中か
        for raw in diff_text.splitlines(keepends=True):
            body = raw.rstrip("\r\n")
            eol = raw[len(body):]
            m = _HUNK.match(body)
            mark = body[:1]
            if m:
                in_hunk = True
                out.append(m.group(1) + eol)  # 後ろの文脈の行は捨てる（git の版・設定・切り詰めに左右されないように）
                cont_old = cont_new = False
            elif in_hunk and mark in ("-", "+", " "):  # ハンクの中の「---」「+++」で始まる行も本文の行
                content = body[1:]
                follow = (cont_old if mark == "-" else cont_new if mark == "+" else cont_old or cont_new)
                if follow:
                    done, more = _whole(content)
                else:
                    done = redact_line(content, platform) if mark == "-" else plus(content) if mark == "+" else both(content)
                    more = _continued(content, done)
                if mark in ("-", " "):
                    cont_old = more
                if mark in ("+", " "):
                    cont_new = more
                out.append(mark + done + eol)
            else:  # ヘッダー・「\\ No newline at end of file」・想定外の形の行も、行として伏せる
                out.append(both(body) + eol)
        return "".join(out)
    except Exception as e:  # noqa: BLE001
        raise RedactionError(str(e)) from e


class _Mismatch(Exception):
    """差分の行と本文の行が対応しない（redact_diff に戻る）"""


def _plain_lines(text: str) -> list[str]:
    """本文の行（改行を除く）。git の差分（\\n で分ける）と difflib（splitlines）で行の分け方が同じになる本文だけ

    \\n・\\r\\n 以外の区切り（単独の \\r・\\x0c・\\u2028 など）を含む本文は、行の対応が崩れうるので _Mismatch
    """
    lines = text.splitlines()
    expected = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    if len(lines) != expected:
        raise _Mismatch("改行以外の行の区切りを含む")
    return lines


def _pick(content: str, old: str, new: str) -> str:
    """共通の行: 古い側と新しい側で伏せた結果が違うときは、伏せた側に倒す（両方で違う形に伏せたら行ごと伏せる）"""
    if old == new or new == content:
        return old
    if old == content:
        return new
    return _whole(content)[0]


def _map_diff(diff_text: str, old_text: str, new_text: str, platform: str | None, new_platform: str | None) -> str:
    old_lines, new_lines = _plain_lines(old_text), _plain_lines(new_text)
    memo: dict[tuple[str | None, str | None, str], str] = {}
    old_red = _redact_bodies(old_lines, platform, memo)
    new_red = _redact_bodies(new_lines, new_platform, memo)

    def both(line: str) -> str:  # ヘッダーなど本文の行でないもの（前後の本文なしで伏せる）
        line = redact_line(line, platform)
        return redact_line(line, new_platform) if new_platform != platform else line

    out: list[str] = []
    in_hunk = False
    o = o_end = n = n_end = 0
    for raw in diff_text.splitlines(keepends=True):
        body = raw.rstrip("\r\n")
        eol = raw[len(body):]
        if _HUNK.match(body):
            m = _HUNK_RANGE.match(body)
            if m is None:
                raise _Mismatch("ハンクの見出しを読めない")
            if in_hunk and (o != o_end or n != n_end):
                raise _Mismatch("前のハンクが途中で終わった")
            a, b = int(m.group(2)), int(m.group(3) or 1)
            c, d = int(m.group(4)), int(m.group(5) or 1)
            # 長さ 0 の範囲は「その行のあと」を指す（-0,0 は空の本文）
            o, n = (a - 1 if b else a), (c - 1 if d else c)
            o_end, n_end = o + b, n + d
            if o < 0 or n < 0 or o_end > len(old_lines) or n_end > len(new_lines):
                raise _Mismatch("ハンクの範囲が本文の外")
            in_hunk = True
            out.append(m.group(1) + eol)  # 後ろの文脈の行は捨てる
            continue
        if not in_hunk:  # 最初のハンクより前のヘッダー（--- / +++・diff --git・index）
            out.append(both(body) + eol)
            continue
        mark, content = body[:1], body[1:]
        if mark == " ":
            if o >= o_end or n >= n_end or old_lines[o] != content or new_lines[n] != content:
                raise _Mismatch("共通の行が本文と違う")
            line = _pick(content, old_red[o], new_red[n])
            o, n = o + 1, n + 1
        elif mark == "-":
            if o >= o_end or old_lines[o] != content:
                raise _Mismatch("削除の行が本文と違う")
            line = old_red[o]
            o += 1
        elif mark == "+":
            if n >= n_end or new_lines[n] != content:
                raise _Mismatch("追加の行が本文と違う")
            line = new_red[n]
            n += 1
        elif mark == "\\":  # 「\\ No newline at end of file」。念のため行として伏せる
            out.append(both(body) + eol)
            continue
        else:
            raise _Mismatch("ハンクの中の想定外の行")
        out.append(mark + line + eol)
    # 最後のハンクは途中で終わってよい（比較の行数の上限で切り捨てた差分）。出した行はすべて本文と照合済み
    return "".join(out)


def redact_diff_texts(diff_text: str, old_text: str | None, new_text: str | None,
                      platform: str | None, new_platform: str | None = None) -> str:
    """本物の本文で作った unified diff を、本文と同じ伏せ方で伏せる

    古い本文・新しい本文をそれぞれ（本文の表示と同じく）先頭から伏せ、差分の各行を、ハンクの見出しの行番号で
    対応する「伏せたあとの行」に差し替える（- と空白は古い側、+ は新しい側。空白の行は両方を見て伏せた側に倒す）。
    差分は本物の本文で作ったものを使う（伏せてから差分を取ると、パスワードだけの変更が「変更なし」に見えるため）。
    本文が無い・行の対応が取れない（行番号のずれ・壊れた差分・改行以外の区切り）ときは、redact_diff（行ごと・安全側）に戻る。
    失敗したら RedactionError
    """
    new_platform = new_platform or platform
    try:
        if old_text is not None and new_text is not None:
            try:
                return _map_diff(diff_text, old_text, new_text, platform, new_platform)
            except _Mismatch:
                pass
    except Exception as e:  # noqa: BLE001
        raise RedactionError(str(e)) from e
    return redact_diff(diff_text, platform, new_platform if new_platform != platform else None)


_DETAIL_PREFIX = re.compile(r"^((?:除外: )?\d++行目: )")


def redact_detail(detail: str, platform: str | None) -> str:
    """コンプライアンスの違反箇所（「12行目: 行の内容」「12行目: 見出し → 行」）を伏せる"""
    try:
        m = _DETAIL_PREFIX.match(detail)
        if not m:  # 「例外（機器単位）: …」「ほか 3 行」など。念のため行として伏せる
            return redact_line(detail, platform)
        rest = detail[m.end():]
        parts = rest.split(" → ")
        return m.group(1) + " → ".join(redact_line(p, platform) for p in parts)
    except Exception as e:  # noqa: BLE001
        raise RedactionError(str(e)) from e
