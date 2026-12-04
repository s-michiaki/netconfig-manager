"""閲覧者へ返すコンフィグの伏せ字（ログインのパスワードとそのハッシュ）

閲覧者（権限 config:read_secret を持たない呼び出し元）にコンフィグの本文・差分・行を返すときに、
機器へログインするためのパスワード・そのハッシュの値だけを固定の文字列（REDACTED）に置き換える。

- 伏せるのは「返すとき」だけ。Git に保存する内容・収集・変更の検出・コンプライアンスの検査は変えない
- 伏せないもの（利用者の決定）: SNMP のコミュニティ名、IPsec などの事前共有鍵、RADIUS / TACACS+ の鍵、
  BGP・OSPF などプロトコルの認証のパスワード、無線の PSK
- キーワードと利用者名は残し、値の部分（種類番号 5 / 7・cipher / hash などの種別を含む）を置き換える。
  値の長さ・種別も分からないよう、置き換える文字列は 1 つに固定する
- 差分は本物の本文で作ってから行ごとに伏せる（redact_diff）。伏せてから差分を取ると、パスワードの変更が見えなくなるため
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


def _rest(name: str, prefix: str, note: str, only: set[str] | None = None) -> Rule:
    # prefix のあとに値（空白以外で始まる）が続く行。値から行末までを伏せる
    return Rule(name, re.compile(rf"({prefix})\S.*+", _I), "rest", frozenset(only) if only else None, note)


def _value(name: str, regex: str, note: str, only: set[str] | None = None) -> Rule:
    return Rule(name, re.compile(regex, _I), "value", frozenset(only) if only else None, note)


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
           "phash（PAN-OS の set 形式）、password-hash / expert-password-hash（Check Point Gaia）"),
    _value("phash_xml", r"(<phash>)([^<\n]*+)", "<phash>…</phash>（PAN-OS の XML 形式）"),
    _value("zyxel_logins", rf"(^{_LEAD}logins{_S}username{_S}{_NAME}{_S}password{_S})({_VAL})",
           "logins username 利用者名 password …（Zyxel。値だけ伏せ、cipher・privilege は残す。実機未確認）"),
    _value("junos_xml", r"(<(?:encrypted-password|plain-text-password-value|plaintext-password)>)([^<\n]*+)",
           "<encrypted-password>…</encrypted-password> など（Junos の display xml。実機未確認）"),
    _value("junos_json", r'("(?:encrypted-password|plain-text-password-value|plaintext-password)"[ \t]*+:[ \t]*+")'
                         r'((?:[^"\\\n]|\\.)*+)',
           '"encrypted-password" : "…" など（Junos の display json。引用符は残す。実機未確認）'),
    _value("mikrotik", rf"((?<![\w-])password=)({_QUOTED}|\S*+)",
           "password=…（MikroTik RouterOS の /user。見出しの行（/ppp secret など）で /user 以外と分かる行は伏せない。"
           "差分・1 行だけの入力で文脈が分からないときは伏せる）"),
    _value("screenos", rf"(^{_LEAD}set{_S}admin{_S}(?:user{_S}{_NAME}{_S})?password{_S})({_VAL})",
           "set admin password … / set admin user 利用者名 password …（Juniper ScreenOS）"),
    _value("netscaler", rf"(^{_LEAD}(?:add|set){_S}system{_S}user{_S}{_NAME}{_S})(?!-)(\S++)",
           "add / set system user 利用者名 パスワード …（Citrix NetScaler）"),
)


def rules_for(platform: str | None) -> tuple[Rule, ...]:
    """機種に当てる規則。機種が分からない（一覧に無い・空）ときは、すべての規則（共通の規則）を当てる"""
    if not platform or platform not in PLATFORMS:
        return RULES
    return _BY_PLATFORM.setdefault(platform, tuple(r for r in RULES if r.only is None or platform in r.only))


_BY_PLATFORM: dict[str, tuple[Rule, ...]] = {}


def _apply(line: str, rules: tuple[Rule, ...]) -> str:
    for r in rules:
        if r.kind == "value":
            line = r.pattern.sub(lambda m: m.group(1) + REDACTED, line)
    for r in rules:
        if r.kind == "rest":
            m = r.pattern.match(line)
            if m:
                return m.group(1) + REDACTED
    return line


_NO_MIKROTIK: dict[str | None, tuple[Rule, ...]] = {}


def _section_of(line: str, section: str | None) -> str | None:
    """MikroTik の見出し（/user・/ppp secret など）。行そのものが「/…」ならそれ、でなければ直前の見出し"""
    stripped = line.lstrip(" \t")
    return stripped if stripped.startswith("/") else section


def redact_line(line: str, platform: str | None, section: str | None = None) -> str:
    """1 行を伏せる（改行を含まない行）

    section: MikroTik の /export の直前の見出し（redact_text が追う）。行の見出しが分かって /user 以外（/ppp secret など）
    なら password= を伏せない（PPP の認証などは伏せない仕様）。分からないとき（差分・1 行だけ）は伏せる
    """
    low = line.lower()
    if not any(t in low for t in TRIGGERS):
        return line
    if len(line) > MAX_LINE_LENGTH:
        return line[: len(line) - len(line.lstrip(" \t"))] + REDACTED_LONG_LINE
    rules = rules_for(platform)
    ctx = _section_of(line, section)
    if ctx is not None and not ctx.lower().startswith("/user"):
        key = platform if platform in PLATFORMS else None
        rules = _NO_MIKROTIK.setdefault(key, tuple(r for r in rules if r.name != "mikrotik"))
    return _apply(line, rules)


def _continued(original: str, redacted: str) -> bool:
    """伏せた行が行末の「\\」で次の行へ続くか（MikroTik の /export は長い行を折り返す。値が次の行に出ることがある）"""
    return redacted != original and original.rstrip().endswith("\\")


def _whole(line: str) -> tuple[str, bool]:
    """折り返しの続きの行を、行ごと伏せる。（伏せた行, さらに続くか）"""
    lead = line[: len(line) - len(line.lstrip(" \t"))]
    more = line.rstrip().endswith("\\")
    return lead + REDACTED + (" \\" if more else ""), more


def redact_text(text: str, platform: str | None) -> str:
    """コンフィグの本文を伏せる（行数・改行は変えない）。失敗したら RedactionError

    伏せた行が「\\」で終わるときは、続きの行も行ごと伏せる（折り返した値の残りを出さないため）
    """
    try:
        out = []
        cont = False
        section: str | None = None  # MikroTik の見出し（/user など）
        for raw in text.splitlines(keepends=True):  # 改行（\n・\r\n）を残して分ける
            body = raw.rstrip("\r\n")
            if cont:
                done, cont = _whole(body)
            else:
                done = redact_line(body, platform, section)
                cont = _continued(body, done)
                section = _section_of(body, section)
            out.append(done + raw[len(body):])
        return "".join(out)
    except Exception as e:  # noqa: BLE001 - どんな失敗でも、伏せていない本文を返さないよう呼び出し側でエラーにする
        raise RedactionError(str(e)) from e


_HUNK = re.compile(r"^(@@ [^@\n]*+@@)(.*+)$")


def redact_diff(diff_text: str, platform: str | None, new_platform: str | None = None) -> str:
    """unified diff の行を伏せる。行頭の +・-・空白と、@@ の範囲の部分は残す

    差分は本物の本文で作ってから、この関数で行ごとに伏せる（パスワードだけが変わった行も、伏せた形で残る）。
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
