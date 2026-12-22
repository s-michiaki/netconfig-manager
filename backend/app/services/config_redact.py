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
from functools import lru_cache
from itertools import pairwise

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
    _rest("parser_view", rf"{_LEAD}parser{_S}view{_S}{_NAME}{_S}(?:[^\n]*?[ \t])??secret{_S}",
          "parser view 名前 … secret …（IOS / IOS-XE の CLI ビュー。違反箇所の「見出し → 行」のように 1 行になった形）"),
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
    # Dell OS10 の OS の利用者（linuxadmin など。root 相当）。語が OS10 に固有なので、機種を絞らずに当てる
    _rest("system_user", rf"{_LEAD}system-user{_S}{_NAME}{_S}(?:[^\n]*?[ \t])??password{_S}",
          "system-user 利用者名 password …（Dell OS10 の linuxadmin など）"),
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


# ---------------------------------------------------------------- username のブロックの下の secret（文脈つき）
# 行頭の secret は IOS-XR だけの規則（Junos の RADIUS の secret は伏せない仕様）だが、IOS-XR の機器を別の機種
# （cisco_ios など）で登録していると、username のブロックの下の「 secret 10 $6$…」が伏せられない。
# また IOS / IOS-XE の「parser view 名前」の下の「 secret 5 $1$…」（CLI ビューへ入るパスワード）も同じ形。
# そこで、前後の行が分かる経路（本文・本文で作った差分・行ごとの差分のハンクの中）では、
# 字下げしない「username 利用者名」「parser view 名前」の行のあとに続く、字下げした「secret …」の行を、機種に関係なく伏せる
# （コンプライアンスの「見出し → 行」は行を strip() してあるので、redact_detail が全体に当てる username の規則で伏せる）。
# 字下げしない行（「!」など）が来たらブロックは終わり。1 行だけの入力（redact_line）では文脈が無いので、
# Cisco の機種に限って行頭の secret を常に伏せる（_contextless_rules）。行ごとに伏せる差分（redact_diff）では、
# ハンクの先頭からの字下げした行は、ブロックの中か分からないので伏せる側に倒す（_block_unknown）
_SECRET_RULES = tuple(r for r in RULES if r.name == "secret")  # 規則の組（_split の控えに使い回す）
_USERNAME_HEAD = re.compile(r"(?:username|parser[ \t]++view)[ \t]++\S", _I)  # ブロックの見出し
_INDENTED_SECRET = re.compile(r"[ \t]++secret[ \t]++\S", _I)


def _next_user_block(line: str, in_block: bool | None) -> bool | None:
    """この行のあと、username のブロックの中か（空の行はそのまま。字下げした行は続き。字下げしない行で決まる。
    None は「分からない」（行ごとに伏せる差分のハンクの先頭）で、字下げしない行が来るまで None のまま）"""
    if not line.strip() or line[0] in " \t":
        return in_block
    return _USERNAME_HEAD.match(line) is not None


def _user_block_secret(line: str, done: str, in_block: bool) -> str:
    """username のブロックの中の、字下げした secret の行を伏せる（done はほかの規則で伏せたあとの行）"""
    if in_block and _INDENTED_SECRET.match(line) and len(done) <= MAX_LINE_LENGTH:
        return _apply(done, _SECRET_RULES)
    return done


# 前後の行が分からない入力（1 行だけ: コンプライアンスの違反箇所・例外とルールのパターン・差分のハンクの外の行）では、
# username のブロックの中かどうかが分からない。IOS-XR の機器を Cisco のほかの機種で登録したときに
# 「12行目: secret 10 $6$…」が見えないよう、Cisco の機種では行頭の secret を常に伏せる（伏せる側に倒す）。
# Cisco の機種で行頭が「secret 値」の行は、ほぼ IOS-XR の username の下のパスワード（RADIUS などの鍵の行に当たるときは
# 伏せすぎになるが、伏せる側に倒す）。Juniper（RADIUS の secret は伏せない仕様）・ほかの機種には当てない
# （ほかの機種の行頭の secret を壊さないため）。本文・本文で作った差分・行ごとの差分のハンクの中では使わない
# （username のブロックを前の行から追う。_user_block_secret）
CISCO_PLATFORMS = frozenset(k for k, v in PLATFORMS.items() if v.vendor == "Cisco")
# 行ごとに伏せる差分で、ハンクの先頭（username のブロックの中か分からない）の字下げした secret を
# 伏せない機種（字下げした「secret 値」が RADIUS などの鍵で、伏せない仕様の機種）
_SECRET_IS_KEY = frozenset(("juniper_junos", "juniper_screenos", "nokia_sros"))
_CONTEXTLESS: dict[str, tuple[Rule, ...]] = {}


def _contextless_rules(platform: str | None, rules: tuple[Rule, ...]) -> tuple[Rule, ...]:
    """1 行だけの入力に当てる規則。Cisco の機種（IOS-XR を除く）には行頭の secret の規則を足す"""
    if platform not in CISCO_PLATFORMS or any(r.name == "secret" for r in rules):
        return rules
    got = _CONTEXTLESS.get(platform)
    if got is None:
        got = _CONTEXTLESS[platform] = tuple(r for r in RULES if r in rules or r.name == "secret")
    return got


def _block_unknown(platform: str | None) -> bool:
    """username のブロックの中か分からないとき（ハンクの先頭）に、中とみなす（伏せる側に倒す）機種か"""
    return platform not in _SECRET_IS_KEY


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


def _redact_in(line: str, platform: str | None, ctx: str | None, contextless: bool = False) -> str:
    """1 行を伏せる。ctx は MikroTik の行の文脈（None は分からない＝伏せる側）。
    contextless: 前後の行が分からない 1 行だけの入力（Cisco の機種では行頭の secret も伏せる。_contextless_rules）"""
    low = _fold(line)
    if _TRIGGERS_RE.search(low) is None:
        return line
    if len(line) > MAX_LINE_LENGTH:
        return line[: len(line) - len(line.lstrip(" \t"))] + REDACTED_LONG_LINE
    rules = rules_for(platform)
    if contextless:
        rules = _contextless_rules(platform, rules)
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


def _line_in_diff(line: str, platform: str | None) -> str:
    """行ごとに伏せる差分のハンクの中の行（username のブロックの中かは redact_diff が前の行から追う）"""
    ctx = _mikrotik_ctx(line, None)[0] if platform == MIKROTIK else None
    return _redact_in(line, platform, ctx)


def redact_line(line: str, platform: str | None, section: str | None = None) -> str:
    """1 行を伏せる（改行を含まない行。前後の行が分からない入力: コンプライアンスの違反箇所・差分の行など）

    section: MikroTik の直前の見出し。分からないとき（None）は password= を伏せる（安全側）。
    MikroTik 以外の機種では見出しを追わない（password= はどこでも伏せる）。
    username のブロックの中か分からないので、Cisco の機種では行頭の secret も伏せる（_contextless_rules）
    """
    ctx = _mikrotik_ctx(line, section)[0] if platform == MIKROTIK else None
    return _redact_in(line, platform, ctx, contextless=True)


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
    in_user = False  # username のブロックの中（_user_block_secret）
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
        done = _user_block_secret(body, done, in_user)  # 前の行で決まるので memo に入れない
        in_user = _next_user_block(body, in_user)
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
    def both(line: str) -> str:  # ハンクの外の行（ヘッダーなど）。1 行だけの入力として伏せる
        line = redact_line(line, platform)
        return redact_line(line, new_platform) if new_platform and new_platform != platform else line

    # ハンクの中の行。行頭の secret は、1 行だけの入力の規則（_contextless_rules）ではなく、
    # username のブロックを前の行から追って伏せる（ブロックの外と分かる RADIUS の secret などは本文と同じく残す）
    def minus(line: str) -> str:
        return _line_in_diff(line, platform)

    def plus(line: str) -> str:
        return _line_in_diff(line, new_platform or platform)

    def common(line: str) -> str:
        line = minus(line)
        return _line_in_diff(line, new_platform) if new_platform and new_platform != platform else line

    try:
        out: list[str] = []
        in_hunk = False
        cont_old = cont_new = False  # 元（- と空白）・先（+ と空白）の側で、前の行の続きを伏せる途中か
        # 元・先の側で、username のブロックの中か。ハンクの先頭では分からない（None）。分からない間は、
        # 字下げした secret を伏せる側に倒す（_block_unknown。Juniper などの鍵の secret の機種は除く）。
        # 字下げしない行が来たら、そこから先は分かる
        user_old: bool | None = None
        user_new: bool | None = None
        old_p, new_p = platform, new_platform or platform

        def known(state: bool | None, plat: str | None) -> bool:
            return _block_unknown(plat) if state is None else state
        for raw in diff_text.splitlines(keepends=True):
            body = raw.rstrip("\r\n")
            eol = raw[len(body):]
            m = _HUNK.match(body)
            mark = body[:1]
            if m:
                in_hunk = True
                out.append(m.group(1) + eol)  # 後ろの文脈の行は捨てる（git の版・設定・切り詰めに左右されないように）
                cont_old = cont_new = False
                user_old = user_new = None
            elif in_hunk and mark in ("-", "+", " "):  # ハンクの中の「---」「+++」で始まる行も本文の行
                content = body[1:]
                follow = (cont_old if mark == "-" else cont_new if mark == "+" else cont_old or cont_new)
                if follow:
                    done, more = _whole(content)
                else:
                    done = minus(content) if mark == "-" else plus(content) if mark == "+" else common(content)
                    in_user = (known(user_old, old_p) if mark == "-" else known(user_new, new_p) if mark == "+"
                               else known(user_old, old_p) or known(user_new, new_p))
                    done = _user_block_secret(content, done, in_user)
                    more = _continued(content, done)
                if mark in ("-", " "):
                    user_old = _next_user_block(content, user_old)
                if mark in ("+", " "):
                    user_new = _next_user_block(content, user_new)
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
_DETAIL_SEP = " → "


def _ends_redacted(original: str, done: str) -> bool:
    """伏せた結果が伏せ字で終わる（値から行末まで伏せた・値が区切りの手前で終わった）か"""
    return done != original and (done.endswith(REDACTED) or done.endswith(REDACTED_LONG_LINE))


def redact_detail(detail: str, platform: str | None) -> str:
    """コンプライアンスの違反箇所（「12行目: 行の内容」「12行目: 見出し → 行」）を伏せる

    「 → 」で分けた各部分を伏せるだけだと、パスワードそのものに「 → 」を含むとき、後ろの部分が残る。そこで:
    - 前から順に伏せ、ある部分が伏せ字で終わったら（値が区切りの先へ続くかもしれないので）、そのあとの部分は捨てる
    - 分けた結果をつないだ全体にも、もう一度規則を当てる（区切りをまたいで一致する規則のため。
      「username 利用者名 → secret 10 …」（行は strip() してある）も、全体に当てた username の規則で伏せる）
    """
    try:
        m = _DETAIL_PREFIX.match(detail)
        if not m:  # 「例外（機器単位）: …」「ほか 3 行」など。念のため行として伏せる
            return redact_line(detail, platform)
        parts = detail[m.end():].split(_DETAIL_SEP)
        out: list[str] = []
        for part in parts:
            done = redact_line(part, platform)
            out.append(done)
            if _ends_redacted(part, done):
                break
        return m.group(1) + redact_line(_DETAIL_SEP.join(out), platform)
    except Exception as e:  # noqa: BLE001
        raise RedactionError(str(e)) from e


# ---------------------------------------------------------------- コンプライアンスの例外のパターン（正規表現）
# 違反箇所から作った例外は、その行が「^行$」の正規表現（記号は \ でエスケープ）として保存される。
# 閲覧者に返すときは、パターンを「行」に戻して規則を当て、伏せた範囲に当たる部分だけを伏せ字にする。
# 行に戻せる書き方だけを読む（文字・\ でエスケープした記号・両端の ^ $・空白の \s+ など・どこにでも一致する .* など）。
# それ以外の書き方（( ) [ ] | の入れ子・\b など）を含み、規則のキーワードを含むものは、パターン全体を伏せる（安全側）

_P_QUANT = re.compile(r"(?:[*+?]|\{\d*+(?:,\d*+)?\})[?+]?")  # 量指定子（最短一致の ?・所有的な + も）
_P_OPTIONAL = re.compile(r"[*?]|\{0*+(?:,|\})|\{,")  # 0 回でもよい量指定子
_P_WILD = "\x00"  # 行に戻すときの「どこにでも一致する部分」（空白以外の 1 文字として規則に当てる）
_P_META = frozenset("*+?{}()[]|^$")
_P_CLASS = re.compile(r"\[\^?\]?(?:\\.|[^\]\\])*+\]")
_P_SPACE_CLASSES = frozenset(("[ ]", "[\\s]", "[ \\t]", "[\\t ]"))  # 空白だけの文字クラス
_P_NONSPACE_CLASSES = frozenset(("[^ ]", "[^\\s]", "[^ \\t]", "[^\\t ]"))  # 空白以外の文字クラス
_P_FLAGS = re.compile(r"\(\?[aiLmsux]++\)")  # 先頭の (?i) など（行の内容は変えない）


def _space_kind(quant: str) -> str:
    r"""空白の書き方の種類: ws（1 つ以上）/ ows（0 個でもよい: \s* \s? 「 *」\s{0,3} など）"""
    return "ows" if quant and _P_OPTIONAL.match(quant) else "ws"


def _pattern_tokens(pattern: str) -> list[tuple[str, str, str]] | None:
    r"""パターンを（元の書き方, 行での文字, 種類）に分ける。種類: lit（文字）/ ws（空白）/ ows（0 個でもよい空白）/
    wild（どこにでも一致する部分）/ word（前後を空白などで区切った \S+ \w+ [^ ]+。語 1 つぶん）/ anchor（^ $）。
    行に戻せない書き方を含むときは None"""
    out: list[tuple[str, str, str]] = []
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch in "\n\r":
            return None
        if (ch == "^" and i == 0) or (ch == "$" and i == n - 1):
            out.append((ch, "", "anchor"))
            i += 1
            continue
        if ch == "\\":
            if i + 1 >= n:
                return None
            nx = pattern[i + 1]
            j = i + 2
            q = _P_QUANT.match(pattern, j)
            quant = q.group(0) if q else ""
            if nx.isascii() and nx.isalnum():  # \s \S \d \w など
                if nx in "st":
                    kind, char = _space_kind(quant), " "
                elif nx in "SdDwW":
                    kind, char = "wild", _P_WILD
                else:
                    return None
                out.append((pattern[i:j + len(quant)], char, kind))
                i = j + len(quant)
                continue
            if nx in "\n\r":
                return None
            if q:  # エスケープした記号に量指定子（「\ +」は空白とみなす）
                if nx not in " \t":
                    return None
                out.append((pattern[i:q.end()], " ", _space_kind(quant)))
                i = q.end()
                continue
            out.append((pattern[i:j], nx, "lit"))
            i = j
            continue
        if ch == "[":
            m = _P_CLASS.match(pattern, i)
            if not m or (m.group(0) not in _P_SPACE_CLASSES and m.group(0) not in _P_NONSPACE_CLASSES):
                return None
            q = _P_QUANT.match(pattern, m.end())
            quant = q.group(0) if q else ""
            space = m.group(0) in _P_SPACE_CLASSES
            out.append((pattern[i:m.end() + len(quant)], " " if space else _P_WILD,
                        _space_kind(quant) if space else "wild"))
            i = m.end() + len(quant)
            continue
        if ch == ".":
            q = _P_QUANT.match(pattern, i + 1)
            j = q.end() if q else i + 1
            out.append((pattern[i:j], _P_WILD, "wild"))
            i = j
            continue
        if ch in _P_META:
            return None
        q = _P_QUANT.match(pattern, i + 1)
        if q:  # 文字に量指定子（「 +」は空白とみなす）
            if ch not in " \t":
                return None
            out.append((pattern[i:q.end()], " ", _space_kind(q.group(0))))
            i = q.end()
            continue
        out.append((ch, ch, "lit"))
        i += 1
    # 続いたどこにでも一致する部分（.*.*・.*\S+ など）は 1 つにまとめる（行に戻す数を減らし、時間がかからないように）
    merged: list[tuple[str, str, str]] = []
    for tok in out:
        if tok[2] == "wild" and merged and merged[-1][2] == "wild":
            merged[-1] = (merged[-1][0] + tok[0], _P_WILD, "wild")
        else:
            merged.append(tok)
    # 語 1 つぶんのワイルドカード（\S+ \w+ [^ ]+ で、前が空白・行頭・「=」、後ろが空白・行末）
    for k, (text, char, kind) in enumerate(merged):
        if kind != "wild" or text.startswith(".") or "." in text.replace("\\.", ""):
            continue
        prev = merged[k - 1] if k else None
        nxt = merged[k + 1] if k + 1 < len(merged) else None
        before = prev is None or prev[2] in ("ws", "ows", "anchor") or (prev[2] == "lit" and prev[1] in " \t=")
        after = nxt is None or nxt[2] in ("ws", "ows", "anchor") or (nxt[2] == "lit" and nxt[1] in " \t")
        if before and after:
            merged[k] = (text, char, "word")
    return merged


def _alternatives(pattern: str) -> list[str] | None:
    """一番外側の | で分ける（画面は複数の行を「^行$|^行$」でつなぐ）。( を含むとき（| がどこに掛かるか分からない）は None"""
    parts, cur, i = [], [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            cur.append(pattern[i:i + 2])
            i += 2
            continue
        if ch == "[" and (m := _P_CLASS.match(pattern, i)):  # 文字クラスの中の | は区切りではない
            cur.append(m.group(0))
            i = m.end()
            continue
        if ch in "([":
            return None
        if ch == "|":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


# ---------------------------------------------------------------- キーワードの判定
_ANY = ""  # 任意の文字（. \S [ab] など）
_NOISE = None  # 文字を表さない書き方（( ) (?: | ^ $ \b など）
_P_GROUP = re.compile(r"\(\?(?:[:>=!]|<[=!]|P?<\w*+>|[a-zA-Z-]*+[:)])?|\(|\)|\|")
_P_HEX = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|x\{([0-9a-fA-F]{1,6})\}|0([0-7]{1,2}))")
_P_COUNT = re.compile(r"\{(\d{1,3})(?:(,)(\d{0,3}))?\}[?+]?")
# 割った形を探す語。規則のキーワード（TRIGGERS）に加えて、長い語の全体（p.{3}word・s\w+t のように、短い語では
# そのまま書いた文字が足りなくなる形のため）
_SPLIT_WORDS = tuple(dict.fromkeys((*TRIGGERS, "password", "passwd", "secret", "encrypted", "username")))
_WORDS_RE = re.compile("|".join(sorted(map(re.escape, _SPLIT_WORDS), key=len, reverse=True)))
_MAX_UNITS = 2000  # これより長いパターンは調べずに「キーワードあり」とみなす（伏せすぎの側。保存の上限は 500 文字）


@dataclass
class _Unit:
    char: str | None  # 文字（小文字）/ _ANY / _NOISE
    syntax: bool  # 正規表現の書き方から作った（そのまま書いた文字でない）
    optional: bool = False  # 無くてもよい（? * の付いた文字、+ {n,m} で増やした分）
    repeat: bool = False  # 何文字にでも当たる（.* .+ \w+ .{2,} など）


def _units(pattern: str) -> list[_Unit]:
    """キーワードの判定用に、パターンを 1 文字ずつの単位に分ける。続いた任意の文字・文字を表さない書き方はまとめる"""
    out: list[_Unit] = []
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if (m := _P_COUNT.match(pattern, i)) or ch in "*+?":  # 量指定子: 直前の文字を、無くてもよい・繰り返す形にする
            prev = out[-1] if out and out[-1].char is not _NOISE else None
            if m:
                low, comma, high = int(m.group(1)), m.group(2), m.group(3)
                unbounded = bool(comma) and not high
                extra = min(low, 8) - 1 if low else 0
                more = 1 if comma and (not high or int(high) > low) else 0
                zero = low == 0
                i = m.end()
            else:
                unbounded, extra, more, zero = ch in "*+", 0, 1 if ch in "*+" else 0, ch in "?*"
                i += 2 if i + 1 < n and pattern[i + 1] in "?+" else 1
            if prev is None:
                out.append(_Unit(_NOISE, True))
                continue
            if zero:
                prev.optional = prev.syntax = True
            if prev.char == _ANY:  # 任意の文字の繰り返し
                if unbounded or extra or more:
                    prev.repeat = True
                continue
            out.extend(_Unit(prev.char, True) for _ in range(max(extra, 0)))
            out.extend(_Unit(prev.char, True, True) for _ in range(more))
            continue
        if m := _P_HEX.match(pattern, i):  # \x70 \u0070 \x{70} \0160
            code = int(m.group(1) or m.group(2) or m.group(3) or m.group(4), 8 if m.group(4) else 16)
            out.append(_Unit(_fold(chr(code)) if code < 0x110000 else _ANY, True))
            i = m.end()
        elif ch == "\\" and i + 1 < n:
            nx = pattern[i + 1]
            if nx.isascii() and nx.isalpha():
                out.append(_Unit(" " if nx in "stnrfv" else _NOISE if nx in "bBAZGzQE" else _ANY, True))
            else:
                out.append(_Unit(_fold(nx), False))
            i += 2
        elif ch == "[" and (m := _P_CLASS.match(pattern, i)):  # [a]・[aA] は 1 文字、それ以外は任意の 1 文字
            body = m.group(0)[1:-1].replace("\\", "")
            letters = {_fold(c) for c in body}
            out.append(_Unit(letters.pop() if len(letters) == 1 and not body.startswith("^") else _ANY, True))
            i = m.end()
        elif m := _P_GROUP.match(pattern, i):
            out.append(_Unit(_NOISE, True))
            i = m.end()
        elif ch in "^$":
            out.append(_Unit(_NOISE, True))
            i += 1
        else:
            out.append(_Unit(_ANY if ch == "." else _fold(ch), ch == "."))
            i += 1
    # 続いた任意の文字・文字を表さない書き方をまとめる（「.*.*.*」は「.*」と同じ。調べる時間を入力の長さに比例させる）
    packed: list[_Unit] = []
    for u in out:
        last = packed[-1] if packed else None
        if last is not None and u.char in (_ANY, _NOISE) and last.char in (_ANY, _NOISE):
            if u.char == _ANY or last.char == _ANY:
                packed[-1] = _Unit(_ANY, True, last.optional and u.optional,
                                   (last.char == _ANY and u.char == _ANY) or last.repeat or u.repeat)
            continue
        packed.append(u)
    return packed


def _word_found(word: str, units: list[_Unit]) -> bool:
    """units の中に、word を正規表現の書き方で割った形があるか（左から右へ、状態の集合を進める。再帰しない）

    成り立つ条件: 正規表現の書き方（任意の文字・文字クラス・エスケープ・量指定子・( ) など）を 1 つ以上含み、
    そのまま書いた文字が語の半分以上、または 6 文字以上の語で最初と最後の文字をそのまま書いてあり 2 文字以上
    """
    size = len(word)
    half = (size + 1) // 2
    # 状態: (語の何文字目まで当てたか, 書き方で割ったか, 最初の文字をそのまま書いたか) → そのまま書いた文字の数（最大）
    states: dict[tuple[int, bool, bool], int] = {}

    def done(lit: int, split: bool, first: bool, last: bool) -> bool:
        return split and (lit >= half or (size >= 6 and first and last and lit >= 2))

    for u in units:
        cur = dict(states)
        if u.char is not _NOISE:
            cur.setdefault((0, False, False), 0)  # ここから当て始める
        nxt: dict[tuple[int, bool, bool], int] = {}

        def put(key: tuple[int, bool, bool], lit: int, nxt: dict = nxt) -> None:
            if nxt.get(key, -1) < lit:
                nxt[key] = lit

        for (i, split, first), lit in cur.items():
            if u.char is _NOISE:
                if i > 0:
                    put((i, True, first), lit)
                continue
            if u.optional and i > 0:  # 無くてもよい単位を飛ばす
                put((i, True, first), lit)
            if u.char == _ANY:
                # 任意の文字: 1 文字（repeat なら何文字でも）に当てる
                for j in range(i + 1, (size if u.repeat else i + 1) + 1):
                    if j == size:
                        if done(lit, True, first, False):
                            return True
                    else:
                        put((j, True, first), lit)
            elif u.char == word[i]:
                plain = not u.syntax
                lit2, split2, first2 = lit + 1, split or not plain, first or (i == 0 and plain)
                if i + 1 == size:
                    if done(lit2, split2, first2, plain):
                        return True
                else:
                    put((i + 1, split2, first2), lit2)
        states = nxt
    return False


@lru_cache(maxsize=512)
def _split_trigger(pattern: str) -> bool:
    """キーワードを正規表現の書き方で割った形（p.ss・s.cret・p[a]ssword・\\x70ass・(?:pass)word・pas{2}word・p.{3}word・
    s\\w+t など）を含むか。条件は _word_found"""
    if not any(c in pattern for c in ".\\[](){}?*+|^$"):
        return False
    units = _units(pattern)
    if len(units) > _MAX_UNITS:
        return True
    return any(_word_found(word, units) for word in _SPLIT_WORDS)


def _has_trigger(pattern: str) -> bool:
    """規則のキーワードを含むか（\\ を除いた形・キーワードを正規表現で割った形も含む）"""
    return _TRIGGERS_RE.search(_fold(pattern.replace("\\", ""))) is not None or _split_trigger(pattern)


def _plain(alt: str) -> str:
    """つなぎ（| で分けた 1 つ）を、キーワードを探すための文字にする（\\ と両端の ^ $ を除き、小文字にする）"""
    return _fold(alt.replace("\\", "")).removeprefix("^").removesuffix("$")


def _keyword_across(alts: list[str], done: list[str]) -> bool:
    """| をまたいでキーワードがある（「^enable pass|word 7 値$」）、またはつなぎがキーワードで終わり、
    そのあとに別のつなぎが続く（「^username admin password|7 値$」）か。どちらも、つなぎごとには値と分からない。
    done: つなぎごとに伏せた結果"""
    for k, (left, right) in enumerate(pairwise(alts)):
        lp, rp = _plain(left), _plain(right)
        tail, head = lp[-12:], rp[:12]
        for m in _WORDS_RE.finditer(tail + head):
            if m.start() < len(tail) < m.end():
                return True
        # つなぎの最後の語がキーワードなら、次のつなぎは値かもしれない。
        # - 伏せる所の無かったつなぎ: 最後の語がキーワードを含めば（「password|7 値」）
        # - 伏せる所のあったつなぎ: 最後の語がキーワードそのものなら（「^ secret 10 x secret|9 値$」で前の secret を
        #   伏せた形）。最後の語が値（キーワードを含む値「…Pass123」など）のときは、伏せすぎないよう含めない
        words = lp.split()
        if words and (_TRIGGERS_RE.search(words[-1]) if done[k] == left else _WORDS_RE.fullmatch(words[-1])):
            return True
    return False


# どこにでも一致する部分（.* \S+ など）を行に戻すときの 3 とおり: 空白以外の 1 文字・空・空白 1 つ。
# 0 個でもよい空白（\s* など）は、空・空白 1 つの 2 とおり。
# 1 とおりだけだと、「username admin.*secret 9 値」（.* が空白の代わり）・「^.*enable secret 5 値」（.* が空）・
# 「phash \S+ 値」（\S+ を値とみなして本当の値を残す）・「password=\s*値」（空白を挟むと値が空になる）のように、
# 規則が当たらない・別の所に当たることがある。どれかで伏せた範囲にかかる部分を、すべて伏せる（伏せすぎの側に倒す）
_P_WILD_VARIANTS = (_P_WILD, "", " ")
_P_OWS_VARIANTS = ("", " ")


def _span(line: str, done: str) -> tuple[int, int] | None:
    """伏せた範囲（行の上の [lo, hi)）。前後の同じ部分を除いた残り。伏せ字の位置より内側には縮めない。
    伏せ字が無い・長い行として行ごと伏せたときは None（全体を伏せる）"""
    start, end = done.find(REDACTED), done.rfind(REDACTED)
    if start < 0 or REDACTED_LONG_LINE in done:
        return None
    end += len(REDACTED)
    lo = 0
    while lo < min(len(line), len(done)) and line[lo] == done[lo]:
        lo += 1
    lo = min(lo, start)
    tail = 0
    while tail < min(len(line), len(done)) - lo and line[-1 - tail] == done[-1 - tail]:
        tail += 1
    tail = min(tail, len(done) - end)
    return lo, len(line) - tail


def _trigger_then_value(tokens: list[tuple[str, str, str]], covered: range) -> bool:
    """最初のキーワードを含む語より後ろに、値になりうる文字（空白・どこにでも一致する部分・^ $ 以外）が、
    伏せる範囲（covered。tokens の位置）の外に残っているか"""
    pos, starts = 0, []
    chars = [" " if kind in ("wild", "word", "ows") else char for _, char, kind in tokens]
    for c in chars:
        starts.append(pos)
        pos += len(c)
    line = "".join(chars)
    low = _fold(line)
    if len(low) != len(line):  # 小文字にして長さが変わる文字を含む（位置が合わないので安全側）
        return _TRIGGERS_RE.search(low) is not None
    m = _TRIGGERS_RE.search(low)  # 最初のキーワード（値そのものに pass などを含むことがあるので、最後ではなく最初）
    if m is None:
        return False
    j = m.end()
    while j < len(line) and not line[j].isspace():  # キーワードを含む語の終わりまで
        j += 1
    return any(kind == "lit" and not char.isspace() and starts[i] >= j and i not in covered
               for i, (_, char, kind) in enumerate(tokens))


def _redact_alternative(pattern: str, platform: str | None, contextless: bool = True) -> str:
    """つなぎ 1 つを伏せる。contextless=False は、1 行だけの入力として足した Cisco の secret の規則
    （_contextless_rules）を当てない（redact_pattern が、足す前と同じ結果と比べるため）"""
    tokens = _pattern_tokens(pattern)
    if tokens is None or _split_trigger(pattern):
        return REDACTED if _has_trigger(pattern) else pattern
    kinds = {kind for _, _, kind in tokens}
    wilds = _P_WILD_VARIANTS if kinds & {"wild", "word"} else _P_WILD_VARIANTS[:1]
    owss = _P_OWS_VARIANTS if "ows" in kinds else _P_OWS_VARIANTS[1:]
    hit: set[int] = set()  # どれかの戻し方で、伏せた範囲にかかった部分（tokens の位置）
    for wild in wilds:
        for ows in owss:
            chars = [wild if kind in ("wild", "word") else ows if kind == "ows" else char for _, char, kind in tokens]
            line = "".join(chars)
            done = (redact_line(line, platform) if contextless
                    else _redact_in(line, platform, _mikrotik_ctx(line, None)[0] if platform == MIKROTIK else None))
            if done == line:
                continue
            span = _span(line, done)
            if span is None:
                return REDACTED
            lo, hi = span
            pos = 0
            for i, ((_, _, kind), char) in enumerate(zip(tokens, chars, strict=True)):
                if kind != "anchor" and ((pos < hi and pos + len(char) > lo) or (not char and lo <= pos < hi)):
                    hit.add(i)
                pos += len(char)
    # どこにでも一致する部分・0 個でもよい空白のうち、どの戻し方でも伏せた範囲にかからなかったものがあるときは、
    # それが規則の当たり方を変えた（「^.*secret.*5 値$」で .* が enable をのみ込んだ・「encrypted-password.*" : "値"」で
    # .* が引用符をのみ込んだ・「/user add\s*name=…\s*password=\s*値」で空白の有無で規則が当たらない）かもしれない。
    # 最初のキーワードより後ろに、伏せる範囲の外の文字が残っていれば、パターン全体を伏せる。
    # 語 1 つぶんのワイルドカード（\S+ など）・最後の文字より後ろのワイルドカード・最初の文字より前の 0 個でもよい空白は、
    # 値や、値の前の語・引用符をのみ込まないので除く
    # 語 1 つぶんのワイルドカードも、どの戻し方でも規則が当たらなかったとき（「^\S+ secret 5 値$」で enable を、
    # 「^config mgmtuser \S+ admin 値 …$」で add を \S+ にした形）は、規則の語をのみ込んだかもしれないので含める
    lits = [i for i, (_, _, kind) in enumerate(tokens) if kind == "lit"]
    first_lit, last_lit = (lits[0], lits[-1]) if lits else (len(tokens), -1)
    suspects = [i for i, (_, _, kind) in enumerate(tokens) if i not in hit and i < last_lit
                and (kind == "wild" or (kind == "ows" and i > first_lit) or (kind == "word" and not hit))]
    covered = range(min(hit), max(hit) + 1) if hit else range(0)
    if suspects and _trigger_then_value(tokens, covered):
        return REDACTED
    if not any(tokens[i][2] == "lit" for i in hit):  # 伏せた範囲が、どこにでも一致する部分・空白だけ（値を .* にした例外）
        return pattern
    first, last = min(hit), max(hit)
    return "".join(t[0] for t in tokens[:first]) + REDACTED + "".join(t[0] for t in tokens[last + 1:])


def redact_pattern(pattern: str | None, platform: str | None) -> str | None:
    """コンプライアンスの例外のパターン（正規表現）のうち、パスワード・ハッシュに当たる部分を伏せる（閲覧者に返すとき）

    platform: 例外の対象の機器の機種（全機器の例外・機器が分からないときは None ＝ すべての規則）。失敗したら RedactionError
    """
    if not pattern:
        return pattern
    try:
        if not _has_trigger(pattern):
            return pattern
        flags = _P_FLAGS.match(pattern)  # 先頭の (?i) などは、行の内容を変えないので外して読む
        prefix, body = (flags.group(0), pattern[flags.end():]) if flags else ("", pattern)
        alts = _alternatives(body)
        if alts is None:
            return REDACTED
        done = [_redact_alternative(a, platform) for a in alts]
        if platform in CISCO_PLATFORMS and platform != "cisco_xr":
            # Cisco の機種は、1 行だけの入力として行頭の secret の規則を足している（_contextless_rules）。
            # 規則を足したことで、全体を伏せていた形が一部だけの伏せ字にならないよう（伏せ漏れを増やさないよう）、
            # 足す前の結果も求め、つなぎごと・つなぎをまたぐ判定のどちらかで全体を伏せるなら、そちらに倒す
            base = [_redact_alternative(a, platform, contextless=False) for a in alts]
            if len(alts) > 1 and _keyword_across(alts, base):
                return REDACTED
            done = [b if b == REDACTED else d for b, d in zip(base, done, strict=True)]
        if len(alts) > 1 and _keyword_across(alts, done):
            return REDACTED
        return prefix + "|".join(done)
    except Exception as e:  # noqa: BLE001
        raise RedactionError(str(e)) from e
