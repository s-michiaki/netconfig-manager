import { describe, expect, it } from "vitest";
import { commandsOf, describe as describeRule, escapeRe, isCommentLine, patternFromDetail } from "../complianceFix";

type RuleArg = Parameters<typeof describeRule>[0];
const rule = (r: Partial<RuleArg>) => r as RuleArg;

describe("コンプライアンス: 直し方の文章", () => {
  it("isCommentLine: 「# 」（# と空白）で始まる行だけが説明。「#」だけ・「#」に文字が続く行は命令", () => {
    expect(isCommentLine("# 説明")).toBe(true);
    expect(isCommentLine("   # インデント付き")).toBe(true);
    expect(isCommentLine("#")).toBe(false);
    expect(isCommentLine("#comment")).toBe(false);
    expect(isCommentLine("no ip http server")).toBe(false);
  });

  it("commandsOf: 説明の行を除き、前後の空行を取る", () => {
    const text = "# HTTP サーバーを止める\nno ip http server\n#\n# 保存\nwrite memory\n";
    expect(commandsOf(text)).toBe("no ip http server\n#\nwrite memory");
  });
});

describe("コンプライアンス: 例外の正規表現", () => {
  it("escapeRe: 正規表現の特殊文字をエスケープし、元の文字列に一致する", () => {
    const raw = "ip route 0.0.0.0/0 (a|b)[1]*+?$^\\";
    expect(new RegExp(`^${escapeRe(raw)}$`).test(raw)).toBe(true);
    expect(new RegExp(`^${escapeRe("a.c")}$`).test("abc")).toBe(false);
  });

  it("patternFromDetail: 「N行目: 本文」から、その行だけ（字下げは問わない）に一致する ^\\s*…$ を作る", () => {
    const r = rule({ scope: "config" });
    expect(patternFromDetail(r, "4行目: ip http server")).toBe("^\\s*ip http server$");
    expect(patternFromDetail(r, "10行目: interface Gi0/2 (a.b)")).toBe("^\\s*interface Gi0/2 \\(a\\.b\\)$");
    // 違反箇所は strip() した行。字下げした元の行にも一致する
    const p = patternFromDetail(r, "3行目: password 7 <伏せ字>") as string;
    expect(new RegExp(p).test(" password 7 abc")).toBe(true);
    expect(new RegExp(p).test("password 7 abc")).toBe(true);
    expect(new RegExp(p).test(" no password 7 abc")).toBe(false);
  });

  it("patternFromDetail: セクションのルールでは「（一致する行がありません）」と「 → …」の説明を除く", () => {
    const r = rule({ scope: "section" });
    expect(patternFromDetail(r, "10行目: interface Gi0/2（一致する行がありません）")).toBe("^\\s*interface Gi0/2$");
    expect(patternFromDetail(r, "10行目: interface Gi0/2 → 期待: shutdown")).toBe("^\\s*interface Gi0/2$");
  });

  it("patternFromDetail: サーバーが伏せた値（<伏せ字>）は .* にし、平文の値をパターンに残さない", () => {
    const r = rule({ scope: "config" });
    const p = patternFromDetail(r, "2行目: username user01 privilege 15 secret <伏せ字>");
    expect(p).toBe("^\\s*username user01 privilege 15 secret .*$");
    expect(new RegExp(p as string).test("username user01 privilege 15 secret 9 $9$abc")).toBe(true);
    expect(patternFromDetail(r, "3行目: add name=user01 password=<伏せ字> group=full"))
      .toBe("^\\s*add name=user01 password=.* group=full$");
    expect(patternFromDetail(r, "4行目:   <伏せ字（長い行のため行ごと伏せました）>")).toBeNull(); // すべての行に一致してしまう
    // セクションのルール: 見出しの伏せ字も .* にする
    expect(patternFromDetail(rule({ scope: "section" }), "5行目: username user01 password <伏せ字> → 期待: x"))
      .toBe("^\\s*username user01 password .*$");
  });

});

describe("コンプライアンス: ルールの説明文", () => {
  it("部分一致・正規表現、あること・ないこと、コンフィグ全体・セクションを組み合わせる", () => {
    expect(describeRule(rule({ scope: "config", match_type: "contains", pattern: "ntp server", expect: "present" })))
      .toBe("コンフィグに「ntp server」を含む行があること");
    expect(describeRule(rule({ scope: "section", section_pattern: "^interface", match_type: "regex", pattern: "shutdown", expect: "absent" })))
      .toBe("/^interface/ の各セクションに正規表現 /shutdown/ に一致する行がないこと");
  });
});
