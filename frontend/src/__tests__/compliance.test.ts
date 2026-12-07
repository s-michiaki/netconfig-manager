import { describe, expect, it } from "vitest";
import { commandsOf, describe as describeRule, escapeRe, isCommentLine, patternFromDetail } from "../pages/CompliancePage";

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

  it("patternFromDetail: 「N行目: 本文」から、その行だけに一致する ^…$ を作る", () => {
    const r = rule({ scope: "config" });
    expect(patternFromDetail(r, "4行目: ip http server")).toBe("^ip http server$");
    expect(patternFromDetail(r, "10行目: interface Gi0/2 (a.b)")).toBe("^interface Gi0/2 \\(a\\.b\\)$");
  });

  it("patternFromDetail: セクションのルールでは「（一致する行がありません）」と「 → …」の説明を除く", () => {
    const r = rule({ scope: "section" });
    expect(patternFromDetail(r, "10行目: interface Gi0/2（一致する行がありません）")).toBe("^interface Gi0/2$");
    expect(patternFromDetail(r, "10行目: interface Gi0/2 → 期待: shutdown")).toBe("^interface Gi0/2$");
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
