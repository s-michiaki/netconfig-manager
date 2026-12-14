/** コンプライアンス画面（CompliancePage）の、直し方・ルールの説明・例外の正規表現の組み立て。純粋な関数（単体テストあり） */
import type { RuleInput } from "./pages/CompliancePage";

/** 説明の行（「# 」＝# と空白で始まる行）。「#」だけの行や「#」に文字が続く行は、命令として残す */
export const isCommentLine = (l: string) => l.trimStart().startsWith("# ");

/** 直し方のうち、機器に入れる行だけ（説明の行は除く） */
export function commandsOf(text: string): string {
  return text.split("\n").filter((l) => !isCommentLine(l)).join("\n").trim();
}

/** ルールの条件を1行の文章にする */
export function describe(r: RuleInput): string {
  const how = r.match_type === "regex" ? `正規表現 /${r.pattern}/ に一致する行` : `「${r.pattern}」を含む行`;
  const exp = r.expect === "present" ? "があること" : "がないこと";
  const where = r.scope === "section" ? `/${r.section_pattern}/ の各セクションに` : "コンフィグに";
  return `${where}${how}${exp}`;
}

/** 該当箇所単位の例外を使えるルールか（コンフィグ全体に「必要」なルールは外す箇所が無い） */
export const patternAllowed = (r: RuleInput) => r.scope === "section" || r.expect === "absent";

export const escapeRe = (t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** サーバーが伏せた値の印（backend の services/config_redact.py の REDACTED と、長い行の REDACTED_LONG_LINE） */
const REDACTED_RE = /<伏せ字[^>]*>/g;

/**
 * 違反箇所（「10行目: interface Gi0/2（…）」「4行目: ip http server」）から除外用の正規表現を作る。
 * detail はサーバーがパスワード・ハッシュの値を伏せた違反箇所（結果の masked_details）を渡す。
 * 伏せ字の部分は「.*」にする（平文の値を例外のパターンに残さないため。値がどこかはサーバーの規則だけが知っている）。
 * 違反箇所は前後の空白を除いた行なので、先頭は「^\s*」（字下げした行にも一致させる）
 */
export function patternFromDetail(rule: RuleInput, detail: string): string | null {
  const m = detail.match(/^\d+行目: (.+)$/);
  if (!m) return null;
  let text = m[1];
  if (rule.scope === "section") text = text.replace(/（一致する行がありません）$/, "").replace(/ → .*$/, "");
  text = text.trim();
  if (!text.replace(REDACTED_RE, "").trim()) return null; // 行ごと伏せた行（どの行にも一致するパターンになるので出さない）
  // 違反箇所の行は strip() してあるので、字下げした元の行（「 password 7 …」など）にも一致するよう ^\s* で始める
  return `^\\s*${escapeRe(text).replace(REDACTED_RE, ".*")}$`;
}
