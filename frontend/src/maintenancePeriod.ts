/** メンテナンス時間帯の期間の表示（一覧の「期間」の文）。純粋な関数（単体テストあり） */

export const WEEKDAYS = ["月", "火", "水", "木", "金", "土", "日"];

export type MonthMode = "day" | "last_day" | "nth_weekday";

export interface PeriodInput {
  kind: "once" | "weekly" | "monthly";
  starts_at: string | null; ends_at: string | null; weekdays: number[]; start_time: string | null; duration_min: number | null;
  until_date: string | null;
  month_mode?: MonthMode | null; month_day?: number | null; month_nth?: number | null; month_weekday?: number | null;
}

/** サーバーの時刻（"2026-12-04T22:00"）を読みやすく */
export const fmt = (s: string | null) => (s ? s.replace("T", " ").replace(/-/g, "/") : "—");

/** 長さ（分）を「2 時間」「1 時間 30 分」「45 分」に */
export function lengthText(m: number): string {
  return m % 60 === 0 ? `${m / 60} 時間` : m > 60 ? `${Math.floor(m / 60)} 時間 ${m % 60} 分` : `${m} 分`;
}

/** 毎月の日の指定: 「15 日」「月末」「第 2 火曜」「最終 金曜」 */
export function monthDayText(w: PeriodInput): string {
  if (w.month_mode === "last_day") return "月末";
  if (w.month_mode === "nth_weekday") {
    const wd = WEEKDAYS[w.month_weekday ?? -1] ?? "?";
    return w.month_nth === -1 ? `最終 ${wd}曜` : `第 ${w.month_nth} ${wd}曜`;
  }
  return `${w.month_day ?? "?"} 日`;
}

export function periodText(w: PeriodInput): string {
  if (w.kind === "once") return `1 回だけ: ${fmt(w.starts_at)} 〜 ${fmt(w.ends_at)}`;
  const len = lengthText(w.duration_min ?? 0);
  const until = w.until_date ? `（${w.until_date.replace(/-/g, "/")} まで）` : "";
  if (w.kind === "monthly") {
    if (!w.month_mode) return "毎月（規則なし。登録し直してください）";
    const noDay = w.month_mode === "day" && (w.month_day ?? 0) >= 29 ? "（その日が無い月は実施しません）" : "";
    return `毎月 ${monthDayText(w)} ${w.start_time ?? ""} から ${len}${noDay}${until}`;
  }
  return `毎週 ${w.weekdays.map((d) => WEEKDAYS[d]).join("")} ${w.start_time ?? ""} から ${len}${until}`;
}
