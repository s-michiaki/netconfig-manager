/** ダッシュボードの時計（DashboardClock）の表示用の整形。純粋な関数（単体テストあり） */

const WEEKDAYS = ["日", "月", "火", "水", "木", "金", "土"];

const pad = (n: number) => String(n).padStart(2, "0");

/** 表示用の文字列。`YYYY/MM/DD（曜）HH:MM`（24 時間表記）。曜日は日本語の固定表記。1 回の整形で 3 つとも返す */
export function formatClock(d: Date): { date: string; time: string; iso: string } {
  const ymd = `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())}`;
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return {
    date: `${ymd}（${WEEKDAYS[d.getDay()]}）`,
    time,
    iso: `${ymd.replace(/\//g, "-")}T${time}`,
  };
}
