/** ダッシュボード（DashboardPage）の日時の整形。純粋な関数（単体テストあり） */

export function date(iso: string | null, utc = true): Date | null {
  if (!iso) return null;
  return new Date(utc && !iso.endsWith("Z") && !iso.includes("+") ? iso + "Z" : iso);
}

export function ago(iso: string | null): string {
  const d = date(iso);
  if (!d) return "";
  const min = Math.max(0, Math.round((Date.now() - d.getTime()) / 60000));
  if (min < 60) return `${min} 分前`;
  if (min < 60 * 48) return `${Math.round(min / 60)} 時間前`;
  return `${Math.round(min / 1440)} 日前`;
}
