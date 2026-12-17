/** 設定（メンテナンス時間帯・スケジュール・通知設定）から参照されている数 */
export interface TagRefs { maintenance: number; schedule: number; notification: number; }

/** 「メンテナンス時間帯 1 件・通知設定 2 件」 */
export function refsText(r: TagRefs): string {
  const parts = [["メンテナンス時間帯", r.maintenance], ["スケジュール", r.schedule], ["通知設定", r.notification]] as const;
  return parts.filter(([, n]) => n > 0).map(([label, n]) => `${label} ${n} 件`).join("・") || "参照なし";
}
