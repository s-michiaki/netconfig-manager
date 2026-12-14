/** システム状態「コンフィグ履歴の容量」の、整理（git gc）の大きさの表示（純粋な関数。単体テストあり） */

export function sizeText(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(1)} GB`;
}

export interface GcSizes { status: string; before_bytes: number; after_bytes: number; after_measured?: boolean; }

/** 「整理前 → 整理後」の文。失敗した回は大きさを出さない（"" を返す）。after_measured が false なら整理後は未測定。
 *  古い形の値（after_measured のキーが無い）は測れたものとして扱う */
export function gcSizeText(gc: GcSizes): string {
  if (gc.status === "failed") return "";
  const after = gc.after_measured === false ? "未測定（次の定期の測定で反映）" : sizeText(gc.after_bytes);
  return `${sizeText(gc.before_bytes)} → ${after}`;
}
