import { api, errorMessage } from "./api/client";

/** 変更（世代）の確認の状態（backend/app/api/config_reviews.py の review_dict と対応）。null は未確認 */
export interface Review { status: "confirmed" | "unexpected"; note: string | null; reviewed_by: string | null; reviewed_at: string | null; }
/** 確認を付ける対象の世代 */
export interface ReviewTarget { device_id: string; commit_hash: string; label: string; }

export const REVIEW_NOTE_MAX = 500;
export const REVIEW_LABEL = { confirmed: "確認済み", unexpected: "想定外" } as const;

/** 1 件の確認を付ける・戻す（API を呼ぶだけ。画面の更新は呼び出し側）。付けたあとの状態を返す */
export const setReview = (t: ReviewTarget, status: Review["status"], note?: string) =>
  api.put<Review>(`/configs/${encodeURIComponent(t.device_id)}/reviews/${t.commit_hash}`, { status, note: note?.trim() || null })
    .then((r) => r.data);
export const clearReview = (t: ReviewTarget) =>
  api.delete(`/configs/${encodeURIComponent(t.device_id)}/reviews/${t.commit_hash}`);

const BULK_CHUNK = 200; // API が 1 回で受け付ける件数の上限

/** 画面に出すエラーの文言（bulkReview が途中で失敗したときの説明は、そのまま出す） */
export const reviewError = (e: unknown) => (e instanceof Error && e.name === "BulkReviewError" ? e.message : errorMessage(e));

/**
 * 複数をまとめて付ける。200 件ずつに分けて順に送る。付けられなかった（対象外の）件数を返す。
 * 途中で失敗したら、そこまでに付けた件数と理由を含むエラーにする
 */
export async function bulkReview(targets: ReviewTarget[], status: Review["status"], note?: string): Promise<{ updated: number; skipped: number }> {
  let updated = 0;
  let skipped = 0;
  for (let i = 0; i < targets.length; i += BULK_CHUNK) {
    try {
      const r = await api.post<{ updated: number; skipped: unknown[] }>("/configs/reviews/bulk", {
        items: targets.slice(i, i + BULK_CHUNK).map((t) => ({ device_id: t.device_id, commit_hash: t.commit_hash })),
        status, note: note?.trim() || null,
      });
      updated += r.data.updated;
      skipped += r.data.skipped.length;
    } catch (e) {
      const err = new Error(`${updated} 件を付けたところで失敗しました（残り ${targets.length - i} 件は付いていません）: ${errorMessage(e)}`);
      err.name = "BulkReviewError";
      throw err;
    }
  }
  return { updated, skipped };
}

/** まとめて付けた結果の文言 */
export const bulkMessage = (r: { updated: number; skipped: number }, status: Review["status"]) =>
  `${r.updated} 件を${REVIEW_LABEL[status]}にしました${r.skipped ? `（${r.skipped} 件は対象外）` : ""}`;
