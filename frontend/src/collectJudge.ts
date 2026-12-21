/**
 * 収集の状態（GET /devices/collect-status）から、1 台の収集のようすを見て「次にすること」を決める。
 *
 * この状態は「機器ごとに 1 つ」のキーで、ほかの人・スケジュールの収集とも共有している。
 * そのため、これだけで完了・失敗を決めてはいけない（自分の依頼の結果は /tasks/{id} が正）。使い道は次の 2 つ
 *   ・進み具合の表示（待ち・収集中・再試行待ち）
 *   ・どの機器の /tasks/{id} を、いま確かめに行くか（終わったかもしれない印）
 *
 * 判断の表（active = 状態のキーがある / changed = 最後の結果の日時が依頼の前と違う / seen = これまでに active を見た）
 *   active あり                 → progress（その状態を表示。タスクの確認は時間をおいて）
 *   active なし ＋ changed      → changed（終わったかもしれない。last の結果を添える。taskId があれば /tasks を確かめる）
 *   active なし ＋ 変化なし ＋ seen → vanished（キーが消えた。終わったかもしれない。taskId があれば /tasks を確かめる）
 *   active なし ＋ 変化なし ＋ 未 seen → waiting（まだ何も分からない）
 */
export interface CollectActiveItem { state: "queued" | "running" | "retry"; }
export interface CollectLastItem { status: "success" | "failed"; at: string; message: string | null; }
export interface CollectStatusData {
  active: Record<string, CollectActiveItem>; last: Record<string, CollectLastItem>; available: boolean;
}

export type Judgement =
  | { kind: "progress"; state: "queued" | "running" | "retry"; message?: string }
  | { kind: "changed"; status: "success" | "failed"; message?: string }
  | { kind: "vanished" }
  | { kind: "waiting" };

/** 応答の形が想定どおりか（違えば、その回の状態は使わない） */
export function isCollectStatus(x: unknown): x is CollectStatusData {
  const v = x as Partial<CollectStatusData> | null;
  return typeof v === "object" && v !== null && typeof v.active === "object" && v.active !== null
    && typeof v.last === "object" && v.last !== null && typeof v.available === "boolean";
}

/**
 * baselineAt: 依頼する前の「最後の結果」の日時。これと違えば changed とする
 * （PC とサーバーの時計のずれに左右されないよう、日時の大小ではなく、変わったかどうかで見る）
 */
export function judgeCollect(status: CollectStatusData, id: string, baselineAt: string | undefined, seen = false): Judgement {
  const last = status.last[id];
  const active = status.active[id];
  const changed = !!last && last.at !== baselineAt;
  if (active) {
    const retryNote = active.state === "retry" && changed && last.status === "failed" ? last.message ?? undefined : undefined;
    return { kind: "progress", state: active.state, message: retryNote };
  }
  if (changed) return { kind: "changed", status: last.status, message: last.message ?? undefined };
  if (seen) return { kind: "vanished" };
  return { kind: "waiting" };
}
