/**
 * 同時に動かす数を制限しながら、要素を先頭から順に処理する。
 * - 開始は配列の順。同時に動くのは limit 本まで（limit が 1 未満・NaN などのときは 1）
 * - 1 件が失敗しても、ほかの要素は続ける（結果は要素ごとに fulfilled / rejected で返す。順番は入力と同じ）
 * - shouldStop が true を返したら、まだ始めていない要素は始めない（その要素は rejected: StoppedError）
 */
export class StoppedError extends Error {
  constructor() {
    super("中止しました");
    this.name = "StoppedError";
  }
}

export async function runLimited<T, R>(
  items: readonly T[], limit: number, worker: (item: T, index: number) => Promise<R>, shouldStop?: () => boolean,
): Promise<PromiseSettledResult<R>[]> {
  const results: PromiseSettledResult<R>[] = new Array(items.length);
  const lanes = Number.isFinite(limit) && limit >= 1 ? Math.floor(limit) : 1;
  let next = 0;
  const lane = async () => {
    while (next < items.length) {
      const i = next++;
      if (shouldStop?.()) {
        results[i] = { status: "rejected", reason: new StoppedError() };
        continue;
      }
      try {
        results[i] = { status: "fulfilled", value: await worker(items[i], i) };
      } catch (reason) {
        results[i] = { status: "rejected", reason };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(lanes, items.length) }, lane));
  return results;
}
