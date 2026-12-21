import { describe, expect, it } from "vitest";
import { isCollectStatus, judgeCollect, type CollectStatusData } from "../collectJudge";
import { runLimited, StoppedError } from "../limitConcurrency";

const tick = () => new Promise((r) => setTimeout(r, 0));

describe("runLimited（同時数を抑えた順次処理）", () => {
  it("同時に動くのは limit 本まで。開始は配列の順", async () => {
    let running = 0;
    let max = 0;
    const started: number[] = [];
    const items = Array.from({ length: 25 }, (_, i) => i);
    const results = await runLimited(items, 10, async (n) => {
      started.push(n);
      running += 1;
      max = Math.max(max, running);
      await tick();
      running -= 1;
      return n * 2;
    });
    expect(max).toBe(10);
    expect(started).toEqual(items);
    expect(results.map((r) => (r.status === "fulfilled" ? r.value : null))).toEqual(items.map((n) => n * 2)); // 結果の順は入力と同じ
  });

  it("1 件が失敗しても、残りは続ける（失敗は rejected として返す）", async () => {
    const results = await runLimited([1, 2, 3, 4], 2, async (n) => {
      if (n === 2) throw new Error("boom");
      return n;
    });
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "rejected", "fulfilled", "fulfilled"]);
  });

  it("shouldStop が true になったら、まだ始めていない要素は始めない", async () => {
    let stop = false;
    const done: number[] = [];
    const results = await runLimited([1, 2, 3, 4, 5], 1, async (n) => {
      done.push(n);
      if (n === 2) stop = true;
    }, () => stop);
    expect(done).toEqual([1, 2]);
    expect(results.slice(2).every((r) => r.status === "rejected" && r.reason instanceof StoppedError)).toBe(true);
  });

  it("空の配列でも終わる", async () => {
    expect(await runLimited([], 10, async () => 1)).toEqual([]);
  });
});

describe("judgeCollect（収集の状態から 1 台の様子を判断する）", () => {
  const st = (p: Partial<CollectStatusData>): CollectStatusData => ({ active: {}, last: {}, available: true, ...p });

  it("動いていれば進み具合を返す（再試行待ちは、前の失敗の理由を添える）", () => {
    expect(judgeCollect(st({ active: { a: { state: "running" } } }), "a", undefined)).toMatchObject({ kind: "progress", state: "running" });
    const j = judgeCollect(st({ active: { a: { state: "retry" } }, last: { a: { status: "failed", at: "t2", message: "接続できません" } } }), "a", "t1");
    expect(j).toEqual({ kind: "progress", state: "retry", message: "接続できません" });
  });

  it("依頼の前と同じ結果しか無ければ、まだ分からない（前回の結果を今回のものとしない）", () => {
    expect(judgeCollect(st({ last: { a: { status: "failed", at: "t1", message: "x" } } }), "a", "t1")).toEqual({ kind: "waiting" });
    expect(judgeCollect(st({}), "a", undefined)).toEqual({ kind: "waiting" });
  });

  it("新しい結果があれば成功・失敗を返す", () => {
    expect(judgeCollect(st({ last: { a: { status: "success", at: "t2", message: null } } }), "a", "t1")).toEqual({ kind: "changed", status: "success", message: undefined });
    expect(judgeCollect(st({ last: { a: { status: "failed", at: "t2", message: "タイムアウト" } } }), "a", undefined))
      .toEqual({ kind: "changed", status: "failed", message: "タイムアウト" });
  });
});

describe("runLimited: 追加の確認", () => {
  it("limit が 1 のとき、1 件が例外になっても次の要素を続ける（順に 1 本ずつ）", async () => {
    let running = 0;
    let max = 0;
    const done: number[] = [];
    const results = await runLimited([1, 2, 3], 1, async (n) => {
      running += 1;
      max = Math.max(max, running);
      await tick();
      running -= 1;
      done.push(n);
      if (n === 1) throw new Error("boom");
    });
    expect(done).toEqual([1, 2, 3]);
    expect(max).toBe(1);
    expect(results.map((r) => r.status)).toEqual(["rejected", "fulfilled", "fulfilled"]);
  });

  it.each([0, -3, Number.NaN])("limit が %s のときは 1 として扱う（止まらない）", async (limit) => {
    const results = await runLimited([1, 2], limit, async (n) => n);
    expect(results.map((r) => (r.status === "fulfilled" ? r.value : null))).toEqual([1, 2]);
  });
});

describe("judgeCollect: 判断の表の分岐", () => {
  const st = (p: Partial<CollectStatusData>): CollectStatusData => ({ active: {}, last: {}, available: true, ...p });
  it("active なし・変化なし・一度見た → vanished。未 seen → waiting", () => {
    expect(judgeCollect(st({}), "a", undefined, true)).toEqual({ kind: "vanished" });
    expect(judgeCollect(st({}), "a", undefined, false)).toEqual({ kind: "waiting" });
  });
  it("last が変わっていれば changed（成功・失敗とも。理由を添える）", () => {
    expect(judgeCollect(st({ last: { a: { status: "failed", at: "t2", message: "x" } } }), "a", "t1")).toEqual({ kind: "changed", status: "failed", message: "x" });
    expect(judgeCollect(st({ last: { a: { status: "success", at: "t2", message: null } } }), "a", "t1")).toEqual({ kind: "changed", status: "success", message: undefined });
  });
  it("isCollectStatus: 形が違えば false", () => {
    expect(isCollectStatus({ active: {}, last: {}, available: true })).toBe(true);
    expect(isCollectStatus({ active: null, last: {}, available: true })).toBe(false);
    expect(isCollectStatus(null)).toBe(false);
  });
});
