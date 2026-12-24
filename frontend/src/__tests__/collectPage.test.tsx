// コンフィグ収集: 依頼の同時数の制限・自分の依頼の結果は /tasks を正とする・画面を離れても依頼は最後まで出す・応答が無くても失敗と決めつけない
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { AxiosError } from "axios";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { makeDevices } from "./devicesFixture";

const apiGet = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
vi.mock("../api/client", () => ({
  api: { get: apiGet, post: apiPost },
  errorMessage: (e: unknown) => (e instanceof Error ? e.message : String(e)),
}));

import { POLL_TIMEOUT_MS, pollTimeoutMs } from "../collectRun";
import CollectPage from "../pages/CollectPage";

type Last = Record<string, { status: string; at: string; message: string | null }>;
let status: unknown;
let tasks: Record<string, unknown>; // taskId → 応答（Error なら投げる）
let devices = makeDevices(1);
const st = (p: Partial<{ active: Record<string, { state: string }>; last: Last; available: boolean }> = {}) => ({ active: {}, last: {}, available: true, ...p });
const SUCCESS = { state: "SUCCESS", result: { success: true, commit_hash: "abc", added: 2, removed: 1 } };
const SKIPPED = { state: "SUCCESS", result: { success: false, skipped: true, error: "同じデバイスの収集が実行中です" } };
const PENDING = { state: "PENDING", result: null };
const httpError = (code: number) => new AxiosError(`HTTP ${code}`, "ERR_BAD_RESPONSE", undefined, undefined, { status: code, data: {}, statusText: "", headers: {}, config: {} as never });

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  status = st();
  tasks = {};
  devices = makeDevices(1);
  apiGet.mockReset().mockImplementation(async (url: string) => {
    if (url === "/devices/") return { data: devices };
    if (url === "/device-groups/") return { data: [] };
    if (url === "/devices/collect-status") {
      if (status instanceof Error) throw status;
      return { data: JSON.parse(JSON.stringify(status)) };
    }
    if (url.startsWith("/tasks/")) {
      const v = tasks[url.slice(7)] ?? PENDING;
      if (v instanceof Error) throw v;
      return { data: v };
    }
    return { data: [] };
  });
  apiPost.mockReset().mockImplementation(async (url: string) => ({ data: { task_id: `t-${url.split("/")[2]}` } }));
});
afterEach(() => { vi.useRealTimers(); });

const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
const tid = (i = 0) => `t-${devices[i].id}`;
async function start() {
  const view = render(<MemoryRouter><CollectPage /></MemoryRouter>);
  await waitFor(() => expect(screen.getByText(`${devices.length}台を選択中`)).toBeTruthy());
  fireEvent.click(screen.getByRole("button", { name: "▶ 収集開始" }));
  return view;
}
const logOf = (i = 0) => screen.queryByText(new RegExp(`${devices[i].name} — `))?.textContent ?? "";
const taskCalls = () => apiGet.mock.calls.filter((c) => String(c[0]).startsWith("/tasks/")).length;
const statusCalls = () => apiGet.mock.calls.filter((c) => c[0] === "/devices/collect-status").length;

describe("収集: 依頼の同時数と状態の取得", () => {
  it("25 台の依頼は同時に 10 本まで。状態は 1 回の取得にまとめ、タスクの確認は終わりそうな機器だけ", async () => {
    devices = makeDevices(25);
    let inflight = 0;
    let max = 0;
    apiPost.mockImplementation(async (url: string) => {
      inflight += 1;
      max = Math.max(max, inflight);
      await new Promise((r) => setTimeout(r, 50));
      inflight -= 1;
      return { data: { task_id: `t-${url.split("/")[2]}` } };
    });
    await start();
    await advance(1000);
    expect(max).toBe(10);
    expect(apiPost).toHaveBeenCalledTimes(25);
    devices.forEach((_d, i) => { tasks[tid(i)] = SUCCESS; });
    status = st({ last: Object.fromEntries(devices.map((d) => [d.id, { status: "success", at: "t2", message: null }])) });
    await advance(8000);
    await waitFor(() => expect(screen.getByText("25/25")).toBeTruthy());
    expect(taskCalls()).toBe(25);
    expect(statusCalls()).toBeLessThan(10);
  });

  it("サーバーが断った依頼（409 など）は、その場で失敗として理由を出す", async () => {
    apiPost.mockRejectedValue(httpError(409));
    await start();
    await advance(500);
    expect(logOf()).toContain("失敗 — HTTP 409");
  });
});

describe("収集: 自分の依頼の結果は /tasks を正とする（中-1）", () => {
  it("他人の収集が終わって状態の印が消えても、自分のタスクが未着手（PENDING）なら「完了」にしない。SUCCESS になったら完了", async () => {
    await start();
    status = st({ active: { [devices[0].id]: { state: "running" } } });
    await advance(2500);
    expect(logOf()).toContain("収集中");
    status = st({ last: { [devices[0].id]: { status: "success", at: "other", message: null } } }); // 他人の収集が終わった
    await advance(6000);
    expect(taskCalls()).toBeGreaterThan(0); // 終わったかもしれない印で、自分のタスクを確かめに行く
    expect(logOf()).not.toContain("完了");
    expect(logOf()).not.toContain("失敗");
    tasks[tid()] = SUCCESS;
    await advance(6000);
    expect(logOf()).toContain("完了 — 新しい世代を保存 (+2 / -1)");
  });

  it("他人の収集が失敗でも、自分が成功なら成功と出す（他人の失敗の理由は出さない）", async () => {
    tasks[tid()] = SUCCESS;
    await start();
    status = st({ last: { [devices[0].id]: { status: "failed", at: "other", message: "他人の失敗" } } });
    await advance(8000);
    expect(logOf()).toContain("完了");
    expect(logOf()).not.toContain("他人の失敗");
  });

  it("結果が skipped（同じデバイスの収集が実行中）なら、直しの前と同じ文言で失敗", async () => {
    tasks[tid()] = SKIPPED;
    status = st();
    await start();
    status = st({ last: { [devices[0].id]: { status: "success", at: "other", message: null } } });
    await advance(8000);
    expect(logOf()).toContain("失敗 — 同じデバイスの収集が実行中です");
  });
});

describe("収集: 待ちが続く機器も、間隔をあけてタスクを確かめる（中-2）", () => {
  it("状態が queued のままでも、15 秒後にタスクを読み、skipped ならすぐ失敗にする（15 分待たない）", async () => {
    await start();
    status = st({ active: { [devices[0].id]: { state: "queued" } } }); // 依頼が書いた印が残り続ける
    tasks[tid()] = SKIPPED;
    await advance(10000);
    expect(taskCalls()).toBe(0);
    expect(logOf()).toContain("キュー投入済み");
    await advance(8000);
    expect(taskCalls()).toBeGreaterThan(0);
    expect(logOf()).toContain("失敗 — 同じデバイスの収集が実行中です");
  });
});

describe("収集: 画面を離れても依頼は最後まで出す（中-3）", () => {
  it("依頼を出している間は「依頼済み n / N 台」を出す", async () => {
    devices = makeDevices(25);
    apiPost.mockImplementation(async (url: string) => {
      await new Promise((r) => setTimeout(r, 200));
      return { data: { task_id: `t-${url.split("/")[2]}` } };
    });
    await start();
    await advance(500);
    expect(screen.getByText(/依頼済み \d+ \/ 25 台/)).toBeTruthy();
    await advance(2000);
    expect(screen.queryByText(/依頼済み/)).toBeNull();
  });

  it("アンマウントしても、残りの機器の依頼まで出す", async () => {
    devices = makeDevices(25);
    apiPost.mockImplementation(async (url: string) => {
      await new Promise((r) => setTimeout(r, 100));
      return { data: { task_id: `t-${url.split("/")[2]}` } };
    });
    const { unmount } = await start();
    await advance(150);
    expect(apiPost.mock.calls.length).toBeLessThan(25);
    unmount();
    await advance(2000);
    expect(apiPost).toHaveBeenCalledTimes(25);
  });
});

describe("収集: 依頼の応答が無いとき（502・504・応答なし・task_id なし）", () => {
  it.each([["応答なし", () => new AxiosError("timeout", "ECONNABORTED")], ["502", () => httpError(502)], ["504", () => httpError(504)]])(
    "%s: 失敗と決めつけず「状態を確認しています」と出し、90 秒たっても印も結果も無ければ失敗", async (_n, make) => {
      apiPost.mockRejectedValue(make());
      await start();
      await advance(3000);
      expect(logOf()).toContain("依頼の応答がありません。状態を確認しています");
      await advance(80000);
      expect(logOf()).not.toContain("失敗");
      await advance(14000);
      expect(logOf()).toContain("失敗 — 依頼が届いたか確認できませんでした");
    });

  it("200 で task_id が無く、状態も使えないとき（available:false）も、90 秒で失敗にする", async () => {
    apiPost.mockResolvedValue({ data: {} });
    await start();
    status = st({ available: false });
    await advance(95000);
    expect(logOf()).toContain("失敗 — 依頼が届いたか確認できませんでした");
  });

  it("状態で動いているのが見えたら、失敗にしない。新しい成功の結果で完了", async () => {
    apiPost.mockRejectedValue(new AxiosError("timeout", "ECONNABORTED"));
    await start();
    await advance(500);
    status = st({ active: { [devices[0].id]: { state: "running" } } });
    await advance(3000);
    expect(logOf()).toContain("収集中");
    status = st({ last: { [devices[0].id]: { status: "success", at: "t2", message: null } } });
    await advance(3000);
    expect(logOf()).toContain("完了");
  });

  it("task_id が無いときの失敗の結果は、2 回続けて見えたら確定する（再試行の合間の 1 回では失敗にしない）", async () => {
    apiPost.mockRejectedValue(httpError(504));
    await start();
    status = st({ last: { [devices[0].id]: { status: "failed", at: "t2", message: "接続できません" } } });
    await advance(2500);
    expect(logOf()).not.toContain("失敗 — 接続");
    status = st({ active: { [devices[0].id]: { state: "retry" } }, last: { [devices[0].id]: { status: "failed", at: "t2", message: "接続できません" } } });
    await advance(2000);
    expect(logOf()).toContain("リトライ待ち（接続できません）");
    status = st({ last: { [devices[0].id]: { status: "failed", at: "t3", message: "最後の失敗" } } });
    await advance(4500);
    expect(logOf()).toContain("失敗 — 最後の失敗");
  });
});

describe("収集: 状態が使えないときは機器ごとのタスクの確認", () => {
  it("応答の形が想定と違っても止まらず、続けて 3 回だと機器ごとの確認に切り替えて完了にする", async () => {
    status = { unexpected: true };
    tasks[tid()] = SUCCESS;
    await start();
    await advance(14000);
    expect(logOf()).toContain("完了");
  });

  it("状態の取得が失敗し続けても同じ。STARTED・RETRY の進み具合を出す", async () => {
    status = new Error("down");
    await start();
    tasks[tid()] = { state: "STARTED", result: null };
    await advance(15000);
    expect(logOf()).toContain("収集中");
    tasks[tid()] = { state: "RETRY", result: { error: "接続できません" } };
    await advance(4000);
    expect(logOf()).toContain("リトライ待ち（接続できません）");
  });

  it("機器ごとの確認がサーバーのエラーになったら失敗と出す。応答が無いだけなら続ける", async () => {
    status = st({ available: false });
    await start();
    tasks[tid()] = new AxiosError("net", "ERR_NETWORK");
    await advance(8000);
    expect(logOf()).not.toContain("失敗");
    tasks[tid()] = httpError(404);
    await advance(4000);
    expect(logOf()).toContain("失敗 — HTTP 404"); // 4xx はすぐ失敗
  });

  it("5xx は応答なしと同じ扱いで、3 回続いたら失敗。途中で成功の応答があれば数え直す", async () => {
    status = st({ available: false });
    await start();
    tasks[tid()] = httpError(500);
    await advance(7000); // 3 秒ごとの確認で 2 回
    expect(logOf()).not.toContain("失敗");
    tasks[tid()] = PENDING;
    await advance(4000);
    tasks[tid()] = httpError(502);
    await advance(7000);
    expect(logOf()).not.toContain("失敗"); // 数え直したので、まだ 2 回
    await advance(4000);
    expect(logOf()).toContain("失敗 — HTTP 502");
  });
});

describe("収集: 要求の数・15 分のタイムアウト", () => {
  it("500 台が他人の結果で「終わったかもしれない」になり、自分は PENDING のまま 1 分: /tasks は 1 台あたり 4 本以下（直しの前は 約 15 本）", async () => {
    devices = makeDevices(500);
    await start();
    await advance(1000);
    status = st({ last: Object.fromEntries(devices.map((d) => [d.id, { status: "success", at: "other", message: null }])) });
    await advance(60000);
    expect(taskCalls()).toBeGreaterThan(0);
    expect(taskCalls()).toBeLessThanOrEqual(500 * 4.5);
  }, 60000);

  it("PENDING が続くと、15 分までは「キュー投入済み」。16 分で確認を打ち切り、開始ボタンが戻る", async () => {
    await start();
    await advance(14 * 60 * 1000);
    expect(logOf()).toContain("キュー投入済み");
    expect((screen.getByRole("button", { name: "収集中..." }) as HTMLButtonElement).disabled).toBe(true);
    await advance(2 * 60 * 1000);
    expect(logOf()).toContain("確認を打ち切りました（まだ始まっていません。システム状態で worker の稼働を確認）");
    expect(logOf()).not.toContain("失敗");
    expect((screen.getByRole("button", { name: "▶ 収集開始" }) as HTMLButtonElement).disabled).toBe(false);
  }, 60000);
});

describe("収集: 確認の打ち切り", () => {
  it("期限は台数に応じて延び、上限は 60 分", () => {
    expect(pollTimeoutMs(0)).toBe(POLL_TIMEOUT_MS);
    expect(pollTimeoutMs(180)).toBe(30 * 60 * 1000);
    expect(pollTimeoutMs(10000)).toBe(60 * 60 * 1000);
  });

  it("24 台は 17 分まで確認を続け、打ち切った機器は失敗・完了の件数に数えない", async () => {
    devices = makeDevices(24);
    await start();
    await advance(16 * 60 * 1000);
    expect(screen.getByRole("button", { name: "収集中..." })).toBeTruthy(); // 15 分では打ち切らない（15 分 + 120 秒）
    await advance(2 * 60 * 1000);
    expect(logOf(23)).toContain("確認を打ち切りました");
    expect(screen.getByText("確認を打ち切り 24 件")).toBeTruthy();
    expect(screen.getByText("0/24")).toBeTruthy();
    expect(screen.queryByText(/失敗/)).toBeNull();
  }, 60000);

  it("一度でも実行中を見た機器は「続いている可能性」、一度も始まっていない機器は「まだ始まっていません」", async () => {
    devices = makeDevices(2);
    await start();
    tasks[tid(0)] = { state: "STARTED", result: null };
    status = st({ active: { [devices[0].id]: { state: "running" } } });
    await advance(5000);
    status = st(); // 状態のキーが消えても、実行中を見たことは残る
    tasks[tid(0)] = PENDING;
    await advance(17 * 60 * 1000);
    expect(logOf(0)).toContain("収集は続いている可能性があります");
    expect(logOf(1)).toContain("まだ始まっていません。システム状態で worker の稼働を確認");
  }, 60000);

  it("機器のチェックボックスと全選択に名前がある", async () => {
    render(<MemoryRouter><CollectPage /></MemoryRouter>);
    await waitFor(() => expect(screen.getByLabelText(`${devices[0].name} を収集の対象にする`)).toBeTruthy());
    expect(screen.getByLabelText("表示している機器をすべて選ぶ")).toBeTruthy();
  });
});
