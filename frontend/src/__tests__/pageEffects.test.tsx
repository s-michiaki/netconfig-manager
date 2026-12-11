// 画面の effect / callback の依存を整理したとき（react-hooks/exhaustive-deps の警告の解消）に、動きが変わっていないことの確認。
// API はモックし、「入力しただけでは一覧を読み直さない・検索を押すと読む」「機器を渡して内容を読む」を見る
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

const get = vi.fn();
vi.mock("../api/client", () => ({
  api: { get: (...a: unknown[]) => get(...a), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
  errorMessage: (e: unknown) => String(e),
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: { id: "u1", username: "admin" }, can: () => true }),
}));

import ActivityPage from "../pages/ActivityPage";
import AuditPage from "../pages/AuditPage";
import HistoryPage from "../pages/HistoryPage";

const callsOf = (path: string) => get.mock.calls.filter((c) => c[0] === path);
const paramsOf = (call: unknown[]) => (call[1] as { params: Record<string, unknown> }).params;

describe("アクティビティ（ActivityPage）の一覧の読み込み", () => {
  beforeEach(() => {
    get.mockReset();
    get.mockImplementation((path: string) => {
      if (path === "/activity/events") return Promise.resolve({ data: { categories: { collect: "収集" }, events: {}, levels: [] } });
      if (path === "/activity/logs") return Promise.resolve({ data: { items: [], total: 0 } });
      return Promise.resolve({ data: [] });
    });
  });

  it("入力を変えただけでは読み直さず、検索を押すと 1 回だけ読み直す（そのときの入力の値で）", async () => {
    const user = userEvent.setup();
    render(<MemoryRouter><ActivityPage /></MemoryRouter>);
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(1));

    await user.type(screen.getByPlaceholderText("例: タイムアウト / admin"), "timeout");
    expect(callsOf("/activity/logs")).toHaveLength(1);

    await user.click(screen.getByRole("button", { name: "検索" }));
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(2));
    expect(paramsOf(callsOf("/activity/logs")[1])).toMatchObject({ q: "timeout", offset: 0 });
  });

  it("種類・重要度を変えると、先頭から読み直す", async () => {
    render(<MemoryRouter><ActivityPage /></MemoryRouter>);
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(1));
    await screen.findByRole("option", { name: "収集" });
    const [category, level] = screen.getAllByRole("combobox");
    fireEvent.change(category, { target: { value: "collect" } });
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(2));
    expect(paramsOf(callsOf("/activity/logs")[1])).toMatchObject({ category: "collect", offset: 0 });
    fireEvent.change(level, { target: { value: "error" } });
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(3));
    expect(paramsOf(callsOf("/activity/logs")[2])).toMatchObject({ category: "collect", level: "error", offset: 0 });
  });
});

describe("監査ログ（AuditPage の操作履歴）の一覧の読み込み", () => {
  beforeEach(() => {
    get.mockReset();
    get.mockImplementation((path: string) => {
      if (path === "/audit/actions") return Promise.resolve({ data: { "device.create": "機器の登録" } });
      if (path === "/audit/logs") return Promise.resolve({ data: { items: [], total: 0 } });
      return Promise.resolve({ data: [] });
    });
  });

  it("入力を変えただけでは読み直さず、検索を押すと 1 回だけ読み直す", async () => {
    const user = userEvent.setup();
    render(<MemoryRouter><AuditPage /></MemoryRouter>);
    await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(1));

    await user.type(screen.getByPlaceholderText("完全一致"), "admin");
    await user.type(screen.getByPlaceholderText("例: Core-SW01 / 10.20.0."), "SW01");
    expect(callsOf("/audit/logs")).toHaveLength(1);

    await user.click(screen.getByRole("button", { name: "検索" }));
    await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(2));
    expect(paramsOf(callsOf("/audit/logs")[1])).toMatchObject({ username: "admin", q: "SW01", offset: 0 });
  });

  it("「失敗のみ」を切り替えると、先頭から読み直す", async () => {
    const user = userEvent.setup();
    render(<MemoryRouter><AuditPage /></MemoryRouter>);
    await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(1));
    await user.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(2));
    expect(paramsOf(callsOf("/audit/logs")[1])).toMatchObject({ failed_only: true, offset: 0 });
  });
});

describe("コンフィグ履歴（HistoryPage）の世代の内容の読み込み", () => {
  const commit = (hash: string, n: number) => ({
    hash, full_hash: `${hash}${"0".repeat(10)}`, message: "m", date: `2026-12-0${n}T00:00:00Z`, author: "a", comment: null, review: null,
    is_first: n === 1, baseline_hash: null,
  });
  beforeEach(() => {
    get.mockReset();
    get.mockImplementation((path: string) => {
      if (path === "/devices/") return Promise.resolve({ data: [{ id: "d1", name: "Core-SW01", group_name: null }] });
      if (path === "/configs/d1/history") return Promise.resolve({ data: [commit("bbb111", 2), commit("aaa111", 1)] });
      if (path === "/configs/d1/baseline") return Promise.resolve({ data: null });
      if (path.startsWith("/configs/d1/content/")) return Promise.resolve({ data: "hostname Core-SW01" });
      return Promise.resolve({ data: [] });
    });
  });

  it("?commit= が最初の世代のとき、機器の切り替えの effect が、その機器の内容を 1 回だけ読む", async () => {
    render(<MemoryRouter initialEntries={["/history?device=d1&commit=aaa111"]}><HistoryPage /></MemoryRouter>);
    await waitFor(() => expect(get.mock.calls.filter((c) => String(c[0]).startsWith("/configs/d1/content/"))).toHaveLength(1));
    expect(get.mock.calls.find((c) => String(c[0]).startsWith("/configs/d1/content/"))?.[0]).toBe(`/configs/d1/content/aaa111${"0".repeat(10)}`);
    expect(callsOf("/configs/d1/history")).toHaveLength(1);
  });

  it("一覧の「表示」で、選択中の機器のその世代の内容を読む", async () => {
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={["/history?device=d1"]}><HistoryPage /></MemoryRouter>);
    const buttons = await screen.findAllByRole("button", { name: "表示" });
    await user.click(buttons[0]);
    await waitFor(() => expect(get).toHaveBeenCalledWith(`/configs/d1/content/bbb111${"0".repeat(10)}`, { responseType: "text" }));
  });
});
