import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GROUPS, makeDevices } from "./devicesFixture";

// 機器の選択の表（コンフィグ収集・コマンド実行）: 1 行を描くたびにプラットフォームの表示名を引くので、その回数で行の描画を数える
const apiGet = vi.hoisted(() => vi.fn());
const labelCalls = vi.hoisted(() => ({ n: 0 }));
vi.mock("../api/client", () => ({
  api: { get: apiGet, post: vi.fn() },
  errorMessage: (e: unknown) => String(e),
}));
vi.mock("../platforms", async () => {
  const label = (id: string) => { labelCalls.n += 1; return id; };
  const value = { platforms: [], byId: {}, label, groups: [] }; // 毎回同じ値（本物は platforms が変わるまで同じ）
  return { usePlatforms: () => value };
});

import CollectPage from "../pages/CollectPage";
import CommandsPage from "../pages/CommandsPage";

const devices = makeDevices(1000);
beforeEach(() => {
  labelCalls.n = 0;
  apiGet.mockImplementation(async (url: string) => {
    if (url === "/devices/") return { data: devices };
    if (url === "/device-groups/") return { data: GROUPS };
    if (url === "/commands/limits") return { data: { enabled: true, max_devices: 2000, max_commands: 5, max_command_length: 200, max_output: 1000, retention_days: 30, heads: {} } };
    if (url === "/devices/tags") return { data: [] };
    return { data: [] };
  });
});

describe("コンフィグ収集: 機器の選択の表（1000 台）", () => {
  it("1 台を選び直しても、ほかの行は描き直さない", async () => {
    render(<MemoryRouter><CollectPage /></MemoryRouter>);
    await waitFor(() => expect(document.querySelectorAll("tbody tr")).toHaveLength(1000));
    await waitFor(() => expect(screen.getByText("1000台を選択中")).toBeTruthy());
    labelCalls.n = 0;
    fireEvent.click(document.querySelectorAll("tbody input[type=checkbox]")[4]);
    expect(screen.getByText("999台を選択中")).toBeTruthy();
    expect(labelCalls.n).toBe(1); // 変わった 1 行だけ（直す前は 1000 行）
  });
});

describe("コマンド実行: 機器の選択の表（1000 台）", () => {
  it("1 台を選ぶと、その行だけ描き直す", async () => {
    render(<MemoryRouter><CommandsPage /></MemoryRouter>);
    await waitFor(() => expect(document.querySelectorAll(".cmd-devices tbody tr")).toHaveLength(1000));
    labelCalls.n = 0;
    fireEvent.click(screen.getByLabelText("sw-0005 を選ぶ"));
    expect(screen.getByText(/1 台を選択中|1台を選択中/)).toBeTruthy();
    // 変わった 1 行のほか、選んだ機種の案内文でも表示名を引く（数台分）。直す前は 1000 行ぶん増えていた
    expect(labelCalls.n).toBeLessThanOrEqual(5);
  });
});
