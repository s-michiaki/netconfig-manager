import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import DeviceCard, { type Device } from "../components/DeviceCard";
import { GROUPS, makeDevices } from "./devicesFixture";

// プラットフォームの表示名を引いた回数で、カードの描画を数える（本物の usePlatforms を包むだけで、値の安定さは本物のまま）
const labelCalls = vi.hoisted(() => ({ n: 0 }));
vi.mock("../platforms", async (orig) => {
  const real = await orig<typeof import("../platforms")>();
  const { useMemo } = await import("react");
  return {
    ...real,
    usePlatforms: () => {
      const v = real.usePlatforms();
      return useMemo(() => ({ ...v, label: (id: string) => { labelCalls.n += 1; return v.label(id); } }), [v]);
    },
  };
});
const apiGet = vi.hoisted(() => vi.fn());
vi.mock("../api/client", () => ({
  api: { get: apiGet, post: vi.fn(), put: vi.fn(), delete: vi.fn() },
  errorMessage: (e: unknown) => String(e),
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: null, can: () => true, reload: async () => undefined }),
}));

import DevicesPage from "../pages/DevicesPage";

describe("DeviceCard（本物）: ボタン・チェック・タグを押してもカード本体のクリックにならない", () => {
  const base = { ...makeDevices(1)[0], tags: ["本番"], startup_state: "unsaved" as const, startup_added: 1, startup_removed: 0 } as unknown as Device;
  function setup(selecting: boolean) {
    const fns = { onToggle: vi.fn(), onOpen: vi.fn(), onEdit: vi.fn(), onDelete: vi.fn(), onShowStartup: vi.fn(), onTagClick: vi.fn() };
    render(
      <DeviceCard d={base} canWrite canTerminal selecting={selecting} selected={false} showGroup={false} groupColor={null}
        platformLabel={(id) => id} {...fns} />,
    );
    return fns;
  }

  it("カード本体を押すとターミナルを開く（選択中は切り替え）", () => {
    const f = setup(false);
    fireEvent.click(document.querySelector(".device-card")!);
    expect(f.onOpen).toHaveBeenCalledWith("d0001");
    expect(f.onToggle).not.toHaveBeenCalled();
  });

  it("編集・削除・タグ・未保存のバッジは、それぞれだけが呼ばれ、onOpen は呼ばれない", () => {
    const f = setup(false);
    fireEvent.click(screen.getByRole("button", { name: "編集" }));
    expect(f.onEdit).toHaveBeenCalledWith(base);
    fireEvent.click(screen.getByRole("button", { name: "削除" }));
    expect(f.onDelete).toHaveBeenCalledWith(base);
    fireEvent.click(screen.getByRole("button", { name: "本番" }));
    expect(f.onTagClick).toHaveBeenCalledWith("本番");
    fireEvent.click(screen.getByRole("button", { name: "未保存" }));
    expect(f.onShowStartup).toHaveBeenCalledWith(base);
    expect(f.onOpen).not.toHaveBeenCalled();
    expect(f.onToggle).not.toHaveBeenCalled();
  });

  it("選択中のチェックボックスは onToggle を 1 回だけ呼び、onOpen は呼ばない", () => {
    const f = setup(true);
    fireEvent.click(screen.getByLabelText("sw-0001 を選択"));
    expect(f.onToggle).toHaveBeenCalledTimes(1);
    expect(f.onToggle).toHaveBeenCalledWith("d0001");
    expect(f.onOpen).not.toHaveBeenCalled();
  });
});

describe("デバイス管理（本物のカード）: メンテナンス時間帯・プラットフォーム一覧があっても、1 枚の選択で描き直すのは 1 枚", () => {
  const devices = makeDevices(1000);
  beforeEach(() => {
    labelCalls.n = 0;
    apiGet.mockImplementation(async (url: string) => {
      if (url === "/devices/") return { data: devices };
      if (url === "/device-groups/") return { data: GROUPS };
      if (url === "/devices/collect-status") return { data: { active: {}, last: {}, available: true } };
      if (url === "/maintenance-windows/active") {
        return { data: { windows: [{ id: "w1", name: "定期作業", ends_at: null, all_devices: true, device_ids: [], timezone: "Asia/Tokyo" }] } };
      }
      if (url === "/devices/platforms") {
        return { data: [{ id: "cisco_ios", label: "Cisco IOS", vendor: "Cisco", icon: "", supports_enable: true, note: null }] };
      }
      return { data: [] };
    });
  });

  it("全カードにメンテナンス中の印が出て、プラットフォーム名も読み込まれたあとに、1 枚の選択で描き直されるのは 1 枚", async () => {
    localStorage.setItem("devices:view", JSON.stringify("list"));
    render(<MemoryRouter><DevicesPage /></MemoryRouter>);
    await waitFor(() => expect(screen.getAllByTestId("maintenance-badge")).toHaveLength(200));
    await waitFor(() => expect(screen.getAllByText(/Cisco IOS · port 22/)).toHaveLength(200)); // 一覧の読み込み後の表示名
    fireEvent.click(screen.getByRole("button", { name: "選択してグループ・タグを変更" }));
    await waitFor(() => expect(screen.getByText("0台を選択中")).toBeTruthy());
    labelCalls.n = 0;
    fireEvent.click(screen.getByLabelText("sw-0009 を選択"));
    expect(screen.getByText("1台を選択中")).toBeTruthy();
    expect(labelCalls.n).toBe(1);
  });
});
