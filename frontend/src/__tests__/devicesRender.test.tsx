import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GROUPS, makeDevices } from "./devicesFixture";

// カードの描画回数を数えるため、カードを「描くたびに記録する memo の部品」に差し替える。
// 本物のカードと同じく memo なので、親が渡す props が安定していなければ、ここで描画の回数が増える
const rendered = vi.hoisted(() => ({ ids: [] as string[] }));
vi.mock("../components/DeviceCard", async () => {
  const { memo } = await import("react");
  const Card = memo(function Card(props: {
    d: { id: string; name: string }; selected: boolean; onToggle: (id: string) => void; collectActive?: { state: string };
  }) {
    rendered.ids.push(props.d.id);
    return (
      <div className="device-card">
        <input type="checkbox" aria-label={`${props.d.name} を選択`} checked={props.selected} onChange={() => props.onToggle(props.d.id)} />
        {props.collectActive?.state}
      </div>
    );
  });
  return { default: Card, DeviceCard: Card };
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

const devices = makeDevices(1000);
let status: { active: Record<string, { state: string; seconds: number; triggered_by: string | null }>; last: Record<string, unknown>; available: boolean };
const cards = () => document.querySelectorAll(".device-card");

beforeEach(() => {
  status = { active: {}, last: {}, available: true };
  rendered.ids.length = 0;
  apiGet.mockImplementation(async (url: string) => {
    if (url === "/devices/") return { data: devices };
    if (url === "/device-groups/") return { data: GROUPS };
    // 毎回、新しいオブジェクトで返す（本物の API と同じ。中身が同じでも参照は別）
    if (url === "/devices/collect-status") return { data: JSON.parse(JSON.stringify(status)) };
    if (url === "/maintenance-windows/active") return { data: { windows: [] } };
    return { data: [] };
  });
});

async function open() {
  localStorage.setItem("devices:view", JSON.stringify("list"));
  render(<MemoryRouter><DevicesPage /></MemoryRouter>);
  await waitFor(() => expect(cards()).toHaveLength(200));
  fireEvent.click(screen.getByRole("button", { name: "選択してグループ・タグを変更" }));
  await waitFor(() => expect(screen.getByText("0台を選択中")).toBeTruthy());
  rendered.ids.length = 0; // ここまでの描画は数えない
}
/** 収集の状態をすぐ読み直させる（別のタブから戻ったときと同じ経路） */
async function repoll() {
  const before = apiGet.mock.calls.filter((c) => c[0] === "/devices/collect-status").length;
  document.dispatchEvent(new Event("visibilitychange"));
  await waitFor(() => expect(apiGet.mock.calls.filter((c) => c[0] === "/devices/collect-status").length).toBeGreaterThan(before));
  await act(async () => { await Promise.resolve(); });
}

describe("デバイス管理: 変わっていないカードを描き直さない（1000 台）", () => {
  it("最初に描くカードは 200 枚だけ", async () => {
    await open();
    expect(cards()).toHaveLength(200);
  });

  it("1 枚を選択したとき、描き直されるのはそのカード 1 枚だけ（直す前は表示中のカードすべて）", async () => {
    await open();
    fireEvent.click(screen.getByLabelText("sw-0007 を選択"));
    expect(screen.getByText("1台を選択中")).toBeTruthy();
    expect(rendered.ids).toEqual(["d0007"]);
    // もう一度外しても 1 枚
    rendered.ids.length = 0;
    fireEvent.click(screen.getByLabelText("sw-0007 を選択"));
    expect(rendered.ids).toEqual(["d0007"]);
  });

  it("「すべて選択」では、選択が変わった機器のカードだけを描き直す（描いている 200 枚。1000 枚ではない）", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: /すべて選択/ }));
    expect(screen.getByText("1000台を選択中")).toBeTruthy();
    expect(rendered.ids).toHaveLength(200);
    rendered.ids.length = 0;
    fireEvent.click(screen.getByRole("button", { name: "解除" }));
    expect(rendered.ids).toHaveLength(200);
  });

  it("収集の状態を読み直しても、中身が同じなら 1 枚も描き直さない", async () => {
    await open();
    await repoll();
    await repoll();
    expect(rendered.ids).toEqual([]);
  });

  it("収集の状態が 1 台だけ変わったら、その 1 枚だけ描き直す", async () => {
    await open();
    status.active = { d0003: { state: "running", seconds: 5, triggered_by: null } };
    await repoll();
    expect(rendered.ids).toEqual(["d0003"]);
    expect(screen.getByText("running")).toBeTruthy();
  });

  it("検索の入力で表示が変わらない（全部に当たる語）間は、カードを描き直さない", async () => {
    await open();
    fireEvent.change(screen.getByLabelText("名前・IP・モデル・S/N・設置場所・担当"), { target: { value: "sw-" } });
    await waitFor(() => expect(screen.getByLabelText("名前・IP・モデル・S/N・設置場所・担当")).toHaveProperty("value", "sw-"));
    await act(async () => { await Promise.resolve(); });
    expect(rendered.ids).toEqual([]);
  });
});
