// 構成図: 保存の通信中に行った変更が「保存済み」にならないこと（取り消し・やり直しの位置も合わせる）
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiGet = vi.hoisted(() => vi.fn());
const apiPut = vi.hoisted(() => vi.fn());
vi.mock("../api/client", async (orig) => ({
  ...(await orig<typeof import("../api/client")>()),
  api: { get: apiGet, post: vi.fn(), put: apiPut, delete: vi.fn() },
  errorMessage: (e: unknown) => String(e),
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: { id: "u1", username: "admin" }, can: () => true }),
}));

import TopologyPage from "../pages/TopologyPage";

const EMPTY = { nodes: [], edges: [], viewport: null };
const detail = (version: number, data: unknown = EMPTY) => ({
  id: "m1", name: "拠点の構成図", description: null, version, data, logical: EMPTY, devices: {},
  updated_at: "2026-01-01T00:00:00", updated_by: null, created_at: "2026-01-01T00:00:00",
});

beforeEach(() => {
  // jsdom に無い、React Flow が使うもの
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal("DOMMatrixReadOnly", class { m22 = 1; });
  apiGet.mockReset().mockImplementation(async (url: string) => {
    if (url === "/topology/maps") return { data: [detail(1)] };
    if (url === "/topology/maps/m1") return { data: detail(1) };
    return { data: [] };
  });
  apiPut.mockReset();
});

const saveButton = () => screen.getByRole("button", { name: /^保存(中\.\.\.)?$/ }) as HTMLButtonElement;
const dirty = () => screen.queryByText("未保存の変更あり") !== null;
const click = async (name: string | RegExp) => {
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name }));
    await new Promise((r) => setTimeout(r, 0)); // 1 回の操作のまとめ（checkpoint）を区切る
  });
};

/** 編集を始めてテキストを 1 つ置き、保存を押して応答を止めておく */
async function startSaving() {
  let respond: () => void = () => undefined;
  apiPut.mockImplementation((_url: string, body: { data: unknown }) =>
    new Promise((res) => { respond = () => res({ data: detail(2, body.data) }); }));
  render(
    <MemoryRouter initialEntries={["/topology/m1"]}>
      <Routes><Route path="/topology/:mapId" element={<TopologyPage />} /></Routes>
    </MemoryRouter>,
  );
  await screen.findByRole("button", { name: "編集" });
  await click("編集");
  await click(/テキスト/);
  await click("保存");
  await waitFor(() => expect(apiPut).toHaveBeenCalledTimes(1));
  return () => act(async () => { respond(); });
}

describe("構成図の保存中の変更", () => {
  it("保存中に足したものは未保存のまま。取り消すと保存済みになり、やり直すと未保存になる", async () => {
    const respond = await startSaving();
    await click(/テキスト/);
    await respond();
    expect(dirty()).toBe(true);
    expect(saveButton().disabled).toBe(false);
    await click("取り消す");
    expect(dirty()).toBe(false);
    await click("やり直す");
    expect(dirty()).toBe(true);
    // もう一度保存すると、足した分も送る（version は新しいもの）
    await click("保存");
    const body = apiPut.mock.calls[1][1] as { version: number; data: { nodes: unknown[] } };
    expect(body.version).toBe(2);
    expect(body.data.nodes).toHaveLength(2);
  });

  it("保存中に取り消した場合も未保存。やり直すと保存済みになる", async () => {
    const respond = await startSaving();
    await click("取り消す");
    await respond();
    expect(dirty()).toBe(true);
    await click("やり直す");
    expect(dirty()).toBe(false);
  });

  it("保存中に文字を足して消し、応答の直後に入力しても、取り消し・やり直しで未保存が保たれる", async () => {
    const respond = await startSaving();
    const input = screen.getByDisplayValue("テキスト") as HTMLInputElement;
    const type = async (value: string) => { await act(async () => { fireEvent.change(input, { target: { value } }); }); };
    await type("テキストa");
    await type("テキスト");
    await respond();
    expect(dirty()).toBe(false);
    await type("テキストb");
    expect(dirty()).toBe(true);
    await click("取り消す");
    await click("やり直す");
    expect(input.isConnected ? input.value : "テキストb").toBe("テキストb");
    expect(dirty()).toBe(true);
  });

  it("保存中は「変更を破棄」「編集を終了」を押せない", async () => {
    const respond = await startSaving();
    const button = (name: string) => screen.getByRole("button", { name }) as HTMLButtonElement;
    expect(button("変更を破棄").disabled).toBe(true);
    expect(button("編集を終了").disabled).toBe(true);
    await respond();
    expect(button("編集を終了").disabled).toBe(false);
  });

  it("矢印キーの移動は履歴に入り、連続の入力は 1 回で取り消せる。取り消すと保存済みに戻る", async () => {
    const respond = await startSaving();
    await respond();
    const node = () => document.querySelector(".react-flow__node") as HTMLElement;
    fireEvent.click(node()); // 選択
    const before = node().style.transform;
    for (let i = 0; i < 2; i++) {
      await act(async () => {
        fireEvent.keyDown(node(), { key: "ArrowRight" });
        await new Promise((r) => setTimeout(r, 0));
      });
    }
    expect(node().style.transform).not.toBe(before);
    expect(dirty()).toBe(true);
    await click("取り消す");
    expect(node().style.transform).toBe(before);
    expect(dirty()).toBe(false);
  });

  it("ドラッグの移動は、取り消し 1 回で元に戻る（終わりの通知で履歴を増やさない）", async () => {
    // jsdom は大きさが 0 で、ドラッグ中の自動スクロールが動き続けるので、画面の大きさを与える
    vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 1000, 800));
    const respond = await startSaving();
    await respond();
    const node = () => document.querySelector(".react-flow__node") as HTMLElement;
    const before = node().style.transform;
    // jsdom は view に window を渡せないので、あとから付ける（d3-drag が event.view を使う）
    const mouse = (target: Element | Window, type: string, x: number) => {
      const ev = new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: 100, button: 0 });
      Object.defineProperty(ev, "view", { value: window });
      fireEvent(target, ev);
    };
    // 実際のドラッグと同じように、開始と終わりを別の回にする（同じ回だと checkpoint がまとめてしまう）
    const step = (f: () => void) => act(async () => { f(); await new Promise((r) => setTimeout(r, 0)); });
    await step(() => { mouse(node(), "mousedown", 100); mouse(window, "mousemove", 150); });
    await step(() => mouse(window, "mousemove", 200));
    await step(() => mouse(window, "mouseup", 200));
    expect(node().style.transform).not.toBe(before);
    await click("取り消す");
    expect(node().style.transform).toBe(before);
    expect(dirty()).toBe(false);
  });

  it("保存中に何も変えなければ、保存済みになる", async () => {
    const respond = await startSaving();
    await respond();
    expect(dirty()).toBe(false);
    expect(saveButton().disabled).toBe(true);
  });
});
