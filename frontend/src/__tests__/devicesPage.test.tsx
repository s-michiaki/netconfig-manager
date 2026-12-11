import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GROUPS, makeDevices } from "./devicesFixture";

// API はモックする（URL ごとに返す値を決める）。権限はすべてある管理者として扱う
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
function mockApi() {
  apiGet.mockImplementation(async (url: string) => {
    if (url === "/devices/") return { data: devices };
    if (url === "/device-groups/") return { data: GROUPS };
    if (url === "/devices/collect-status") return { data: { active: {}, last: {}, available: true } };
    if (url === "/maintenance-windows/active") return { data: { windows: [] } };
    if (url === "/devices/platforms") return { data: [] };
    return { data: [] };
  });
}
const cards = () => document.querySelectorAll(".device-card");
const sectionCounts = () => [...document.querySelectorAll("section.dev-group")].map((s) => s.querySelectorAll(".device-card").length);

async function open(view: "group" | "list" = "group") {
  localStorage.setItem("devices:view", JSON.stringify(view));
  render(<MemoryRouter><DevicesPage /></MemoryRouter>);
  await waitFor(() => expect(cards().length).toBeGreaterThan(0));
}

beforeEach(() => mockApi());
afterEach(() => { vi.unstubAllGlobals(); });

describe("デバイス管理: 段階表示（1000 台）", () => {
  it("一覧: 最初に描くカードは 200 枚で、件数は全体の 1000 台のまま・案内を出す", async () => {
    await open("list");
    expect(cards()).toHaveLength(200);
    expect(screen.getByText("1000 / 1000台")).toBeTruthy();
    expect(screen.getByTestId("staged-note").textContent).toContain("1000 台中 200 台を表示");
  });

  it("IntersectionObserver が無い環境では「さらに表示」のボタンで 200 台ずつ足す", async () => {
    await open("list");
    fireEvent.click(screen.getByRole("button", { name: "さらに表示（残り 800 台）" }));
    expect(cards()).toHaveLength(400);
    for (let i = 0; i < 3; i++) fireEvent.click(screen.getByRole("button", { name: /さらに表示/ }));
    expect(cards()).toHaveLength(1000);
    expect(screen.queryByRole("button", { name: /さらに表示/ })).toBeNull();
    expect(screen.queryByTestId("staged-note")).toBeNull(); // 全部描いたら案内は消える
  });

  it("IntersectionObserver が使えるときは、番兵が見えたら続きを足す（ボタンは出さない）", async () => {
    let fire: () => void = () => undefined;
    class FakeObserver {
      constructor(cb: (e: { isIntersecting: boolean }[]) => void) { fire = () => cb([{ isIntersecting: true }]); }
      observe() {}
      disconnect() {}
    }
    vi.stubGlobal("IntersectionObserver", FakeObserver);
    await open("list");
    expect(screen.queryByRole("button", { name: /さらに表示/ })).toBeNull();
    expect(screen.getByTestId("staged-note").textContent).toContain("下へスクロールすると続きを表示");
    act(() => fire());
    expect(cards()).toHaveLength(400);
  });

  it("グループ別: 見出しをまたいで先頭から 200 台。続きは次のグループへ自然に続く", async () => {
    await open("group");
    expect(sectionCounts()).toEqual([150, 50]); // 途中までのグループより後ろ（拠点C）は、見出しも出さない
    expect(document.querySelectorAll("section.dev-group")).toHaveLength(2);
    // 続きの入口（ここはボタン。番兵のときも同じ位置）は、描いた最後のセクションの直後にある
    const more = screen.getByRole("button", { name: "さらに表示（残り 800 台）" });
    expect(document.querySelectorAll("section.dev-group")[1].nextElementSibling).toBe(more.parentElement);
    fireEvent.click(screen.getByRole("button", { name: /さらに表示/ }));
    expect(sectionCounts()).toEqual([150, 250]); // 400 台目の途中ではなく、ちょうど拠点B の終わり
    fireEvent.click(screen.getByRole("button", { name: /さらに表示/ }));
    expect(sectionCounts()).toEqual([150, 250, 200]);
    // 見出しの台数は、描いた数ではなく全体
    expect(screen.getByText("600台")).toBeTruthy();
  });

  it("折りたたんだグループの機器は描かず、描く枠も使わない", async () => {
    await open("group");
    fireEvent.click(screen.getByRole("button", { name: /拠点A/ }));
    expect(sectionCounts()).toEqual([0, 200]); // 拠点A は見出しだけ。拠点C は続きを足すまで出ない
    expect(screen.getByTestId("staged-note").textContent).toContain("850 台中 200 台を表示");
  });

  it("「表示中をすべて選択」は、描いている 200 台でなく、絞り込みの結果の全体（1000 台）を選ぶ", async () => {
    await open("list");
    fireEvent.click(screen.getByRole("button", { name: "選択してグループ・タグを変更" }));
    fireEvent.click(screen.getByRole("button", { name: /すべて選択/ }));
    expect(screen.getByText("1000台を選択中")).toBeTruthy();
    expect(document.querySelectorAll(".device-card.selected")).toHaveLength(200); // 描いているカードは全部選択済み
    fireEvent.click(screen.getByRole("button", { name: /さらに表示/ }));
    expect(document.querySelectorAll(".device-card.selected")).toHaveLength(400); // 後から描いたカードも選択済み
  });

  it("すべて選択の文言: 描いた数より多いときは台数を出し、200 台以下なら従来どおり", async () => {
    await open("list");
    fireEvent.click(screen.getByRole("button", { name: "選択してグループ・タグを変更" }));
    expect(screen.getByRole("button", { name: "絞り込みの結果をすべて選択（1000台）" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("名前・IP・モデル・S/N・設置場所・担当"), { target: { value: "sw-00" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "表示中をすべて選択" })).toBeTruthy());
  });

  it("番兵は、スクロールする枠（.page-body）を root にして監視する", async () => {
    let opts: IntersectionObserverInit | undefined;
    class FakeObserver {
      constructor(_cb: unknown, o?: IntersectionObserverInit) { opts = o; }
      observe() {}
      disconnect() {}
    }
    vi.stubGlobal("IntersectionObserver", FakeObserver);
    await open("list");
    expect(opts?.root).toBe(document.querySelector(".page-body"));
    expect(opts?.rootMargin).toBe("400px");
    expect(screen.getByTestId("staged-sentinel").getAttribute("role")).toBe("status");
  });

  it("絞り込みの結果にも「すべて選択」が効く（ModelA の 500 台）", async () => {
    await open("list");
    fireEvent.change(screen.getByLabelText("名前・IP・モデル・S/N・設置場所・担当"), { target: { value: "modela" } });
    await waitFor(() => expect(screen.getByText("500 / 1000台")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "選択してグループ・タグを変更" }));
    fireEvent.click(screen.getByRole("button", { name: /すべて選択/ }));
    expect(screen.getByText("500台を選択中")).toBeTruthy();
  });

  it("絞り込みの条件が変わると先頭（200 台）に戻る", async () => {
    await open("list");
    fireEvent.click(screen.getByRole("button", { name: /さらに表示/ }));
    expect(cards()).toHaveLength(400);
    fireEvent.change(screen.getByLabelText("名前・IP・モデル・S/N・設置場所・担当"), { target: { value: "modelb" } });
    await waitFor(() => expect(screen.getByText("500 / 1000台")).toBeTruthy());
    expect(cards()).toHaveLength(200);
    expect(screen.getByTestId("staged-note").textContent).toContain("500 台中 200 台を表示");
  });

  it("しきい値以下（200 台以下）に絞ると、案内もボタンも出ず、全部描く", async () => {
    await open("list");
    fireEvent.change(screen.getByLabelText("名前・IP・モデル・S/N・設置場所・担当"), { target: { value: "sw-00" } });
    await waitFor(() => expect(screen.getByText("99 / 1000台")).toBeTruthy());
    expect(cards()).toHaveLength(99);
    expect(screen.queryByTestId("staged-note")).toBeNull();
    expect(screen.queryByRole("button", { name: /さらに表示/ })).toBeNull();
  });
});
