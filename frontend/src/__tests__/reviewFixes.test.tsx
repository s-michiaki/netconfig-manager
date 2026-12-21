// コードレビューの指摘（デバイス管理の絞り込み・選択、古い応答、確定していない条件、一括操作の確認）の確認
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GROUPS, makeDevices } from "./devicesFixture";

const apiGet = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
vi.mock("../api/client", () => ({
  api: { get: apiGet, post: apiPost, put: vi.fn(), delete: vi.fn() },
  errorMessage: (e: unknown) => String(e),
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: { id: "u1", username: "admin" }, can: () => true, reload: async () => undefined }),
}));

import DevicesPage from "../pages/DevicesPage";
import ActivityPage from "../pages/ActivityPage";
import AuditPage from "../pages/AuditPage";
import HistoryPage from "../pages/HistoryPage";
import VulnsPage from "../pages/VulnsPage";
import TagBulkBar from "../components/TagBulkBar";

const callsOf = (path: string) => apiGet.mock.calls.filter((c) => c[0] === path);
const paramsOf = (call: unknown[]) => (call[1] as { params: Record<string, unknown> }).params;
const queryOf = (call: unknown[]) => paramsOf(call) as unknown as URLSearchParams; // 脆弱性の一覧は URLSearchParams で送る

describe("デバイス管理: グループの絞り込みと選択", () => {
  let devices = makeDevices(3);
  let groups: unknown = GROUPS;
  let status: unknown = { active: {}, last: {}, available: true };
  beforeEach(() => {
    localStorage.clear();
    localStorage.setItem("devices:view", JSON.stringify("list"));
    devices = makeDevices(3);
    groups = GROUPS;
    status = { active: {}, last: {}, available: true };
    apiGet.mockReset().mockImplementation(async (url: string) => {
      if (url === "/devices/") return { data: devices };
      if (url === "/device-groups/") {
        if (groups === "fail") throw new Error("boom");
        return { data: groups };
      }
      if (url === "/devices/collect-status") return { data: status };
      if (url === "/maintenance-windows/active") return { data: { windows: [] } };
      return { data: [] };
    });
    apiPost.mockReset().mockResolvedValue({ data: {} });
  });
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); localStorage.clear(); });
  const cards = () => document.querySelectorAll(".device-card");
  const mount = () => render(<MemoryRouter><DevicesPage /></MemoryRouter>);

  it("グループが 1 つも無い（取得できていて 0 件）とき、保存してあった絞り込みは解除され、機器が 0 台に見えない", async () => {
    localStorage.setItem("devices:group", JSON.stringify("g1"));
    groups = [];
    mount();
    await waitFor(() => expect(cards()).toHaveLength(3));
    expect((screen.getByLabelText("グループで絞り込み") as HTMLSelectElement).value).toBe("");
    await waitFor(() => expect(JSON.parse(localStorage.getItem("devices:group") ?? "null")).toBe(""));
  });

  it("グループの取得に失敗しているときは、絞り込みを解除しない（保存した値を保つ）", async () => {
    localStorage.setItem("devices:group", JSON.stringify("g1"));
    groups = "fail";
    mount();
    await screen.findByTestId("groups-failed");
    await waitFor(() => expect(cards()).toHaveLength(3));
    expect(JSON.parse(localStorage.getItem("devices:group") ?? "null")).toBe("g1");
  });

  it("機器の一覧が変わって消えた機器は、選択から外れる（「絞り込みの外」と数えず、一括操作に含めない）", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    // 収集が動いている → 終わると一覧を読み直す
    status = { active: { [devices[0].id]: { state: "running", seconds: 1, triggered_by: null } }, last: {}, available: true };
    mount();
    await waitFor(() => expect(cards()).toHaveLength(3));
    fireEvent.click(screen.getByRole("button", { name: "選択してグループ・タグを変更" }));
    fireEvent.click(screen.getByRole("button", { name: /すべて選択/ }));
    expect(screen.getByText("3台を選択中")).toBeTruthy();
    devices = devices.slice(1); // 1 台が削除された
    status = { active: {}, last: {}, available: true };
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    await waitFor(() => expect(cards()).toHaveLength(2));
    expect(screen.getByText("2台を選択中")).toBeTruthy();
    expect(screen.queryByTestId("selected-outside")).toBeNull();
  });

  it("絞り込みの外の機器を含む移動は、確認で断ると実行しない。承諾すると実行する", async () => {
    mount();
    await waitFor(() => expect(cards()).toHaveLength(3));
    fireEvent.click(screen.getByRole("button", { name: "選択してグループ・タグを変更" }));
    fireEvent.click(screen.getByRole("button", { name: /すべて選択/ }));
    fireEvent.change(screen.getByLabelText("名前・IP・モデル・S/N・設置場所・担当"), { target: { value: "sw-0001" } });
    await waitFor(() => expect(screen.getByTestId("selected-outside").textContent).toContain("2 台"));
    fireEvent.change(screen.getByLabelText("移動先のグループ"), { target: { value: "g2" } });
    const confirm = vi.fn().mockReturnValue(false);
    vi.stubGlobal("confirm", confirm);
    fireEvent.click(screen.getByRole("button", { name: "移動" }));
    expect(confirm).toHaveBeenCalledWith("絞り込みの外の 2 台を含みます。このまま実行しますか？");
    expect(apiPost).not.toHaveBeenCalled();
    confirm.mockReturnValue(true);
    fireEvent.click(screen.getByRole("button", { name: "移動" }));
    await waitFor(() => expect(apiPost).toHaveBeenCalledWith("/device-groups/assign", expect.objectContaining({ group_id: "g2" })));
  });
});

describe("タグの一括操作（TagBulkBar）", () => {
  beforeEach(() => {
    apiGet.mockReset().mockResolvedValue({ data: [] });
    apiPost.mockReset().mockResolvedValue({ data: {} });
  });
  afterEach(() => vi.unstubAllGlobals());
  const addTag = (tag: string) => {
    const input = screen.getByLabelText("選んだ機器にタグを付ける");
    fireEvent.change(input, { target: { value: tag } });
    fireEvent.keyDown(input, { key: "Enter" });
    fireEvent.click(screen.getByRole("button", { name: "付ける" }));
  };

  it("絞り込みの外を含むときは確認を出し、断れば送らない", async () => {
    const confirm = vi.fn().mockReturnValue(false);
    vi.stubGlobal("confirm", confirm);
    render(<TagBulkBar deviceIds={["a", "b"]} outsideCount={1} tagsOf={() => []} onDone={vi.fn()} />);
    addTag("検証");
    expect(confirm).toHaveBeenCalledWith("絞り込みの外の 1 台を含みます。このまま実行しますか？");
    expect(apiPost).not.toHaveBeenCalled();
  });

  it("外の機器が無いときは確認を出さずに送る", async () => {
    const confirm = vi.fn();
    vi.stubGlobal("confirm", confirm);
    render(<TagBulkBar deviceIds={["a"]} outsideCount={0} tagsOf={() => []} onDone={vi.fn()} />);
    addTag("検証");
    await waitFor(() => expect(apiPost).toHaveBeenCalled());
    expect(confirm).not.toHaveBeenCalled();
  });

  it("画面を離れたあとに応答が届いても、状態の更新・完了の通知をしない", async () => {
    let resolveTags: (v: unknown) => void = () => undefined;
    apiGet.mockReturnValue(new Promise((r) => { resolveTags = r; }));
    const err = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const { unmount } = render(<TagBulkBar deviceIds={["a"]} tagsOf={() => []} onDone={vi.fn()} />);
    unmount();
    await act(async () => { resolveTags({ data: [{ name: "x" }] }); });
    expect(err).not.toHaveBeenCalled();
    err.mockRestore();
  });

  it("実行中に画面を離れたら、完了の通知をしない", async () => {
    let resolvePost: (v: unknown) => void = () => undefined;
    apiPost.mockReturnValue(new Promise((r) => { resolvePost = r; }));
    const onDone = vi.fn();
    const { unmount } = render(<TagBulkBar deviceIds={["a"]} tagsOf={() => []} onDone={onDone} />);
    addTag("検証");
    unmount();
    await act(async () => { resolvePost({ data: {} }); });
    expect(onDone).not.toHaveBeenCalled();
  });
});

describe("世代管理: 機器を切り替えたあとに、前の機器の応答が届いても表示しない", () => {
  const commit = (hash: string, n: number) => ({
    hash, full_hash: `${hash}${"0".repeat(10)}`, message: "m", date: `2026-12-0${n}T00:00:00Z`, author: "a", comment: null, review: null,
    is_first: n === 1, baseline_hash: null,
  });
  it("前の機器の世代の内容（遅れて届く）で、いまの機器の表示を上書きしない", async () => {
    let resolveContent: (v: unknown) => void = () => undefined;
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/devices/") return Promise.resolve({ data: [{ id: "d1", name: "Core-SW01", group_name: null }, { id: "d2", name: "Core-SW02", group_name: null }] });
      if (path === "/configs/d1/history") return Promise.resolve({ data: [commit("bbb111", 2), commit("aaa111", 1)] });
      if (path === "/configs/d2/history") return Promise.resolve({ data: [commit("ccc111", 2), commit("ddd111", 1)] });
      if (path === "/configs/d1/baseline" || path === "/configs/d2/baseline") return Promise.resolve({ data: null });
      if (path.startsWith("/configs/d1/content/")) return new Promise((r) => { resolveContent = r; });
      return Promise.resolve({ data: [] });
    });
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={["/history?device=d1"]}><HistoryPage /></MemoryRouter>);
    const buttons = await screen.findAllByRole("button", { name: "表示" });
    await user.click(buttons[0]); // d1 の内容を要求（応答はまだ）
    await user.selectOptions(screen.getByLabelText("対象の機器"), "d2");
    await waitFor(() => expect(apiGet).toHaveBeenCalledWith("/configs/d2/history", expect.anything()));
    await act(async () => { resolveContent({ data: "hostname OLD-DEVICE-CONFIG" }); });
    expect(screen.queryByText("hostname OLD-DEVICE-CONFIG")).toBeNull();
  });

  it("前の機器の差分（遅れて届く）も表示しない", async () => {
    let resolveDiff: (v: unknown) => void = () => undefined;
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/devices/") return Promise.resolve({ data: [{ id: "d1", name: "Core-SW01", group_name: null }, { id: "d2", name: "Core-SW02", group_name: null }] });
      if (path === "/configs/d1/history") return Promise.resolve({ data: [commit("bbb111", 2), commit("aaa111", 1)] });
      if (path === "/configs/d2/history") return Promise.resolve({ data: [] });
      if (path.endsWith("/baseline")) return Promise.resolve({ data: null });
      if (path === "/configs/d1/diff") return new Promise((r) => { resolveDiff = r; });
      return Promise.resolve({ data: [] });
    });
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={["/history?device=d1"]}><HistoryPage /></MemoryRouter>);
    await screen.findAllByRole("button", { name: "表示" });
    await user.click(screen.getByRole("button", { name: /差分を表示/ }));
    await user.selectOptions(screen.getByLabelText("対象の機器"), "d2");
    await act(async () => { resolveDiff({ data: { diff: "+hostname OLD-DEVICE-DIFF" } }); });
    expect(screen.queryByText(/OLD-DEVICE-DIFF/)).toBeNull();
  });
});

describe("脆弱性: 条件を変えたときの要求は 1 本", () => {
  it("2 ページ目で条件を変えると、offset=0 の要求だけが出る（古い offset の要求は出ない）", async () => {
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/vulns/summary") return Promise.resolve({ data: null });
      if (path === "/vulns/matches") return Promise.resolve({ data: { total: 120, limit: 50, offset: 0, items: [] } });
      return Promise.resolve({ data: [] });
    });
    const user = userEvent.setup();
    render(<MemoryRouter><VulnsPage /></MemoryRouter>);
    await waitFor(() => expect(callsOf("/vulns/matches")).toHaveLength(1));
    await user.click(await screen.findByRole("button", { name: "次へ" }));
    await waitFor(() => expect(callsOf("/vulns/matches")).toHaveLength(2));
    expect(queryOf(callsOf("/vulns/matches")[1]).get("offset")).toBe("50");
    await user.click(screen.getByRole("tab", { name: "すべて" }));
    await waitFor(() => expect(callsOf("/vulns/matches")).toHaveLength(3));
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(callsOf("/vulns/matches")).toHaveLength(3); // 2 本目は出ない
    const p = queryOf(callsOf("/vulns/matches")[2]);
    expect(p.get("offset")).toBe("0");
    expect(p.get("state")).toBe("all");
  });
});

describe("アクティビティ・監査ログ: ページ送りと CSV は、検索を押して確定した条件を使う", () => {
  it("アクティビティ: 入力中の検索語は、ページ送りに使わない", async () => {
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/activity/events") return Promise.resolve({ data: { categories: {}, events: {}, levels: [] } });
      if (path === "/activity/logs") return Promise.resolve({ data: { items: [], total: 250 } });
      return Promise.resolve({ data: [] });
    });
    const user = userEvent.setup();
    render(<MemoryRouter><ActivityPage /></MemoryRouter>);
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(1));
    await user.type(screen.getByPlaceholderText("例: タイムアウト / admin"), "timeout");
    await user.click(await screen.findByRole("button", { name: "次へ" }));
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(2));
    expect(paramsOf(callsOf("/activity/logs")[1])).toMatchObject({ offset: 100, q: undefined }); // 未送信の「timeout」は使わない
    await user.click(screen.getByRole("button", { name: "検索" }));
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(3));
    expect(paramsOf(callsOf("/activity/logs")[2])).toMatchObject({ q: "timeout", offset: 0 });
    await user.click(screen.getByRole("button", { name: "次へ" }));
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(4));
    expect(paramsOf(callsOf("/activity/logs")[3])).toMatchObject({ q: "timeout", offset: 100 });
  });

  it("監査ログ: 入力中のユーザー・検索語は、ページ送りに使わない", async () => {
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/audit/actions") return Promise.resolve({ data: {} });
      if (path === "/audit/logs") return Promise.resolve({ data: { items: [], total: 250 } });
      return Promise.resolve({ data: [] });
    });
    const user = userEvent.setup();
    render(<MemoryRouter><AuditPage /></MemoryRouter>);
    await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(1));
    await user.type(screen.getByPlaceholderText("完全一致"), "admin");
    await user.type(screen.getByPlaceholderText("例: Core-SW01 / 10.20.0."), "SW01");
    await user.click(await screen.findByRole("button", { name: "次へ" }));
    await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(2));
    expect(paramsOf(callsOf("/audit/logs")[1])).toMatchObject({ offset: 100, username: undefined, q: undefined });
    await user.click(screen.getByRole("button", { name: "検索" }));
    await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(3));
    await user.click(screen.getByRole("button", { name: "次へ" }));
    await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(4));
    expect(paramsOf(callsOf("/audit/logs")[3])).toMatchObject({ offset: 100, username: "admin", q: "SW01" });
  });
});

describe("世代管理: 同じ機器の中で続けて操作したとき（連番）", () => {
  const commit = (hash: string, n: number) => ({
    hash, full_hash: `${hash}${"0".repeat(10)}`, message: "m", date: `2026-12-0${n}T00:00:00Z`, author: "a", comment: null, review: null,
    is_first: n === 1, baseline_hash: null,
  });
  const setup = (diffs: ((v: unknown) => void)[], rejects: ((e: unknown) => void)[]) => {
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/devices/") return Promise.resolve({ data: [{ id: "d1", name: "Core-SW01", group_name: null }] });
      if (path === "/configs/d1/history") return Promise.resolve({ data: [commit("bbb111", 2), commit("aaa111", 1)] });
      if (path === "/configs/d1/baseline") return Promise.resolve({ data: null });
      if (path === "/configs/d1/diff") return new Promise((res, rej) => { diffs.push(res); rejects.push(rej); });
      return Promise.resolve({ data: [] });
    });
  };
  it("差分を続けて 2 回要求したとき、1 回目の応答が遅れて届いても、2 回目の表示を上書きしない", async () => {
    const diffs: ((v: unknown) => void)[] = [];
    setup(diffs, []);
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={["/history?device=d1"]}><HistoryPage /></MemoryRouter>);
    await screen.findAllByRole("button", { name: "表示" });
    await user.click(screen.getByRole("button", { name: /差分を表示/ }));
    await user.click(screen.getByRole("button", { name: /差分を表示/ }));
    await waitFor(() => expect(diffs).toHaveLength(2));
    await act(async () => { diffs[1]({ data: { diff: "+NEW-DIFF-LINE" } }); });
    await screen.findByText(/NEW-DIFF-LINE/);
    await act(async () => { diffs[0]({ data: { diff: "+OLD-DIFF-LINE" } }); });
    expect(screen.queryByText(/OLD-DIFF-LINE/)).toBeNull();
    expect(screen.getByText(/NEW-DIFF-LINE/)).toBeTruthy();
  });

  it("古い要求のエラーは捨てる（新しい要求が成功したあとに、古いエラーを出さない）", async () => {
    const diffs: ((v: unknown) => void)[] = [];
    const rejects: ((e: unknown) => void)[] = [];
    setup(diffs, rejects);
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={["/history?device=d1"]}><HistoryPage /></MemoryRouter>);
    await screen.findAllByRole("button", { name: "表示" });
    await user.click(screen.getByRole("button", { name: /差分を表示/ }));
    await user.click(screen.getByRole("button", { name: /差分を表示/ }));
    await waitFor(() => expect(rejects).toHaveLength(2));
    await act(async () => { diffs[1]({ data: { diff: "+NEW-DIFF-LINE" } }); });
    await screen.findByText(/NEW-DIFF-LINE/);
    await act(async () => { rejects[0](new Error("OLD-ERROR")); });
    expect(screen.queryByText(/OLD-ERROR/)).toBeNull();
  });
});

describe("監査ログ（ターミナルの記録）・脆弱性・未反映の表示", () => {
  it("ターミナルの記録: ページ送りと CSV は、検索を押して確定した条件を使う。入力が違う間は「未反映」を出す", async () => {
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/audit/actions") return Promise.resolve({ data: {} });
      if (path === "/audit/logs") return Promise.resolve({ data: { items: [], total: 0 } });
      if (path === "/audit/terminal-sessions") return Promise.resolve({ data: { items: [], total: 250 } });
      return Promise.resolve({ data: [] });
    });
    const user = userEvent.setup();
    render(<MemoryRouter><AuditPage /></MemoryRouter>);
    await user.click(await screen.findByRole("tab", { name: "ターミナルの記録" }));
    await waitFor(() => expect(callsOf("/audit/terminal-sessions")).toHaveLength(1));
    expect(screen.getByTestId("unapplied-note").textContent).toBe(""); // 入れ物は常にあり、中身だけ出し入れする
    await user.type(screen.getAllByPlaceholderText("完全一致")[0], "admin");
    await user.type(screen.getByLabelText("機器（名前・IP）"), "SW01");
    await user.selectOptions(screen.getByLabelText("終了の理由"), screen.getAllByRole("option").find((o) => (o as HTMLOptionElement).value !== "" && (o.parentElement as HTMLElement).tagName === "SELECT" && o.textContent?.includes("記録なし")) as HTMLElement);
    expect(screen.getByTestId("unapplied-note").textContent).toContain("未反映の条件があります");
    await user.click(await screen.findByRole("button", { name: "次へ" }));
    await waitFor(() => expect(callsOf("/audit/terminal-sessions")).toHaveLength(2));
    expect(paramsOf(callsOf("/audit/terminal-sessions")[1])).toMatchObject({ offset: 100, username: undefined, device: undefined, end_kind: undefined });
    await user.click(screen.getByRole("button", { name: /CSV/ }));
    await waitFor(() => expect(callsOf("/audit/terminal-sessions/export")).toHaveLength(1));
    expect(paramsOf(callsOf("/audit/terminal-sessions/export")[0])).toMatchObject({ username: undefined });
    await user.click(screen.getByRole("button", { name: "検索" }));
    await waitFor(() => expect(callsOf("/audit/terminal-sessions")).toHaveLength(3));
    expect(screen.getByTestId("unapplied-note").textContent).toBe(""); // 入れ物は常にあり、中身だけ出し入れする
    await user.click(screen.getByRole("button", { name: "次へ" }));
    await waitFor(() => expect(callsOf("/audit/terminal-sessions")).toHaveLength(4));
    expect(paramsOf(callsOf("/audit/terminal-sessions")[3])).toMatchObject({ offset: 100, username: "admin", device: "SW01" });
    expect(paramsOf(callsOf("/audit/terminal-sessions")[3]).end_kind).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /CSV/ }));
    await waitFor(() => expect(callsOf("/audit/terminal-sessions/export")).toHaveLength(2));
    expect(paramsOf(callsOf("/audit/terminal-sessions/export")[1])).toMatchObject({ username: "admin", device: "SW01" });
  });

  it("アクティビティ: 入力が確定済みの検索語と違う間だけ「未反映」を出す", async () => {
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/activity/events") return Promise.resolve({ data: { categories: {}, events: {}, levels: [] } });
      if (path === "/activity/logs") return Promise.resolve({ data: { items: [], total: 0 } });
      return Promise.resolve({ data: [] });
    });
    const user = userEvent.setup();
    render(<MemoryRouter><ActivityPage /></MemoryRouter>);
    await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(1));
    expect(screen.getByTestId("unapplied-note").textContent).toBe(""); // 入れ物は常にあり、中身だけ出し入れする
    await user.type(screen.getByPlaceholderText("例: タイムアウト / admin"), "x");
    expect(screen.getByTestId("unapplied-note").textContent).toContain("未反映の条件があります");
    await user.click(screen.getByRole("button", { name: "検索" }));
    await waitFor(() => expect(screen.getByTestId("unapplied-note").textContent).toBe(""));
  });

  it("脆弱性: 条件を変えて元に戻しても、前のページ位置には戻らない", async () => {
    apiGet.mockReset().mockImplementation((path: string) => {
      if (path === "/vulns/summary") return Promise.resolve({ data: null });
      if (path === "/vulns/matches") return Promise.resolve({ data: { total: 120, limit: 50, offset: 0, items: [] } });
      return Promise.resolve({ data: [] });
    });
    const user = userEvent.setup();
    render(<MemoryRouter><VulnsPage /></MemoryRouter>);
    await user.click(await screen.findByRole("button", { name: "次へ" }));
    await waitFor(() => expect(queryOf(callsOf("/vulns/matches").at(-1) as unknown[]).get("offset")).toBe("50"));
    await user.click(screen.getByRole("tab", { name: "すべて" }));
    await user.click(screen.getByRole("tab", { name: "未確認" }));
    await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
    expect(queryOf(callsOf("/vulns/matches").at(-1) as unknown[]).get("offset")).toBe("0");
    expect(callsOf("/vulns/matches").filter((c) => queryOf(c).get("offset") === "50")).toHaveLength(1); // 最初の 1 回だけ
  });
});
