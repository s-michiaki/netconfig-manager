// フロントエンドのレビューの指摘の確認: 古い応答、最後のページ、機器の切り替え、絞り込み、未保存の入力など
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useNavigate } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const apiGet = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
const apiPut = vi.hoisted(() => vi.fn());
const download = vi.hoisted(() => vi.fn());
const downloadPost = vi.hoisted(() => vi.fn());
vi.mock("../api/client", async (orig) => ({
  ...(await orig<typeof import("../api/client")>()),
  api: { get: apiGet, post: apiPost, put: apiPut, patch: vi.fn(), delete: vi.fn() },
  errorMessage: (e: unknown) => String(e),
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: { id: "u1", username: "admin" }, can: () => true, reload: async () => undefined }),
}));
vi.mock("../fileDownload", () => ({ downloadCsv: download, downloadFile: download, downloadFilePost: downloadPost }));
vi.mock("../platforms", () => ({
  usePlatforms: () => ({ platforms: [], groups: [], byId: {}, label: (id: string) => id }),
}));

import MailServerTab from "../components/MailServerTab";
import ActivityPage from "../pages/ActivityPage";
import AuditPage from "../pages/AuditPage";
import CompliancePage from "../pages/CompliancePage";
import MonitoringPage from "../pages/MonitoringPage";
import NotificationsPage from "../pages/NotificationsPage";
import PingMonitorPanel from "../pages/PingMonitorPanel";
import ReviewsPage from "../pages/ReviewsPage";
import SchedulePage from "../pages/SchedulePage";
import SearchPage from "../pages/SearchPage";
import VulnsPage from "../pages/VulnsPage";

type Cfg = { params?: unknown } | undefined;
type Handler = (url: string, cfg: Cfg) => unknown;
/** GET の応答を差し替える。undefined を返した URL は空の一覧 */
function onGet(h: Handler) {
  apiGet.mockImplementation(async (url: string, cfg: Cfg) => {
    const v = await h(url, cfg);
    return { data: v === undefined ? [] : v };
  });
}
/** 応答を後から返せる Promise */
function deferred<T = unknown>() {
  let resolve: (v: T) => void = () => undefined;
  let reject: (e: unknown) => void = () => undefined;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
const flush = () => act(async () => { await Promise.resolve(); await new Promise((r) => setTimeout(r, 0)); });
const mount = (el: React.ReactElement, url = "/") => render(<MemoryRouter initialEntries={[url]}>{el}</MemoryRouter>);
const callsOf = (path: string) => apiGet.mock.calls.filter((c) => c[0] === path);

beforeEach(() => {
  apiGet.mockReset();
  apiPost.mockReset().mockResolvedValue({ data: {} });
  apiPut.mockReset().mockResolvedValue({ data: {} });
  download.mockReset();
  downloadPost.mockReset().mockResolvedValue({});
  onGet(() => undefined);
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

// ---------------------------------------------------------------- 脆弱性

const vulnSummary = {
  counts: { critical: 0, high: 0, medium: 0, low: 0, none: 0, kev: 0, candidate: 0, acked: 0 },
  eol: { ended: 0, soon: 0 }, devices: 1, unknown_devices: 0, sources: [], unknown_sources: [], fetch_hour: 3,
  range_unreadable: { devices: 0, pairs: 0, advisories: 0 },
};
const match = (n: number, name = `fw-${n}`) => ({
  id: `m${n}`, device_id: `d${n}`, device_name: name, group_name: null, os_version: "11.0.0", confidence: "confirmed", state: "open",
  note: null, acked_by: null, acked_at: null, first_seen: null, candidate_reason: null,
  advisory: { id: `a${n}`, ext_id: `ADV-${n}`, cve_ids: [], title: "例の勧告", severity: "high", cvss: null, url: null, kev: false, kev_due: null, published_at: null },
});
const offsetOf = (cfg: Cfg) => Number((cfg?.params as URLSearchParams).get("offset"));

describe("脆弱性の一覧", () => {
  it("最後のページの 1 件を確認済みにして空になったら、残っている最後のページを表示する", async () => {
    let total = 51;
    onGet((url, cfg) => {
      if (url === "/vulns/summary") return vulnSummary;
      if (url !== "/vulns/matches") return undefined;
      const offset = offsetOf(cfg);
      const items = Array.from({ length: Math.max(0, Math.min(50, total - offset)) }, (_, i) => match(offset + i + 1));
      return { total, limit: 50, offset, items };
    });
    apiPost.mockImplementation(async () => { total = 50; return { data: {} }; });
    const user = userEvent.setup();
    mount(<VulnsPage />);
    await user.click(await screen.findByRole("button", { name: "次へ" }));
    await screen.findByText("fw-51");
    await user.click(screen.getByRole("button", { name: "確認済みにする" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox"), "対応の予定あり");
    await user.click(within(dialog).getByRole("button", { name: "確認済みにする" }));
    await screen.findByText("fw-1");
    expect(screen.queryByText("未確認の該当はありません。")).toBeNull();
  });

  it("絞り込みを変える前の応答が遅れて届いても、上書きしない", async () => {
    const slow = deferred();
    let n = 0;
    onGet((url) => {
      if (url === "/vulns/summary") return vulnSummary;
      if (url !== "/vulns/matches") return undefined;
      n += 1;
      return n === 1 ? slow.promise : { total: 1, limit: 50, offset: 0, items: [match(2, "新しい条件")] };
    });
    mount(<VulnsPage />);
    fireEvent.click(await screen.findByRole("tab", { name: "確認済み" }));
    await screen.findByText("新しい条件");
    slow.resolve({ total: 1, limit: 50, offset: 0, items: [match(1, "古い条件")] });
    await flush();
    expect(screen.queryByText("古い条件")).toBeNull();
    expect(screen.getByText("新しい条件")).toBeTruthy();
  });

  it("CSV の出力の失敗を画面に出す", async () => {
    onGet((url) => {
      if (url === "/vulns/summary") return vulnSummary;
      if (url === "/vulns/matches") return { total: 0, limit: 50, offset: 0, items: [] };
      return undefined;
    });
    download.mockRejectedValue("出力の失敗");
    mount(<VulnsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "CSV 出力" }));
    expect(await screen.findByText("出力の失敗")).toBeTruthy();
  });
});

// ---------------------------------------------------------------- 一覧の古い応答

/** path の 1 回目の応答だけを遅らせ、条件を変えたあとに届けても、表示が新しいままであること */
async function checkStale(
  path: string, page: (label: string) => unknown, el: React.ReactElement, change: () => Promise<void> | void, others: Handler = () => undefined,
) {
  const slow = deferred();
  let n = 0;
  onGet((url, cfg) => {
    if (url !== path) return others(url, cfg);
    n += 1;
    return n === 1 ? slow.promise : page("新しい条件");
  });
  mount(el);
  await change();
  await screen.findByText("新しい条件");
  slow.resolve(page("古い条件"));
  await flush();
  expect(screen.queryByText("古い条件")).toBeNull();
  expect(screen.getByText("新しい条件")).toBeTruthy();
}

describe("絞り込みを続けて変えたときの古い応答", () => {
  it("変更の確認", async () => {
    const page = (name: string) => ({
      total: 1, limit: 100, days: 30, counts: { unreviewed: 1, unexpected: 0, confirmed: 0 },
      items: [{
        device_id: "d1", device_name: name, group_id: null, group_name: null, commit_hash: name, hash: "abc1234",
        collected_at: "2026-01-01T00:00:00Z", added: 1, removed: 0, triggered_by: "manual", review: null, comment: null,
      }],
    });
    await checkStale("/configs/reviews", page, <ReviewsPage />,
      async () => { await waitFor(() => expect(callsOf("/configs/reviews")).toHaveLength(1)); fireEvent.click(screen.getByRole("tab", { name: /確認済み/ })); });
  });

  it("アクティビティ", async () => {
    const page = (message: string) => ({
      total: 1, items: [{ id: message, at: "2026-01-01T00:00:00Z", category: "collect", event: "x", level: "info", message, detail: null }],
    });
    await checkStale("/activity/logs", page, <ActivityPage />,
      async () => { await waitFor(() => expect(callsOf("/activity/logs")).toHaveLength(1)); fireEvent.change(screen.getByLabelText("期間（から）"), { target: { value: "2026-01-01" } }); },
      (url) => (url === "/activity/events" ? { categories: {}, events: {}, levels: [] } : undefined));
  });

  it("監査ログの操作履歴", async () => {
    const page = (name: string) => ({
      total: 1, items: [{ id: name, created_at: "2026-01-01T00:00:00Z", username: name, action: "login", target_type: null,
        target_id: null, target_name: null, detail: null, ip_address: null, success: true }],
    });
    await checkStale("/audit/logs", page, <AuditPage />,
      async () => { await waitFor(() => expect(callsOf("/audit/logs")).toHaveLength(1)); fireEvent.click(screen.getByRole("checkbox", { name: /失敗/ })); });
  });

  it("ターミナルの記録", async () => {
    const page = (name: string) => ({
      total: 1, items: [{ id: name, started_at: "2026-01-01T00:00:00Z", ended_at: null, username: name, device_name: "sw-1",
        device_host: "192.0.2.1", via: null, end_kind: null, end_reason: null, bytes_out: 0, truncated: false,
        has_recording: false, has_text: false }],
    });
    await checkStale("/audit/terminal-sessions", page, <AuditPage />, async () => {
      fireEvent.click(screen.getByRole("tab", { name: "ターミナルの記録" }));
      // 開いた直後の 1 回目が遅い状態で、条件を指定して検索する
      await waitFor(() => expect(callsOf("/audit/terminal-sessions")).toHaveLength(1));
      fireEvent.submit(screen.getByLabelText("ユーザー").closest("form")!);
    }, (url) => (url === "/audit/logs" ? { total: 0, items: [] } : undefined));
  });

  it("Ping監視の推移の期間", async () => {
    const slow = deferred();
    const history = (sent: number) => ({ key: "k", hours: 1, since: "", until: "", sent, lost: 0, buckets: [] });
    let n = 0;
    onGet((url) => {
      if (url === "/ping/monitors") {
        return { interval_sec: 30, alert_after: 3, history_days: 14, max_targets: 10, items: [{
          key: "k", name: "gw-1", address: "192.0.2.1", group_id: null, is_active: true, status: "up", since: null, fails: 0,
          last_at: null, last_rtt: null, last_ok: null, sent_24h: 0, received_24h: 0, created_by: null }] };
      }
      n += 1;
      return n === 1 ? slow.promise : { ...history(0), hours: 1 };
    });
    mount(<PingMonitorPanel groups={[]} targets={[]} canWrite={false} />);
    await userEvent.click(await screen.findByRole("button", { name: "推移" }));
    await userEvent.click(screen.getByRole("tab", { name: "1 時間" }));
    await screen.findByText("この期間の記録はありません。");
    slow.resolve({ ...history(99), hours: 24 });
    await flush();
    expect(screen.queryByText(/PING 99 回/)).toBeNull();
  });
});

// ---------------------------------------------------------------- モニタリング

const fw = (id: string) => ({
  device_id: id, name: `FW-${id}`, platform: "paloalto_panos", platform_label: "PAN-OS", collected_at: "2026-01-01T00:00:00",
  success: true, error: null, rule_count: 1, unused_count: 0, has_raw: false,
});
const rule = (name: string) => ({
  position: 1, rule_id: null, name, hit_count: 1, delta: null, delta_hours: null, packets: null, bytes: null,
  first_hit_at: null, last_hit_at: null, unused: false,
});
const card = (name: string) => screen.getByText(name, { selector: "button b" }).closest("button")!;

async function openFw(rules: (id: string) => unknown) {
  onGet((url) => {
    if (url === "/monitoring/fw") return [fw("A"), fw("B")];
    const m = url.match(/^\/monitoring\/fw\/(.+)\/rules$/);
    return m ? rules(m[1]) : undefined;
  });
  mount(<MonitoringPage />);
  const tab = screen.getByRole("tab", { name: /FW/ });
  fireEvent.click(tab);
  await screen.findByText("FW-A", { selector: "button b" });
}

describe("モニタリングの FW ルール", () => {
  it("「今すぐ取得」のあとに別の FW へ切り替えたら、15 秒後も前の FW のルールを出さない", async () => {
    await openFw((id) => [rule(`rule-${id}`)]);
    await screen.findByText("rule-A");
    vi.useFakeTimers({ shouldAdvanceTime: true });
    fireEvent.click(screen.getByRole("button", { name: "今すぐ取得" }));
    await screen.findByText(/取得を開始しました/);
    fireEvent.click(card("FW-B"));
    await screen.findByText("rule-B");
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
    expect(screen.queryByText("rule-A")).toBeNull();
    expect(screen.getByText("rule-B")).toBeTruthy();
  });

  it("切り替えの読み込み中は「読み込み中...」と出し、15 秒後はカードと、選んでいる FW のルールを読み直す", async () => {
    const slow = deferred();
    let b = 0;
    await openFw((id) => {
      if (id === "A") return [rule("rule-A")];
      b += 1;
      return b === 1 ? slow.promise : [rule("rule-B2")];
    });
    await screen.findByText("rule-A");
    vi.useFakeTimers({ shouldAdvanceTime: true });
    fireEvent.click(screen.getByRole("button", { name: "今すぐ取得" }));
    await screen.findByText(/取得を開始しました/);
    fireEvent.click(card("FW-B"));
    expect(screen.getByText("読み込み中...")).toBeTruthy();
    expect(screen.queryByText("ルールを取得できていません")).toBeNull();
    slow.resolve([rule("rule-B")]);
    await screen.findByText("rule-B");
    const cards = callsOf("/monitoring/fw").length;
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
    expect(callsOf("/monitoring/fw")).toHaveLength(cards + 1);
    expect(screen.getByText("rule-B2")).toBeTruthy();
    expect(callsOf("/monitoring/fw/A/rules")).toHaveLength(1);
  });

  it("前の FW の応答が遅れて届いても表示せず、切り替えた先の取得に失敗したら前のルールを残さない", async () => {
    const slow = deferred();
    let a = 0;
    await openFw((id) => {
      if (id === "B") return Promise.reject("取得できません");
      a += 1;
      return a === 1 ? [rule("rule-A")] : slow.promise;
    });
    await screen.findByText("rule-A");
    fireEvent.click(card("FW-B"));
    await screen.findByText("取得できません");
    expect(screen.queryByText("rule-A")).toBeNull();
    fireEvent.click(card("FW-A"));
    fireEvent.click(card("FW-B"));
    slow.resolve([rule("rule-A")]);
    await flush();
    expect(screen.queryByText("rule-A")).toBeNull();
  });
});

const snmp = (extra: object) => ({
  device_id: "d1", name: "sw-1", hostname: "192.0.2.1", platform: "cisco_ios", group_name: null, via_jump: false,
  configured: true, enabled: true, version: "3", port: 161, has_community: false, v3_user: "monitor",
  v3_auth_proto: "SHA", v3_priv_proto: "AES", has_auth_key: true, has_priv_key: true,
  last_polled_at: null, last_error: null, interface_count: 0, ...extra,
});
const iface = (name: string, device: string) => ({
  id: name, device_id: device, device_name: device, if_index: 1, name, alias: null, speed_mbps: 1000, oper_up: true,
  in_bps: null, out_bps: null, in_util: null, out_util: null, last_at: null,
});

describe("モニタリングのインタフェースと SNMP 設定", () => {
  it("機器を切り替えたあとに、前の機器の応答が届いても表示しない", async () => {
    const slow = deferred();
    onGet((url, cfg) => {
      if (url === "/monitoring/snmp") return [snmp({}), snmp({ device_id: "d2", name: "sw-2" })];
      if (url === "/monitoring/interfaces") {
        return (cfg?.params as { device_id: string }).device_id === "d1" ? slow.promise : [iface("port-new", "d2")];
      }
      return undefined;
    });
    mount(<MonitoringPage />);
    await screen.findByRole("option", { name: "sw-2" });
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "d1" } });
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "d2" } });
    await screen.findByText("port-new");
    slow.resolve([iface("port-old", "d1")]);
    await flush();
    expect(screen.queryByText("port-old")).toBeNull();
    expect(screen.getByText("port-new")).toBeTruthy();
  });

  it("インタフェースの読み込み中は「読み込み中...」と出す", async () => {
    onGet((url) => {
      if (url === "/monitoring/snmp") return [snmp({})];
      if (url.startsWith("/monitoring/interfaces")) return new Promise(() => undefined);
      return undefined;
    });
    mount(<MonitoringPage />);
    await screen.findByRole("option", { name: "sw-1" });
    expect(screen.getByText("読み込み中...")).toBeTruthy();
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "d1" } });
    expect(screen.getByText("読み込み中...")).toBeTruthy();
    expect(screen.queryByText(/まだ値がありません/)).toBeNull();
  });

  it.each([
    ["暗号化なし", { v3_priv_proto: null }, { v3_auth_proto: "SHA", v3_priv_proto: "" }],
    ["認証・暗号化なし", { v3_auth_proto: null, v3_priv_proto: null }, { v3_auth_proto: "", v3_priv_proto: "" }],
    ["v2c からの切り替え", { version: "2c", v3_auth_proto: null, v3_priv_proto: null }, { v3_auth_proto: "SHA", v3_priv_proto: "AES" }],
  ])("SNMPv3 の設定をそのまま保存すると、方式が変わらない（%s）", async (_n, saved, sent) => {
    onGet((url) => (url === "/monitoring/snmp" ? [snmp(saved)] : undefined));
    mount(<MonitoringPage />);
    fireEvent.click(screen.getByRole("tab", { name: /SNMP 設定/ }));
    await userEvent.click(await screen.findByRole("button", { name: /設定|編集/ }));
    const dialog = document.querySelector(".modal") as HTMLElement;
    if ("version" in saved) fireEvent.change(within(dialog).getByLabelText("バージョン"), { target: { value: "3" } });
    await userEvent.click(within(dialog).getByRole("button", { name: "保存" }));
    await waitFor(() => expect(apiPut).toHaveBeenCalled());
    expect(apiPut.mock.calls[0][1]).toMatchObject(sent);
  });
});

// ---------------------------------------------------------------- コンプライアンス

const cmpRule = {
  id: "r1", name: "NTP の設定", description: null, platforms: [], match_type: "contains", expect: "present", pattern: "ntp server",
  scope: "config", section_pattern: null, severity: "medium", enabled: true, remediation: null, reference: null, category: null,
};
function compliance() {
  const row = (id: string, name: string, fail: number) => ({
    device_id: id, name, hostname: "192.0.2.1", platform: "cisco_ios", checked: true, fail_count: fail, pass_count: 0,
    exempt_count: 0, error_count: 0, worst_severity: "medium", checked_at: "2026-01-01T00:00:00",
  });
  onGet((url) => {
    if (url === "/compliance/rules") return [cmpRule];
    if (url === "/compliance/summary") return { rules: 1, devices: [row("d1", "sw-1", 1), row("d2", "sw-2", 1)], fail_by_severity: {} };
    if (url === "/compliance/results") {
      return ["1", "2"].map((n) => ({
        device_id: `d${n}`, device_name: `sw-${n}`, platform: "cisco_ios", rule_id: "r1", rule_name: "NTP の設定", severity: "medium",
        status: "fail", details: [`detail-${n}`], masked_details: [], checked_at: "2026-01-01T00:00:00", commit_hash: null,
      }));
    }
    if (url === "/devices/") {
      return [{ id: "d1", name: "sw-1", platform: "cisco_ios", group_id: "g1" }, { id: "d2", name: "sw-2", platform: "cisco_ios", group_id: "g2" }];
    }
    if (url === "/device-groups/") return [{ id: "g1", name: "拠点1" }, { id: "g2", name: "拠点2" }];
    return undefined;
  });
}

describe("コンプライアンス", () => {
  it("機器を絞り込んだまま別のグループを選ぶと、機器の絞り込みが外れて違反が表示される", async () => {
    compliance();
    mount(<CompliancePage />, "/compliance?device=d1");
    await screen.findByText("detail-1");
    await screen.findByRole("option", { name: "拠点2" });
    fireEvent.change(screen.getByLabelText("グループ"), { target: { value: "g2" } });
    expect(await screen.findByText("detail-2")).toBeTruthy();
    expect(screen.queryByText("違反はありません")).toBeNull();
  });

  it("「戻る」で機器の絞り込みが戻ったとき、グループの外でも機器の欄に表示する", async () => {
    compliance();
    let go: ReturnType<typeof useNavigate> = () => undefined;
    function Nav() { go = useNavigate(); return null; }
    mount(<><Nav /><CompliancePage /></>, "/compliance?device=d1");
    await screen.findByText("detail-1");
    await screen.findByRole("option", { name: "拠点2" });
    fireEvent.change(screen.getByLabelText("グループ"), { target: { value: "g2" } });
    await screen.findByText("detail-2");
    await act(async () => { go("/compliance?device=d1"); });
    const select = screen.getByLabelText("機器") as HTMLSelectElement;
    expect(select.value).toBe("d1");
  });

  it("コンフィグ全体に「必要」なルールの例外は、機器を選んで登録する", async () => {
    compliance();
    const user = userEvent.setup();
    mount(<CompliancePage />);
    await user.click(await screen.findByRole("tab", { name: /^ルール/ }));
    await user.click(await screen.findByRole("button", { name: "例外" }));
    const dialog = await screen.findByRole("dialog", { name: "例外の登録" });
    const select = within(dialog).getByLabelText("対象の機器") as HTMLSelectElement;
    expect(select.selectedOptions[0].textContent).toBe("機器を選択");
    await user.type(within(dialog).getByLabelText("理由"), "機器の更改まで");
    const submit = within(dialog).getByRole("button", { name: "登録して再検査" }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    expect(within(dialog).queryByLabelText(/正規表現/)).toBeNull();
    await user.selectOptions(select, "d1");
    await user.click(submit);
    expect(apiPost).toHaveBeenCalledWith("/compliance/exceptions", expect.objectContaining({ device_id: "d1", ignore_pattern: null }));
  });
});

// ---------------------------------------------------------------- コンフィグ検索

describe("コンフィグ検索の待ち時間", () => {
  it("過去の世代も含める検索と CSV は 60 秒待ち、最新だけの検索は変えない", async () => {
    apiPost.mockResolvedValue({ data: {
      searched: 1, matched: 1, total_lines: 1, max_lines_per_device: 20, devices: [], unmatched: [], not_collected: [],
      timed_out: [], scope: "history", commits_searched: 0, partial: [],
    } });
    const user = userEvent.setup();
    mount(<SearchPage />);
    await user.type(screen.getByLabelText("探す文字列"), "vlan");
    const form = screen.getByLabelText("探す文字列").closest("form")!;
    fireEvent.submit(form);
    await flush();
    expect(apiPost.mock.calls[0][2]).toBeUndefined();
    fireEvent.change(screen.getByLabelText("対象の世代"), { target: { value: "history" } });
    fireEvent.submit(form);
    await flush();
    expect(apiPost.mock.calls[1][2]).toEqual({ timeout: 60_000 });
    await user.click(await screen.findByRole("button", { name: "CSV 出力" }));
    expect(downloadPost.mock.calls[0][3]).toBe(60_000);
  });
});

// ---------------------------------------------------------------- 未保存の入力

describe("未保存の入力を残す", () => {
  it("通知設定: 確認メールの再送のあとも、入力中の Webhook が残る", async () => {
    const me = {
      mode: "custom", discord_webhook: null, slack_webhook: null, teams_webhook: null, has_discord: false, has_slack: false,
      has_teams: false, email_to: ["user@example.com"], all_devices: true, device_group_ids: [], include_ungrouped: false,
      report: "off", last_sent_at: null, last_error: null, groups: [],
      email_verify: [{ address: "user@example.com", verified: false, last_error: null, last_sent_at: null, expires_at: null }],
    };
    onGet((url) => (url === "/notifications/me" ? { ...me } : undefined));
    const user = userEvent.setup();
    mount(<NotificationsPage />);
    const input = await screen.findByLabelText(/Discord の Webhook URL/) as HTMLInputElement;
    await user.type(input, "入力中の値");
    await user.click(screen.getByRole("button", { name: /再送/ }));
    await waitFor(() => expect(callsOf("/notifications/me")).toHaveLength(2));
    await flush();
    expect(input.value).toBe("入力中の値");
  });

  it("通知設定: 再読み込みの失敗は、次に成功したら消える", async () => {
    const me = {
      mode: "custom", email_to: ["user@example.com"], all_devices: true, device_group_ids: [], groups: [], has_discord: false,
      has_slack: false, has_teams: false, report: "off",
      email_verify: [{ address: "user@example.com", verified: false, last_error: null, last_sent_at: null, expires_at: null }],
    };
    let fail = false;
    onGet((url) => {
      if (url !== "/notifications/me") return undefined;
      return fail ? Promise.reject("読み込みの失敗") : { ...me };
    });
    const user = userEvent.setup();
    mount(<NotificationsPage />);
    const reload = await screen.findByRole("button", { name: "再読み込み" });
    fail = true;
    await user.click(reload);
    await screen.findByText("読み込みの失敗");
    fail = false;
    await user.click(reload);
    await waitFor(() => expect(screen.queryByText("読み込みの失敗")).toBeNull());
  });

  it("メールサーバー: テスト送信のあとも、入力中の値が残る", async () => {
    const server = {
      enabled: true, auth: "none", host: "smtp.example.com", port: 25, security: "none", verify_tls: true, username: "",
      from_address: "notify@example.com", from_name: "", subject_prefix: "", allowed_domains: "", ms_tenant_id: "",
      ms_client_id: "", google_client_id: "", google_sa_email: null, google_authorized: false, google_redirect_uri: "",
      updated_at: null, updated_by: null, last_result: null,
    };
    onGet(() => ({ ...server }));
    apiPost.mockResolvedValue({ data: { ok: true, error: null } });
    const user = userEvent.setup();
    mount(<MailServerTab />);
    const input = await screen.findByLabelText("送信者名") as HTMLInputElement;
    await user.type(input, "入力中の値");
    await user.type(screen.getByLabelText("テストメールの宛先"), "user@example.com");
    await user.click(screen.getByRole("button", { name: "テストメールを送る" }));
    await waitFor(() => expect(apiGet.mock.calls).toHaveLength(2));
    await flush();
    expect(input.value).toBe("入力中の値");
  });
});

// ---------------------------------------------------------------- スケジュール・nginx

describe("スケジュールの追加", () => {
  it("素早く 2 回押しても、要求は 1 本だけ", async () => {
    apiPost.mockReturnValue(new Promise(() => undefined));
    mount(<SchedulePage />);
    fireEvent.click(screen.getByRole("button", { name: "＋ 追加" }));
    const dialog = screen.getByRole("dialog", { name: "スケジュール追加" });
    fireEvent.change(dialog.querySelector("input")!, { target: { value: "毎朝の収集" } });
    const add = within(dialog).getByRole("button", { name: "追加" });
    fireEvent.click(add);
    fireEvent.click(add);
    expect(apiPost).toHaveBeenCalledTimes(1);
    await flush();
  });
});

describe("CSV の取り込みの上限", () => {
  it("nginx の上限は、画面の 1MB と multipart の付加分より大きい", () => {
    const conf = readFileSync(join(process.cwd(), "nginx/common.inc"), "utf8");
    const mb = Number(conf.match(/^client_max_body_size\s+(\d+)m;/m)?.[1]);
    expect(mb).toBeGreaterThanOrEqual(2);
  });
});
