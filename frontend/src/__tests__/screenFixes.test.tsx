// 画面の直し: サーバーの時刻帯の表示・権限の表示名・保存中の入力・読めない構成図の削除・入力欄の名前（アクセシビリティ）
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const apiGet = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
const apiPut = vi.hoisted(() => vi.fn());
const apiDelete = vi.hoisted(() => vi.fn());
vi.mock("../api/client", async (orig) => ({
  ...(await orig<typeof import("../api/client")>()),
  api: { get: apiGet, post: apiPost, put: apiPut, patch: vi.fn(), delete: apiDelete },
  errorMessage: () => "保存されているデータを読めません",
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: { id: "u1", username: "admin" }, can: () => true, reload: async () => undefined }),
}));
vi.mock("../platforms", () => ({
  usePlatforms: () => ({ platforms: [], groups: [], byId: {}, label: (id: string) => id }),
}));

import MailServerTab from "../components/MailServerTab";
import PasswordModal from "../components/PasswordModal";
import CredentialProfilesPage from "../pages/CredentialProfilesPage";
import DevicesPage from "../pages/DevicesPage";
import JumpHostsPage from "../pages/JumpHostsPage";
import NotificationsPage from "../pages/NotificationsPage";
import SchedulePage from "../pages/SchedulePage";
import TopologyPage from "../pages/TopologyPage";
import UsersPage from "../pages/UsersPage";

type Handler = (url: string) => unknown;
/** GET の応答を差し替える。undefined を返した URL は空の一覧 */
function onGet(h: Handler) {
  apiGet.mockImplementation(async (url: string) => ({ data: (await h(url)) ?? [] }));
}
const flush = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
const mount = (el: React.ReactElement) => render(<MemoryRouter>{el}</MemoryRouter>);
const input = (el: HTMLElement) => el as HTMLInputElement;

beforeEach(() => {
  apiGet.mockReset();
  apiPost.mockReset();
  apiPut.mockReset();
  apiDelete.mockReset().mockResolvedValue({ data: {} });
  onGet(() => undefined);
});
afterEach(() => { vi.unstubAllGlobals(); });

describe("スケジュールの追加", () => {
  it("Cron式の見出しに、サーバーの時刻帯の名前を出す", async () => {
    onGet((url) => (url === "/maintenance-windows/active" ? { windows: [], timezone: "Europe/London" } : undefined));
    mount(<SchedulePage />);
    await flush();
    fireEvent.click(screen.getByRole("button", { name: "＋ 追加" }));
    expect(screen.getByLabelText("Cron式（Europe/London）")).toBeTruthy();
    expect(screen.getByLabelText("名前")).toBeTruthy();
    expect(screen.getByLabelText("対象")).toBeTruthy();
    expect(screen.queryByText(/Asia\/Tokyo/)).toBeNull();
  });
});

describe("ロールと権限の表示名", () => {
  // backend の権限の一覧（backend/app/core/permissions.py）と突き合わせる。表示名の無い権限があると落ちる
  const source = readFileSync(resolve(__dirname, "../../../backend/app/core/permissions.py"), "utf-8");
  const perms = [...source.matchAll(/^ {4}[A-Z_]+ = "([a-z_]+:[a-z_]+)"/gm)].map((m) => m[1]);

  it("すべての権限に表示名がある（表にも編集画面にも、生の ID が出ない）", async () => {
    expect(perms.length).toBeGreaterThan(20);
    onGet((url) => (url === "/users/roles" ? [{ role: "viewer", label: "閲覧者", permissions: perms }] : undefined));
    mount(<UsersPage />);
    await screen.findByText("ロールと権限");
    const table = screen.getByText("ロールと権限").nextElementSibling as HTMLElement;
    expect(within(table).getAllByText("✓")).toHaveLength(perms.length);
    fireEvent.click(screen.getByRole("button", { name: "＋ 追加" }));
    const text = screen.getByRole("dialog").textContent ?? "";
    expect(perms.filter((p) => text.includes(p))).toEqual([]);
  });
});

describe("メールサーバー", () => {
  const server = {
    enabled: true, auth: "google_user", host: "smtp.example.com", port: 587, security: "starttls", verify_tls: true,
    username: "notify@example.com", from_address: "notify@example.com", from_name: "", subject_prefix: "", allowed_domains: "",
    ms_tenant_id: "", ms_client_id: "", google_client_id: "client-id", has_password: false, has_ms_client_secret: false,
    has_google_client_secret: true, has_google_sa_json: false, google_sa_email: null, google_authorized: true,
    google_authorized_at: null, google_redirect_uri: "http://127.0.0.1/", updated_at: null, updated_by: null, last_result: null,
  };
  const open = async () => {
    onGet((url) => (url === "/mail/server" ? server : undefined));
    mount(<MailServerTab />);
    return input(await screen.findByLabelText("送信者名"));
  };

  it("「同意を削除」「同意を保存」で、未保存の入力は消えない", async () => {
    vi.stubGlobal("confirm", () => true);
    vi.stubGlobal("open", () => null);
    apiDelete.mockResolvedValue({ data: { ...server, google_authorized: false } });
    const name = await open();
    fireEvent.change(name, { target: { value: "入力中の名前" } });
    fireEvent.click(screen.getByRole("button", { name: "同意を削除" }));
    await screen.findByText("まだ");
    expect(name.value).toBe("入力中の名前");

    apiPost.mockImplementation(async (url: string) => ({
      data: url === "/mail/google/authorize" ? { url: "https://accounts.example.com/auth" } : server,
    }));
    fireEvent.click(screen.getByRole("button", { name: "Google にサインイン" }));
    fireEvent.change(await screen.findByLabelText("許可したあとのアドレス"), { target: { value: "http://127.0.0.1/?code=x" } });
    fireEvent.click(screen.getByRole("button", { name: "同意を保存" }));
    await screen.findByText("Google アカウントの同意を保存しました");
    expect(name.value).toBe("入力中の名前");
  });

  it("保存の通信中は入力欄を無効にする", async () => {
    let respond: (v: unknown) => void = () => undefined;
    apiPut.mockImplementation(() => new Promise((r) => { respond = r; }));
    const name = await open();
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() => expect(name.matches(":disabled")).toBe(true));
    await act(async () => { respond({ data: server }); });
    expect(screen.getByLabelText("送信者名").matches(":disabled")).toBe(false);
  });
});

describe("通知設定の保存中", () => {
  const notification = {
    mode: "custom", discord_webhook: null, slack_webhook: null, teams_webhook: null, has_discord: false, has_slack: false,
    has_teams: false, email_to: [], all_devices: true, device_group_ids: [], include_ungrouped: false, on_change: true,
    on_violation: false, on_failure: false, on_system: true, on_inventory: true, on_ping: true, on_drift: false,
    on_unsaved: false, report: "off", last_sent_at: null, last_error: null, groups: [],
  };

  it("自分の通知: 通信中は入力欄を無効にする", async () => {
    onGet((url) => (url === "/notifications/me" ? notification : undefined));
    apiPut.mockImplementation(() => new Promise(() => undefined));
    mount(<NotificationsPage />);
    const email = await screen.findByLabelText("メールの宛先（1 行に 1 件、10 件まで）");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() => expect(email.matches(":disabled")).toBe(true));
  });

  it("ユーザーグループ: 通信中は入力欄を無効にする。通知先の確認の選択欄に名前がある", async () => {
    onGet((url) => (url === "/notifications/me" ? notification : undefined));
    apiPost.mockImplementation(() => new Promise(() => undefined));
    mount(<NotificationsPage />);
    fireEvent.click(screen.getByRole("tab", { name: "ユーザーグループ" }));
    expect(screen.getByLabelText("機器のグループ")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "＋ ユーザーグループを作成" }));
    const name = screen.getByLabelText("名前");
    fireEvent.change(name, { target: { value: "運用チーム" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() => expect(name.matches(":disabled")).toBe(true));
  });
});

describe("保存データを読めない構成図", () => {
  const map = (id: string, name: string) => ({ id, name, description: null, version: 1, node_count: 0, logical_node_count: 0, device_count: 0 });
  const openMap = () => render(
    <MemoryRouter initialEntries={["/topology/m1"]}>
      <Routes><Route path="/topology/:mapId" element={<TopologyPage />} /></Routes>
    </MemoryRouter>,
  );

  it("開くとエラーに「一覧から削除できます」が付き、一覧から確認つきで削除できる", async () => {
    apiGet.mockImplementation(async (url: string) => {
      if (url === "/topology/maps") return { data: [map("m1", "壊れた構成図"), map("m2", "別の構成図")] };
      if (url === "/topology/maps/m1") {
        throw Object.assign(new Error("500"), { response: { status: 500, data: { detail: { code: "topology_unreadable" } } } });
      }
      return { data: [] };
    });
    const confirm = vi.fn(() => true);
    vi.stubGlobal("confirm", confirm);
    openMap();
    expect(await screen.findByText("保存されているデータを読めません（一覧から削除できます）")).toBeTruthy();
    expect(screen.getByLabelText("構成図を選択")).toBeTruthy(); // ほかの構成図へ切り替えられる
    expect(screen.getByText("不明")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "「別の構成図」を削除" })).toBeNull(); // 読めないと判断した図だけ
    expect(screen.queryByRole("button", { name: "再読み込み" })).toBeNull();
    apiDelete.mockRejectedValue(Object.assign(new Error("404"), { response: { status: 404 } }));
    const loads = () => apiGet.mock.calls.filter((c) => c[0] === "/topology/maps").length;
    const before = loads();
    await act(async () => { fireEvent.click(screen.getByRole("button", { name: "「壊れた構成図」を削除" })); });
    expect(confirm).toHaveBeenCalled();
    expect(apiDelete).toHaveBeenCalledWith("/topology/maps/m1");
    expect(loads()).toBe(before + 1); // 404 なら一覧を読み直す
    expect(screen.getAllByText(/保存されているデータを読めません/)).toHaveLength(2); // 開くエラーと削除のエラーは別の行
  });

  it("ほかの失敗（code の無い 500）では削除を勧めず、再読み込みできる", async () => {
    apiGet.mockImplementation(async (url: string) => {
      if (url === "/topology/maps") return { data: [map("m1", "構成図")] };
      if (url === "/topology/maps/m1") throw Object.assign(new Error("500"), { response: { status: 500, data: {} } });
      return { data: [] };
    });
    openMap();
    const reload = await screen.findByRole("button", { name: "再読み込み" });
    expect(screen.queryByText(/一覧から削除できます/)).toBeNull();
    expect(screen.queryByRole("button", { name: /を削除/ })).toBeNull();
    const opens = () => apiGet.mock.calls.filter((c) => c[0] === "/topology/maps/m1").length;
    const before = opens();
    await act(async () => { fireEvent.click(reload); });
    expect(opens()).toBe(before + 1);
  });
});

describe("入力欄の名前", () => {
  const open = async (page: React.ReactElement) => {
    mount(page);
    await flush();
    fireEvent.click(screen.getByRole("button", { name: "＋ 追加" }));
  };

  it("踏み台サーバの追加", async () => {
    await open(<JumpHostsPage />);
    for (const name of ["名前", "IPアドレス / FQDN", "SSHポート", "ユーザー名", "パスワード", /^秘密鍵/, /^鍵のパスフレーズ/, "説明（任意）"]) {
      expect(screen.getByLabelText(name)).toBeTruthy();
    }
  });

  it("認証情報プロファイルの追加", async () => {
    onGet((url) => (url === "/credential-profiles/share-options" ? { groups: [], admins: [] } : undefined));
    await open(<CredentialProfilesPage />);
    for (const name of [/^SSH秘密鍵/, /^鍵のパスフレーズ|^Enableシークレット/]) expect(screen.getByLabelText(name)).toBeTruthy();
  });

  it("デバイスの追加", async () => {
    onGet((url) => (url === "/devices/defaults" ? { read_timeout: 60 }
      : url === "/maintenance-windows/active" ? { windows: [] } : undefined));
    await open(<DevicesPage />);
    const dlg = within(screen.getByRole("dialog"));
    for (const name of ["ホスト名（識別名）", "IPアドレス / FQDN", "プラットフォーム", "SSHポート", "接続経路",
      "パスワード", /^SSH秘密鍵/, /^Enableシークレット/, "応答待ち時間（秒・任意）", "説明（任意）"]) {
      expect(dlg.getByLabelText(name)).toBeTruthy();
    }
  });

  it("踏み台の編集: 見えるラベルの補足（設定済み）も名前に含む", async () => {
    onGet((url) => (url === "/jump-hosts/" ? [{ id: "j1", name: "bastion", hostname: "192.0.2.1", port: 22, username: "ops",
      has_password: true, has_private_key: false, key_info: null, description: null, device_count: 0 }] : undefined));
    mount(<JumpHostsPage />);
    fireEvent.click(await screen.findByRole("button", { name: "編集" }));
    expect(screen.getByLabelText("パスワード（設定済み。変更時のみ入力）")).toBeTruthy();
  });

  it("パスワードの変更", () => {
    mount(<PasswordModal onClose={() => undefined} />);
    expect(screen.getByLabelText("現在のパスワード")).toBeTruthy();
    expect(screen.getByLabelText("新しいパスワード（10文字以上）")).toBeTruthy();
  });
});
