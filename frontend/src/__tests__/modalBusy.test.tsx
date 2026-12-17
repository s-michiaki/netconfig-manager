import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiGet = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
vi.mock("../api/client", () => ({
  api: { get: apiGet, post: apiPost, patch: vi.fn(), delete: vi.fn() },
  errorMessage: (e: unknown) => String(e),
  setToken: vi.fn(),
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: null, can: () => true, reload: async () => undefined }),
}));
vi.mock("../platforms", () => ({ usePlatforms: () => ({ platforms: [{ id: "cisco_ios", label: "Cisco IOS" }] }) }));

import ApiTokenModal from "../components/ApiTokenModal";
import DeviceImportModal from "../components/DeviceImportModal";
import MfaModal from "../components/MfaModal";
import TagManagerModal from "../components/TagManagerModal";

beforeEach(() => { apiGet.mockReset(); apiPost.mockReset(); });

const esc = () => fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });

describe("通信中・結果の表示中は Esc で閉じない", () => {
  it("API トークンの発行の応答待ちは閉じない。応答のあと（トークンの表示中）も閉じない", async () => {
    apiGet.mockResolvedValue({ data: { items: [], max_days: 365, default_days: 90, max_tokens: 5, enabled: true } });
    let resolve: (v: unknown) => void = () => undefined;
    apiPost.mockReturnValue(new Promise((r) => { resolve = r; }));
    const onClose = vi.fn();
    render(<ApiTokenModal onClose={onClose} />);
    await userEvent.type(await screen.findByLabelText("名前（用途）"), "用途");
    await userEvent.type(screen.getByLabelText("パスワード（本人の確認）"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "発行" }));
    esc();
    expect(onClose).not.toHaveBeenCalled(); // 応答待ち
    resolve({ data: { id: "1", name: "用途", token: "tok-secret" } });
    await screen.findByTestId("api-token-value");
    esc();
    expect(onClose).not.toHaveBeenCalled(); // 一度しか見られない値の表示中
  });

  it("2 段階認証の設定の開始の応答待ちは閉じず、終われば閉じる", async () => {
    let resolve: (v: unknown) => void = () => undefined;
    apiPost.mockReturnValue(new Promise((r) => { resolve = r; }));
    const onClose = vi.fn();
    render(<MfaModal enabled={false} onClose={onClose} onChanged={() => undefined} />);
    await userEvent.type(screen.getByLabelText("パスワード（本人の確認）"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "設定を始める" }));
    esc();
    expect(onClose).not.toHaveBeenCalled();
    resolve({ data: { secret: "S", uri: "otpauth://x", qr_svg: "" } });
    await waitFor(() => expect(apiPost).toHaveBeenCalled());
    await screen.findByRole("button", { name: "確認して有効にする" });
    esc();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("2 段階認証の予備コードの表示中は Esc で閉じず、「控えました」で抜けると閉じられる", async () => {
    apiPost.mockResolvedValue({ data: { recovery_codes: ["aaaa-bbbb", "cccc-dddd"] } });
    const onClose = vi.fn();
    render(<MfaModal enabled onClose={onClose} onChanged={() => undefined} />);
    await userEvent.click(screen.getByRole("button", { name: "予備コードを作り直す" }));
    await userEvent.type(screen.getByLabelText("確認コード"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "作り直す" }));
    await screen.findByText(/aaaa-bbbb/);
    esc();
    expect(onClose).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "控えました" }));
    esc();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("タグの名前変更の入力欄の Esc は、変更をやめるだけでモーダルは閉じない", async () => {
    apiGet.mockImplementation(async (url: string) => ({ data: url === "/tags/unattached" ? [] : [{ id: "t1", name: "本番", device_count: 2, setting_count: 0 }] }));
    const onClose = vi.fn();
    render(<TagManagerModal onClose={onClose} onChanged={() => undefined} />);
    const dialog = await screen.findByRole("dialog", { name: "タグの管理" });
    await userEvent.click(await within(dialog).findByRole("button", { name: /名前を変更|変更/ }));
    const input = await within(dialog).findByLabelText(/新しい名前/);
    await userEvent.type(input, "{Escape}");
    expect(within(dialog).queryByLabelText(/新しい名前/)).toBeNull();
    expect(onClose).not.toHaveBeenCalled();
    await userEvent.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("CSV 一括登録の画面: clears・format", () => {
  const base = {
    dry_run: true, encoding: "utf-8", total: 1, ok: 0, error: 0, skip: 0, update: 1, created: 0, updated: 0, registered: false,
    groups_to_create: [], groups_created: 0, ignored_columns: [], plan_digest: "a".repeat(64),
  };
  const row = { line: 2, name: "sw-01", hostname: "192.0.2.1", platform: "cisco_ios", group: null, jump_host: null, credential_profile: null,
    status: "update", new_group: null, changes: ["グループ", "説明"], errors: [], warnings: [] };

  const upload = async (name: string, data: unknown) => {
    apiPost.mockResolvedValue({ data });
    render(<DeviceImportModal onClose={() => undefined} onDone={() => undefined} />);
    const input = screen.getByLabelText("CSV / TSV ファイル") as HTMLInputElement;
    await userEvent.upload(input, new File(["x"], name, { type: "text/plain" }));
    await userEvent.click(screen.getByRole("button", { name: "内容を確認" }));
    await screen.findByText(/変える項目/);
  };

  it("clears の項目は「（外す）」と文字で区別し、format が tsv なら 1 行出す", async () => {
    await upload("devices.tsv", { ...base, format: "tsv", rows: [{ ...row, clears: ["グループ"] }] });
    expect(screen.getByText(/変える項目: グループ（外す）、説明/)).toBeTruthy();
    expect(screen.queryByText(/説明（外す）/)).toBeNull();
    expect(screen.getByText("タブ区切り（TSV）として読みました")).toBeTruthy();
  });

  it("clears・format が無い応答（古い backend）は今までどおり", async () => {
    await upload("devices.csv", { ...base, rows: [row] });
    expect(screen.getByText(/変える項目: グループ、説明/)).toBeTruthy();
    expect(screen.queryByText(/（外す）/)).toBeNull();
    expect(screen.queryByText(/として読みました/)).toBeNull();
  });

  it("入力欄の説明に「(なし)」の書き方があり、.tsv・.txt を選べる", () => {
    render(<DeviceImportModal onClose={() => undefined} onDone={() => undefined} />);
    expect(screen.getByText(/\(なし\) とだけ書くと、その項目を外します/)).toBeTruthy();
    expect(screen.getByLabelText("CSV / TSV ファイル").getAttribute("accept")).toContain(".tsv");
  });

  it("確認結果が出る前は Esc で閉じ、出ている間は閉じない（閉じるのは「閉じる」ボタンだけ）", async () => {
    const onClose = vi.fn();
    apiPost.mockResolvedValue({ data: { ...base, rows: [row] } });
    render(<DeviceImportModal onClose={onClose} onDone={() => undefined} />);
    await userEvent.upload(screen.getByLabelText("CSV / TSV ファイル"), new File(["x"], "a.csv"));
    await userEvent.click(screen.getByRole("button", { name: "内容を確認" }));
    await screen.findByText(/変える項目/);
    esc();
    expect(onClose).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "閉じる" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
  it("登録が終わった画面では Esc で閉じる", async () => {
    const onClose = vi.fn();
    apiPost.mockResolvedValueOnce({ data: { ...base, rows: [row] } });
    render(<DeviceImportModal onClose={onClose} onDone={() => undefined} />);
    await userEvent.upload(screen.getByLabelText("CSV / TSV ファイル"), new File(["x"], "a.csv"));
    await userEvent.click(screen.getByRole("button", { name: "内容を確認" }));
    await screen.findByText(/変える項目/);
    apiPost.mockResolvedValueOnce({ data: { ...base, dry_run: false, registered: true, created: 0, updated: 1, rows: [row] } });
    await userEvent.click(screen.getByRole("button", { name: /1 台を.*する/ }));
    await screen.findByText(/1 台を更新しました/);
    esc();
    expect(onClose).toHaveBeenCalledTimes(1);
  });
  it("結果が無いときの Esc は閉じる", () => {
    const onClose = vi.fn();
    render(<DeviceImportModal onClose={onClose} onDone={() => undefined} />);
    esc();
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
