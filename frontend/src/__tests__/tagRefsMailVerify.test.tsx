import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiGet = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
const apiDelete = vi.hoisted(() => vi.fn());
const isAdmin = vi.hoisted(() => ({ v: true }));
vi.mock("../api/client", () => ({
  api: { get: apiGet, post: apiPost, patch: vi.fn(), delete: apiDelete },
  errorMessage: (e: unknown) => String(e),
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: null, can: (p: string) => p !== "user:admin" || isAdmin.v, reload: async () => undefined }),
}));

import TagManagerModal from "../components/TagManagerModal";
import { refsText } from "../tagRefsText";
import UserMailVerifyModal from "../components/UserMailVerifyModal";

beforeEach(() => {
  apiGet.mockReset(); apiPost.mockReset(); apiDelete.mockReset();
  isAdmin.v = true;
  vi.spyOn(window, "confirm").mockReturnValue(true);
});

describe("タグの管理: 設定だけが参照しているタグ（管理者）", () => {
  const tags = [
    { id: "t1", name: "本番", device_count: 2, setting_count: 0 },
    { id: "t2", name: "旧拠点", device_count: 0, setting_count: 3 },
  ];
  const unattached = [{ id: "t2", name: "旧拠点", refs: { maintenance: 1, schedule: 0, notification: 2 } }];

  it("refsText: 種類ごとの件数（0 件の種類は出さない）", () => {
    expect(refsText({ maintenance: 1, schedule: 0, notification: 2 })).toBe("メンテナンス時間帯 1 件・通知設定 2 件");
    expect(refsText({ maintenance: 0, schedule: 0, notification: 0 })).toBe("参照なし");
  });

  it("管理者には参照元と「削除」が出て、削除すると一覧を読み直す", async () => {
    apiGet.mockImplementation(async (url: string) => ({ data: url === "/tags/unattached" ? unattached : tags }));
    // 一覧を読んだあとに参照が減っていた（実際に外したのは通知設定 1 件だけ）
    apiDelete.mockResolvedValue({ data: { ok: true, name: "旧拠点", refs: { maintenance: 0, schedule: 0, notification: 1 } } });
    const onChanged = vi.fn();
    render(<TagManagerModal onClose={() => undefined} onChanged={onChanged} />);
    const dialog = await screen.findByRole("dialog", { name: "タグの管理" });
    await waitFor(() => expect(within(dialog).getByTestId("tag-refs").textContent).toContain("参照元: メンテナンス時間帯 1 件・通知設定 2 件"));
    expect(within(dialog).queryByRole("button", { name: "タグ「本番」を削除" })).toBeNull();
    await userEvent.click(within(dialog).getByRole("button", { name: "タグ「旧拠点」を削除" }));
    expect(apiDelete).toHaveBeenCalledWith("/tags/t2");
    await waitFor(() => expect(within(dialog).getByRole("status").textContent).toContain("「旧拠点」を削除しました（通知設定 1 件 の対象から外しました）"));
    expect(onChanged).toHaveBeenCalled();
  });

  it("管理者でなければ参照元を読まず、「削除」も出ない", async () => {
    isAdmin.v = false;
    apiGet.mockResolvedValue({ data: tags });
    render(<TagManagerModal onClose={() => undefined} onChanged={() => undefined} />);
    const dialog = await screen.findByRole("dialog", { name: "タグの管理" });
    await within(dialog).findByText("旧拠点");
    expect(apiGet).not.toHaveBeenCalledWith("/tags/unattached");
    expect(within(dialog).queryByRole("button", { name: /を削除/ })).toBeNull();
  });
});

describe("ユーザー管理: 通知のメールの宛先を確認済みにする", () => {
  it("確認待ちの宛先に「確認済みにする」が出て、押すと API を呼んで読み直す", async () => {
    let verified = false;
    apiGet.mockImplementation(async () => ({ data: {
      user_id: "u1", username: "user01", is_admin: false, enabled: true,
      email_verify: [{ address: "user01@example.test", verified, last_sent_at: null, expires_at: null, last_error: null }],
    } }));
    apiPost.mockImplementation(async () => { verified = true; return { data: { ok: true } }; });
    render(<UserMailVerifyModal userId="u1" username="user01" onClose={() => undefined} />);
    const table = await screen.findByTestId("user-mail-verify");
    expect(within(table).getByText("確認待ち")).toBeTruthy();
    await userEvent.click(within(table).getByRole("button", { name: "確認済みにする" }));
    expect(apiPost).toHaveBeenCalledWith("/notifications/users/u1/email-verify/approve", { address: "user01@example.test" });
    await waitFor(() => expect(within(screen.getByTestId("user-mail-verify")).getByText("確認済み")).toBeTruthy());
    expect(screen.getByRole("status").textContent).toContain("user01@example.test を確認済みにしました");
  });

  it("Esc キーで閉じる", async () => {
    apiGet.mockResolvedValue({ data: { user_id: "u1", username: "user01", is_admin: false, enabled: true, email_verify: [] } });
    const onClose = vi.fn();
    render(<UserMailVerifyModal userId="u1" username="user01" onClose={onClose} />);
    await screen.findByRole("dialog", { name: "通知の宛先: user01" });
    await userEvent.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalled();
  });
});
