// コンプライアンス: ルールを伏せて見ている利用者（config:read_secret なし）にだけ、ルールの注記を出す
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { REDACTED_RULES_NOTE } from "../redactedNote";

const apiGet = vi.hoisted(() => vi.fn());
const perms = vi.hoisted(() => ({ secret: false }));
vi.mock("../api/client", () => ({
  api: { get: apiGet, post: vi.fn(), put: vi.fn(), delete: vi.fn() },
  errorMessage: (e: unknown) => String(e),
}));
vi.mock("../auth", async (orig) => {
  const real = await orig<typeof import("../auth")>();
  return { ...real, useAuth: () => ({ me: { id: "u1", username: "viewer" }, can: (p: string) => (p === real.PERM.CONFIG_READ_SECRET ? perms.secret : false) }) };
});

import CompliancePage from "../pages/CompliancePage";

beforeEach(() => {
  apiGet.mockReset().mockImplementation(async (url: string) => {
    if (url === "/compliance/summary") return { data: { rules: 0, devices: [], fail_by_severity: { high: 0, medium: 0, low: 0 } } };
    return { data: [] };
  });
});

const open = async () => {
  render(<MemoryRouter><CompliancePage /></MemoryRouter>);
  await waitFor(() => expect(apiGet).toHaveBeenCalledWith("/compliance/exceptions"));
};

describe("コンプライアンスのルールの注記", () => {
  it("伏せて見ている利用者には、ルールのタブと違反一覧に注記を出す", async () => {
    perms.secret = false;
    await open();
    expect(screen.getAllByText(REDACTED_RULES_NOTE)).toHaveLength(1); // 違反一覧
    await userEvent.setup().click(screen.getByRole("tab", { name: /^ルール/ }));
    expect(screen.getAllByText(REDACTED_RULES_NOTE)).toHaveLength(1); // ルールのタブ
  });

  it("伏せない権限のある利用者には出さない", async () => {
    perms.secret = true;
    await open();
    expect(screen.queryByText(REDACTED_RULES_NOTE)).toBeNull();
    await userEvent.setup().click(screen.getByRole("tab", { name: /^ルール/ }));
    expect(screen.queryByText(REDACTED_RULES_NOTE)).toBeNull();
  });
});
