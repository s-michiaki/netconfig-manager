import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

const login = vi.hoisted(() => vi.fn());
const verifyMfa = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
vi.mock("../api/client", () => ({
  api: { post: apiPost },
  errorMessage: (e: unknown) => String(e),
  IDLE_REASON: "idle",
  login,
  setToken: vi.fn(),
  verifyMfa,
}));

import MfaModal from "../components/MfaModal";
import { toHalfWidth } from "../otpCode";
import LoginPage from "../pages/LoginPage";

beforeEach(() => {
  login.mockReset(); verifyMfa.mockReset(); apiPost.mockReset();
});

async function openCode() {
  login.mockResolvedValue({ mfaToken: "m" });
  verifyMfa.mockResolvedValue(undefined);
  render(<MemoryRouter><LoginPage /></MemoryRouter>);
  await userEvent.type(screen.getByLabelText("ユーザー名"), "user01");
  await userEvent.type(screen.getByLabelText("パスワード"), "pw");
  await userEvent.click(screen.getByRole("button", { name: "ログイン" }));
  return (await screen.findByLabelText("確認コード")) as HTMLInputElement;
}

it("見えない文字は除き、似たハイフンは - にそろえる", () => {
  expect(toHalfWidth("\u200f123\u200b456\ufeff")).toBe("123456");
  expect(toHalfWidth("abcd\u20112345")).toBe("abcd-2345");
});

describe("確認コードの入力欄: 全角を半角にする", () => {
  it("ログイン: 全角の数字は半角になって送られる", async () => {
    const input = await openCode();
    fireEvent.change(input, { target: { value: "１２３４５６" } });
    expect(input.value).toBe("123456");
    await userEvent.click(screen.getByRole("button", { name: "確認してログイン" }));
    await waitFor(() => expect(verifyMfa).toHaveBeenCalledWith("m", "123456"));
  });

  it("ログイン: 変換中（未確定）は書き換えず、確定したときに半角にする", async () => {
    const input = await openCode();
    fireEvent.compositionStart(input);
    fireEvent.input(input, { target: { value: "１２３" }, isComposing: true });
    expect(input.value).toBe("１２３");
    fireEvent.compositionEnd(input);
    await waitFor(() => expect(input.value).toBe("123"));
  });

  it("2 段階認証の画面: 予備コードの全角も半角になる", async () => {
    render(<MfaModal enabled onClose={() => undefined} onChanged={() => undefined} />);
    await userEvent.click(screen.getByRole("button", { name: "解除する" }));
    const input = screen.getByLabelText("確認コード") as HTMLInputElement;
    fireEvent.change(input, { target: { value: "ａｂｃｄ－２３４５" } });
    expect(input.value).toBe("abcd-2345");
  });
});
