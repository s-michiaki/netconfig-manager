import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiGet = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
vi.mock("../api/client", () => ({
  api: { get: apiGet, post: apiPost },
  errorMessage: (e: unknown) => String(e),
}));

import TagBulkBar from "../components/TagBulkBar";

beforeEach(() => {
  apiGet.mockReset().mockResolvedValue({ data: [] });
  apiPost.mockReset().mockResolvedValue({ data: {} });
});

const tagsOf = () => ["本番"];

describe("TagBulkBar", () => {
  it("タグを外したときの完了の文は「…台からタグ「…」を外しました。」、付けたときは「…台にタグ「…」を付けました。」", async () => {
    const onDone = vi.fn();
    render(<TagBulkBar deviceIds={["a"]} tagsOf={tagsOf} onDone={onDone} />);
    const input = screen.getByLabelText("選んだ機器からタグを外す");
    fireEvent.change(input, { target: { value: "本番" } });
    fireEvent.keyDown(input, { key: "Enter" });
    fireEvent.click(screen.getByRole("button", { name: "外す" }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("1台からタグ「本番」を外しました。"));

    const add = screen.getByLabelText("選んだ機器にタグを付ける");
    fireEvent.change(add, { target: { value: "検証" } });
    fireEvent.keyDown(add, { key: "Enter" });
    fireEvent.click(screen.getByRole("button", { name: "付ける" }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith("1台にタグ「検証」を付けました。"));
  });

  it("disabledReason があるときは理由を出し、ボタンを無効にして API を呼ばない", async () => {
    render(<TagBulkBar deviceIds={["a"]} tagsOf={tagsOf} onDone={vi.fn()} disabledReason="一度に操作できるのは 1000 台までです。絞り込んで分けてください" />);
    expect(screen.getByText("一度に操作できるのは 1000 台までです。絞り込んで分けてください")).toBeTruthy();
    const input = screen.getByLabelText("選んだ機器にタグを付ける");
    fireEvent.change(input, { target: { value: "検証" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect((screen.getByRole("button", { name: "付ける" }) as HTMLButtonElement).disabled).toBe(true);
    expect(apiPost).not.toHaveBeenCalled();
  });
});
