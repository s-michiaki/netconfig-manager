import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import TagInput from "../components/TagInput";
import { clean, keyOf, MAX_TAG_LENGTH, MAX_TAGS, splitInput } from "../tagText";
import TagSelector from "../components/TagSelector";

describe("タグの正規化（サーバーと同じ規則）", () => {
  it("clean: 前後の空白を取り、途中の空白（全角・タブ・連続）は半角 1 つにまとめる", () => {
    expect(clean("  本番  ")).toBe("本番");
    expect(clean("core　sw\t 01")).toBe("core sw 01");
  });

  it("keyOf: 全角半角・大文字小文字を同じ鍵にする", () => {
    expect(keyOf("ＤＭＺ")).toBe(keyOf("dmz"));
    expect(keyOf("Core-SW")).toBe("core-sw");
    expect(keyOf("ｶﾞ")).toBe(keyOf("ガ"));
  });

  it("keyOf: ß は ss、語末の ς は σ にそろえる（サーバーの casefold に近づける）", () => {
    expect(keyOf("Straße")).toBe("strasse");
    expect(keyOf("ΟΔΟΣ")).toBe(keyOf("οδοσ"));
    expect(keyOf("οδος")).toBe(keyOf("οδοσ"));
  });

  it("splitInput: カンマ・セミコロン（全角も）・改行で分け、空を捨てる", () => {
    expect(splitInput("a, b，c;d；e\nf\r\ng")).toEqual(["a", "b", "c", "d", "e", "f", "g"]);
    expect(splitInput(",, ;\n")).toEqual([]);
    expect(splitInput("")).toEqual([]);
  });
});

/** 親の状態を持つ TagInput（確定したタグの一覧を画面に出す） */
function Harness({ initial = [], suggestions = [], onPending }: { initial?: string[]; suggestions?: string[]; onPending?: (p: boolean) => void }) {
  const [tags, setTags] = useState<string[]>(initial);
  return (
    <>
      <TagInput value={tags} onChange={setTags} suggestions={suggestions} onPendingChange={onPending} />
      <output data-testid="tags">{JSON.stringify(tags)}</output>
    </>
  );
}
const tagsOf = () => JSON.parse(screen.getByTestId("tags").textContent ?? "[]") as string[];

describe("TagInput: 入力の確定の規則", () => {
  it("Enter で確定し、入力欄を空にする", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.type(screen.getByRole("combobox"), "本番{Enter}");
    expect(tagsOf()).toEqual(["本番"]);
    expect((screen.getByRole("combobox") as HTMLInputElement).value).toBe("");
  });

  it("カンマで区切ると、その前までを確定し、残りは入力欄に残す", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.type(screen.getByRole("combobox"), "a,b");
    expect(tagsOf()).toEqual(["a"]);
    expect((screen.getByRole("combobox") as HTMLInputElement).value).toBe("b");
  });

  it("全角と半角・大文字と小文字だけ違うタグは重複として足さない", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["DMZ"]} />);
    await user.type(screen.getByRole("combobox"), "ｄｍｚ{Enter}");
    expect(tagsOf()).toEqual(["DMZ"]);
  });

  it("長すぎるタグは確定せず、理由を出して入力欄に残す（保存を止めるため親に知らせる）", async () => {
    const user = userEvent.setup();
    const onPending = vi.fn();
    render(<Harness onPending={onPending} />);
    const input = screen.getByRole("combobox");
    await user.type(input, "あ".repeat(MAX_TAG_LENGTH + 1) + "{Enter}");
    expect(tagsOf()).toEqual([]);
    expect((input as HTMLInputElement).value).toBe("あ".repeat(MAX_TAG_LENGTH + 1));
    expect(screen.getByRole("alert").textContent).toContain(`タグは ${MAX_TAG_LENGTH} 文字までです`);
    expect(onPending).toHaveBeenLastCalledWith(true);
  });

  it(`${MAX_TAGS} 個を超えるタグは足せない`, async () => {
    const user = userEvent.setup();
    const initial = Array.from({ length: MAX_TAGS }, (_, i) => `t${i}`);
    render(<Harness initial={initial} />);
    await user.type(screen.getByRole("combobox"), "extra{Enter}");
    expect(tagsOf()).toHaveLength(MAX_TAGS);
    expect(screen.getByRole("alert").textContent).toContain(`タグは ${MAX_TAGS} 個までです`);
  });

  it("入力が空の Backspace で最後のタグを外す", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["a", "b"]} />);
    await user.click(screen.getByRole("combobox"));
    await user.keyboard("{Backspace}");
    expect(tagsOf()).toEqual(["a"]);
  });

  it("貼り付けは区切りで分けて、まとめて入れる", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.click(screen.getByRole("combobox"));
    await user.paste("web;db\napp");
    expect(tagsOf()).toEqual(["web", "db", "app"]);
  });

  it("フォーカスが外れたとき、入力が残っていれば確定する", async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.type(screen.getByRole("combobox"), "拠点A");
    await user.tab();
    expect(tagsOf()).toEqual(["拠点A"]);
  });

  it("候補は、足してあるものを除き、入力で絞り込む", async () => {
    const user = userEvent.setup();
    render(<Harness initial={["web"]} suggestions={["web", "db-primary", "db-replica", "app"]} />);
    await user.type(screen.getByRole("combobox"), "DB");
    const list = screen.getByRole("listbox");
    expect(within(list).getAllByRole("option").map((o) => o.textContent)).toEqual(["db-primary", "db-replica"]);
  });
});

describe("TagSelector: タグで機器を選ぶ", () => {
  const devices = [
    { id: "d1", is_active: true, tags: ["本番", "拠点A"] },
    { id: "d2", is_active: true, tags: ["本番"] },
    { id: "d3", is_active: false, tags: ["本番", "拠点A"] }, // 無効な機器は選ばない
    { id: "d4", is_active: true, tags: ["拠点A"] },
  ];

  it("既定は AND（すべてを持つ）。有効な機器の ID だけを onPick に渡す", async () => {
    const user = userEvent.setup();
    const onPick = vi.fn();
    render(<TagSelector devices={devices} onPick={onPick} />);
    const select = screen.getByLabelText("タグで選ぶ");
    await user.selectOptions(select, "本番");
    expect(onPick).toHaveBeenLastCalledWith(["d1", "d2"]);
    await user.selectOptions(screen.getByLabelText("タグで選ぶ"), "拠点A");
    expect(onPick).toHaveBeenLastCalledWith(["d1"]); // 本番 AND 拠点A（d3 は無効）
    expect(screen.getByRole("status").textContent).toContain("該当 1 台");
  });

  it("OR に切り替えると、どれかを持つ有効な機器になる", async () => {
    const user = userEvent.setup();
    const onPick = vi.fn();
    render(<TagSelector devices={devices} onPick={onPick} />);
    await user.selectOptions(screen.getByLabelText("タグで選ぶ"), "本番");
    await user.selectOptions(screen.getByLabelText("タグで選ぶ"), "拠点A");
    await user.selectOptions(screen.getByLabelText("タグの組み合わせ"), "any");
    expect(onPick).toHaveBeenLastCalledWith(["d1", "d2", "d4"]);
  });

  it("手で選択を変えて結果と違ってきたら、「選択しました」を出さない", async () => {
    const user = userEvent.setup();
    render(<TagSelector devices={devices} onPick={() => undefined} selected={new Set(["d1", "d2", "d4"])} />);
    await user.selectOptions(screen.getByLabelText("タグで選ぶ"), "本番");
    expect(screen.getByRole("status").textContent).toContain("選択は手で変えています");
  });
});
