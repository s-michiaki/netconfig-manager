import { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import ModalDialog from "../components/ModalDialog";
import TagInput from "../components/TagInput";
import { focusablesIn, useModalA11y } from "../useModal";

function Dialog({ onClose, busy = false, title = "確認", children }: {
  onClose: () => void; busy?: boolean; title?: string; children?: React.ReactNode;
}) {
  const ref = useModalA11y(onClose, busy);
  return (
    <div className="modal-overlay">
      <div ref={ref} className="modal">
        <p className="modal-title">{title}</p>
        <input aria-label="名前" />
        <button>保存</button>
        {children}
      </div>
    </div>
  );
}

function Host({ busy = false, onClose }: { busy?: boolean; onClose?: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)}>開く</button>
      {open && <Dialog busy={busy} onClose={() => { onClose?.(); setOpen(false); }} />}
    </>
  );
}

describe("useModalA11y", () => {
  it("role・aria-modal・aria-labelledby（見出し）を付ける", () => {
    render(<Dialog onClose={() => undefined} title="パスワード変更" />);
    const dlg = screen.getByRole("dialog", { name: "パスワード変更" });
    expect(dlg.getAttribute("aria-modal")).toBe("true");
  });

  it("aria-label が既にあれば、そちらの名前を使う", () => {
    function Labeled() {
      const ref = useModalA11y(() => undefined);
      return <div ref={ref} className="modal" aria-label="既存の名前"><p className="modal-title">見出し</p><button>OK</button></div>;
    }
    render(<Labeled />);
    expect(screen.getByRole("dialog", { name: "既存の名前" })).toBeTruthy();
  });

  it("開いたとき最初の操作できる要素にフォーカスし、閉じたら開いたボタンへ戻す", async () => {
    const user = userEvent.setup();
    render(<Host />);
    const opener = screen.getByRole("button", { name: "開く" });
    await user.click(opener);
    expect(document.activeElement).toBe(screen.getByLabelText("名前"));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(opener);
  });

  it("操作できる要素が無ければダイアログ自体にフォーカスする", () => {
    function Empty() {
      const ref = useModalA11y(() => undefined);
      return <div ref={ref} className="modal"><p className="modal-title">見出しだけ</p></div>;
    }
    render(<Empty />);
    expect(document.activeElement).toBe(screen.getByRole("dialog"));
  });

  it("Esc で onClose を呼ぶ。busy の間は呼ばない", async () => {
    const onClose = vi.fn();
    const { rerender } = render(<Dialog onClose={onClose} busy />);
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
    rerender(<Dialog onClose={onClose} busy={false} />);
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("日本語入力の変換中の Esc では閉じない", () => {
    const onClose = vi.fn();
    render(<Dialog onClose={onClose} />);
    fireEvent.keyDown(screen.getByLabelText("名前"), { key: "Escape", isComposing: true });
    expect(onClose).not.toHaveBeenCalled();
  });

  it("Tab・Shift+Tab はダイアログの中で回る", async () => {
    const user = userEvent.setup();
    render(<><button>外のボタン</button><Dialog onClose={() => undefined} /></>);
    const input = screen.getByLabelText("名前");
    const save = screen.getByRole("button", { name: "保存" });
    expect(document.activeElement).toBe(input);
    await user.tab();
    expect(document.activeElement).toBe(save);
    await user.tab(); // 末尾から先頭へ（外のボタンへ出ない）
    expect(document.activeElement).toBe(input);
    await user.tab({ shift: true }); // 先頭から末尾へ
    expect(document.activeElement).toBe(save);
  });

  it("入れ子のモーダルでは、一番手前だけが Esc で閉じる", async () => {
    const user = userEvent.setup();
    const outer = vi.fn();
    const inner = vi.fn();
    function Nested() {
      const [innerOpen, setInner] = useState(true);
      return (
        <Dialog onClose={outer} title="外">
          {innerOpen && <Dialog onClose={() => { inner(); setInner(false); }} title="内" />}
        </Dialog>
      );
    }
    render(<Nested />);
    await user.keyboard("{Escape}");
    expect(inner).toHaveBeenCalledTimes(1);
    expect(outer).not.toHaveBeenCalled();
    await user.keyboard("{Escape}");
    expect(outer).toHaveBeenCalledTimes(1);
  });

  it("無操作のログアウトの予告（alertdialog）が出ている間は、Esc を横取りしない", () => {
    const onClose = vi.fn();
    render(<><Dialog onClose={onClose} /><div role="alertdialog" aria-label="予告" /></>);
    fireEvent.keyDown(screen.getByLabelText("名前"), { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
  });

  it("ModalDialog も同じ振る舞いで、中のクリックは背景に伝えない", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onBackdrop = vi.fn();
    render(
      <div onClick={onBackdrop}>
        <ModalDialog onClose={onClose}><p className="modal-title">枠</p><button>中</button></ModalDialog>
      </div>,
    );
    expect(screen.getByRole("dialog", { name: "枠" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "中" }));
    expect(onBackdrop).not.toHaveBeenCalled();
    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("keyCode 229（Safari の変換中）の Esc では閉じない", () => {
    const onClose = vi.fn();
    render(<Dialog onClose={onClose} />);
    fireEvent.keyDown(screen.getByLabelText("名前"), { key: "Escape", keyCode: 229 });
    expect(onClose).not.toHaveBeenCalled();
  });

  it("中の部品が Esc を使った（defaultPrevented）ときは閉じない", () => {
    const onClose = vi.fn();
    render(<Dialog onClose={onClose}><input aria-label="自前" onKeyDown={(e) => { if (e.key === "Escape") e.preventDefault(); }} /></Dialog>);
    fireEvent.keyDown(screen.getByLabelText("自前"), { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
  });

  it("アンマウントでリスナーが外れる（閉じたあとの Esc で onClose を呼ばない）", () => {
    const onClose = vi.fn();
    const { unmount } = render(<Dialog onClose={onClose} />);
    unmount();
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
  });

  it("開いたボタンが消えていても、閉じるときに例外を出さない", async () => {
    const user = userEvent.setup();
    function Gone() {
      const [state, setState] = useState<"idle" | "open" | "closed">("idle");
      return (
        <>
          {state === "idle" && <button onClick={() => setState("open")}>開く</button>}
          {state === "open" && <Dialog onClose={() => setState("closed")} />}
        </>
      );
    }
    render(<Gone />);
    await user.click(screen.getByRole("button", { name: "開く" })); // 開くとボタンは消える
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("TagInput の候補が出ているときの Esc は候補だけ閉じ、モーダルは閉じない", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    function WithTags() {
      const [v, setV] = useState<string[]>([]);
      return <Dialog onClose={onClose}><TagInput value={v} onChange={setV} suggestions={["本番", "検証"]} id="t" /></Dialog>;
    }
    render(<WithTags />);
    const input = document.getElementById("t") as HTMLInputElement;
    await user.click(input);
    await user.type(input, "本");
    expect(screen.queryByRole("listbox")).not.toBeNull();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(onClose).not.toHaveBeenCalled();
    await user.keyboard("{Escape}"); // 候補が出ていなければ閉じる
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("Tab の順（focusablesIn）: summary・contenteditable を数え、disabled・fieldset disabled・tabindex=-1・hidden・閉じた details の中を飛ばす", () => {
    render(
      <Dialog onClose={() => undefined}>
        <button disabled>無効</button>
        <fieldset disabled><button>fieldset 無効</button></fieldset>
        <button tabIndex={-1}>外す</button>
        <div hidden><button>隠れ</button></div>
        <details><summary>閉じた</summary><button>閉じた中</button></details>
        <details open><summary>開いた</summary><button>開いた中</button></details>
        <div contentEditable suppressContentEditableWarning aria-label="編集">x</div>
      </Dialog>,
    );
    const names = focusablesIn(screen.getByRole("dialog")).map((el) => el.getAttribute("aria-label") ?? el.textContent);
    expect(names).toEqual(["名前", "保存", "閉じた", "開いた", "開いた中", "編集"]);
  });

  it("radio は form ごと・名前ごとに 1 つ（選ばれているもの。無ければ先頭）", () => {
    render(
      <Dialog onClose={() => undefined}>
        <input type="radio" name="g" aria-label="r1" />
        <input type="radio" name="g" aria-label="r2" defaultChecked />
        <input type="radio" name="g" aria-label="r3" />
        <input type="radio" name="h" aria-label="h1" />
        <input type="radio" name="h" aria-label="h2" />
        <form><input type="radio" name="g" aria-label="f1" /><input type="radio" name="g" aria-label="f2" /></form>
      </Dialog>,
    );
    const names = focusablesIn(screen.getByRole("dialog")).map((el) => el.getAttribute("aria-label") ?? el.textContent);
    expect(names).toEqual(["名前", "保存", "r2", "h1", "f1"]);
  });

  it("Tab が止まらない要素（選ばれていない radio）にフォーカスがあっても、外へは出さず、端でだけ循環する", () => {
    render(
      <Dialog onClose={() => undefined}>
        <input type="radio" name="g" aria-label="r1" defaultChecked />
        <input type="radio" name="g" aria-label="r2" />
        <button>末尾</button>
      </Dialog>,
    );
    const r2 = screen.getByLabelText("r2");
    r2.focus();
    // 先頭より後・末尾より前: 循環させない（ブラウザに任せる）
    expect(fireEvent.keyDown(r2, { key: "Tab" })).toBe(true);
    expect(fireEvent.keyDown(r2, { key: "Tab", shiftKey: true })).toBe(true);
    // 末尾から Tab は先頭へ
    const last = screen.getByRole("button", { name: "末尾" });
    last.focus();
    expect(fireEvent.keyDown(last, { key: "Tab" })).toBe(false);
    expect(document.activeElement).toBe(screen.getByLabelText("名前"));
    // 先頭から Shift+Tab は末尾へ
    expect(fireEvent.keyDown(document.activeElement as Element, { key: "Tab", shiftKey: true })).toBe(false);
    expect(document.activeElement).toBe(last);
  });

  it("末尾が summary・contenteditable でも、先頭から Shift+Tab で末尾（それ）へ回る", () => {
    render(
      <Dialog onClose={() => undefined}>
        <details><summary>開閉</summary></details>
      </Dialog>,
    );
    const first = screen.getByLabelText("名前");
    first.focus();
    expect(fireEvent.keyDown(first, { key: "Tab", shiftKey: true })).toBe(false);
    expect(screen.getByText("開閉")).toBe(document.activeElement);
  });
});

