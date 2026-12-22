// 通信中の閉じ方（Esc・背景のクリック・「キャンセル」「閉じる」ボタン）が、どのモーダルでもそろっていること
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiGet = vi.hoisted(() => vi.fn());
const apiPost = vi.hoisted(() => vi.fn());
const apiPut = vi.hoisted(() => vi.fn());
const apiDelete = vi.hoisted(() => vi.fn());
vi.mock("../api/client", async (orig) => ({
  ...(await orig<typeof import("../api/client")>()),
  api: { get: apiGet, post: apiPost, put: apiPut, patch: vi.fn(), delete: apiDelete },
  errorMessage: (e: unknown) => String(e),
  setToken: vi.fn(),
  clearToken: vi.fn(),
  getToken: () => null,
}));
vi.mock("../auth", async (orig) => ({
  ...(await orig<typeof import("../auth")>()),
  useAuth: () => ({ me: { id: "u1", username: "admin" }, can: () => true, reload: async () => undefined }),
}));
vi.mock("../platforms", () => ({
  usePlatforms: () => ({ platforms: [{ id: "cisco_ios", label: "Cisco IOS" }], groups: [], byId: {} }),
}));

import { useModalA11y } from "../useModal";
import PasswordModal from "../components/PasswordModal";
import CompliancePage from "../pages/CompliancePage";
import DevicesPage from "../pages/DevicesPage";
import MaintenancePage from "../pages/MaintenancePage";
import PingPage from "../pages/PingPage";
import SchedulePage from "../pages/SchedulePage";
import UsersPage from "../pages/UsersPage";

beforeEach(() => {
  apiGet.mockReset().mockImplementation(async (url: string) => {
    if (url === "/users/roles") return { data: [{ role: "viewer", label: "閲覧者", permissions: [] }] };
    if (url === "/compliance/summary") return { data: { rules: 0, devices: [], fail_by_severity: { high: 0, medium: 0, low: 0 } } };
    if (url === "/maintenance-windows/active") return { data: { windows: [], timezone: "Asia/Tokyo" } };
    if (url === "/devices/collect-status") return { data: { active: {}, last: {}, available: true } };
    return { data: [] };
  });
  apiPost.mockReset();
  apiPut.mockReset();
  apiDelete.mockReset();
});

const esc = () => fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
const overlayOf = (dialog: HTMLElement) => dialog.closest(".modal-overlay") as HTMLElement;
/** 応答を後から返せる Promise */
function deferred() {
  let resolve: (v: unknown) => void = () => undefined;
  let reject: (e: unknown) => void = () => undefined;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
/** 3 つの閉じ方を試す。閉じたら true */
async function triesToClose(dialog: HTMLElement, label: string, closed: () => boolean) {
  const result: string[] = [];
  esc();
  if (closed()) result.push("Esc");
  await userEvent.click(overlayOf(dialog));
  if (closed()) result.push("背景");
  const btn = within(dialog).getByRole("button", { name: label }) as HTMLButtonElement;
  if (!btn.disabled) { await userEvent.click(btn); if (closed()) result.push("ボタン"); }
  return result;
}

function Harness({ onClose, busy }: { onClose: () => void; busy: boolean }) {
  const ref = useModalA11y(onClose, busy);
  return (
    <div className="modal-overlay" data-testid="overlay">
      <div ref={ref} className="modal" onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">確認</p>
        <input aria-label="メモ" defaultValue="あいうえお" />
        <button onClick={onClose} disabled={busy}>キャンセル</button>
      </div>
    </div>
  );
}

describe("共通のフック: 通信中は 3 つの閉じ方とも効かない", () => {
  it("busy の間は Esc・背景・キャンセルのどれでも onClose を呼ばず、終われば閉じられる", async () => {
    const onClose = vi.fn();
    const { rerender } = render(<Harness onClose={onClose} busy />);
    const dialog = screen.getByRole("dialog");
    expect(await triesToClose(dialog, "キャンセル", () => onClose.mock.calls.length > 0)).toEqual([]);
    rerender(<Harness onClose={onClose} busy={false} />);
    esc();
    expect(onClose).toHaveBeenCalledTimes(1);
    await userEvent.click(screen.getByTestId("overlay"));
    expect(onClose).toHaveBeenCalledTimes(2);
    await userEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    expect(onClose).toHaveBeenCalledTimes(3);
  });

  it("中の文字を選んでいて、背景の上でマウスを離しても閉じない。背景の上で押して背景の上で離したときだけ閉じる", () => {
    const onClose = vi.fn();
    render(<Harness onClose={onClose} busy={false} />);
    const overlay = screen.getByTestId("overlay");
    const input = screen.getByLabelText("メモ");
    // 中で押して、背景で離す（click の target は共通の親＝背景になる）
    fireEvent.mouseDown(input); fireEvent.mouseUp(overlay); fireEvent.click(overlay);
    expect(onClose).not.toHaveBeenCalled();
    // 背景で押して、中で離す
    fireEvent.mouseDown(overlay); fireEvent.mouseUp(input); fireEvent.click(overlay);
    expect(onClose).not.toHaveBeenCalled();
    // 中のクリックでは閉じない
    fireEvent.mouseDown(input); fireEvent.mouseUp(input); fireEvent.click(input);
    expect(onClose).not.toHaveBeenCalled();
    // 背景で押して背景で離す
    fireEvent.mouseDown(overlay); fireEvent.mouseUp(overlay); fireEvent.click(overlay);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("backdrop: false なら、背景のクリックでは閉じない（Esc は効く）", async () => {
    function NoBackdrop({ onClose }: { onClose: () => void }) {
      const ref = useModalA11y(onClose, false, { backdrop: false });
      return <div className="modal-overlay" data-testid="overlay"><div ref={ref} className="modal"><button>OK</button></div></div>;
    }
    const onClose = vi.fn();
    render(<NoBackdrop onClose={onClose} />);
    await userEvent.click(screen.getByTestId("overlay"));
    expect(onClose).not.toHaveBeenCalled();
    esc();
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("パスワードの変更（PasswordModal）", () => {
  const fill = async () => {
    const dialog = screen.getByRole("dialog");
    const [cur, next] = Array.from(dialog.querySelectorAll<HTMLInputElement>("input[type=password]"));
    await userEvent.type(cur, "old-password");
    await userEvent.type(next, "new-password-123");
    return dialog;
  };

  it("通信中は 3 つとも閉じず、変更ボタンも二度押しできない。失敗したらエラーが残り、閉じられる", async () => {
    const d = deferred();
    apiPost.mockReturnValue(d.promise);
    const onClose = vi.fn();
    render(<PasswordModal onClose={onClose} />);
    const dialog = await fill();
    await userEvent.click(within(dialog).getByRole("button", { name: "変更" }));
    expect(apiPost).toHaveBeenCalledTimes(1);
    expect((within(dialog).getByRole("button", { name: "変更" }) as HTMLButtonElement).disabled).toBe(true);
    expect(await triesToClose(dialog, "閉じる", () => onClose.mock.calls.length > 0)).toEqual([]);
    d.reject(new Error("現在のパスワードが違います"));
    await screen.findByText(/現在のパスワードが違います/);
    expect(apiPost).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/現在のパスワードが違います/)).toBeTruthy(); // エラーは残る
    esc();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("すべての端末からログアウトしたあと移動を取り消されても、案内を出し、1.5 秒後には閉じられる", async () => {
    apiPost.mockResolvedValue({ data: {} });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const original = window.location;
    Object.defineProperty(window, "location", { configurable: true, value: { href: "/" } });
    try {
      const onClose = vi.fn();
      render(<PasswordModal onClose={onClose} />);
      const dialog = screen.getByRole("dialog");
      await userEvent.click(within(dialog).getByRole("button", { name: "すべての端末からログアウト" }));
      await within(dialog).findByText(/ログアウトしました。ログイン画面へ移ります/);
      expect(window.location.href).toBe("/login");
      esc();
      expect(onClose).not.toHaveBeenCalled(); // 移動の直後は閉じない
      await waitFor(() => expect(dialog.hasAttribute("aria-busy")).toBe(false), { timeout: 3000 });
      esc();
      expect(onClose).toHaveBeenCalledTimes(1);
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: original });
    }
  });

  it("成功したら「変更しました」を見せ、閉じられる", async () => {
    apiPost.mockResolvedValue({ data: { access_token: "t" } });
    const onClose = vi.fn();
    render(<PasswordModal onClose={onClose} />);
    const dialog = await fill();
    await userEvent.click(within(dialog).getByRole("button", { name: "変更" }));
    await screen.findByText("パスワードを変更しました。");
    await userEvent.click(within(dialog).getByRole("button", { name: "閉じる" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("代表のモーダル: 保存中は閉じず、失敗したらエラーを出したまま閉じられる", () => {
  it("ユーザーの追加", async () => {
    const d = deferred();
    apiPost.mockReturnValue(d.promise);
    render(<MemoryRouter><UsersPage /></MemoryRouter>);
    await userEvent.click(await screen.findByRole("button", { name: /＋ ?(ユーザー)?追加/ }));
    const dialog = await screen.findByRole("dialog", { name: /ユーザー追加/ });
    await userEvent.type(within(dialog).getByLabelText(/ユーザー名/), "user-a");
    await userEvent.type(within(dialog).getByLabelText(/初期パスワード/), "password-1234");
    await userEvent.click(within(dialog).getByRole("button", { name: "追加" }));
    const gone = () => !document.body.contains(dialog);
    expect(await triesToClose(dialog, "キャンセル", gone)).toEqual([]);
    d.reject(new Error("同じ名前のユーザーがいます"));
    await within(dialog).findByText(/同じ名前のユーザーがいます/);
    esc();
    await waitFor(() => expect(gone()).toBe(true));
  });

  it("機器の追加", async () => {
    const d = deferred();
    apiPost.mockReturnValue(d.promise);
    render(<MemoryRouter><DevicesPage /></MemoryRouter>);
    await userEvent.click(await screen.findByRole("button", { name: /^＋ ?追加/ }));
    const dialog = await screen.findByRole("dialog", { name: "デバイス追加" });
    const field = (label: string) => Array.from(dialog.querySelectorAll("label.form-label"))
      .find((l) => l.textContent?.startsWith(label))!.parentElement!.querySelector("input") as HTMLInputElement;
    await userEvent.type(field("ホスト名"), "sw-01");
    await userEvent.type(field("IPアドレス"), "192.0.2.10");
    await userEvent.type(dialog.querySelector<HTMLInputElement>("#dev-user")!, "admin");
    await userEvent.type(dialog.querySelector<HTMLInputElement>("input[type=password]")!, "pw");
    await userEvent.click(within(dialog).getByRole("button", { name: "追加" }));
    expect(apiPost).toHaveBeenCalledTimes(1);
    const gone = () => !document.body.contains(dialog);
    expect(await triesToClose(dialog, "キャンセル", gone)).toEqual([]);
    d.reject(new Error("同じ名前の機器があります"));
    await within(dialog).findByText(/同じ名前の機器があります/);
    await userEvent.click(within(dialog).getByRole("button", { name: "キャンセル" }));
    expect(gone()).toBe(true);
  });

  it("メンテナンス時間帯の追加", async () => {
    const d = deferred();
    apiPost.mockReturnValue(d.promise);
    render(<MemoryRouter><MaintenancePage /></MemoryRouter>);
    await userEvent.click(await screen.findByRole("button", { name: /＋ 追加/ }));
    const dialog = await screen.findByRole("dialog", { name: "メンテナンス時間帯の追加" });
    await userEvent.type(within(dialog).getByLabelText("名前"), "定期作業");
    await userEvent.selectOptions(within(dialog).getByLabelText("対象"), "all");
    fireEvent.change(within(dialog).getByLabelText("開始日時"), { target: { value: "2030-01-01T01:00" } });
    fireEvent.change(within(dialog).getByLabelText("終了日時"), { target: { value: "2030-01-01T03:00" } });
    await userEvent.click(within(dialog).getByRole("button", { name: /^(追加|保存)$/ }));
    expect(apiPost).toHaveBeenCalledTimes(1);
    const gone = () => !document.body.contains(dialog);
    expect(await triesToClose(dialog, "キャンセル", gone)).toEqual([]);
    d.reject(new Error("期間が重なっています"));
    await within(dialog).findByText(/期間が重なっています/);
    esc();
    await waitFor(() => expect(gone()).toBe(true));
  });

  it("コンプライアンスのルールの追加", async () => {
    const d = deferred();
    apiPost.mockReturnValue(d.promise);
    render(<MemoryRouter><CompliancePage /></MemoryRouter>);
    await userEvent.click(await screen.findByRole("tab", { name: /^ルール/ }));
    await userEvent.click(await screen.findByRole("button", { name: "＋ ルール追加" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("名前"), "SSH バージョン2");
    const pattern = Array.from(dialog.querySelectorAll("textarea, input")).find((e) => /^(r-pattern|r-pat)/.test(e.id)) as HTMLElement | undefined;
    await userEvent.type(pattern ?? within(dialog).getByLabelText(/パターン|正規表現/), "ip ssh version 2");
    await userEvent.click(within(dialog).getByRole("button", { name: "保存して検査" }));
    expect(apiPost).toHaveBeenCalledTimes(1);
    const gone = () => !document.body.contains(dialog);
    expect(await triesToClose(dialog, "キャンセル", gone)).toEqual([]);
    d.reject(new Error("パターンが正しくありません"));
    await within(dialog).findByText(/パターンが正しくありません/);
    esc();
    await waitFor(() => expect(gone()).toBe(true));
  });
});

describe("フックの追加の動き", () => {
  it("中の部品が mousedown・mouseup を止めても、中で押して背景で離したときは閉じない", () => {
    function Inner({ onClose }: { onClose: () => void }) {
      const ref = useModalA11y(onClose);
      return (
        <div className="modal-overlay" data-testid="overlay">
          <div ref={ref} className="modal">
            <div data-testid="term" onMouseDown={(e) => e.stopPropagation()} onMouseUp={(e) => e.stopPropagation()} tabIndex={0} />
          </div>
        </div>
      );
    }
    const onClose = vi.fn();
    render(<Inner onClose={onClose} />);
    const overlay = screen.getByTestId("overlay");
    fireEvent.mouseDown(screen.getByTestId("term")); fireEvent.mouseUp(overlay); fireEvent.click(overlay);
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.mouseDown(overlay); fireEvent.mouseUp(overlay); fireEvent.click(overlay);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("busy の間はダイアログに aria-busy を付け、終われば外す", () => {
    const { rerender } = render(<Harness onClose={() => undefined} busy />);
    expect(screen.getByRole("dialog").getAttribute("aria-busy")).toBe("true");
    rerender(<Harness onClose={() => undefined} busy={false} />);
    expect(screen.getByRole("dialog").hasAttribute("aria-busy")).toBe(false);
  });
});

describe("閉じない動き: Ping の追加 IP の削除中・スケジュールの追加中", () => {
  it("追加 IP の削除中は、Esc・背景・「閉じる」・「＋ 追加」が効かず、終わると閉じられる", async () => {
    const d = deferred();
    apiDelete.mockReturnValue(d.promise);
    apiGet.mockImplementation(async (url: string) => {
      if (url === "/ping/targets") {
        return { data: { groups: [], max_targets: 50, targets: [{ key: "c1", kind: "custom", id: "c1", name: "監視先A", address: "192.0.2.5", group_id: null, description: null, is_active: true, platform: null }] } };
      }
      return { data: [] };
    });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    render(<MemoryRouter><PingPage /></MemoryRouter>);
    await userEvent.click(await screen.findByRole("button", { name: "IP を追加・管理" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "削除" }));
    expect(apiDelete).toHaveBeenCalledTimes(1);
    const gone = () => !document.body.contains(dialog);
    expect(await triesToClose(dialog, "閉じる", gone)).toEqual([]);
    expect((within(dialog).getByRole("button", { name: "＋ 追加" }) as HTMLButtonElement).disabled).toBe(true);
    d.resolve({ data: {} });
    await waitFor(() => expect((within(dialog).getByRole("button", { name: "閉じる" }) as HTMLButtonElement).disabled).toBe(false));
    esc();
    await waitFor(() => expect(gone()).toBe(true));
  });

  it("スケジュールの追加中は、Esc・背景・「キャンセル」が効かず、失敗するとエラーが残り、閉じられる", async () => {
    const d = deferred();
    apiPost.mockReturnValue(d.promise);
    render(<MemoryRouter><SchedulePage /></MemoryRouter>);
    await userEvent.click(await screen.findByRole("button", { name: "＋ 追加" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getAllByRole("textbox")[0], "毎日の収集");
    await userEvent.click(within(dialog).getByRole("button", { name: "追加" }));
    expect(apiPost).toHaveBeenCalledTimes(1);
    const gone = () => !document.body.contains(dialog);
    expect(await triesToClose(dialog, "キャンセル", gone)).toEqual([]);
    d.reject(new Error("Cron 式が正しくありません"));
    await within(dialog).findByText(/Cron 式が正しくありません/);
    esc();
    await waitFor(() => expect(gone()).toBe(true));
  });
});

// 書き込みをするモーダルが、busy を渡し、背景の onClick を自前で持たず、キャンセル・閉じるを busy で止めていること（ソースを読んで確かめる）
const walk = (dir: string): string[] => readdirSync(dir).flatMap((n) => {
  const p = join(dir, n);
  return statSync(p).isDirectory() ? (n === "__tests__" ? [] : walk(p)) : /\.tsx$/.test(n) ? [p] : [];
});
const SRC = join(__dirname, "..");
// 読み取り専用（サーバーへ書き込まない・通信しない）ので、busy を持たなくてよいモーダル（部品の名前）
const READ_ONLY = [
  "StartupDiffModal", // 保存されていない変更の差分
  "Player", "TextViewer", // 監査ログの詳細・セッションの記録の再生
  "HistoryModal", // Ping の履歴のグラフ
  "SelectModal", // Ping の監視対象の選択（画面の中の選択だけ）
  "FwTab", // ヒット数の取得結果（生の出力）を見せるだけの ModalDialog
];

/** ソースを、トップレベルの関数ごとに分ける */
function chunksOf(src: string): { name: string; body: string }[] {
  return src.split(/\n(?=(?:export default )?function )/).map((body) => ({ name: /function (\w+)/.exec(body)?.[1] ?? "", body }));
}

/** `marker` を含むタグ全体（属性の中の `=>` の `>` では終わらない） */
function tagsWith(src: string, marker: string): string[] {
  const out: string[] = [];
  for (let i = src.indexOf(marker); i >= 0; i = src.indexOf(marker, i + 1)) {
    const start = src.lastIndexOf("<", i);
    let end = i;
    while (end < src.length && !(src[end] === ">" && src[end - 1] !== "=")) end++;
    out.push(src.slice(start, end + 1));
  }
  return out;
}

/** `useModalA11y(` の引数（括弧の対応を見て、最上位のカンマで分ける） */
function hookArgs(body: string): string[][] {
  const calls: string[][] = [];
  for (let i = body.indexOf("useModalA11y("); i >= 0; i = body.indexOf("useModalA11y(", i + 1)) {
    let depth = 0; let cur = ""; const args: string[] = [];
    for (let j = i + "useModalA11y".length; j < body.length; j++) {
      const c = body[j];
      if (c === "(" || c === "{" || c === "[") { if (depth++ === 0) continue; }
      else if (c === ")" || c === "}" || c === "]") { if (--depth === 0) { args.push(cur.trim()); break; } }
      else if (c === "," && depth === 1) { args.push(cur.trim()); cur = ""; continue; }
      cur += c;
    }
    calls.push(args);
  }
  return calls;
}
const realBusy = (a?: string) => !!a && a !== "false" && a !== "undefined";

/** 名前（キャンセル・閉じる）のボタンを、タグごと取り出す */
function closeButtons(body: string): string[] {
  return Array.from(body.matchAll(/<button(?:(?!<button)[\s\S])*?>\s*(?:キャンセル|閉じる)\s*<\/button>/g)).map((m) => m[0]);
}
const disabledByState = (btn: string) => /\bdisabled=\{\s*(?!(?:false|true|undefined|null)\s*\})[^}]*[A-Za-z_]/.test(btn);

describe("全モーダルの機械的な確認（ソース）", () => {
  const files = walk(SRC).map((f) => ({ name: f.split(/[\\/]/).pop()!, src: readFileSync(f, "utf-8") }))
    .filter((x) => x.name !== "useModal.ts" && x.name !== "ModalDialog.tsx");
  const modals = files.flatMap((x) => chunksOf(x.src).filter((c) => /useModalA11y\(|<ModalDialog/.test(c.body)).map((c) => ({ file: x.name, ...c })));

  it("背景（.modal-overlay）のタグに onClick・onMouseDown・onMouseUp を書かない（useModalA11y が見る）", () => {
    const bad = files.filter((x) => x.name !== "idle.tsx")
      .flatMap((x) => tagsWith(x.src, 'className="modal-overlay"').filter((t) => /\bon(Click|MouseDown|MouseUp)=/.test(t)).map((t) => `${x.name}: ${t.slice(0, 60)}`));
    expect(bad).toEqual([]);
  });

  it("useModalA11y を呼ぶモーダルは、読み取り専用の一覧を除いて busy を渡している（false・undefined は不可）", () => {
    expect(modals.length).toBeGreaterThanOrEqual(35);
    const without = modals.filter((m) => hookArgs(m.body).some((a) => !realBusy(a[1]))).map((m) => m.name);
    expect(without.filter((n) => !READ_ONLY.includes(n))).toEqual([]);
    expect(READ_ONLY.filter((n) => !modals.some((m) => m.name === n))).toEqual([]);
  });

  it("<ModalDialog を使う所も、読み取り専用の一覧を除いて busy= を渡している", () => {
    const bad = modals.filter((m) => !READ_ONLY.includes(m.name))
      .flatMap((m) => tagsWith(m.body, "<ModalDialog").filter((t) => !/\bbusy=\{[^}]*[A-Za-z_]/.test(t)).map(() => m.name));
    expect(bad).toEqual([]);
  });

  it("busy を持つモーダルの「キャンセル」「閉じる」ボタンには、状態を見る disabled を付けている", () => {
    const bad: string[] = [];
    for (const m of modals) {
      // 登録が終わった画面（CSV 一括登録）の「閉じる」は、通信が終わっているので止めない
      if (READ_ONLY.includes(m.name) || m.name === "DeviceImportModal") continue;
      for (const b of closeButtons(m.body)) if (!disabledByState(b)) bad.push(`${m.file}/${m.name}: ${b.slice(0, 80)}`);
    }
    expect(bad).toEqual([]);
  });

  it("この確認が、書き換えを見逃さない（検出の正規表現の自己確認）", () => {
    expect(tagsWith('<div style={{}} onClick={() => f()} className="modal-overlay">', 'className="modal-overlay"').some((t) => /\bonClick=/.test(t))).toBe(true);
    expect(tagsWith('<div className="modal-overlay" style={{}} onClick={onClose}>', 'className="modal-overlay"').some((t) => /\bonClick=/.test(t))).toBe(true);
    expect(hookArgs("useModalA11y(onClose, false)")[0].map(String)).toEqual(["onClose", "false"]);
    expect(realBusy(hookArgs("useModalA11y(onClose, false)")[0][1])).toBe(false);
    expect(realBusy(hookArgs("useModalA11y(onClose)")[0][1])).toBe(false);
    expect(realBusy(hookArgs("useModalA11y(onClose, busy || x != null, { backdrop: false })")[0][1])).toBe(true);
    for (const b of ['<button className="btn" onClick={() => onClose()}>キャンセル</button>', '<button className="btn" onClick={onClose}>\n  閉じる\n</button>',
      '<button className="btn" disabled={false} onClick={onClose}>閉じる</button>']) {
      expect(closeButtons(b)).toHaveLength(1);
      expect(disabledByState(closeButtons(b)[0])).toBe(false);
    }
    expect(disabledByState('<button disabled={busy || !ok} onClick={onClose}>キャンセル</button>')).toBe(true);
    expect(tagsWith('<ModalDialog onClose={() => x()}>', "<ModalDialog").every((t) => !/\bbusy=/.test(t))).toBe(true);
  });
});
