import { useEffect, useRef } from "react";
import type { RefObject } from "react";

/**
 * モーダル（ダイアログ）に共通の振る舞い。ダイアログの本体（`.modal`）の ref に渡す。
 *  - Esc で閉じる（一番手前のモーダルだけ。`busy` の間は閉じない＝「キャンセル」ボタンが効かない間と同じ）
 *  - 開いたとき、中の最初の操作できる要素（無ければダイアログ自体）へフォーカス。閉じたら開く前の要素へ戻す
 *  - Tab / Shift+Tab はダイアログの中で回る
 *  - role="dialog"・aria-modal="true"・aria-labelledby（`.modal-title` の id。aria-label が既にあれば付けない）を補う
 *  - 背景（`.modal-overlay`）のクリックで閉じる。「背景の上で押して、背景の上で離したとき」だけ（中で文字を選んでいて、背景の上でマウスを離したときは閉じない）
 * 通信中（`busy`）は、Esc・背景のクリックのどちらでも閉じない。「キャンセル」「閉じる」ボタンは、各モーダルが `disabled={busy}` にする
 * 背景のクリックで閉じない画面（CSV 一括登録）は `backdrop: false` を渡す。各モーダルの overlay に onClick は書かない
 */

const FOCUSABLE = [
  "a[href]", "button:not([disabled])", "input:not([disabled]):not([type=hidden])", "select:not([disabled])",
  "textarea:not([disabled])", "details > summary:first-of-type", "[contenteditable]:not([contenteditable=false])", "[tabindex]:not([tabindex='-1'])",
].join(",");

/** 開いているモーダル（要素つき）。子の effect は親より先に走るので、並びではなく入れ子の関係も見て一番手前を決める */
const stack: { id: symbol; el: HTMLElement }[] = [];

/** 他のモーダルを中に含んでいない（＝入れ子の内側）うち、最後に開いたもの */
function isTop(id: symbol): boolean {
  const leaves = stack.filter((m) => !stack.some((o) => o !== m && m.el.contains(o.el)));
  return leaves[leaves.length - 1]?.id === id;
}
let seq = 0;

/** display: none・visibility: hidden でない（jsdom でも動くよう、レイアウトではなく style を見る） */
function isShown(el: HTMLElement): boolean {
  for (let n: HTMLElement | null = el; n; n = n.parentElement) {
    if (getComputedStyle(n).display === "none") return false;
  }
  return getComputedStyle(el).visibility !== "hidden";
}

/** 閉じた details の中（その details の最初の summary は除く）にあるか */
function inClosedDetails(el: HTMLElement): boolean {
  for (let d = el.parentElement?.closest("details"); d; d = d.parentElement?.closest("details")) {
    if (d.open) continue;
    const firstSummary = Array.from(d.children).find((c) => c.tagName === "SUMMARY");
    if (el !== firstSummary) return true;
  }
  return false;
}

/** 表示されていて、フォーカスできる要素（Tab で止まる順） */
export function focusablesIn(root: HTMLElement): HTMLElement[] {
  const all = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE))
    .filter((el) => !el.matches(":disabled") && el.getAttribute("tabindex") !== "-1" && !el.closest("[hidden]")
      && !inClosedDetails(el) && isShown(el));
  // radio は、同じ form・同じ名前のグループで Tab が止まるのは 1 つだけ（選ばれているもの。無ければ先頭）
  const radios = (el: HTMLElement): el is HTMLInputElement => el instanceof HTMLInputElement && el.type === "radio" && el.name !== "";
  const stop = new Map<HTMLFormElement | null, Map<string, HTMLInputElement>>();
  const groupOf = (el: HTMLInputElement) => {
    let g = stop.get(el.form);
    if (!g) stop.set(el.form, (g = new Map()));
    return g;
  };
  for (const el of all) {
    if (!radios(el)) continue;
    const g = groupOf(el);
    const cur = g.get(el.name);
    if (!cur || (!cur.checked && el.checked)) g.set(el.name, el);
  }
  return all.filter((el) => !radios(el) || groupOf(el).get(el.name) === el);
}

export function useModalA11y<T extends HTMLElement = HTMLDivElement>(
  onClose: () => void,
  busy = false,
  opts: { backdrop?: boolean } = {},
): RefObject<T> {
  const ref = useRef<T>(null);
  // 最新の値を、listener の付け直しなしで読む
  // 開く前にフォーカスがあった要素（描画の時点で控える。子の effect が先にフォーカスを動かすため）
  const opener = useRef<HTMLElement | null | undefined>(undefined);
  if (opener.current === undefined) opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const latest = useRef({ onClose, busy });
  latest.current = { onClose, busy };
  const backdropRef = useRef(opts.backdrop !== false); // 開いた時点の値（途中で変えない）

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const id = Symbol("modal");
    stack.push({ id, el });
    const back = opener.current;

    // 名前と役割
    if (!el.hasAttribute("role")) el.setAttribute("role", "dialog");
    el.setAttribute("aria-modal", "true");
    if (!el.hasAttribute("aria-label") && !el.hasAttribute("aria-labelledby")) {
      const title = el.querySelector<HTMLElement>(".modal-title");
      if (title) {
        if (!title.id) title.id = `modal-title-${++seq}`;
        el.setAttribute("aria-labelledby", title.id);
      }
    }
    if (!el.hasAttribute("tabindex")) el.setAttribute("tabindex", "-1");

    // 最初のフォーカス（autoFocus などで既に中にあるときはそのまま）
    if (!el.contains(document.activeElement)) {
      const first = focusablesIn(el).find((n) => n.tagName !== "A" || n.hasAttribute("href"));
      (first ?? el).focus();
    }

    const top = () => isTop(id);
    const onKey = (e: KeyboardEvent) => {
      if (!top() || e.isComposing || e.keyCode === 229) return; // 229: 変換中（Safari は isComposing が false の Esc が来る）
      // 無操作のログアウトの予告（alertdialog）が出ている間は、その画面に任せる
      if (document.querySelector("[role=alertdialog]")) return;
      if (e.key === "Escape") {
        if (e.defaultPrevented) return;
        e.preventDefault();
        if (!latest.current.busy) latest.current.onClose();
        return;
      }
      if (e.key !== "Tab") return;
      const items = focusablesIn(el);
      if (items.length === 0) { e.preventDefault(); el.focus(); return; }
      const firstEl = items[0];
      const lastEl = items[items.length - 1];
      const active = document.activeElement;
      // 端の判定は、一覧との一致ではなく文書の中の位置で見る（Tab が止まらない要素（選ばれていない radio など）にフォーカスがあっても外へ出ない）
      const before = (a: Element, b: Element) => (b.compareDocumentPosition(a) & Node.DOCUMENT_POSITION_PRECEDING) !== 0;
      const after = (a: Element, b: Element) => (b.compareDocumentPosition(a) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
      const outside = !active || !el.contains(active) || active === el;
      if (e.shiftKey && (outside || active === firstEl || before(active, firstEl))) {
        e.preventDefault(); lastEl.focus();
      } else if (!e.shiftKey && (outside || active === lastEl || after(active, lastEl))) {
        e.preventDefault(); firstEl.focus();
      }
    };
    document.addEventListener("keydown", onKey);

    // 背景のクリック: 押した場所も離した場所も背景のときだけ閉じる（click の target は、押した場所と離した場所の共通の親になるため、
    // 中から背景へドラッグして離したときも背景になってしまう。mousedown の場所を別に見る）
    const overlay = backdropRef.current ? el.closest<HTMLElement>(".modal-overlay") : null;
    let downOnOverlay: boolean | null = null; // null: mousedown が無い（キーボードやスクリプトからのクリック）
    let upOnOverlay: boolean | null = null;
    const onDown = (e: MouseEvent) => { downOnOverlay = e.target === overlay; upOnOverlay = null; };
    const onUp = (e: MouseEvent) => { upOnOverlay = e.target === overlay; };
    const onClick = (e: MouseEvent) => {
      const ok = downOnOverlay !== false && upOnOverlay !== false;
      downOnOverlay = null; upOnOverlay = null;
      if (e.target !== overlay || !ok || !top()) return;
      if (!latest.current.busy) latest.current.onClose();
    };
    // キャプチャで付ける（中の部品＝xterm などが mousedown・mouseup を stopPropagation しても、押した場所・離した場所を見失わない）
    overlay?.addEventListener("mousedown", onDown, true);
    overlay?.addEventListener("mouseup", onUp, true);
    overlay?.addEventListener("click", onClick);
    return () => {
      overlay?.removeEventListener("mousedown", onDown, true);
      overlay?.removeEventListener("mouseup", onUp, true);
      overlay?.removeEventListener("click", onClick);
      document.removeEventListener("keydown", onKey);
      const i = stack.findIndex((m) => m.id === id);
      if (i >= 0) stack.splice(i, 1);
      if (back && back.isConnected) back.focus();
    };
  }, []);

  // 通信中を読み上げにも伝える
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (busy) el.setAttribute("aria-busy", "true"); else el.removeAttribute("aria-busy");
  }, [busy]);

  return ref;
}
