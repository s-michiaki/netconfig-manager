import { useId, useRef, useState } from "react";

export const MAX_TAGS = 10; // 1 台に付けられる数（サーバーと同じ）
export const MAX_TAG_LENGTH = 30; // 1 つの長さ（コードポイント。サーバーと同じ）

const FORBIDDEN = /[,，;；\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u; // カンマ・セミコロン・制御文字・書式文字（ゼロ幅など）・改行

/** 保存する表記（サーバーと同じ規則）: NFC・前後の空白を取る・途中の空白は 1 つの半角空白にまとめる */
export function clean(s: string): string {
  return s.normalize("NFC").trim().replace(/\s+/g, " ");
}
/** 同じタグとみなす鍵（NFKC して小文字化。サーバーは casefold なので、完全には同じにならない文字がある） */
export function keyOf(s: string): string {
  // サーバーの casefold に近づける（ß→ss など。それでも違う文字は、サーバーの 422 の文をそのまま出す）
  return s.normalize("NFKC").toLowerCase().replace(/ß/g, "ss").replace(/ς/g, "σ");
}
const len = (s: string) => [...s].length;
/** エラーの文に出す名前。10 文字（コードポイント）を超えるときだけ切って「…」を付ける */
const short = (s: string) => ([...s].length <= 10 ? s : [...s].slice(0, 10).join("") + "…");

/** 区切り（カンマ・セミコロン（全角も）・改行）で分けて、空を捨てる */
export function splitInput(text: string): string[] {
  return text.split(/[,，;；\r\n]+/).map((t) => t.trim()).filter(Boolean);
}

/**
 * タグの入力（チップ）。Enter かカンマで確定、Backspace（入力が空のとき）で最後を外す。
 * 貼り付けは区切り（; ・カンマ・改行）で分けて入れる。全角と半角・大文字と小文字は同じタグとみなす（サーバーと同じ）。
 * 確定できない入力（長すぎるなど）は入力欄に残し、理由を出す。残っているあいだは onPendingChange(true) を呼ぶ。
 * suggestions は既存のタグ（入力の候補）
 */
export default function TagInput({
  value, onChange, suggestions, id, disabled = false, onPendingChange,
}: {
  value: string[]; onChange: (tags: string[]) => void; suggestions: string[]; id?: string; disabled?: boolean;
  onPendingChange?: (pending: boolean) => void;
}) {
  const [text, setTextState] = useState("");
  // 入力欄の内容と、親への「確定できていない入力がある」の知らせは、同じイベントの中で更新する
  // （保存ボタンを押した瞬間の blur での確定が、そのあとのクリックの処理に間に合うように）
  const setText = (v: string) => { setTextState(v); onPendingChange?.(v.trim() !== ""); };
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1); // 候補のうち、矢印キーで選んでいるもの
  const [notice, setNotice] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  const listId = useId();

  const has = (list: string[], t: string) => list.some((x) => keyOf(x) === keyOf(t));
  const candidates = suggestions
    .filter((s) => !has(value, s) && (!text.trim() || keyOf(s).includes(keyOf(text.trim()))))
    .slice(0, 8);
  const listOpen = open && candidates.length > 0;

  /** 入力されたタグ（複数可）を足す。足せないものがあれば理由を出し、false を返す */
  const add = (raw: string[]): boolean => {
    let next = [...value];
    let msg = "";
    for (const r of raw) {
      const t = clean(r);
      if (!t) continue;
      if (FORBIDDEN.test(t)) { msg = `タグ「${t}」に使えない文字があります（カンマ・セミコロン・改行・制御文字・ゼロ幅などは使えません）`; continue; }
      if (has(next, t)) continue;
      if (len(t) > MAX_TAG_LENGTH) { msg = `タグは ${MAX_TAG_LENGTH} 文字までです`; continue; }
      if (FORBIDDEN.test(keyOf(t))) { msg = `タグ「${t}」は使えない文字を含みます`; continue; }
      if (len(keyOf(t)) > MAX_TAG_LENGTH) { msg = `タグ「${short(t)}」は、大文字小文字・全角半角をそろえた形が ${MAX_TAG_LENGTH} 文字を超えるため使えません`; continue; }
      if (next.length >= MAX_TAGS) { msg = `タグは ${MAX_TAGS} 個までです`; break; }
      next = [...next, t];
    }
    setNotice(msg);
    if (next.length !== value.length) onChange(next);
    return !msg;
  };

  const commit = (picked?: string) => {
    const ok = add(picked !== undefined ? [picked] : splitInput(text));
    if (ok) setText(""); // 足せなかった入力は残す（直すか消すまで、保存は止まる）
    setActive(-1);
  };

  const remove = (next: string[]) => { setNotice(""); onChange(next); };

  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    // 日本語入力の変換中の Enter は確定に使わない（Safari は変換確定の Enter が keyCode 229）
    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
    if (e.key === "Enter") {
      e.preventDefault();
      if (listOpen && active >= 0 && candidates[active]) commit(candidates[active]);
      else if (text.trim()) commit();
    } else if (e.key === "," || e.key === ";") {
      e.preventDefault();
      if (text.trim()) commit();
    } else if (e.key === "Backspace" && !text && value.length) {
      remove(value.slice(0, -1));
    } else if (e.key === "ArrowDown" && candidates.length) {
      e.preventDefault();
      setOpen(true);
      setActive((a) => (a + 1) % candidates.length);
    } else if (e.key === "ArrowUp" && candidates.length) {
      e.preventDefault();
      setActive((a) => (a <= 0 ? candidates.length - 1 : a - 1));
    } else if (e.key === "Escape" && listOpen) {
      // 候補が出ているときだけ、候補を閉じる（出ていないときの Esc は、そのまま画面に任せる）
      e.stopPropagation();
      setOpen(false);
      setActive(-1);
    }
  };

  return (
    <div className="tag-input-wrap">
      <div className={`tag-input${disabled ? " disabled" : ""}`} onClick={() => inputRef.current?.focus()}>
        {value.map((t) => (
          <span key={t} className="tag-chip">
            {t}
            <button type="button" className="tag-chip-x" aria-label={`タグ「${t}」を外す`} disabled={disabled}
              onClick={(e) => { e.stopPropagation(); remove(value.filter((x) => x !== t)); inputRef.current?.focus(); }}>
              ×
            </button>
          </span>
        ))}
        <input
          ref={inputRef} id={id} className="tag-input-field" value={text} disabled={disabled}
          maxLength={MAX_TAG_LENGTH * 4} autoComplete="off" role="combobox" aria-expanded={listOpen}
          aria-controls={listOpen ? listId : undefined} aria-autocomplete="list"
          aria-activedescendant={listOpen && active >= 0 ? `${listId}-${active}` : undefined}
          placeholder={value.length ? "" : "入力して Enter（例: 本番）"}
          onChange={(e) => {
            const v = e.target.value;
            setOpen(true);
            setActive(-1);
            setNotice("");
            if (/[,，;；\n]/.test(v)) {
              // 区切りを打った・貼り付けた: 区切りの前までを確定し、残りは入力欄に残す
              const parts = v.split(/[,，;；\r\n]/);
              add(parts.slice(0, -1));
              setText(parts[parts.length - 1]);
            } else {
              setText(v);
            }
          }}
          onPaste={(e) => {
            const pasted = e.clipboardData.getData("text");
            if (/[,，;；\r\n]/.test(pasted)) {
              e.preventDefault();
              if (add(splitInput(text + pasted))) setText("");
              else setText(text + pasted);
            }
          }}
          onKeyDown={onKey}
          onFocus={() => setOpen(true)}
          onBlur={() => { setOpen(false); setActive(-1); if (text.trim()) commit(); }}
        />
      </div>
      {listOpen && (
        <ul className="tag-suggest" id={listId} role="listbox" aria-label="既存のタグ">
          {candidates.map((s, i) => (
            <li key={s} id={`${listId}-${i}`} role="option" aria-selected={i === active}
              className={i === active ? "active" : undefined}
              // blur より先に確定させる（入力欄からフォーカスを外さない）
              onMouseDown={(e) => { e.preventDefault(); commit(s); }}>
              {s}
            </li>
          ))}
        </ul>
      )}
      <p className={`form-hint tag-hint${notice ? " tag-hint-error" : ""}`} role={notice ? "alert" : undefined}>
        {notice || `Enter かカンマで確定します（${MAX_TAGS} 個まで・1 つ ${MAX_TAG_LENGTH} 文字まで。カンマ・セミコロン・改行は使えません）。`}
      </p>
    </div>
  );
}
