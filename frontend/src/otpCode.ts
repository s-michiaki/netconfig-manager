import type { ChangeEvent, CompositionEvent } from "react";

/** 確認コード・予備コードの全角の英数字・記号を半角にする（日本語入力のまま打ったとき。サーバーでも同じように直す）。
 *  貼り付けに混ざる見えない文字（ゼロ幅の空白・向きの制御）は除き、似たハイフンは - にそろえる */
export function toHalfWidth(v: string): string {
  return v.normalize("NFKC").replace(/\p{Cf}/gu, "").replace(/[\u2010-\u2015\u2212]/g, "-");
}

/**
 * 確認コードの入力欄の onChange・onCompositionEnd。全角で入力しても半角にする
 * 日本語入力の変換中（未確定）に値を書き換えると入力が二重になるので、変換中はそのままにし、確定したときに直す
 */
export function codeInputHandlers(setCode: (v: string) => void) {
  return {
    onChange: (e: ChangeEvent<HTMLInputElement>) => {
      const composing = (e.nativeEvent as InputEvent).isComposing === true;
      setCode(composing ? e.target.value : toHalfWidth(e.target.value));
    },
    onCompositionEnd: (e: CompositionEvent<HTMLInputElement>) => setCode(toHalfWidth(e.currentTarget.value)),
  };
}
