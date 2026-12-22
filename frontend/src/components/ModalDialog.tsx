import type { CSSProperties, ReactNode } from "react";
import { useModalA11y } from "../useModal";

/**
 * ダイアログの本体（`.modal`）。フックを直接呼べない所（ページの中で条件付きに出すモーダル）で使う。
 * Esc・フォーカス・role などの振る舞いは useModalA11y と同じ。背景（`.modal-overlay`）のクリックで閉じる動きも同じフックが持つ（overlay に onClick は書かない。`busy` の間は閉じない）
 */
export default function ModalDialog({ onClose, busy = false, className = "modal", style, label, children }: {
  onClose: () => void; busy?: boolean; className?: string; style?: CSSProperties; label?: string; children: ReactNode;
}) {
  const ref = useModalA11y(onClose, busy);
  return (
    <div ref={ref} className={className} style={style} aria-label={label} onClick={(e) => e.stopPropagation()}>
      {children}
    </div>
  );
}
