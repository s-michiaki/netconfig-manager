import { useState } from "react";

export function CsvButton({ onClick, disabled = false, title = "今の絞り込み条件で出力します（最大10万件）" }: {
  onClick: () => Promise<void>; disabled?: boolean; title?: string;
}) {
  const [busy, setBusy] = useState(false);
  return (
    <button className="btn" disabled={busy || disabled} title={title}
      onClick={async () => { setBusy(true); try { await onClick(); } finally { setBusy(false); } }}>
      {busy ? "出力中..." : "CSV 出力"}
    </button>
  );
}
