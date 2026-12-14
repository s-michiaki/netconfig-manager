// unified 形式の差分のテキストから、左右に並べた表示の行を組み立てる（画面に依存しない純粋な関数）

/** 左右どちらかの 1 マス。mark は + / - / 空白（色だけで示さないための印） */
export interface SplitCell {
  kind: "add" | "del" | "ctx" | "empty";
  mark: string;
  no: number | null; // 行番号（見出し・空きのマスは null）
  text: string; // 印を除いた行の中身
}

export type SplitRow =
  | { type: "meta"; text: string } // 見出し（---, +++）、@@ の区切り
  | { type: "line"; left: SplitCell; right: SplitCell };

const EMPTY: SplitCell = { kind: "empty", mark: "", no: null, text: "" };
const HUNK = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

/**
 * 左が古い側（削除・変わらない行）、右が新しい側（追加・変わらない行）。
 * 削除の塊と追加の塊は、上から順に 1 行ずつ対にする（余った分は反対側を空きにする）。
 * 最初の @@ より前と、"diff " で始まる行から次の @@ までは見出し（parseDiff の色分けと同じ規則）
 */
export function buildSplitRows(diff: string): SplitRow[] {
  const rows: SplitRow[] = [];
  const lines = diff.split("\n");
  if (lines.length && lines[lines.length - 1] === "") lines.pop(); // 末尾の改行による空の要素
  let inHunk = false;
  let oldNo: number | null = null;
  let newNo: number | null = null;
  let dels: SplitCell[] = [];
  let adds: SplitCell[] = [];
  let lastKind: "add" | "del" | null = null; // 削除・追加の塊で、直前に積んだ行の側（\ で始まる注記がどちら側のものか）
  let notes: string[] = []; // 塊の途中に出た注記。塊を出し終えた直後に区切りの行として出す

  const flush = () => {
    const n = Math.max(dels.length, adds.length);
    for (let i = 0; i < n; i++) rows.push({ type: "line", left: dels[i] ?? EMPTY, right: adds[i] ?? EMPTY });
    dels = [];
    adds = [];
    lastKind = null;
    for (const text of notes) rows.push({ type: "meta", text });
    notes = [];
  };
  const next = (no: number | null) => (no === null ? null : no + 1);

  for (const line of lines) {
    const hunk = HUNK.exec(line);
    if (hunk) {
      flush();
      inHunk = true;
      oldNo = Number(hunk[1]);
      newNo = Number(hunk[2]);
      rows.push({ type: "meta", text: line });
    } else if (line.startsWith("diff ")) {
      flush();
      inHunk = false;
      rows.push({ type: "meta", text: line });
    } else if (inHunk && line.startsWith("\\")) {
      // 「\ No newline at end of file」。塊の途中で flush すると左右の対がずれるので、塊が終わった直後に区切りの行として出す
      // （どちら側の行の注記かを添える）。変わらない行（または先頭）のあとなら、その場で出す
      if (lastKind) notes.push(`${line}（${lastKind === "del" ? "A・古い側" : "B・新しい側"}）`);
      else rows.push({ type: "meta", text: line });
    } else if (!inHunk || line.startsWith("@@")) {
      flush();
      rows.push({ type: "meta", text: line });
    } else if (line.startsWith("+")) {
      const cell: SplitCell = { kind: "add", mark: "+", no: newNo, text: line.slice(1) };
      adds.push(cell);
      lastKind = "add";
      newNo = next(newNo);
    } else if (line.startsWith("-")) {
      const cell: SplitCell = { kind: "del", mark: "-", no: oldNo, text: line.slice(1) };
      dels.push(cell);
      lastKind = "del";
      oldNo = next(oldNo);
    } else {
      flush();
      const text = line.startsWith(" ") ? line.slice(1) : line;
      const left: SplitCell = { kind: "ctx", mark: " ", no: oldNo, text };
      const right: SplitCell = { kind: "ctx", mark: " ", no: newNo, text };
      rows.push({ type: "line", left, right });
      oldNo = next(oldNo);
      newNo = next(newNo);
    }
  }
  flush();
  return rows;
}
