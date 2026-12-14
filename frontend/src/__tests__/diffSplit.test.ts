import { describe, expect, it } from "vitest";
import { buildSplitRows } from "../diffSplit";

const HEAD = "--- a/config.txt\n+++ b/config.txt\n";

describe("buildSplitRows: 左右に並べた差分の組み立て", () => {
  it("空の差分は行を作らない", () => {
    expect(buildSplitRows("")).toEqual([]);
  });

  it("追加だけの行は、左を空きにして右に出す（行番号は新しい側）", () => {
    const rows = buildSplitRows(`${HEAD}@@ -1,2 +1,3 @@\n hostname SW-01\n+logging host 192.0.2.10\n interface Vlan1\n`);
    expect(rows.map((r) => r.type)).toEqual(["meta", "meta", "meta", "line", "line", "line"]);
    const add = rows[4];
    if (add.type !== "line") throw new Error("line ではない");
    expect(add.left).toEqual({ kind: "empty", mark: "", no: null, text: "" });
    expect(add.right).toEqual({ kind: "add", mark: "+", no: 2, text: "logging host 192.0.2.10" });
    const after = rows[5];
    if (after.type !== "line") throw new Error("line ではない");
    expect(after.left.no).toBe(2); // 古い側は追加ぶん進まない
    expect(after.right.no).toBe(3);
  });

  it("削除だけの行は、右を空きにして左に出す（行番号は古い側）", () => {
    const rows = buildSplitRows(`${HEAD}@@ -5,2 +5,1 @@\n-ip http server\n ip ssh version 2\n`);
    const del = rows[3];
    if (del.type !== "line") throw new Error("line ではない");
    expect(del.left).toEqual({ kind: "del", mark: "-", no: 5, text: "ip http server" });
    expect(del.right.kind).toBe("empty");
    const ctx = rows[4];
    if (ctx.type !== "line") throw new Error("line ではない");
    expect(ctx.left.no).toBe(6);
    expect(ctx.right.no).toBe(5);
  });

  it("置き換えは削除の塊と追加の塊を上から順に対にし、行数が違えば余りの反対側を空きにする", () => {
    const rows = buildSplitRows("@@ -1,3 +1,2 @@\n-snmp a\n-snmp b\n-snmp c\n+snmp x\n+snmp y\n");
    const lines = rows.filter((r) => r.type === "line");
    expect(lines).toHaveLength(3);
    const [l0, l1, l2] = lines.map((r) => (r.type === "line" ? r : null));
    expect([l0?.left.text, l0?.right.text]).toEqual(["snmp a", "snmp x"]);
    expect([l1?.left.text, l1?.right.text]).toEqual(["snmp b", "snmp y"]);
    expect([l2?.left.text, l2?.right.kind]).toEqual(["snmp c", "empty"]);
    expect(l2?.left.no).toBe(3);
  });

  it("削除より追加が多い置き換えは、余りの左を空きにする", () => {
    const rows = buildSplitRows("@@ -1,1 +1,3 @@\n-a\n+b\n+c\n+d\n");
    const lines = rows.filter((r) => r.type === "line");
    expect(lines).toHaveLength(3);
    expect(lines.map((r) => (r.type === "line" ? r.left.kind : ""))).toEqual(["del", "empty", "empty"]);
    expect(lines.map((r) => (r.type === "line" ? r.right.no : 0))).toEqual([1, 2, 3]);
  });

  it("複数の @@ ごとに行番号を振り直し、@@ の行は区切りとして出す", () => {
    const rows = buildSplitRows("@@ -1,1 +1,1 @@\n-a\n+b\n@@ -40,1 +50,1 @@\n-c\n+d\n");
    expect(rows.filter((r) => r.type === "meta").map((r) => (r.type === "meta" ? r.text : ""))).toEqual([
      "@@ -1,1 +1,1 @@", "@@ -40,1 +50,1 @@",
    ]);
    const last = rows[rows.length - 1];
    if (last.type !== "line") throw new Error("line ではない");
    expect(last.left.no).toBe(40);
    expect(last.right.no).toBe(50);
  });

  it("両側とも末尾に改行が無い置き換えは 1 行の対のままで、注記は塊のあとに側つきの区切りの行で出す", () => {
    const rows = buildSplitRows("@@ -1,1 +1,1 @@\n-end\n\\ No newline at end of file\n+end\n\\ No newline at end of file\n");
    expect(rows.map((r) => r.type)).toEqual(["meta", "line", "meta", "meta"]);
    expect(rows.slice(2)).toEqual([
      { type: "meta", text: "\\ No newline at end of file（A・古い側）" },
      { type: "meta", text: "\\ No newline at end of file（B・新しい側）" },
    ]);
  });

  it("伏せ字の行もそのまま出し、追加・削除の印を残す", () => {
    const rows = buildSplitRows("@@ -3,1 +3,1 @@\n-enable secret <伏せ字>\n+enable secret <伏せ字>\n");
    const r = rows[1];
    if (r.type !== "line") throw new Error("line ではない");
    expect(r.left.mark).toBe("-");
    expect(r.right.mark).toBe("+");
    expect(r.left.text).toBe("enable secret <伏せ字>");
  });

  it("最初の @@ より前の見出しと、設定の行が -- や ++ で始まる削除・追加を取り違えない", () => {
    const rows = buildSplitRows(`${HEAD}@@ -1,1 +1,1 @@\n--- banner\n+++ banner\n`);
    expect(rows[0]).toEqual({ type: "meta", text: "--- a/config.txt" });
    const r = rows[3];
    if (r.type !== "line") throw new Error("line ではない");
    expect(r.left.text).toBe("-- banner");
    expect(r.right.text).toBe("++ banner");
  });

  it("compare の差分の見出し（diff 行）の後は、次の @@ まで見出しとして扱う", () => {
    const rows = buildSplitRows("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n");
    expect(rows.map((r) => r.type)).toEqual(["meta", "meta", "meta", "meta", "line"]);
  });

  it("削除と追加の間に注記があっても対応は崩れず、注記は塊が終わった直後に出る", () => {
    const rows = buildSplitRows("@@ -1,2 +1,2 @@\n ctx\n-end old\n\\ No newline at end of file\n+end new\n+extra\n tail\n");
    expect(rows.map((r) => r.type)).toEqual(["meta", "line", "line", "line", "meta", "line"]);
    const [, , pair, rest] = rows;
    if (pair.type !== "line" || rest.type !== "line") throw new Error("line ではない");
    expect([pair.left.text, pair.right.text]).toEqual(["end old", "end new"]);
    expect([rest.left.kind, rest.right.text]).toEqual(["empty", "extra"]);
    expect(rows[4]).toEqual({ type: "meta", text: "\\ No newline at end of file（A・古い側）" });
  });

  it("変わらない行の注記は、その行の直後の区切りの行（追加側の注記は B と分かる）", () => {
    const ctx = buildSplitRows("@@ -1 +1 @@\n same\n\\ No newline at end of file\n");
    expect(ctx.map((r) => r.type)).toEqual(["meta", "line", "meta"]);
    expect(ctx[2]).toEqual({ type: "meta", text: "\\ No newline at end of file" });
    const add = buildSplitRows("@@ -1 +1,2 @@\n a\n+b\n\\ No newline at end of file\n");
    expect(add.map((r) => r.type)).toEqual(["meta", "line", "line", "meta"]);
    expect(add[3]).toEqual({ type: "meta", text: "\\ No newline at end of file（B・新しい側）" });
  });
});
