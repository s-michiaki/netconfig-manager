import { describe, expect, it } from "vitest";
import { allocateRender, buildSections, filterDevices, mergeStatus, PAGE_SIZE, selectedOutside, UNGROUPED } from "../devicesView";

const dev = (id: string, group: string | null, extra: Partial<Parameters<typeof filterDevices>[0][number]> = {}) => ({
  id, name: id, hostname: `192.0.2.${id.length}`, description: null, model: null, serial_number: null, os_version: null,
  location: null, owner: null, group_id: group, tags: [] as string[], ...extra,
});
const groups = [
  { id: "g1", name: "拠点A", description: null, color: null },
  { id: "g2", name: "拠点B", description: "説明", color: "#fff" },
];

describe("filterDevices: 絞り込み", () => {
  const list = [
    dev("a1", "g1", { tags: ["本番", "DMZ"], model: "ModelX" }),
    dev("a2", "g1", { tags: ["本番"], location: "本社 3F" }),
    dev("b1", "g2", { owner: "ネットワーク担当" }),
    dev("n1", null, { serial_number: "SN-0001" }),
  ];
  const none = { groupFilter: "", tagFilter: [] as string[], query: "" };

  it("条件なしなら全部（同じ順）", () => {
    expect(filterDevices(list, none).map((d) => d.id)).toEqual(["a1", "a2", "b1", "n1"]);
  });
  it("グループ・未分類で絞る", () => {
    expect(filterDevices(list, { ...none, groupFilter: "g1" }).map((d) => d.id)).toEqual(["a1", "a2"]);
    expect(filterDevices(list, { ...none, groupFilter: UNGROUPED }).map((d) => d.id)).toEqual(["n1"]);
  });
  it("タグは AND（選んだすべてを持つ機器）", () => {
    expect(filterDevices(list, { ...none, tagFilter: ["本番"] }).map((d) => d.id)).toEqual(["a1", "a2"]);
    expect(filterDevices(list, { ...none, tagFilter: ["本番", "DMZ"] }).map((d) => d.id)).toEqual(["a1"]);
  });
  it("検索語は名前・IP・モデル・S/N・設置場所・担当を、大文字小文字と前後の空白を問わずに探す", () => {
    expect(filterDevices(list, { ...none, query: "  modelx " }).map((d) => d.id)).toEqual(["a1"]);
    expect(filterDevices(list, { ...none, query: "3F" }).map((d) => d.id)).toEqual(["a2"]);
    expect(filterDevices(list, { ...none, query: "担当" }).map((d) => d.id)).toEqual(["b1"]);
    expect(filterDevices(list, { ...none, query: "sn-0001" }).map((d) => d.id)).toEqual(["n1"]);
    expect(filterDevices(list, { ...none, query: "存在しない" })).toEqual([]);
  });
  it("条件は重ねて効く", () => {
    expect(filterDevices(list, { groupFilter: "g1", tagFilter: ["本番"], query: "3f" }).map((d) => d.id)).toEqual(["a2"]);
  });
});

describe("buildSections: グループ別の組み立て（1 回の走査）", () => {
  const visible = [dev("a1", "g1"), dev("n1", null), dev("a2", "g1"), dev("x", "gone")];

  it("グループの順 → 未分類。機器は元の順のまま。存在しないグループの機器は出さない", () => {
    const s = buildSections(groups, visible, "", false);
    expect(s.map((x) => [x.key, x.devices.map((d) => d.id)])).toEqual([
      ["g1", ["a1", "a2"]], ["g2", []], [UNGROUPED, ["n1"]],
    ]);
  });
  it("絞り込んでいないときだけ、空のグループも出す。絞り込み中は 0 台を出さない", () => {
    expect(buildSections(groups, visible, "", true).map((x) => x.key)).toEqual(["g1", UNGROUPED]);
    expect(buildSections(groups, [], "", false).map((x) => x.key)).toEqual(["g1", "g2"]); // 未分類は空なら出さない
  });
  it("グループで絞ると、そのセクションだけ", () => {
    expect(buildSections(groups, visible, "g1", false).map((x) => x.key)).toEqual(["g1"]);
    expect(buildSections(groups, visible, UNGROUPED, false).map((x) => x.key)).toEqual([UNGROUPED]);
  });
  it("1000 台でも、グループ数が多くても全体を 1 回で振り分ける（件数の合計が合う）", () => {
    const many = Array.from({ length: 50 }, (_, i) => ({ id: `g${i}`, name: `G${i}`, description: null, color: null }));
    const all = Array.from({ length: 1000 }, (_, i) => dev(`d${i}`, i % 7 === 0 ? null : `g${i % 50}`));
    const s = buildSections(many, all, "", false);
    expect(s.reduce((n, x) => n + x.devices.length, 0)).toBe(1000);
  });
});

describe("allocateRender: 段階表示の割り当て", () => {
  const secs = [
    { key: "a", devices: new Array(150) }, { key: "b", devices: new Array(250) }, { key: "c", devices: new Array(600) },
  ];
  it("先頭から limit 台まで。見出しをまたいで続く", () => {
    expect(allocateRender(secs, [], PAGE_SIZE)).toEqual({ counts: { a: 150, b: 50, c: 0 }, total: 1000, rendered: 200, shownSections: 2 });
    expect(allocateRender(secs, [], 400).counts).toEqual({ a: 150, b: 250, c: 0 });
    expect(allocateRender(secs, [], 5000)).toEqual({ counts: { a: 150, b: 250, c: 600 }, total: 1000, rendered: 1000, shownSections: 3 });
  });
  it("途中までしか描かないセクションより後ろは、見出しも出さない（shownSections）", () => {
    expect(allocateRender(secs, [], 100).shownSections).toBe(1); // a の途中
    expect(allocateRender(secs, [], 150).shownSections).toBe(1); // a をちょうど描き切り、続きは b 以降
    expect(allocateRender(secs, [], 151).shownSections).toBe(2);
    expect(allocateRender(secs, [], 400).shownSections).toBe(2);
    expect(allocateRender(secs, [], 401).shownSections).toBe(3);
  });
  it("途中より前の折りたたみは見出しを出し、続きが無ければ後ろの折りたたみも出す", () => {
    expect(allocateRender(secs, ["a"], 100).shownSections).toBe(2); // a は見出しだけ、b の途中まで
    expect(allocateRender(secs, ["c"], 5000).shownSections).toBe(3); // 続きなし: 全部
  });
  it("折りたたみは 0 台で、台数の合計にも枠にも数えない", () => {
    expect(allocateRender(secs, ["a"], PAGE_SIZE)).toEqual({ counts: { a: 0, b: 200, c: 0 }, total: 850, rendered: 200, shownSections: 2 });
  });
});

describe("mergeStatus: 収集の状態の使い回し", () => {
  const st = (active: Record<string, { state: string; seconds: number }>, last: Record<string, { status: string }> = {}) =>
    ({ active, last, available: true });

  it("前回が無ければそのまま", () => {
    const n = st({ a: { state: "running", seconds: 1 } });
    expect(mergeStatus(null, n)).toBe(n);
  });
  it("中身が同じなら、前回のオブジェクト自体を返す（画面を更新しない）", () => {
    const p = st({ a: { state: "running", seconds: 1 } }, { b: { status: "success" } });
    const n = st({ a: { state: "running", seconds: 1 } }, { b: { status: "success" } });
    expect(mergeStatus(p, n)).toBe(p);
  });
  it("変わった機器だけ新しい値にし、同じ機器は前回の値を使い回す", () => {
    const p = st({ a: { state: "running", seconds: 1 }, b: { state: "queued", seconds: 0 } });
    const n = st({ a: { state: "running", seconds: 2 }, b: { state: "queued", seconds: 0 } });
    const m = mergeStatus(p, n);
    expect(m).not.toBe(p);
    expect(m.active.a).toBe(n.active.a);
    expect(m.active.b).toBe(p.active.b);
  });
  it("機器が増えた・減った・available が変わったときも反映する", () => {
    const p = st({ a: { state: "queued", seconds: 0 } });
    expect(Object.keys(mergeStatus(p, st({})).active)).toEqual([]);
    expect(Object.keys(mergeStatus(p, st({ a: { state: "queued", seconds: 0 }, c: { state: "queued", seconds: 0 } })).active)).toEqual(["a", "c"]);
    expect(mergeStatus(p, { ...p, available: false }).available).toBe(false);
  });
});

describe("selectedOutside: 選択のうち、いまの絞り込みの外の機器", () => {
  it("見えている機器は含めず、見えていない選択だけを返す", () => {
    expect(selectedOutside(new Set(["a", "b", "z"]), [{ id: "a" }, { id: "b" }, { id: "c" }])).toEqual(["z"]);
    expect(selectedOutside(new Set(), [{ id: "a" }])).toEqual([]);
    expect(selectedOutside(new Set(["a"]), [])).toEqual(["a"]);
  });
});

describe("buildSections: 一覧に無いグループの機器", () => {
  it("既定では出さない（削除済みのグループの機器など）", () => {
    expect(buildSections([], [{ group_id: "gone" }], "", false).flatMap((x) => x.devices)).toEqual([]);
  });

  it("グループの一覧を取得できなかったとき（orphansToUngrouped）は、機器は未分類に入れて消さない", () => {
    const s = buildSections([], [{ group_id: "gone" }, { group_id: null }], "", false, true);
    expect(s.map((x) => [x.key, x.devices.length])).toEqual([[UNGROUPED, 2]]);
  });
});
