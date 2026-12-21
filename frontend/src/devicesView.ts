// デバイス管理の一覧の「組み立て」の純粋な関数（絞り込み・グループ別の振り分け・段階表示の件数）。
// 画面（pages/DevicesPage.tsx）から切り出してあり、単体テストできる。

export const UNGROUPED = "__none__"; // 絞り込み・折りたたみでの「未分類」の識別子
export const MAX_BULK_DEVICES = 1000; // 一括の操作（タグの付け外し・グループの移動）で 1 回に選べる台数。backend の device_ids の上限と同じ値
export const BULK_LIMIT_MESSAGE = `一度に操作できるのは ${MAX_BULK_DEVICES} 台までです。絞り込んで分けてください`;
export const PAGE_SIZE = 200; // 段階表示のしきい値と、1 回に足す件数（台）

/** 絞り込みに使う機器の項目 */
export interface FilterableDevice {
  id: string;
  name: string;
  hostname: string;
  description: string | null;
  model: string | null;
  serial_number: string | null;
  os_version: string | null;
  location: string | null;
  owner: string | null;
  group_id: string | null;
  tags: string[];
}

// 検索の対象の文字列（小文字）は機器ごとに 1 回だけ作る（入力のたびに全台分を作り直さない）
const haystacks = new WeakMap<object, string>();
function haystackOf(d: FilterableDevice): string {
  let h = haystacks.get(d);
  if (h === undefined) {
    h = `${d.name} ${d.hostname} ${d.description ?? ""} ${d.model ?? ""} ${d.serial_number ?? ""} ${d.os_version ?? ""} ${d.location ?? ""} ${d.owner ?? ""}`
      .toLowerCase();
    haystacks.set(d, h);
  }
  return h;
}

/** グループ・タグ（すべてを持つ機器＝AND）・検索語で機器を絞り込む。query は前後の空白と大文字小文字を問わない */
export function filterDevices<T extends FilterableDevice>(
  devices: T[], opts: { groupFilter: string; tagFilter: string[]; query: string },
): T[] {
  const { groupFilter, tagFilter } = opts;
  const q = opts.query.trim().toLowerCase();
  return devices.filter((d) => {
    if (groupFilter === UNGROUPED ? d.group_id : groupFilter && d.group_id !== groupFilter) return false;
    if (tagFilter.some((t) => !d.tags.includes(t))) return false;
    return !q || haystackOf(d).includes(q);
  });
}

export interface SectionGroup { id: string; name: string; description: string | null; color: string | null; }
export interface Section<T, G extends SectionGroup> {
  key: string; name: string; description: string | null; color: string | null; group: G | null; devices: T[];
}

/**
 * グループ別の表示の組み立て: グループ（渡された順）→ 未分類。機器の全体を 1 回なでて振り分ける。
 * 未分類と、絞り込みで 0 台になったグループは出さない（空のグループは、絞り込んでいないときだけ出す）
 */
export function buildSections<T extends { group_id: string | null }, G extends SectionGroup>(
  groups: G[], visible: T[], groupFilter: string, narrowed: boolean, orphansToUngrouped = false,
): Section<T, G>[] {
  const buckets = new Map<string, T[]>();
  for (const g of groups) buckets.set(g.id, []);
  buckets.set(UNGROUPED, []);
  // 一覧に無いグループの機器は、既定では出さない。orphansToUngrouped（グループの一覧を取得できなかったとき）は未分類へ入れる
  for (const d of visible) {
    buckets.get(orphansToUngrouped && d.group_id && !buckets.has(d.group_id) ? UNGROUPED : d.group_id ?? UNGROUPED)?.push(d);
  }
  const all: Section<T, G>[] = [
    ...groups.map((g) => ({ key: g.id, name: g.name, description: g.description, color: g.color, group: g, devices: buckets.get(g.id) ?? [] })),
    { key: UNGROUPED, name: "未分類", description: null, color: null, group: null, devices: buckets.get(UNGROUPED) ?? [] },
  ];
  return all
    .filter((s) => !groupFilter || groupFilter === s.key)
    .filter((s) => s.devices.length || (s.group && !narrowed));
}

/**
 * 段階表示の割り当て: 折りたたんでいないセクションの先頭から、合計 limit 台までを描く。
 * counts[key] は、そのセクションで先頭から描く台数（折りたたみは 0）。total は描ける機器の合計。
 * shownSections は、見出しを出すセクションの数（先頭から）。まだ続きがあるときは、最後にカードを描いたセクションまで
 * （それより後ろは、続きを足すまで見出しも出さない）。続きが無ければ全部
 */
export function allocateRender(
  sections: { key: string; devices: unknown[] }[], collapsed: string[], limit: number,
): { counts: Record<string, number>; total: number; rendered: number; shownSections: number } {
  const counts: Record<string, number> = {};
  let left = limit;
  let total = 0;
  let lastDrawn = -1;
  sections.forEach((s, i) => {
    if (collapsed.includes(s.key)) { counts[s.key] = 0; return; }
    const n = Math.min(s.devices.length, Math.max(left, 0));
    counts[s.key] = n;
    if (n > 0) lastDrawn = i;
    left -= n;
    total += s.devices.length;
  });
  const rendered = Math.min(total, limit);
  return { counts, total, rendered, shownSections: rendered < total ? lastDrawn + 1 : sections.length };
}

// ---- 収集の状態（GET /devices/collect-status）の更新で、変わっていない機器のオブジェクトを使い回す
export interface StatusLike<A, L> { active: Record<string, A>; last: Record<string, L>; available: boolean; }

function shallowSame(a: object, b: object): boolean {
  const ka = Object.keys(a) as (keyof typeof a)[];
  return ka.length === Object.keys(b).length && ka.every((k) => a[k] === (b as typeof a)[k]);
}
function reuse<V extends object>(prev: Record<string, V>, next: Record<string, V>): { value: Record<string, V>; same: boolean } {
  let same = Object.keys(prev).length === Object.keys(next).length;
  const value: Record<string, V> = {};
  for (const [id, v] of Object.entries(next)) {
    const p = prev[id];
    if (p && shallowSame(p, v)) value[id] = p;
    else { value[id] = v; same = false; }
  }
  return { value, same };
}

/**
 * 新しい収集の状態を、前回と比べて、中身が同じ機器の分は前回のオブジェクトのまま返す
 * （カードの memo が効くように）。まったく同じなら前回のオブジェクト自体を返し、画面を描き直さない
 */
export function mergeStatus<A extends object, L extends object>(prev: StatusLike<A, L> | null, next: StatusLike<A, L>): StatusLike<A, L> {
  if (!prev) return next;
  const a = reuse(prev.active, next.active);
  const l = reuse(prev.last, next.last);
  if (a.same && l.same && prev.available === next.available) return prev;
  return { active: a.value, last: l.value, available: next.available };
}

/** 選択のうち、いまの絞り込みの結果（visible）に含まれない機器の ID */
export function selectedOutside(selected: ReadonlySet<string>, visible: { id: string }[]): string[] {
  if (!selected.size) return [];
  const inside = new Set(visible.map((d) => d.id));
  return [...selected].filter((id) => !inside.has(id));
}

/** 絞り込みの外にある機器を含む一括操作の前に出す確認の文 */
export function outsideConfirmMessage(n: number): string {
  return `絞り込みの外の ${n} 台を含みます。このまま実行しますか？`;
}
