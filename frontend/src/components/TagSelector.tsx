import { useMemo, useState } from "react";

interface Taggable { id: string; is_active: boolean; tags?: string[]; }

/**
 * 「タグで選ぶ」（コンフィグ収集・コマンド実行の対象を、タグで選ぶ）。
 * 複数のタグを選び、すべてを持つ機器（AND）かどれかを持つ機器（OR）の、有効な機器だけを onPick に渡す。
 * 選んだ時点の機器の ID に展開するだけで、タグとの結び付きは保存しない（あとでタグを付けた機器は自動では入らない）。
 */
export default function TagSelector({ devices, onPick, disabled = false, ready = true, selected }: {
  devices: Taggable[]; onPick: (ids: string[]) => void; disabled?: boolean; ready?: boolean;
  selected?: Set<string>; // 呼び出し側の選択。手で変えて、タグで選んだ結果と違ってきたら「選択しました」を消す
}) {
  const [picked, setPicked] = useState<string[]>([]);
  const [mode, setMode] = useState<"all" | "any">("all");

  // 画面に出ている機器のタグと、持っている機器の数（有効な機器だけ数える）
  const counts = useMemo(() => {
    const m = new Map<string, number>();
    devices.forEach((d) => d.tags?.forEach((t) => m.set(t, (m.get(t) ?? 0) + (d.is_active ? 1 : 0))));
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0], "ja"));
  }, [devices]);
  if (counts.length === 0) return null;

  const matching = (tags: string[], m: "all" | "any") =>
    devices.filter((d) => d.is_active && tags.length > 0 && (m === "all"
      ? tags.every((t) => d.tags?.includes(t)) : tags.some((t) => d.tags?.includes(t))));
  const apply = (tags: string[], m: "all" | "any") => {
    setPicked(tags);
    setMode(m);
    if (tags.length) onPick(matching(tags, m).map((d) => d.id));
  };
  const hits = matching(picked.filter((t) => counts.some(([n]) => n === t)), mode);

  const stillPicked = !selected || (selected.size === hits.length && hits.every((d) => selected.has(d.id)));
  return (
    <div className="tag-selector" style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 8 }}>
      <select value="" disabled={disabled || !ready} aria-label="タグで選ぶ" style={{ width: 200 }}
        onChange={(e) => { if (e.target.value) apply([...picked, e.target.value], mode); }}>
        <option value="">タグで選ぶ…</option>
        {counts.filter(([t]) => !picked.includes(t)).map(([t, n]) => <option key={t} value={t}>{t}（{n}）</option>)}
      </select>
      {picked.length > 0 && (
        <>
          <span role="group" className="tag-chips tag-filter-active" aria-label="選んだタグ">
            {picked.map((t) => (
              <span key={t} className="tag-chip">
                {t}
                <button type="button" className="tag-chip-x" aria-label={`タグ「${t}」を外す`} disabled={disabled}
                  onClick={() => apply(picked.filter((x) => x !== t), mode)}>×</button>
              </span>
            ))}
          </span>
          {picked.length > 1 && (
            <select value={mode} disabled={disabled} aria-label="タグの組み合わせ" style={{ width: "auto" }}
              onChange={(e) => apply(picked, e.target.value as "all" | "any")}>
              <option value="all">すべてを持つ（AND）</option>
              <option value="any">どれかを持つ（OR）</option>
            </select>
          )}
          <span className="topo-muted topo-small" role="status">
            {stillPicked ? `該当 ${hits.length} 台（有効な機器）を選択しました` : `該当は ${hits.length} 台です（選択は手で変えています）`}
          </span>
          <span className="topo-muted topo-small">
            選んだ時点の機器です。あとでタグを付けた機器は自動では入りません。
          </span>
        </>
      )}
    </div>
  );
}

export interface TagRef { id: string; name: string; }
/** GET /devices/tags の 1 行。機器 0 台でも、設定から参照されていれば出る（setting_count はその数） */
export interface TagCount { id: string; name: string; device_count: number; setting_count?: number; }

/**
 * 設定（メンテナンス時間帯・スケジュール・通知設定）の対象に、タグを保存して使う選び方。
 * 上の TagSelector（選んだ時点の機器に展開するだけ）と違い、タグそのものを保存する。使うとき（時間帯の判定・
 * スケジュールの実行・通知の送信）に、その時点でタグが付いている機器が対象になる。複数のタグは「どれかが付いている機器（OR）」に固定。
 * candidates は GET /devices/tags（機器に付いているタグと、機器 0 台でも設定から参照されているタグ。外したあとでも選び直せる）。
 * value は、いま保存している（または選んだ）タグ。
 */
export function SavedTagSelector({ candidates, value, onChange, disabled = false, label = "対象のタグ" }: {
  candidates: TagCount[]; value: TagRef[]; onChange: (v: TagRef[]) => void; disabled?: boolean; label?: string;
}) {
  const picked = new Set(value.map((t) => t.id));
  const count = (id: string) => candidates.find((c) => c.id === id)?.device_count ?? 0;
  return (
    <div className="tag-selector saved-tag-selector" style={{ marginTop: 6 }}>
      <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
        <select value="" disabled={disabled} aria-label={`${label}を追加`} style={{ width: 220 }}
          onChange={(e) => {
            const t = candidates.find((c) => c.id === e.target.value);
            if (t) onChange([...value, { id: t.id, name: t.name }]);
          }}>
          <option value="">{candidates.length ? "タグを追加…" : "タグがありません（デバイス管理で機器に付けます）"}</option>
          {candidates.filter((c) => !picked.has(c.id)).map((c) => (
            <option key={c.id} value={c.id}>{c.name}（{c.device_count} 台）</option>
          ))}
        </select>
        {value.length > 0 && (
          <span role="group" className="tag-chips tag-filter-active" aria-label={label}>
            {value.map((t) => (
              <span key={t.id} className="tag-chip" title={`いま ${count(t.id)} 台に付いています`}>
                {t.name}
                <button type="button" className="tag-chip-x" aria-label={`タグ「${t.name}」を外す`} disabled={disabled}
                  onClick={() => onChange(value.filter((x) => x.id !== t.id))}>×</button>
              </span>
            ))}
          </span>
        )}
      </div>
      <p className="topo-muted topo-small" style={{ marginTop: 4 }}>
        タグを保存します。使うときに、その時点でタグが付いている機器が対象になります（あとでタグを付けた機器も入り、外した機器は外れます）。
        複数のタグは、どれか 1 つでも付いている機器が対象です。
      </p>
    </div>
  );
}
