import { useEffect, useMemo, useState } from "react";
import { api, errorMessage } from "../api/client";
import TagInput from "./TagInput";

/**
 * 選んだ機器に、タグをまとめて付ける・外す（管理者）。デバイス管理の「選択」の操作に並べる。
 * 上限（1 台 10 個）を超える機器があるときは、サーバーが何も変えずに断り、その機器の名前を返す
 */
export default function TagBulkBar({ deviceIds, tagsOf, onDone }: {
  deviceIds: string[]; tagsOf: (id: string) => string[]; onDone: (message: string) => void;
}) {
  const [add, setAdd] = useState<string[]>([]);
  const [remove, setRemove] = useState<string[]>([]);
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [pendingAdd, setPendingAdd] = useState(false); // 確定できていない入力が残っている（付ける側・外す側で別に持つ）
  const [pendingRemove, setPendingRemove] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    api.get<{ name: string }[]>("/devices/tags").then((r) => setSuggestions(r.data.map((t) => t.name))).catch(() => undefined);
  }, []);
  // 外すタグの候補: 選んだ機器に付いているタグ
  const onSelected = useMemo(() => [...new Set(deviceIds.flatMap(tagsOf))].sort((a, b) => a.localeCompare(b, "ja")), [deviceIds, tagsOf]);

  const apply = async (kind: "add" | "remove") => {
    const tags = kind === "add" ? add : remove;
    if (!tags.length || !deviceIds.length || (kind === "add" ? pendingAdd : pendingRemove)) return;
    setBusy(true);
    setError("");
    try {
      await api.post("/devices/tags/bulk", { device_ids: deviceIds, [kind]: tags });
      onDone(`${deviceIds.length}台にタグ${tags.map((t) => `「${t}」`).join("")}を${kind === "add" ? "付けました" : "外しました"}。`);
      if (kind === "add") setAdd([]); else setRemove([]); // 実行した側の入力だけ消す
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const none = deviceIds.length === 0;
  return (
    <div className="tag-bulk" style={{ flexBasis: "100%", display: "flex", flexWrap: "wrap", alignItems: "flex-start", gap: 12 }}>
      <div style={{ minWidth: 260, flex: 1 }}>
        <label className="form-label" htmlFor="bulk-tag-add">選んだ機器にタグを付ける</label>
        <div style={{ display: "flex", gap: 6, alignItems: "flex-start" }}>
          <div style={{ flex: 1 }}>
            <TagInput id="bulk-tag-add" value={add} onChange={setAdd} suggestions={suggestions} disabled={busy} onPendingChange={setPendingAdd} />
          </div>
          <button className="btn btn-primary" disabled={none || busy || pendingAdd || !add.length} onClick={() => apply("add")}>付ける</button>
        </div>
      </div>
      <div style={{ minWidth: 260, flex: 1 }}>
        <label className="form-label" htmlFor="bulk-tag-remove">選んだ機器からタグを外す</label>
        <div style={{ display: "flex", gap: 6, alignItems: "flex-start" }}>
          <div style={{ flex: 1 }}>
            <TagInput id="bulk-tag-remove" value={remove} onChange={setRemove} suggestions={onSelected} disabled={busy} onPendingChange={setPendingRemove} />
          </div>
          <button className="btn btn-danger" disabled={none || busy || pendingRemove || !remove.length} onClick={() => apply("remove")}>外す</button>
        </div>
      </div>
      {error && <p className="form-error" role="alert" style={{ flexBasis: "100%", margin: 0 }}>{error}</p>}
    </div>
  );
}
