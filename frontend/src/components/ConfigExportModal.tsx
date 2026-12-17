import { useEffect, useState } from "react";
import { api, errorMessage } from "../api/client";
import { downloadFilePost } from "../fileDownload";
import RedactedNote from "./RedactedNote";
import { useModalA11y } from "../useModal";

interface Group { id: string; name: string; device_count: number; }
interface Device { id: string; name: string; group_name: string | null; }
type Scope = "all" | "groups" | "devices";

const NONE = "none"; // 未分類（backend の ExportRequest.group_ids と同じ）
const EXPORT_TIMEOUT_MS = 10 * 60 * 1000; // 台数が多いと時間がかかるため、通常の 30 秒より長く待つ

/** 最新のコンフィグをまとめて ZIP で保存する（POST /api/configs/export）。1 台分の保存と同じく、認証つきで受け取って保存する */
export default function ConfigExportModal({ devices, onClose }: { devices: Device[]; onClose: () => void }) {
  const [scope, setScope] = useState<Scope>("all");
  const [groups, setGroups] = useState<Group[]>([]);
  const [groupIds, setGroupIds] = useState<string[]>([]);
  const [deviceIds, setDeviceIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const dlg = useModalA11y(onClose, busy);
  const [error, setError] = useState("");

  useEffect(() => {
    api.get<Group[]>("/device-groups/").then((r) => setGroups(r.data)).catch(() => undefined);
  }, []);

  const toggle = (list: string[], set: (v: string[]) => void, id: string) =>
    set(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  const ungrouped = devices.filter((d) => !d.group_name).length;
  const ready = scope === "all" || (scope === "groups" ? groupIds.length > 0 : deviceIds.length > 0);

  const run = async () => {
    setBusy(true);
    setError("");
    try {
      await downloadFilePost("/configs/export", {
        scope, group_ids: scope === "groups" ? groupIds : [], device_ids: scope === "devices" ? deviceIds : [],
      }, "netconfig-configs.zip", EXPORT_TIMEOUT_MS);
      onClose();
    } catch (e) {
      // blob で受けたエラーは JSON に読み直してある（downloadFilePost）。429・413・422 は文言をそのまま出す
      setError(errorMessage(e, "まとめて保存できませんでした"));
      setBusy(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={busy ? undefined : onClose}>
      <div ref={dlg} className="modal cmp-modal" role="dialog" aria-label="コンフィグをまとめて保存" onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">コンフィグをまとめて保存（ZIP）</p>
        <p className="hist-note">
          選んだ機器の最新のコンフィグを、機器ごとに 1 ファイルにして ZIP でダウンロードします（グループ名のフォルダーに分かれます）。
          一度も収集していない機器は、ZIP の中の一覧（_一覧.csv）に「コンフィグなし」と載ります。保存したことは監査ログに残ります。
        </p>
        <p className="form-error" data-testid="export-warning" style={{ color: "var(--color-warn, #e0a030)" }}>
          コンフィグには、パスワードのハッシュ・SNMP コミュニティ名などが含まれます。取り出したファイルの扱いに注意してください。
        </p>
        <RedactedNote />
        <div className="form-group" role="radiogroup" aria-label="対象">
          {([["all", `すべての機器（${devices.length} 台）`], ["groups", "機器グループを選ぶ"], ["devices", "機器を選ぶ"]] as const).map(([v, label]) => (
            <label key={v} className="form-check" style={{ marginBottom: 4 }}>
              <input type="radio" name="export-scope" checked={scope === v} onChange={() => setScope(v)} /> {label}
            </label>
          ))}
        </div>
        {scope === "groups" && (
          <div className="cmp-platforms" aria-label="機器グループ">
            {groups.map((g) => (
              <label key={g.id} className="form-check">
                <input type="checkbox" checked={groupIds.includes(g.id)} onChange={() => toggle(groupIds, setGroupIds, g.id)} />
                {g.name}（{g.device_count} 台）
              </label>
            ))}
            <label className="form-check">
              <input type="checkbox" checked={groupIds.includes(NONE)} onChange={() => toggle(groupIds, setGroupIds, NONE)} />
              未分類（{ungrouped} 台）
            </label>
          </div>
        )}
        {scope === "devices" && (
          <div className="cmp-platforms" aria-label="機器">
            {devices.map((d) => (
              <label key={d.id} className="form-check">
                <input type="checkbox" checked={deviceIds.includes(d.id)} onChange={() => toggle(deviceIds, setDeviceIds, d.id)} />
                {d.name}{d.group_name ? `（${d.group_name}）` : ""}
              </label>
            ))}
          </div>
        )}
        {busy && <p className="hist-note" role="status">ZIP を作っています。台数が多いときは時間がかかります...</p>}
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="btn-row">
          <button className="btn" onClick={onClose} disabled={busy}>キャンセル</button>
          <button className="btn btn-primary" onClick={run} disabled={busy || !ready}>
            {busy ? "作成中..." : "ダウンロード"}
          </button>
        </div>
      </div>
    </div>
  );
}
