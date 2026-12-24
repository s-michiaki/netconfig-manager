import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errorMessage } from "../api/client";
import { runCollect, type JobPatch, type JobState } from "../collectRun";
import { usePlatforms } from "../platforms";
import HelpLink from "../components/HelpLink";
import TagSelector from "../components/TagSelector";

interface Device { id: string; name: string; hostname: string; platform: string; is_active: boolean; group_id: string | null; group_name: string | null; tags?: string[]; }
interface Group { id: string; name: string; }
const UNGROUPED = "__none__";

interface Job { device: Device; taskId?: string; state: JobState; message?: string; }

const FINISHED: JobState[] = ["success", "unchanged", "failed"]; // abandoned（確認の打ち切り）は、終わった件数に数えない

const ICON: Record<JobState, string> = {
  queued: "⏳", running: "🔄", retry: "🔁", success: "✅", unchanged: "➖", failed: "❌", abandoned: "⌛",
};

function describe(job: Job): string {
  switch (job.state) {
    case "queued": return job.message ?? "キュー投入済み";
    case "running": return "収集中";
    case "retry": return `リトライ待ち${job.message ? `（${job.message}）` : ""}`;
    case "success": return job.message ? `完了 — 新しい世代を保存 ${job.message}` : "完了";
    case "unchanged": return "完了 — 変更なし";
    case "failed": return `失敗 — ${job.message ?? "不明なエラー"}`;
    case "abandoned": return job.message ?? "確認を打ち切りました";
  }
}

/** 機器の表の 1 行。memo にしてあり、選択が変わっていない行は描き直さない（機器が数百台あっても、1 つ選ぶたびに全行を描き直さない） */
const DeviceRow = memo(function DeviceRow({ d, checked, running, platformLabel, onToggle }: {
  d: Device; checked: boolean; running: boolean; platformLabel: (id: string) => string; onToggle: (id: string) => void;
}) {
  return (
    <tr style={d.is_active ? undefined : { opacity: 0.5 }}>
      <td>
        <input
          type="checkbox"
          aria-label={`${d.name} を収集の対象にする`}
          checked={checked}
          onChange={() => onToggle(d.id)}
          disabled={running || !d.is_active}
          title={d.is_active ? undefined : "無効な機器は収集しません（機器の設定で有効にしてください）"}
        />
      </td>
      <td style={{ fontWeight: 500 }}>{d.name}{d.group_name && <span className="topo-muted topo-small"> · {d.group_name}</span>}</td>
      <td className="mono" style={{ fontSize: 12, color: "var(--color-muted)" }}>{d.hostname}</td>
      <td style={{ fontSize: 12, color: "var(--color-muted)" }}>{platformLabel(d.platform)}</td>
    </tr>
  );
});

export default function CollectPage() {
  const { label: platformLabel } = usePlatforms();
  const [devices, setDevices] = useState<Device[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [groupFilter, setGroupFilter] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [jobs, setJobs] = useState<Job[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const mounted = useRef(true);
  const [posted, setPosted] = useState({ done: 0, total: 0 }); // 収集の依頼を出し終えた台数
  const runId = useRef(0); // 収集の実行ごとの連番（新しく始めた・画面を離れたあとは、前の実行の更新を捨てる）

  useEffect(() => {
    mounted.current = true;
    api
      .get<Device[]>("/devices/")
      .then((r) => {
        setDevices(r.data);
        setSelected(new Set(r.data.filter((d) => d.is_active).map((d) => d.id)));
      })
      .catch((e) => setError(errorMessage(e)));
    api.get<Group[]>("/device-groups/").then((r) => setGroups(r.data)).catch(() => undefined);
    return () => {
      mounted.current = false;
    };
  }, []);

  // 選んだグループの機器（機器とグループが変わらない間は同じ配列。選択を切り替えても作り直さない）
  const shown = useMemo(
    () => devices.filter((d) => !groupFilter || (groupFilter === UNGROUPED ? !d.group_id : d.group_id === groupFilter)),
    [devices, groupFilter],
  );

  const toggleAll = (checked: boolean) => {
    // 絞り込み中は表示している機器だけを対象にする。無効な機器は収集しない（API も 409 で断る）ので選ばない
    setSelected((prev) => {
      const next = new Set(prev);
      shown.filter((d) => d.is_active).forEach((d) => (checked ? next.add(d.id) : next.delete(d.id)));
      return next;
    });
  };

  /** グループを選ぶと、そのグループの有効な機器だけを選択状態にする */
  const pickGroup = (g: string) => {
    setGroupFilter(g);
    if (g) setSelected(new Set(devices.filter((d) => d.is_active && (g === UNGROUPED ? !d.group_id : d.group_id === g)).map((d) => d.id)));
  };

  const toggleDevice = useCallback((id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  /** 機器ごとの更新をまとめて 1 回で反映する（変わった機器だけ新しいオブジェクトにする） */
  const applyPatches = useCallback((patches: Map<string, JobPatch>) => {
    setJobs((prev) => {
      let changed = false;
      const next = prev.map((j) => {
        const p = patches.get(j.device.id);
        if (!p) return j;
        const state = p.state ?? j.state;
        const message = "message" in p ? p.message : j.message;
        const taskId = p.taskId ?? j.taskId;
        if (state === j.state && message === j.message && taskId === j.taskId) return j;
        changed = true;
        return { ...j, state, message, taskId };
      });
      return changed ? next : prev;
    });
  }, []);

  const startCollect = async () => {
    if (selected.size === 0) return;
    const targets = shown.filter((d) => d.is_active && selected.has(d.id)); // 絞り込み中は表示している機器だけ
    const run = ++runId.current;
    setRunning(true);
    setError("");
    setPosted({ done: 0, total: targets.length });
    setJobs(targets.map((device) => ({ device, state: "queued" })));
    // 画面を離れても、依頼は最後の機器まで出す（止めるのは画面の更新だけ）
    try {
      await runCollect(targets, {
        isAlive: () => mounted.current && run === runId.current,
        apply: applyPatches,
        posted: (done, total) => setPosted((p) => (p.done === done && p.total === total ? p : { done, total })),
      });
    } finally {
      if (mounted.current && run === runId.current) setRunning(false); // 例外で終わっても、開始ボタンを戻す
    }
  };

  const finished = jobs.filter((j) => FINISHED.includes(j.state)).length;
  const progress = jobs.length ? Math.round((finished / jobs.length) * 100) : 0;
  const failed = jobs.filter((j) => j.state === "failed").length;
  const abandoned = jobs.filter((j) => j.state === "abandoned").length;
  const doneText = abandoned
    ? `確認を打ち切り ${abandoned} 件${failed ? `（失敗 ${failed} 件）` : ""}`
    : failed ? `完了（失敗 ${failed} 件）` : "完了";

  return (
    <div className="page">
      <div className="page-header">
        <span className="page-title">コンフィグ収集<HelpLink topic="collect" /></span>
        <button className="btn btn-primary" onClick={startCollect} disabled={running || !shown.some((d) => d.is_active && selected.has(d.id))}>
          {running ? "収集中..." : "▶ 収集開始"}
        </button>
      </div>

      <div className="page-body">
        {error && <p className="form-error">{error}</p>}
        {jobs.length > 0 && (
          <div className="card" style={{ marginBottom: 16, display: "flex", alignItems: "center", gap: 12 }}>
            <span style={{ fontSize: 12, color: "var(--color-muted)", whiteSpace: "nowrap" }}>
              {running && posted.done < posted.total ? `依頼済み ${posted.done} / ${posted.total} 台` : running ? "収集中..." : doneText}
            </span>
            <div className="progress-wrap">
              <div className="progress-bar" style={{ width: `${progress}%` }} />
            </div>
            <span style={{ fontSize: 12, fontWeight: 600, whiteSpace: "nowrap" }}>
              {finished}/{jobs.length}
            </span>
          </div>
        )}

        <div style={{ display: "grid", gridTemplateColumns: "1fr 360px", gap: 16 }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
              <p className="section-label" style={{ margin: 0 }}>収集対象デバイス</p>
              <select value={groupFilter} onChange={(e) => pickGroup(e.target.value)} disabled={running} style={{ width: 240, marginLeft: "auto" }} aria-label="グループで選ぶ">
                <option value="">すべてのグループ</option>
                {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                <option value={UNGROUPED}>未分類</option>
              </select>
              <span className="topo-muted topo-small">{shown.filter((d) => selected.has(d.id)).length}台を選択中</span>
            </div>
            <TagSelector devices={devices} selected={selected} disabled={running} onPick={(ids) => { setGroupFilter(""); setSelected(new Set(ids)); }} />
            <table className="data-table">
              <thead>
                <tr>
                  <th>
                    <input
                      type="checkbox"
                      aria-label="表示している機器をすべて選ぶ"
                      checked={shown.some((d) => d.is_active) && shown.filter((d) => d.is_active).every((d) => selected.has(d.id))}
                      onChange={(e) => toggleAll(e.target.checked)}
                      disabled={running}
                    />
                  </th>
                  <th>ホスト名</th>
                  <th>IPアドレス</th>
                  <th>プラットフォーム</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((d) => (
                  <DeviceRow key={d.id} d={d} checked={d.is_active && selected.has(d.id)} running={running}
                    platformLabel={platformLabel} onToggle={toggleDevice} />
                ))}
              </tbody>
            </table>
          </div>

          <div>
            <p className="section-label">収集ログ</p>
            <div
              style={{
                background: "#0d1117",
                border: "1px solid #30363d",
                borderRadius: 8,
                padding: "10px 14px",
                fontFamily: "monospace",
                fontSize: 12,
                color: "#c9d1d9",
                minHeight: 200,
                lineHeight: 1.8,
              }}
            >
              {jobs.length === 0
                ? <span style={{ color: "#8b949e" }}>待機中...</span>
                : jobs.map((j) => (
                  <div key={j.device.id}>
                    {ICON[j.state]} {j.device.name} — {describe(j)}
                  </div>
                ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
