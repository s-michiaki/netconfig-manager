import { useEffect, useState } from "react";
import { api, errorMessage } from "../api/client";
import { PERM, useAuth } from "../auth";
import HelpLink from "../components/HelpLink";
import ModalDialog from "../components/ModalDialog";
import { SavedTagSelector, type TagCount, type TagRef } from "../components/TagSelector";

interface Schedule {
  id: string;
  name: string;
  cron_expression: string;
  target: string;
  kind: Kind;
  is_active: boolean;
  next_run: string | null;
  tag_ids?: string[]; // 対象が「タグ」のとき
  tag_names?: string[];
}
interface Device { id: string; name: string; }
type Kind = "collect" | "compliance";

const KIND_LABEL: Record<Kind, string> = { collect: "コンフィグ収集", compliance: "コンプライアンスチェック" };
const EMPTY_FORM: { name: string; cron_expression: string; target: string; kind: Kind; is_active: boolean } = {
  name: "", cron_expression: "0 9 * * *", target: "all", kind: "collect", is_active: true,
};

export default function SchedulePage() {
  const canWrite = useAuth().can(PERM.SCHEDULE_WRITE);
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [groups, setGroups] = useState<{ id: string; name: string }[]>([]);
  const [tags, setTags] = useState<TagCount[]>([]);
  const [pickedTags, setPickedTags] = useState<TagRef[]>([]);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState(EMPTY_FORM);
  const [error, setError] = useState("");
  const [formError, setFormError] = useState("");
  const [creating, setCreating] = useState(false);
  const [timezone, setTimezone] = useState("サーバーの設定の時刻"); // サーバーの TIMEZONE の名前（読めなければこのまま）

  const load = () =>
    api.get<Schedule[]>("/schedules/").then((r) => setSchedules(r.data)).catch((e) => setError(errorMessage(e)));
  useEffect(() => {
    load();
    api.get<Device[]>("/devices/").then((r) => setDevices(r.data)).catch(() => undefined);
    api.get<{ id: string; name: string }[]>("/device-groups/").then((r) => setGroups(r.data)).catch(() => undefined);
    api.get<TagCount[]>("/devices/tags").then((r) => setTags(r.data)).catch(() => undefined);
    // メンテナンス時間帯の画面と同じ取り方
    api.get<{ timezone?: string }>("/maintenance-windows/active")
      .then((r) => { if (r.data?.timezone) setTimezone(r.data.timezone); })
      .catch(() => undefined);
  }, []);

  const deviceName = (id: string, s?: Schedule) => {
    if (id === "all") return "全デバイス";
    if (id === "tags") return `タグ「${(s?.tag_names ?? []).join("・") || "（なし）"}」（実行のときに付いている有効な機器）`;
    if (id.startsWith("group:")) {
      const g = groups.find((x) => `group:${x.id}` === id);
      return g ? `グループ「${g.name}」` : "（削除されたグループ）";
    }
    return devices.find((d) => d.id === id)?.name ?? `(削除済み) ${id}`;
  };

  const create = async () => {
    setFormError("");
    if (form.target === "tags" && !pickedTags.length) { setFormError("対象のタグを選んでください"); return; }
    setCreating(true);
    try {
      await api.post("/schedules/", { ...form, tag_ids: form.target === "tags" ? pickedTags.map((t) => t.id) : [] });
      setShowAdd(false);
      setForm(EMPTY_FORM);
      setPickedTags([]);
      load();
    } catch (e) {
      setFormError(errorMessage(e));
    } finally {
      setCreating(false);
    }
  };

  const toggle = async (id: string) => {
    try {
      await api.patch(`/schedules/${id}/toggle`);
      load();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const del = async (id: string) => {
    if (!confirm("削除しますか？")) return;
    try {
      await api.delete(`/schedules/${id}`);
      load();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <div className="page">
      <div className="page-header">
        <span className="page-title">スケジュール設定<HelpLink topic="schedules" /></span>
        {canWrite && <button className="btn btn-primary" onClick={() => setShowAdd(true)}>＋ 追加</button>}
      </div>

      {showAdd && (
        <div className="modal-overlay">
          <ModalDialog onClose={() => setShowAdd(false)} busy={creating}>
            <p className="modal-title">スケジュール追加</p>
            <div className="form-group">
              <label className="form-label" htmlFor="sch-name">名前</label>
              <input id="sch-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="sch-kind">種類</label>
              <select id="sch-kind" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as Kind })}>
                <option value="collect">{KIND_LABEL.collect}</option>
                <option value="compliance">{KIND_LABEL.compliance}</option>
              </select>
              <p style={{ fontSize: 11, color: "var(--color-muted)", marginTop: 4 }}>
                {form.kind === "collect"
                  ? "機器に接続してコンフィグを取得します（取得後、その機器のコンプライアンスチェックも行います）"
                  : "機器には接続せず、収集済みの最新のコンフィグをルールで検査し直します（期限切れの例外の反映など）"}
              </p>
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="sch-cron">Cron式（{timezone}）</label>
              <input
                id="sch-cron"
                value={form.cron_expression}
                onChange={(e) => setForm({ ...form, cron_expression: e.target.value })}
                className="mono"
              />
              <p style={{ fontSize: 11, color: "var(--color-muted)", marginTop: 4 }}>
                例: 0 9 * * * (毎日9時) / 0 2 * * 0 (毎週日曜2時)
              </p>
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="sch-target">対象</label>
              <select id="sch-target" value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })}>
                <option value="all">全デバイス（有効なもの）</option>
                <option value="tags">タグ（実行のときに付いている有効な機器）</option>
                {groups.length > 0 && (
                  <optgroup label="グループ（所属する有効な機器）">
                    {groups.map((g) => <option key={g.id} value={`group:${g.id}`}>{g.name}</option>)}
                  </optgroup>
                )}
                <optgroup label="機器">
                  {devices.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
                </optgroup>
              </select>
              {form.target === "tags" && <SavedTagSelector candidates={tags} value={pickedTags} onChange={setPickedTags} />}
            </div>
            {formError && <p className="form-error">{formError}</p>}
            <div className="btn-row">
              <button className="btn" onClick={() => setShowAdd(false)} disabled={creating}>キャンセル</button>
              <button className="btn btn-primary" onClick={create} disabled={creating || !form.name || !form.cron_expression}>
                追加
              </button>
            </div>
          </ModalDialog>
        </div>
      )}

      <div className="page-body">
        {error && <p className="form-error">{error}</p>}
        <p className="section-label">登録済みスケジュール</p>
        <table className="data-table">
          <thead>
            <tr>
              <th>名前</th>
              <th>種類</th>
              <th>対象</th>
              <th>Cron式</th>
              <th>次回実行</th>
              <th>状態</th>
              {canWrite && <th>操作</th>}
            </tr>
          </thead>
          <tbody>
            {schedules.map((s) => (
              <tr key={s.id}>
                <td style={{ fontWeight: 500 }}>{s.name}</td>
                <td>
                  <span className={`badge ${s.kind === "compliance" ? "badge-warning" : "badge-neutral"}`}>
                    {KIND_LABEL[s.kind] ?? s.kind}
                  </span>
                </td>
                <td style={{ color: "var(--color-muted)", fontSize: 12 }}>{deviceName(s.target, s)}</td>
                <td><span className="mono" style={{ fontSize: 12 }}>{s.cron_expression}</span></td>
                <td style={{ color: "var(--color-muted)", fontSize: 12 }}>
                  {s.next_run ? new Date(s.next_run).toLocaleString("ja-JP") : "—"}
                </td>
                <td>
                  <span className={`badge ${s.is_active ? "badge-success" : "badge-neutral"}`}>
                    {s.is_active ? "有効" : "無効"}
                  </span>
                </td>
                {canWrite && <td>
                  <div style={{ display: "flex", gap: 6 }}>
                    <button className="btn" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => toggle(s.id)}>
                      {s.is_active ? "無効化" : "有効化"}
                    </button>
                    <button className="btn btn-danger" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => del(s.id)}>
                      削除
                    </button>
                  </div>
                </td>}
              </tr>
            ))}
            {schedules.length === 0 && (
              <tr><td colSpan={canWrite ? 7 : 6} style={{ color: "var(--color-muted)", textAlign: "center", padding: 24 }}>
                スケジュールが登録されていません
              </td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
