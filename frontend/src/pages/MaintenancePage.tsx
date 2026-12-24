/** メンテナンス時間帯: 計画作業（機器の交換・再起動・設定変更）の間、対象の機器の通知を止める。閲覧は全員、登録・変更・削除はオペレーター以上 */
import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../api/client";
import { PERM, useAuth } from "../auth";
import HelpLink from "../components/HelpLink";
import { SavedTagSelector, type TagCount, type TagRef } from "../components/TagSelector";
import { fmt, periodText, WEEKDAYS, type MonthMode } from "../maintenancePeriod";
import { useModalA11y } from "../useModal";

type Scope = "all" | "groups" | "devices" | "tags";
type Kind = "once" | "weekly" | "monthly";
type Status = "active" | "scheduled" | "ended" | "disabled";

interface Win {
  id: string; name: string; note: string | null; enabled: boolean; scope: Scope;
  group_ids: string[]; group_names: string[]; device_ids: string[]; device_names: string[];
  tag_ids: string[]; tag_names: string[];
  kind: Kind; starts_at: string | null; ends_at: string | null; weekdays: number[]; start_time: string | null;
  duration_min: number | null; until_date: string | null;
  month_mode: MonthMode | null; month_day: number | null; month_nth: number | null; month_weekday: number | null; status: Status; next_start: string | null; current_end: string | null;
  target_count: number; target_empty: boolean; timezone: string; created_by: string | null; updated_by: string | null;
}
interface Group { id: string; name: string; color?: string | null; }
interface DeviceItem { id: string; name: string; hostname: string; }
interface Form {
  name: string; note: string; enabled: boolean; scope: Scope; group_ids: string[]; device_ids: string[]; tags: TagRef[]; kind: Kind;
  starts_at: string; ends_at: string; weekdays: number[]; start_time: string; duration_min: string; until_date: string;
  month_mode: MonthMode; month_day: string; month_nth: string; month_weekday: string;
}

const STATUS_LABEL: Record<Status, string> = { active: "実施中", scheduled: "予定", ended: "終了", disabled: "無効" };
const STATUS_BADGE: Record<Status, string> = { active: "badge-warning", scheduled: "badge-success", ended: "badge-neutral", disabled: "badge-neutral" };
const EMPTY: Form = {
  name: "", note: "", enabled: true, scope: "devices", group_ids: [], device_ids: [], tags: [], kind: "once",
  starts_at: "", ends_at: "", weekdays: [], start_time: "22:00", duration_min: "120", until_date: "",
  month_mode: "day", month_day: "1", month_nth: "1", month_weekday: "0",
};

function formOf(w: Win): Form {
  return {
    name: w.name, note: w.note ?? "", enabled: w.enabled, scope: w.scope, group_ids: w.group_ids, device_ids: w.device_ids,
    tags: (w.tag_ids ?? []).map((id, i) => ({ id, name: w.tag_names[i] ?? id })),
    kind: w.kind, starts_at: w.starts_at ?? "", ends_at: w.ends_at ?? "", weekdays: w.weekdays, start_time: w.start_time ?? "22:00",
    duration_min: String(w.duration_min ?? 120), until_date: w.until_date ?? "",
    month_mode: w.month_mode ?? "day", month_day: String(w.month_day ?? 1), month_nth: String(w.month_nth ?? 1),
    month_weekday: String(w.month_weekday ?? 0),
  };
}

function bodyOf(f: Form) {
  return {
    name: f.name.trim(), note: f.note.trim() || null, enabled: f.enabled, scope: f.scope,
    group_ids: f.scope === "groups" ? f.group_ids : [], device_ids: f.scope === "devices" ? f.device_ids : [],
    tag_ids: f.scope === "tags" ? f.tags.map((t) => t.id) : [], kind: f.kind,
    starts_at: f.kind === "once" ? f.starts_at : null, ends_at: f.kind === "once" ? f.ends_at : null,
    weekdays: f.kind === "weekly" ? f.weekdays : [], start_time: f.kind !== "once" ? f.start_time : null,
    duration_min: f.kind !== "once" ? Number(f.duration_min) : null, until_date: f.kind !== "once" && f.until_date ? f.until_date : null,
    month_mode: f.kind === "monthly" ? f.month_mode : null,
    month_day: f.kind === "monthly" && f.month_mode === "day" ? Number(f.month_day) : null,
    month_nth: f.kind === "monthly" && f.month_mode === "nth_weekday" ? Number(f.month_nth) : null,
    month_weekday: f.kind === "monthly" && f.month_mode === "nth_weekday" ? Number(f.month_weekday) : null,
  };
}

function targetText(w: Win): string {
  if (w.scope === "all") return "すべての機器";
  if (w.scope === "groups") return `機器グループ: ${w.group_names.join("・") || "（なし）"}`;
  if (w.scope === "tags") return `タグ: ${(w.tag_names ?? []).join("・") || "（なし）"}（どれかが付いている機器）`;
  const names = w.device_names;
  return `機器: ${names.slice(0, 3).join("・")}${names.length > 3 ? ` ほか ${names.length - 3} 台` : ""}` + (names.length ? "" : "（なし）");
}

function WindowModal({ win, groups, devices, tags, timezone, onClose, onSaved }: {
  win: Win | null; timezone: string; groups: Group[]; devices: DeviceItem[]; tags: TagCount[];
  onClose: () => void; onSaved: (msg: string) => void;
}) {
  const [form, setForm] = useState<Form>(() => (win ? formOf(win) : EMPTY));
  const [q, setQ] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const dlg = useModalA11y(onClose, busy);
  const tz = timezone;
  const emptied = !!win?.target_empty; // 対象の機器・グループがすべて削除されている
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm((f) => ({ ...f, [k]: v }));
  const toggle = (k: "group_ids" | "device_ids" | "weekdays", v: string | number, on: boolean) =>
    setForm((f) => ({ ...f, [k]: on ? [...(f[k] as (string | number)[]), v] : (f[k] as (string | number)[]).filter((x) => x !== v) }));
  const shown = devices.filter((d) => !q || `${d.name} ${d.hostname}`.toLowerCase().includes(q.toLowerCase()));

  const save = async () => {
    setBusy(true); setError("");
    // 入力の誤りは、送る前に画面で伝える（サーバーも同じ検査をする）
    const msg = !form.name.trim() ? "名前を入力してください"
      : form.scope === "groups" && !form.group_ids.length ? "対象の機器グループを選んでください"
      : form.scope === "devices" && !form.device_ids.length ? "対象の機器を選んでください"
      : form.scope === "tags" && !form.tags.length ? "対象のタグを選んでください"
      : form.kind === "once" && (!form.starts_at || !form.ends_at) ? "開始日時と終了日時を入力してください"
      : form.kind === "once" && form.ends_at <= form.starts_at ? "終了日時は開始日時より後にしてください"
      : form.kind === "weekly" && !form.weekdays.length ? "曜日を 1 つ以上選んでください"
      : form.kind === "monthly" && form.month_mode === "day" && !(Number.isInteger(Number(form.month_day)) && Number(form.month_day) >= 1 && Number(form.month_day) <= 31) ? "毎月の日付は 1〜31 で入力してください"
      : form.kind !== "once" && !form.start_time ? "開始時刻を入力してください"
      : form.kind !== "once" && !(Number(form.duration_min) >= 1 && Number(form.duration_min) <= 1440) ? "長さは 1〜1440 分（24 時間）で入力してください"
      : "";
    if (msg) { setError(msg); setBusy(false); return; }
    try {
      if (win) await api.put(`/maintenance-windows/${win.id}`, bodyOf(form));
      else await api.post("/maintenance-windows/", bodyOf(form));
      onSaved(win ? "更新しました。" : "追加しました。");
    } catch (e) { setError(errorMessage(e)); setBusy(false); }
  };

  return (
    <div className="modal-overlay">
      <div ref={dlg} className="modal cmp-modal" role="dialog" aria-label={win ? "メンテナンス時間帯の編集" : "メンテナンス時間帯の追加"} onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">{win ? "メンテナンス時間帯の編集" : "メンテナンス時間帯の追加"}</p>
        {emptied && <p className="form-error" role="alert">対象が削除されています。選び直してください</p>}
        <div className="form-group">
          <label className="form-label" htmlFor="mw-name">名前</label>
          <input id="mw-name" value={form.name} maxLength={100} onChange={(e) => set("name", e.target.value)} placeholder="例: Core-SW01 の入れ替え" />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="mw-note">メモ（任意）</label>
          <input id="mw-note" value={form.note} maxLength={500} onChange={(e) => set("note", e.target.value)} placeholder="例: 変更管理番号 ○○ の作業" />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="mw-scope">対象</label>
          <select id="mw-scope" value={form.scope} onChange={(e) => set("scope", e.target.value as Scope)}>
            <option value="devices">機器（複数選べます）</option>
            <option value="groups">機器グループ（複数選べます）</option>
            <option value="tags">タグ（複数選べます）</option>
            <option value="all">すべての機器</option>
          </select>
          {form.scope === "groups" && (
            <div role="group" className="ntf-groups" aria-label="対象の機器グループ">
              {groups.map((g) => (
                <label key={g.id} className="form-check">
                  <input type="checkbox" checked={form.group_ids.includes(g.id)} onChange={(e) => toggle("group_ids", g.id, e.target.checked)} />
                  <span className="ntf-dot" style={{ background: g.color ?? "var(--color-muted)" }} />{g.name}
                </label>
              ))}
              {!groups.length && <p className="ntf-muted">機器のグループがまだありません（デバイス管理で作成できます）</p>}
            </div>
          )}
          {form.scope === "devices" && (
            <>
              <input aria-label="機器を絞り込む" value={q} onChange={(e) => setQ(e.target.value)} placeholder="機器名・ホスト名で絞り込み" style={{ marginTop: 8 }} />
              <div role="group" className="ntf-groups mw-devices" aria-label="対象の機器">
                {shown.map((d) => (
                  <label key={d.id} className="form-check">
                    <input type="checkbox" checked={form.device_ids.includes(d.id)} onChange={(e) => toggle("device_ids", d.id, e.target.checked)} />
                    {d.name}
                  </label>
                ))}
                {!shown.length && <p className="ntf-muted">該当する機器がありません</p>}
              </div>
              <p className="topo-muted topo-small">{form.device_ids.length} 台を選択中</p>
            </>
          )}
          {form.scope === "tags" && (
            <SavedTagSelector candidates={tags} value={form.tags} onChange={(v) => set("tags", v)} />
          )}
          {form.scope === "all" && <p className="topo-muted topo-small" style={{ marginTop: 4 }}>登録されているすべての機器の通知を止めます。</p>}
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="mw-kind">期間</label>
          <select id="mw-kind" value={form.kind} onChange={(e) => set("kind", e.target.value as Kind)}>
            <option value="once">1 回だけ</option>
            <option value="weekly">毎週の繰り返し</option>
            <option value="monthly">毎月の繰り返し</option>
          </select>
        </div>
        {form.kind === "once" ? (
          <div className="cmp-row3" style={{ gridTemplateColumns: "1fr 1fr" }}>
            <div className="form-group">
              <label className="form-label" htmlFor="mw-start">開始日時</label>
              <input id="mw-start" type="datetime-local" value={form.starts_at} onChange={(e) => set("starts_at", e.target.value)} />
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="mw-end">終了日時</label>
              <input id="mw-end" type="datetime-local" value={form.ends_at} onChange={(e) => set("ends_at", e.target.value)} />
            </div>
          </div>
        ) : (
          <>
            {form.kind === "weekly" ? (
              <div className="form-group">
                <span className="form-label">曜日（開始する日）</span>
                <div className="mw-weekdays">
                  {WEEKDAYS.map((d, i) => (
                    <label key={d} className="form-check">
                      <input type="checkbox" checked={form.weekdays.includes(i)} onChange={(e) => toggle("weekdays", i, e.target.checked)} aria-label={`${d}曜日`} />
                      {d}
                    </label>
                  ))}
                </div>
              </div>
            ) : (
              <div className="form-group">
                <label className="form-label" htmlFor="mw-month-mode">毎月の指定</label>
                <select id="mw-month-mode" value={form.month_mode} onChange={(e) => set("month_mode", e.target.value as MonthMode)}>
                  <option value="day">日付（毎月 N 日）</option>
                  <option value="last_day">月末（その月の最終日）</option>
                  <option value="nth_weekday">第 N 何曜日</option>
                </select>
                {form.month_mode === "day" && (
                  <>
                    <label className="form-label" htmlFor="mw-month-day" style={{ marginTop: 8 }}>日（1〜31）</label>
                    <input id="mw-month-day" type="number" min={1} max={31} value={form.month_day} onChange={(e) => set("month_day", e.target.value)} />
                    <p className="topo-muted topo-small" style={{ marginTop: 4 }}>
                      その日が無い月（29・30・31 日）は、その月は実施しません（通知を止めません。月末には寄せません）。月末に行うときは「月末」を選んでください。
                    </p>
                  </>
                )}
                {form.month_mode === "nth_weekday" && (
                  <div className="cmp-row3" style={{ gridTemplateColumns: "1fr 1fr", marginTop: 8 }}>
                    <div className="form-group">
                      <label className="form-label" htmlFor="mw-month-nth">第 N</label>
                      <select id="mw-month-nth" value={form.month_nth} onChange={(e) => set("month_nth", e.target.value)}>
                        <option value="1">第 1</option>
                        <option value="2">第 2</option>
                        <option value="3">第 3</option>
                        <option value="4">第 4</option>
                        <option value="-1">最終</option>
                      </select>
                    </div>
                    <div className="form-group">
                      <label className="form-label" htmlFor="mw-month-weekday">曜日</label>
                      <select id="mw-month-weekday" value={form.month_weekday} onChange={(e) => set("month_weekday", e.target.value)}>
                        {WEEKDAYS.map((d, i) => <option key={d} value={String(i)}>{d}曜日</option>)}
                      </select>
                    </div>
                  </div>
                )}
              </div>
            )}
            <div className="cmp-row3" style={{ gridTemplateColumns: "1fr 1fr 1fr" }}>
              <div className="form-group">
                <label className="form-label" htmlFor="mw-time">開始時刻</label>
                <input id="mw-time" type="time" value={form.start_time} onChange={(e) => set("start_time", e.target.value)} />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="mw-dur">長さ（分。日をまたいでよい）</label>
                <input id="mw-dur" type="number" min={1} max={1440} value={form.duration_min} onChange={(e) => set("duration_min", e.target.value)} />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="mw-until">繰り返しの期限（任意。この日まで）</label>
                <input id="mw-until" type="date" value={form.until_date} onChange={(e) => set("until_date", e.target.value)} />
              </div>
            </div>
          </>
        )}
        <p className="topo-muted topo-small">日時は、サーバーの設定の時刻（{tz}）で扱います。ブラウザの時刻ではありません。</p>
        <label className="form-check" style={{ margin: "10px 0" }}>
          <input type="checkbox" checked={form.enabled} onChange={(e) => set("enabled", e.target.checked)} />
          有効（無効にすると、時間帯の中でも通知を止めません）
        </label>
        <p className="topo-muted topo-small">
          止めるのは、対象の機器の通知（コンフィグの変更・収集の失敗・コンプライアンス違反・機器情報の変化・基準からのずれ・保存し忘れ・Ping監視）です。
          記録（収集・変更・違反・アクティビティ）は残ります。システムの異常・脆弱性・定期レポートは止めません。
        </p>
        {error && <p className="form-error" role="alert" style={{ marginTop: 10 }}>{error}</p>}
        <div className="btn-row">
          <button className="btn" onClick={onClose} disabled={busy}>キャンセル</button>
          <button className="btn btn-primary" onClick={save} disabled={busy}>保存</button>
        </div>
      </div>
    </div>
  );
}

export default function MaintenancePage() {
  const canWrite = useAuth().can(PERM.MAINTENANCE_WRITE);
  const [wins, setWins] = useState<Win[] | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [tags, setTags] = useState<TagCount[]>([]);
  const [modal, setModal] = useState<{ win: Win | null } | null>(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [timezone, setTimezone] = useState("サーバーの設定の時刻");

  const load = useCallback(() => {
    api.get<Win[]>("/maintenance-windows/").then((r) => { setWins(r.data); setError(""); }).catch((e) => setError(errorMessage(e)));
  }, []);
  useEffect(() => {
    load();
    api.get<Group[]>("/device-groups/").then((r) => setGroups(r.data)).catch(() => undefined);
    api.get<DeviceItem[]>("/devices/").then((r) => setDevices(r.data)).catch(() => undefined);
    api.get<TagCount[]>("/devices/tags").then((r) => setTags(r.data)).catch(() => undefined);
    api.get<{ timezone: string }>("/maintenance-windows/active").then((r) => setTimezone(r.data.timezone)).catch(() => undefined);
  }, [load]);

  const remove = async (w: Win) => {
    if (!window.confirm(`「${w.name}」を削除しますか？`)) return;
    try { await api.delete(`/maintenance-windows/${w.id}`); setMessage("削除しました。"); load(); } catch (e) { setError(errorMessage(e)); }
  };
  const toggle = async (w: Win) => {
    try {
      await api.patch(`/maintenance-windows/${w.id}`, { enabled: !w.enabled });
      setMessage(""); load();
    } catch (e) { setError(errorMessage(e)); }
  };

  return (
    <div className="page">
      <div className="page-header">
        <span className="page-title">メンテナンス時間帯<HelpLink topic="maintenance" /></span>
        <span className="topo-muted topo-small">計画作業の間、対象の機器の通知を止めます</span>
        {canWrite && (
          <button className="btn btn-primary" style={{ marginLeft: "auto" }} onClick={() => { setMessage(""); setModal({ win: null }); }}>＋ 追加</button>
        )}
      </div>
      <div className="page-body">
        <p className="topo-muted topo-small" style={{ marginBottom: 10 }}>
          時間帯の中にある機器の、コンフィグの変更・収集の失敗・コンプライアンス違反・機器情報の変化・基準からのずれ・保存し忘れ・Ping監視の通知を止めます。
          記録（収集・変更・違反・アクティビティ・Ping の結果）と画面の表示は、今までどおりです。システムの異常・脆弱性・定期レポートの通知は止めません。
          時刻はサーバーの設定の時刻（{timezone}）です。
        </p>
        {error && <p className="form-error">{error}</p>}
        {message && <p className="review-message">{message}</p>}
        {wins && !wins.length ? (
          <p className="topo-muted">メンテナンス時間帯はまだありません。{canWrite ? "「＋ 追加」から登録してください。" : ""}</p>
        ) : (
          <table className="data-table">
            <thead><tr><th>名前</th><th>対象</th><th>期間</th><th>状態</th><th>次回</th>{canWrite && <th>操作</th>}</tr></thead>
            <tbody>
              {(wins ?? []).map((w) => (
                <tr key={w.id}>
                  <td style={{ fontWeight: 500 }}>{w.name}{w.note && <div className="topo-muted topo-small">{w.note}</div>}</td>
                  <td className="topo-small">
                    {targetText(w)}
                    <div className="topo-muted">
                      {w.target_empty ? <span className="badge badge-warning">対象なし（何も止めません）</span> : `${w.target_count} 台`}
                    </div>
                  </td>
                  <td className="topo-small">
                    {periodText(w)}
                    {w.kind === "monthly" && !w.month_mode && <div><span className="badge badge-warning">働いていません</span></div>}
                  </td>
                  <td>
                    {canWrite ? (
                      <button className={`badge review-badge-btn ${STATUS_BADGE[w.status]}`} title="クリックで有効・無効を切り替え" onClick={() => toggle(w)}>
                        {STATUS_LABEL[w.status]}
                      </button>
                    ) : <span className={`badge ${STATUS_BADGE[w.status]}`}>{STATUS_LABEL[w.status]}</span>}
                  </td>
                  <td className="nowrap topo-small">
                    {w.status === "active" ? `${fmt(w.current_end)} まで` : fmt(w.next_start)}
                  </td>
                  {canWrite && (
                    <td>
                      <div className="hist-actions">
                        <button className="btn" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => { setMessage(""); setModal({ win: w }); }}>編集</button>
                        <button className="btn btn-danger" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => remove(w)}>削除</button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {modal && (
        <WindowModal win={modal.win} timezone={timezone} groups={groups} devices={devices} tags={tags} onClose={() => setModal(null)}
          onSaved={(m) => { setModal(null); setMessage(m); load(); }} />
      )}
    </div>
  );
}
