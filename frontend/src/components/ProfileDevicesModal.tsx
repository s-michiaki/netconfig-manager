import { useEffect, useRef, useState } from "react";
import { api, errorMessage } from "../api/client";
import type { CredentialProfile } from "../pages/CredentialProfilesPage";
import { useModalA11y } from "../useModal";
import { MAX_REASSIGN } from "../profileDevices";

/** プロファイルを使っている機器（認証情報は含まない） */
export interface ProfileDevice {
  id: string;
  name: string;
  hostname: string;
  platform: string;
  group_id: string | null;
  group_name: string | null;
  is_active: boolean;
}
interface DevicePage { total: number; limit: number; offset: number; items: ProfileDevice[]; }
interface ReassignError { device_id: string; name: string | null; reason: string; }
export interface ReassignResult {
  dry_run: boolean;
  source: { id: string; name: string };
  target: { id: string; name: string };
  devices: ProfileDevice[];
  errors: ReassignError[];
  changed: number;
}

const PAGE_SIZE = 100;

/** 事前確認をしたときの選択（付け替え先と機器）。今の選択と違えば、確認を取り直させる */
const selectionKey = (targetId: string, ids: Iterable<string>) => `${targetId}|${[...ids].sort().join(",")}`;

/** 実行のエラー（403: 付け替えられない機器と理由）を、機器の名前つきの文にする */
function reassignErrorMessage(e: unknown): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
  if (detail && typeof detail === "object" && Array.isArray((detail as { errors?: unknown }).errors)) {
    const d = detail as { message: string; errors: ReassignError[] };
    const names = d.errors.slice(0, 5).map((x) => `${x.name ?? x.device_id}（${x.reason}）`).join("、");
    return `${d.message}: ${names}${d.errors.length > 5 ? ` ほか ${d.errors.length - 5} 台` : ""}`;
  }
  return errorMessage(e);
}

/** 使っている機器の一覧と、別のプロファイルへのまとめての付け替え（事前確認 → 実行の 2 段） */
export default function ProfileDevicesModal({ profile, profiles, canWrite, onClose, onChanged }: {
  profile: CredentialProfile; profiles: CredentialProfile[]; canWrite: boolean;
  onClose: () => void; onChanged: () => void;
}) {
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<DevicePage | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [reassigning, setReassigning] = useState(false);
  const [targetId, setTargetId] = useState("");
  const [preview, setPreview] = useState<ReassignResult | null>(null);
  const [previewKey, setPreviewKey] = useState(""); // 事前確認を出したときの選択
  const requestSeq = useRef(0); // 事前確認の連番（古い応答があとから届いても上書きしない）
  const [error, setError] = useState("");
  const [done, setDone] = useState("");
  const [busy, setBusy] = useState(false);
  const dlg = useModalA11y(onClose, busy);
  // 付け替えは、付け替え元のプロファイルも使用できる人だけ（backend と同じ判定。最終的な確かめは backend）
  const canReassign = canWrite && profile.can_use;

  const load = (at: number) => {
    setError("");
    api.get<DevicePage>(`/credential-profiles/${profile.id}/devices`, { params: { limit: PAGE_SIZE, offset: at } })
      .then((r) => { setPage(r.data); setOffset(at); })
      .catch((e) => setError(errorMessage(e)));
  };
  useEffect(() => {
    load(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile.id]);

  const items = page?.items ?? [];
  const allOnPage = items.length > 0 && items.every((d) => selected.has(d.id));
  /** 選択を変えたら、出ている確認と、応答待ちの確認を無効にする */
  const invalidate = () => { requestSeq.current += 1; setPreview(null); };
  const toggle = (id: string, on: boolean) => {
    setSelected((s) => { const n = new Set(s); if (on) n.add(id); else n.delete(id); return n; });
    invalidate();
  };
  const togglePage = (on: boolean) => {
    setSelected((s) => { const n = new Set(s); items.forEach((d) => (on ? n.add(d.id) : n.delete(d.id))); return n; });
    invalidate();
  };
  // 実行できるのは、確認に付け替えられない機器が無く、確認のあとで選択（機器・付け替え先）を変えていないときだけ
  const previewIsCurrent = !!preview && previewKey === selectionKey(targetId, selected);
  const targets = profiles.filter((p) => p.id !== profile.id);

  const run = async (dryRun: boolean) => {
    if (!dryRun && !(preview && previewIsCurrent)) return;
    const seq = ++requestSeq.current;
    const key = selectionKey(targetId, selected);
    setBusy(true);
    setError("");
    setDone("");
    try {
      // 実行では、事前確認した機器・付け替え先そのものを送る（確認のあとで選択が変わっても、違う機器で実行しない）
      const body = dryRun
        ? { to_profile_id: targetId, device_ids: [...selected], dry_run: true }
        : { to_profile_id: preview!.target.id, device_ids: preview!.devices.map((d) => d.id), dry_run: false };
      const { data } = await api.post<ReassignResult>(`/credential-profiles/${profile.id}/reassign`, body);
      if (!dryRun) onChanged(); // 付け替えた結果は、連番に関係なく必ず一覧へ反映する
      if (seq !== requestSeq.current) return; // 古い応答
      if (dryRun) {
        setPreview(data);
        setPreviewKey(key);
      } else {
        setDone(`${data.changed} 台を「${data.target.name}」へ付け替えました。`);
        setPreview(null);
        setReassigning(false);
        setSelected(new Set());
        setTargetId("");
        load(0);
      }
    } catch (e) {
      if (seq !== requestSeq.current) return;
      setError(reassignErrorMessage(e));
      if (!dryRun) setPreview(null); // 状態が変わった可能性があるので、事前確認からやり直す
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={() => { if (!busy) onClose(); }}>
      {/* 応答待ちの間は閉じない（付け替えの実行中に閉じると、成功の応答が捨てられて一覧が古いまま残るため） */}
      <div ref={dlg} className="modal" style={{ width: 720 }} onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">使っている機器: {profile.name}</p>
        {done && <p className="form-hint platform-note" style={{ margin: "0 0 12px" }}>ⓘ {done}</p>}
        {error && <p className="form-error">{error}</p>}
        <div style={{ maxHeight: 340, overflowY: "auto" }}>
          <table className="data-table">
            <thead>
              <tr>
                {canReassign && (
                  <th style={{ width: 28 }}>
                    <input type="checkbox" aria-label="表示中の機器をすべて選択" checked={allOnPage}
                      disabled={items.length === 0 || busy} onChange={(e) => togglePage(e.target.checked)} />
                  </th>
                )}
                <th>名前</th>
                <th>ホスト / IP</th>
                <th>グループ</th>
                <th>状態</th>
              </tr>
            </thead>
            <tbody>
              {items.map((d) => (
                <tr key={d.id}>
                  {canReassign && (
                    <td>
                      <input type="checkbox" aria-label={`${d.name} を選択`} checked={selected.has(d.id)} disabled={busy}
                        onChange={(e) => toggle(d.id, e.target.checked)} />
                    </td>
                  )}
                  <td style={{ fontWeight: 500 }}>{d.name}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{d.hostname}</td>
                  <td style={{ fontSize: 12 }}>{d.group_name ?? <span className="topo-muted">未分類</span>}</td>
                  <td>
                    {d.is_active
                      ? <span className="badge badge-success">有効</span>
                      : <span className="badge badge-neutral">無効</span>}
                  </td>
                </tr>
              ))}
              {page && items.length === 0 && (
                <tr><td colSpan={canReassign ? 5 : 4} style={{ color: "var(--color-muted)", textAlign: "center", padding: 18 }}>
                  このプロファイルを使っている機器はありません
                </td></tr>
              )}
            </tbody>
          </table>
        </div>
        {page && (
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 8 }}>
            <span className="topo-muted topo-small" style={{ flex: 1 }}>
              {page.total > PAGE_SIZE ? `${page.total} 台中 ${offset + 1}–${Math.min(offset + PAGE_SIZE, page.total)}` : `${page.total} 台`}
              {canReassign && selected.size > 0 && `・${selected.size} 台を選択中`}
            </span>
            {page.total > PAGE_SIZE && (
              <>
                <button className="btn btn-sm" disabled={offset === 0} onClick={() => load(Math.max(0, offset - PAGE_SIZE))}>前へ</button>
                <button className="btn btn-sm" disabled={offset + PAGE_SIZE >= page.total} onClick={() => load(offset + PAGE_SIZE)}>次へ</button>
              </>
            )}
          </div>
        )}
        {canWrite && !profile.can_use && items.length > 0 && (
          <p className="cp-hint" style={{ marginTop: 10 }}>
            このプロファイルを使用できないため、機器を別のプロファイルへ付け替えることはできません（所有者と、管理・使用を許可されたユーザーグループのメンバーだけが行えます）。
          </p>
        )}

        {canReassign && reassigning && (
          <div style={{ marginTop: 14 }}>
            <p className="section-label">別のプロファイルへ付け替える（選んだ {selected.size} 台）</p>
            <div className="form-group">
              <label className="form-label" htmlFor="rs-target">付け替え先の認証情報プロファイル</label>
              <select id="rs-target" value={targetId} disabled={busy}
                onChange={(e) => { setTargetId(e.target.value); invalidate(); }}>
                <option value="">選んでください</option>
                {targets.map((p) => (
                  <option key={p.id} value={p.id} disabled={!p.can_use}>
                    {p.name}（{p.username}）{p.can_use ? "" : " — 使用できません"}
                  </option>
                ))}
              </select>
              <p className="cp-hint" style={{ margin: "6px 0 0" }}>
                「プロファイルなし（機器ごとの認証情報）」へは付け替えられません。機器ごとの認証情報に戻すときは、デバイス管理で 1 台ずつ編集してください。
              </p>
            </div>
            {selected.size > MAX_REASSIGN && (
              <p className="form-error">1 回に付け替えられるのは {MAX_REASSIGN} 台までです。選ぶ機器を減らしてください。</p>
            )}
            {preview && !previewIsCurrent && (
              <p className="form-error">事前確認のあとで選択を変えました。もう一度「事前確認」を押してください。</p>
            )}
            {preview && previewIsCurrent && (
              <div className="form-group" data-testid="reassign-preview">
                {preview.errors.length > 0 ? (
                  <>
                    <p className="form-error" style={{ marginBottom: 6 }}>
                      {preview.errors.length} 台の機器を付け替えられません。このままでは実行できません（何も変更していません）。
                    </p>
                    <ul className="cp-hint" style={{ margin: 0, paddingLeft: 18 }}>
                      {preview.errors.slice(0, 20).map((x) => <li key={x.device_id}>{x.name ?? x.device_id}: {x.reason}</li>)}
                      {preview.errors.length > 20 && <li>ほか {preview.errors.length - 20} 台</li>}
                    </ul>
                  </>
                ) : (
                  <p className="form-hint platform-note" style={{ margin: 0 }}>
                    ⓘ {preview.devices.length} 台の機器を「{preview.source.name}」から「{preview.target.name}」へ付け替えます。
                    次の接続（収集・ターミナル・FW ヒット数）から、付け替え先のアカウントで接続します。
                  </p>
                )}
              </div>
            )}
            <div className="btn-row">
              <button className="btn" disabled={busy} onClick={() => { setReassigning(false); invalidate(); }}>やめる</button>
              <button className="btn" disabled={busy || !targetId || selected.size === 0 || selected.size > MAX_REASSIGN}
                onClick={() => run(true)}>
                事前確認
              </button>
              <button className="btn btn-primary"
                disabled={busy || !preview || !previewIsCurrent || preview.errors.length > 0 || preview.devices.length === 0}
                onClick={() => run(false)}>
                付け替える
              </button>
            </div>
          </div>
        )}

        {!reassigning && (
          <div className="btn-row">
            {canReassign && (
              <button className="btn" disabled={selected.size === 0} onClick={() => { setReassigning(true); setDone(""); }}>
                別のプロファイルへ付け替える
              </button>
            )}
            <button className="btn" onClick={onClose}>閉じる</button>
          </div>
        )}
      </div>
    </div>
  );
}
