import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../api/client";
import { PERM, useAuth } from "../auth";

/** setting_count: 設定（メンテナンス時間帯・スケジュール・通知設定）から参照されている数。機器 0 台でも参照があれば出る */
interface TagRow { id: string; name: string; device_count: number; setting_count?: number; }

/** GET /api/tags/unattached（管理者だけ）: どの機器にも付いていないが、設定から参照されているタグと参照元の件数 */
interface TagRefs { maintenance: number; schedule: number; notification: number; }
interface UnattachedTag { id: string; name: string; refs: TagRefs; }

/** 「メンテナンス時間帯 1 件・通知設定 2 件」 */
export function refsText(r: TagRefs): string {
  const parts = [["メンテナンス時間帯", r.maintenance], ["スケジュール", r.schedule], ["通知設定", r.notification]] as const;
  return parts.filter(([, n]) => n > 0).map(([label, n]) => `${label} ${n} 件`).join("・") || "参照なし";
}

/** 「2台」「2台・設定 1 件」「機器 0 台・設定 1 件」 */
function countText(t: TagRow): string {
  const refs = t.setting_count ?? 0;
  if (!refs) return `${t.device_count}台`;
  return `${t.device_count ? `${t.device_count}台` : "機器 0 台"}・設定 ${refs} 件`;
}

/**
 * タグの管理（管理者）: タグごとの機器の数、名前の変更。
 * 変更後の名前が、同じとみなされる別のタグ（全角半角・大文字小文字だけの違い）とぶつかると、2 つを統合する。
 * 管理者（ユーザー管理の権限）には、機器 0 台で設定だけが参照しているタグの参照元（種類ごとの件数）と「削除」も出す
 */
export default function TagManagerModal({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const [tags, setTags] = useState<TagRow[] | null>(null);
  const [editing, setEditing] = useState<{ id: string; name: string } | null>(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const { can } = useAuth();
  const isAdmin = can(PERM.USER_ADMIN);
  const [unattached, setUnattached] = useState<Record<string, UnattachedTag>>({});

  const load = useCallback(async () => {
    try {
      const r = await api.get<TagRow[]>("/devices/tags");
      setTags(r.data);
      if (isAdmin) {
        const u = await api.get<UnattachedTag[]>("/tags/unattached");
        setUnattached(Object.fromEntries(u.data.map((t) => [t.id, t])));
      }
    } catch (e) {
      setError(errorMessage(e));
    }
  }, [isAdmin]);
  useEffect(() => { load(); }, [load]);

  const remove = async (t: UnattachedTag) => {
    if (!confirm(`タグ「${t.name}」を削除しますか？\n参照している設定（${refsText(t.refs)}）の対象から外れます。` +
      "ほかに対象が無い設定は、対象の機器が無い状態になります。")) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      // 件数は応答の refs（実際に外した数。一覧を読んだあとに設定が変わっていても正しい数）を使う
      const { data } = await api.delete<{ name: string; refs: TagRefs }>(`/tags/${t.id}`);
      setMessage(`「${data.name}」を削除しました（${refsText(data.refs)} の対象から外しました）。`);
      await load();
      onChanged();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    if (!editing) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const { data } = await api.patch<{ name: string; merged: boolean; from: string; device_count: number }>(
        `/devices/tags/${editing.id}`, { name: editing.name });
      setMessage(data.merged
        ? `「${data.from}」を「${data.name}」に統合しました（${data.device_count}台）。`
        : `「${data.from}」を「${data.name}」に変更しました。`);
      setEditing(null);
      await load();
      onChanged();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal grp-modal" role="dialog" aria-label="タグの管理" onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">タグの管理</p>
        <p className="topo-muted topo-small" style={{ marginBottom: 8 }}>
          名前を変えると、そのタグが付いているすべての機器に反映されます。全角と半角・大文字と小文字だけが違う別のタグがあるときは、2 つを統合します
          （両方が付いていた機器は 1 つになります。設定の対象のタグも付け替わります）。どの機器にも付いていないタグは自動で消えます。
          ただし、メンテナンス時間帯・スケジュール・通知設定の対象に使われているタグは、機器 0 台でも残り（タグの上限の数には入りません）、ここに「機器 0 台・設定 n 件」と出ます（設定から外すと消えます）。
          {isAdmin && "管理者は、そのタグの参照元を見て削除できます（参照している設定の対象から外れます）。"}
        </p>
        {error && <p className="form-error" role="alert">{error}</p>}
        {message && <p className="topo-small" role="status" style={{ color: "var(--color-success, inherit)" }}>{message}</p>}
        {tags && tags.length === 0 && <p className="topo-muted">使われているタグはありません。</p>}
        <ul className="grp-list">
          {(tags ?? []).map((t) => (
            <li key={t.id} className="grp-row">
              {editing?.id === t.id ? (
                <>
                  <input value={editing.name} maxLength={60} autoFocus aria-label={`タグ「${t.name}」の新しい名前`}
                    onChange={(e) => setEditing({ id: t.id, name: e.target.value })}
                    onKeyDown={(e) => { if (e.key === "Enter" && !busy) save(); if (e.key === "Escape") setEditing(null); }} />
                  <button className="btn btn-primary" disabled={busy || !editing.name.trim()} onClick={save}>変更</button>
                  <button className="btn" disabled={busy} onClick={() => setEditing(null)}>やめる</button>
                </>
              ) : (
                <>
                  <div className="grp-row-body">
                    <div className="grp-row-name">{t.name}<span className="topo-muted topo-small">　{countText(t)}</span></div>
                    {unattached[t.id] && (
                      <div className="topo-muted topo-small" data-testid="tag-refs">参照元: {refsText(unattached[t.id].refs)}</div>
                    )}
                  </div>
                  {unattached[t.id] && t.device_count === 0 && (
                    <button className="btn btn-danger" disabled={busy} aria-label={`タグ「${t.name}」を削除`}
                      onClick={() => remove(unattached[t.id])}>削除</button>
                  )}
                  <button className="btn" disabled={busy} aria-label={`タグ「${t.name}」の名前を変更`}
                    onClick={() => { setEditing({ id: t.id, name: t.name }); setMessage(""); setError(""); }}>名前を変更</button>
                </>
              )}
            </li>
          ))}
        </ul>
        <div className="btn-row">
          <button className="btn" onClick={onClose}>閉じる</button>
        </div>
      </div>
    </div>
  );
}
