/** SSH ホスト鍵: known_hosts に記録した機器・踏み台の鍵の一覧と削除（機器を交換したときなど）。管理者のみ */
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, errorMessage } from "../api/client";
import HelpLink from "../components/HelpLink";
import { useModalA11y } from "../useModal";

interface Target {
  type: "device" | "jump_host"; id: string; name: string; legacy: boolean; jump_id: string | null; jump_name: string | null; active: boolean;
}
interface Entry {
  line: number; pos: number; name: string | null; hashed: boolean; jump_id: string | null; jump_name: string | null;
  host: string | null; port: number | null; key_type: string; fingerprint: string; targets: Target[]; target_name: string | null;
}
interface EntryList { items: Entry[]; skipped: number; markers: number; non_utf8: number; policy: "tofu" | "strict"; note: string; }
interface Removed { name: string | null; hashed: boolean; legacy: boolean; key_type: string; fingerprint: string; }
interface RemoveResult { removed: Removed[]; legacy_kept_for: string[]; message: string; }

/** 同じ記録（踏み台の区別・ホスト・ポート）か */
const sameHost = (a: Entry, b: Entry) => !a.hashed && !b.hashed && a.jump_id === b.jump_id && a.host === b.host && a.port === b.port;
const hostText = (e: { host: string | null; port: number | null }) => `${e.host}${e.port !== 22 ? `:${e.port}` : ""}`;

function DeleteDialog({ entry, items, policy, onClose, onDone }: {
  entry: Entry; items: Entry[]; policy: EntryList["policy"]; onClose: () => void; onDone: (r: RemoveResult) => void;
}) {
  // 同じホストのほかの種類。paramiko は記録済みの種類を優先して鍵を取り決めるので、機器の交換では全種類を消す（既定）
  const others = items.filter((o) => o !== entry && sameHost(o, entry) && o.key_type !== entry.key_type);
  // 踏み台ごとの記録なら、同じホストの以前の版の記録（踏み台の区別なし）。踏み台ごとの記録が無いと、こちらと比べる
  const legacy = entry.jump_id ? items.filter((o) => !o.hashed && !o.jump_id && o.host === entry.host && o.port === entry.port) : [];
  // その記録に頼る利用者: 直接つなぐ機器・踏み台そのものと、別の踏み台経由で自分の記録をまだ持たない機器（引き継ぎ前）
  const legacyUsers = [...new Set(legacy.flatMap((o) => o.targets.filter((t) => !t.legacy || t.jump_id !== entry.jump_id).map((t) =>
    (t.legacy ? `${t.name}（踏み台「${t.jump_name ?? "削除済み"}」経由・引き継ぎ前）` : t.name) + (t.active ? "" : "（無効）"))))];
  const [onlyThisType, setOnlyThisType] = useState(false);
  const [withLegacy, setWithLegacy] = useState(true);
  const [busy, setBusy] = useState(false);
  const dlg = useModalA11y(onClose, busy);
  const [error, setError] = useState("");
  const run = async () => {
    setBusy(true); setError("");
    try {
      const params: Record<string, string | number | boolean> = { host: entry.host ?? "", port: entry.port ?? 22 };
      if (onlyThisType) params.key_type = entry.key_type;
      if (entry.jump_id) { params.jump_id = entry.jump_id; params.legacy = withLegacy; }
      const r = await api.delete<RemoveResult>("/hostkeys/", { params });
      onDone(r.data);
    } catch (e) { setError(errorMessage(e)); setBusy(false); }
  };
  return (
    <div className="modal-overlay" onClick={onClose}>
      <div ref={dlg} className="modal" role="dialog" aria-label="SSH ホスト鍵の削除" onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">SSH ホスト鍵の削除</p>
        <p className="hist-note">
          {entry.target_name ?? "（登録機器なし）"}　<span className="mono">{hostText(entry)}</span>
          {entry.jump_id && <>（踏み台「{entry.jump_name ?? "削除済み"}」経由の記録）</>}
        </p>
        <p className="hist-note"><span className="mono">{entry.key_type}</span>　<span className="mono">{entry.fingerprint}</span></p>
        {others.length > 0 && (
          <div className="form-group">
            <label className="form-check">
              <input type="radio" name="hk-scope" checked={!onlyThisType} onChange={() => setOnlyThisType(false)} />
              このホストのすべての種類の鍵を削除する（{[entry, ...others].map((o) => o.key_type).join("・")}。機器を交換したときはこちら）
            </label>
            <label className="form-check">
              <input type="radio" name="hk-scope" checked={onlyThisType} onChange={() => setOnlyThisType(true)} />
              この種類（{entry.key_type}）だけを削除する
            </label>
            {onlyThisType && (
              <p className="form-error">ほかの種類が残っている間は、鍵が変わった機器には接続できません（記録済みの種類の鍵で照合するため）。</p>
            )}
          </div>
        )}
        {legacy.length > 0 && (legacyUsers.length > 0 ? (
          <p className="form-error">
            以前の版の記録（踏み台の区別なし・<span className="mono">{hostText(entry)}</span>）は {legacyUsers.join("・")} が使っているため残します。
            残っている間は、自分の踏み台ごとの記録が無い踏み台経由の接続もその記録と比べます。
          </p>
        ) : (
          <label className="form-check" style={{ margin: "8px 0" }}>
            <input type="checkbox" checked={withLegacy} onChange={(e) => setWithLegacy(e.target.checked)} />
            以前の版の記録（踏み台の区別なし・{hostText(entry)}）も削除する（残すと、次の接続もその古い鍵と比べます）
          </label>
        ))}
        <p className="hist-note">同じホストの別の書き方（[ホスト]:22 など）とハッシュ化された行も、一緒に消えます。</p>
        {policy === "strict" ? (
          <p className="form-error">
            いまは strict のため、削除すると次の接続は「未登録のホスト鍵」で失敗します。機器の新しい鍵を known_hosts に登録してから接続してください。
          </p>
        ) : (
          <p className="hist-note">
            削除すると、次の接続（収集・ターミナルなど）で機器が示す鍵をそのまま新しく登録します（TOFU）。
            機器を交換したときだけ削除し、登録された指紋はアクティビティ・監査ログで機器の鍵と照らし合わせてください。
          </p>
        )}
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="btn-row">
          <button className="btn" onClick={onClose}>キャンセル</button>
          <button className="btn btn-danger" onClick={run} disabled={busy}>削除する</button>
        </div>
      </div>
    </div>
  );
}

export default function HostKeysPage() {
  const [data, setData] = useState<EntryList | null>(null);
  const [q, setQ] = useState("");
  const [target, setTarget] = useState<Entry | null>(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [removed, setRemoved] = useState<Removed[]>([]);

  const load = useCallback(() => {
    api.get<EntryList>("/hostkeys/").then((r) => { setData(r.data); setError(""); }).catch((e) => setError(errorMessage(e)));
  }, []);
  useEffect(() => { load(); }, [load]);

  const shown = useMemo(() => {
    const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return (data?.items ?? []).filter((e) => {
      const text = [e.target_name, e.host, e.port, e.name, e.jump_name, e.key_type, e.fingerprint, e.hashed ? "ハッシュ化された行" : ""]
        .filter((x) => x !== null && x !== undefined).join(" ").toLowerCase();
      return words.every((w) => text.includes(w));
    });
  }, [data, q]);

  return (
    <div className="page">
      <div className="page-header">
        <span className="page-title">SSH ホスト鍵<HelpLink topic="hostkeys" /></span>
        <span className="topo-muted topo-small">機器・踏み台の SSH ホスト鍵の記録（known_hosts）</span>
      </div>
      <div className="page-body">
        {data && (
          <p className="topo-muted topo-small" style={{ marginBottom: 10 }}>
            いまの扱い: <span className={`badge ${data.policy === "strict" ? "badge-warning" : "badge-neutral"}`}>{data.policy === "strict" ? "strict（未登録は拒否）" : "TOFU（初回に登録）"}</span>{" "}
            機器を交換して「ホスト鍵が登録済みのものと一致しません」となったときは、その機器の行を削除します。{data.note}
          </p>
        )}
        {error && <p className="form-error">{error}</p>}
        {message && (
          <div className="review-message">
            {message}
            {removed.length > 0 && (
              <ul aria-label="削除した記録" style={{ margin: "4px 0 0", paddingLeft: 18 }}>
                {removed.map((r, i) => (
                  <li key={i} className="topo-small">
                    <span className="mono">{r.name ?? "（ハッシュ化された行）"}</span>　<span className="mono">{r.key_type}</span>　
                    <span className="mono">{r.fingerprint}</span>{r.legacy ? "（以前の版の記録）" : ""}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {data && data.non_utf8 > 0 && (
          <p className="form-error" role="alert">
            known_hosts に UTF-8 として読めない行が {data.non_utf8} 行あります。このままでは機器に接続できません（ファイル全体を読めないため）。該当の行をサーバーで直してください。
          </p>
        )}
        {data && data.markers > 0 && (
          <p className="topo-muted topo-small">@revoked・@cert-authority の行が {data.markers} 行あります（表示・削除の対象外です。そのまま残します）。</p>
        )}
        {data && data.skipped > 0 && (
          <p className="topo-muted topo-small">読み取れない行が {data.skipped} 行あります（表示していません。ファイルの中身はそのまま残します）。</p>
        )}
        <input aria-label="検索" value={q} onChange={(e) => setQ(e.target.value)} placeholder="機器名・ホスト・種類・フィンガープリントで絞り込み"
          style={{ maxWidth: 420, margin: "6px 0 10px" }} />
        {data && !data.items.length ? (
          <p className="topo-muted">記録された SSH ホスト鍵はまだありません（収集・ターミナルで初めて接続したときに記録します）。</p>
        ) : (
          <table className="data-table">
            <thead><tr><th>機器・踏み台</th><th>ホスト</th><th>種類</th><th>フィンガープリント</th><th>操作</th></tr></thead>
            <tbody>
              {shown.map((e) => (
                <tr key={`${e.line}-${e.pos}`}>
                  <td style={{ fontWeight: 500 }}>
                    {e.target_name ?? <span className="topo-muted">（登録機器なし）</span>}
                    {e.jump_id && <div className="topo-muted topo-small">踏み台「{e.jump_name ?? "削除済み"}」経由の記録</div>}
                  </td>
                  <td className="mono topo-small">
                    {e.hashed ? <span className="topo-muted">ハッシュ化された行</span> : `${e.host}${e.port !== 22 ? `:${e.port}` : ""}`}
                  </td>
                  <td className="mono topo-small">{e.key_type}</td>
                  <td className="mono topo-small" style={{ wordBreak: "break-all" }}>{e.fingerprint}</td>
                  <td>
                    {e.hashed ? (
                      <span className="topo-muted topo-small" title="同じホストの記録を削除すると、一緒に消えます">—</span>
                    ) : (
                      <button className="btn btn-danger" style={{ padding: "2px 8px", fontSize: 11 }}
                        onClick={() => { setMessage(""); setRemoved([]); setTarget(e); }}>削除</button>
                    )}
                  </td>
                </tr>
              ))}
              {data && data.items.length > 0 && !shown.length && (
                <tr><td colSpan={5} className="topo-muted">該当する記録がありません</td></tr>
              )}
            </tbody>
          </table>
        )}
      </div>
      {target && data && (
        <DeleteDialog entry={target} items={data.items} policy={data.policy} onClose={() => setTarget(null)}
          onDone={(r) => { setTarget(null); setMessage(r.message); setRemoved(r.removed); load(); }} />
      )}
    </div>
  );
}
