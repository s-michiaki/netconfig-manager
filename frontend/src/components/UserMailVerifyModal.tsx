import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../api/client";
import { fmtDateTime } from "../dateTimeFormat";
import { useModalA11y } from "../useModal";

/** GET /api/notifications/users/{id}/email-verify の応答 */
export interface UserEmailVerify {
  user_id: string;
  username: string;
  is_admin: boolean;
  enabled: boolean;
  email_verify: { address: string; verified: boolean; last_sent_at: string | null; expires_at: string | null; last_error: string | null }[];
}

/**
 * 管理者が、ほかの利用者の通知のメールの宛先を「確認済み」にする（ユーザー管理の画面から開く）。
 * 本人が確認のメールを受け取れない・回数の制限で送れないときの逃げ道。操作は監査ログに残る（アドレスそのものは残さない）
 */
export default function UserMailVerifyModal({ userId, username, onClose }: { userId: string; username: string; onClose: () => void }) {
  const [data, setData] = useState<UserEmailVerify | null>(null);
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState("");
  const dlg = useModalA11y(onClose, busy !== "");

  const load = useCallback(() => api.get<UserEmailVerify>(`/notifications/users/${userId}/email-verify`)
    .then((r) => setData(r.data)).catch((e) => setError(errorMessage(e))), [userId]);
  useEffect(() => { load(); }, [load]);

  const approve = async (address: string) => {
    if (!confirm(`「${username}」の宛先 ${address} を、確認のメールなしで確認済みにしますか？\n` +
      "本人のアドレスであることを確かめてから行ってください。以後、このアドレスへ通知を送ります（監査ログに残ります）。")) return;
    setBusy(address); setError(""); setMsg("");
    try {
      await api.post(`/notifications/users/${userId}/email-verify/approve`, { address });
      setMsg(`${address} を確認済みにしました`);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy("");
    }
  };

  const items = data?.email_verify ?? [];
  return (
    <div className="modal-overlay">
      <div ref={dlg} className="modal" role="dialog" aria-label={`通知の宛先: ${username}`} onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">通知のメールの宛先: {username}</p>
        <p style={{ marginTop: 0, fontSize: 13 }}>
          本人が登録したメールアドレスは、確認のメールで確かめるまで通知を送りません。確認のメールが届かない・続けて送れないときは、
          本人のアドレスであることを確かめてから「確認済みにする」を押してください。
        </p>
        {data && !data.enabled && <p className="topo-muted">メールの宛先の確認は使われていません（MAIL_VERIFY_RECIPIENTS=false。確認なしで送ります）。</p>}
        {data && data.enabled && data.is_admin && <p className="topo-muted">管理者の宛先は確認なしで送ります。</p>}
        {data && data.enabled && items.length === 0 && <p className="topo-muted">メールの宛先は登録されていません。</p>}
        {items.length > 0 && (
          <table className="data-table" data-testid="user-mail-verify">
            {/* 見出しは読み上げ用。高さ 0 で表のレイアウトに残す */}
            <thead><tr>{["アドレス", "状態", "確認のメール", "操作"].map((h) => (
              <th key={h} style={{ padding: 0, border: "none" }}><span className="sr-only">{h}</span></th>
            ))}</tr></thead>
            <tbody>
              {items.map((i) => (
                <tr key={i.address}>
                  <td>{i.address}</td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    {i.verified ? <span className="badge badge-success">確認済み</span> : <span className="badge badge-warning">確認待ち</span>}
                  </td>
                  <td style={{ fontSize: 12, color: "var(--color-muted)" }}>
                    {!i.verified && (i.last_error ? `送れませんでした（${i.last_error}）`
                      : i.last_sent_at ? `確認のメールを送信: ${fmtDateTime(i.last_sent_at)}` : "確認のメールは未送信")}
                  </td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    {!i.verified && data?.enabled && !data.is_admin && (
                      <button className="btn btn-sm" disabled={busy !== ""} onClick={() => approve(i.address)}>
                        {busy === i.address ? "処理中..." : "確認済みにする"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {error && <p className="form-error" role="alert">{error}</p>}
        {msg && <p className="ntf-ok" role="status">{msg}</p>}
        <div className="btn-row">
          <button className="btn" onClick={onClose} disabled={busy !== ""}>閉じる</button>
        </div>
      </div>
    </div>
  );
}
