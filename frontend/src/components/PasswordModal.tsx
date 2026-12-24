import { useState } from "react";
import { api, clearToken, errorMessage, setToken } from "../api/client";
import { useModalA11y } from "../useModal";

/** パスワードの変更・すべての端末からのログアウト（ヘッダーのメニューから開く）。通信中は Esc・背景・「閉じる」で閉じない */
export default function PasswordModal({ onClose }: { onClose: () => void }) {
  const [busy, setBusy] = useState(false); // 変更・ログアウトの通信中は、Esc・背景・「閉じる」で閉じない
  const dlg = useModalA11y(onClose, busy);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [revokeTokens, setRevokeTokens] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [allRevokeTokens, setAllRevokeTokens] = useState(false);
  const [loggedOut, setLoggedOut] = useState(false);

  const submit = async () => {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const r = await api.post("/auth/change-password", {
        current_password: current, new_password: next, revoke_api_tokens: revokeTokens,
      });
      // 変更前のトークンは無効になるので、返ってきた新しいトークンに差し替える
      setToken(r.data.access_token);
      setDone(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  // すべての端末（この画面も）からログアウトする。開いているターミナル・Ping 監視も切れる
  const logoutAll = async () => {
    if (!confirm("すべての端末からログアウトしますか？\nこの画面を含め、ログイン中の画面・開いているターミナルがすべて切れます。"
      + (allRevokeTokens ? "API トークンもすべて失効します。" : ""))) return;
    setBusy(true);
    setError("");
    try {
      await api.post("/auth/logout-all", { revoke_api_tokens: allRevokeTokens });
      clearToken();
      setLoggedOut(true);
      window.location.href = "/login";
      // 移動を取り消されて（保存していない変更の確認で「このページに留まる」など）この画面に残ったときは、閉じられるようにする
      setTimeout(() => setBusy(false), 1500);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };

  return (
    <div className="modal-overlay">
      <div ref={dlg} className="modal" onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">パスワード変更</p>
        {loggedOut && <p role="status" style={{ marginBottom: 12 }}>ログアウトしました。ログイン画面へ移ります。</p>}
        {done ? (
          <p style={{ marginBottom: 16 }}>パスワードを変更しました。</p>
        ) : (
          <>
            <p className="topo-muted topo-small" style={{ marginTop: 0 }}>変更すると、ほかの端末のログインは切れます（この画面はそのまま使えます）。</p>
            <div className="form-group">
              <label className="form-label">現在のパスワード</label>
              <input type="password" aria-label="現在のパスワード" value={current} onChange={(e) => setCurrent(e.target.value)} />
            </div>
            <div className="form-group">
              <label className="form-label">新しいパスワード（10文字以上）</label>
              <input type="password" aria-label="新しいパスワード（10文字以上）" value={next} onChange={(e) => setNext(e.target.value)} />
            </div>
            <label className="form-check" style={{ marginBottom: 12 }}>
              <input type="checkbox" checked={revokeTokens} onChange={(e) => setRevokeTokens(e.target.checked)} />
              API トークンもすべて失効させる（漏れた疑いがあるとき。使っているスクリプトは止まります）
            </label>
            {error && <p className="form-error">{error}</p>}
          </>
        )}
        <div className="account-sessions">
          <p className="form-label" style={{ marginBottom: 4 }}>ほかの端末のログイン</p>
          <p className="topo-muted topo-small" style={{ marginTop: 0 }}>
            ほかの PC などでログインしたままのときや、トークンが漏れた疑いがあるときに使います（パスワードは変わりません）。
          </p>
          <label className="form-check" style={{ marginBottom: 8 }}>
            <input type="checkbox" checked={allRevokeTokens} onChange={(e) => setAllRevokeTokens(e.target.checked)} />
            API トークンも失効させる
          </label>
          <button className="btn btn-danger btn-sm" onClick={logoutAll} disabled={busy}>すべての端末からログアウト</button>
        </div>
        <div className="btn-row">
          <button className="btn" onClick={onClose} disabled={busy}>閉じる</button>
          {!done && (
            <button className="btn btn-primary" onClick={submit} disabled={busy || !current || next.length < 10}>
              変更
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
