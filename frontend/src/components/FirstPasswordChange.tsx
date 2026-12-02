import { FormEvent, useState } from "react";
import { api, clearToken, errorMessage, setToken } from "../api/client";
import { useAuth } from "../auth";
import { IdleGuard } from "../idle";

/**
 * 求められたパスワードの変更（backend の users.must_change_password。初期管理者の最初のログイン・管理者がリセットしたあと）。
 * 変更が済むまでは、この画面だけが使える（ほかの API はサーバーが 403 で断る。app/api/deps.py）
 */
export default function FirstPasswordChange() {
  const { me, reload } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirmNext, setConfirmNext] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const mismatch = confirmNext !== "" && next !== confirmNext;
  const sameAsCurrent = next !== "" && next === current;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const r = await api.post("/auth/change-password", { current_password: current, new_password: next });
      // 変更前のトークンは無効になるので、返ってきた新しいトークンに差し替えてから、利用者の情報を読み直す
      setToken(r.data.access_token);
      await reload();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const logout = async () => {
    try {
      await api.post("/auth/logout", null, { timeout: 5000 });
    } catch {
      /* 画面側では捨てる */
    }
    clearToken();
    window.location.href = "/login";
  };

  return (
    <div className="login-wrap">
      <IdleGuard minutes={me?.idle_timeout_min ?? 0} />
      <form className="login-card" onSubmit={submit} data-testid="first-password-change">
        <p className="login-title">⬡ NetConfig</p>
        <p className="login-note" role="status">
          いまのパスワードは、初期のパスワードか管理者が設定したパスワードです。使い始める前に、新しいパスワードに変更してください（{me?.username}）。
        </p>
        <div className="form-group">
          <label className="form-label" htmlFor="first-current">現在のパスワード</label>
          <input id="first-current" type="password" value={current} onChange={(e) => setCurrent(e.target.value)}
                 autoComplete="current-password" autoFocus />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="first-next">新しいパスワード（10文字以上）</label>
          <input id="first-next" type="password" value={next} onChange={(e) => setNext(e.target.value)}
                 autoComplete="new-password" />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="first-confirm">新しいパスワード（確認）</label>
          <input id="first-confirm" type="password" value={confirmNext} onChange={(e) => setConfirmNext(e.target.value)}
                 autoComplete="new-password" />
          {mismatch && <p className="login-hint">確認の入力が一致しません。</p>}
          {sameAsCurrent && <p className="login-hint">現在のパスワードと違うものにしてください。</p>}
        </div>
        {error && <p className="form-error">{error}</p>}
        <button className="btn btn-primary" style={{ width: "100%" }}
                disabled={busy || !current || next.length < 10 || next !== confirmNext || sameAsCurrent}>
          {busy ? "変更中..." : "変更して使い始める"}
        </button>
        <button type="button" className="link-btn login-back" onClick={logout}>ログアウト</button>
      </form>
    </div>
  );
}
