import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, errorMessage } from "../api/client";
import HelpLink from "../components/HelpLink";

/**
 * 通知のメールの宛先の確認（#30）。確認のメールのリンク（/verify-mail?token=…）から開く
 * - ログインしていなければ、ログインのあとにこの画面へ戻る（App.tsx の RequireAuth の next）
 * - リンクを開いただけでは確認しない（メールの安全装置がリンクを先に開いても確認が済まないよう、ボタンを押して確認する）
 * - リンクが無い（PUBLIC_URL が未設定）ときは、メールの確認コードを入力する
 */
export default function VerifyMailPage() {
  const [params] = useSearchParams();
  const [code, setCode] = useState(params.get("token") ?? "");
  const fromLink = Boolean(params.get("token"));
  const [done, setDone] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const verify = async () => {
    setBusy(true); setError("");
    try {
      const r = await api.post<{ address: string }>("/notifications/verify-mail", { token: code });
      setDone(r.data.address);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <div className="page-header"><span className="page-title">メールアドレスの確認<HelpLink topic="notifications" /></span></div>
      <div className="page-body">
      <div className="card" style={{ maxWidth: 640 }}>
        {done ? (
          <>
            <p className="ntf-ok">{done} を確認しました。このアドレスへ通知を送ります。</p>
            <Link to="/notifications" className="btn">通知設定へ</Link>
          </>
        ) : (
          <>
            <p>
              通知の宛先に登録したメールアドレスを確認します。ログインしている利用者が登録したアドレスだけを確認できます。
              {fromLink ? "「確認する」を押してください。" : "確認のメールに書かれた確認コードを入力してください。"}
            </p>
            {!fromLink && (
              <div className="form-group">
                <label className="form-label" htmlFor="verify-code">確認コード</label>
                <input id="verify-code" value={code} onChange={(e) => setCode(e.target.value)} placeholder="XXXX-XXXX-…" autoComplete="off" />
              </div>
            )}
            {error && <p className="form-error">{error}</p>}
            <div className="btn-row">
              <button className="btn btn-primary" onClick={verify} disabled={busy || !code.trim()}>{busy ? "確認中..." : "確認する"}</button>
              <Link to="/notifications" className="btn">通知設定へ</Link>
            </div>
            <p className="ntf-muted" style={{ marginTop: 8 }}>
              心当たりの無い確認のメールが届いた場合は、何もしなくてかまいません（確認されないアドレスへは通知を送りません）。
            </p>
          </>
        )}
      </div>
      </div>
    </div>
  );
}
