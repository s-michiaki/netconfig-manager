/**
 * ターミナルの終了の理由（種類）
 * 種類のコードと名前は backend/app/services/terminal_end.py と合わせる。
 * - 監査ログの「ターミナルの記録」の表示・絞り込み
 * - ターミナルの画面で、切れたときに出す文（WebSocket の close のコードと reason から）
 */

export const TERMINAL_END_LABELS: Record<string, string> = {
  user_closed: "利用者が切断",
  client_lost: "ブラウザとの通信が切断",
  remote_logout: "機器側で終了",
  connection_lost: "機器・回線側の切断",
  idle_timeout: "無操作による切断",
  admin_logout: "管理者による強制ログアウト",
  account_changed: "アカウントの変更による切断",
  app_logout: "本人のログアウト",
  server_shutdown: "サーバーの停止・再起動",
  auth_failed: "認証の失敗",
  key_error: "秘密鍵を読み込めない",
  hostkey_mismatch: "ホスト鍵の不一致",
  hostkey_unknown: "ホスト鍵が未登録",
  unreachable: "接続できない",
  internal_error: "内部のエラー",
  unknown: "不明",
};

// 受け取った文字列で引くので、Object の既定のプロパティ（toString など）に当たらないようにする
const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/** 種類のコードとして知っているものか */
export function isEndKind(kind: string): boolean {
  return own(TERMINAL_END_LABELS, kind);
}

/** 絞り込みで「種類の記録が無い（この版より前の記録など）」を選ぶ値（API の end_kind=none） */
export const END_KIND_NONE = "none";

/** ターミナルの記録の一覧に出す、終了の理由の名前 */
export function endKindLabel(kind: string | null | undefined, ended: boolean): string {
  if (kind) return isEndKind(kind) ? TERMINAL_END_LABELS[kind] : TERMINAL_END_LABELS.unknown;
  return ended ? "不明（この版より前の記録）" : "接続中または不明";
}

// SSH の接続に失敗して始まらなかったときの種類（画面の状態を「エラー」にする）
const CONNECT_FAILURES = new Set(["auth_failed", "key_error", "hostkey_mismatch", "hostkey_unknown", "unreachable", "internal_error"]);

export function isConnectFailure(reason: string): boolean {
  return CONNECT_FAILURES.has(reason);
}

// 種類 → ターミナルの画面に出す文（詳しい説明はサーバーが端末に表示済み。ここでは何をすればよいかを添える）
const CLOSE_MESSAGES: Record<string, string> = {
  remote_logout: "機器側でセッションが終了しました",
  connection_lost: "機器・回線側で SSH の接続が切れました。機器の状態や回線を確認して、再接続してください",
  auth_failed: "機器へのログイン（SSH の認証）に失敗しました。機器の認証情報を確認してください",
  key_error: "秘密鍵を読み込めませんでした。機器の認証情報を確認してください",
  hostkey_mismatch: "ホスト鍵が登録済みのものと一致しないため、接続しませんでした。管理者に確認してください",
  hostkey_unknown: "ホスト鍵が未登録のため、接続しませんでした。管理者に登録を依頼してください",
  unreachable: "機器に接続できませんでした（到達できない・時間切れ）",
  internal_error: "内部のエラーで接続できませんでした。続く場合は管理者に連絡してください",
};

/**
 * 強制の切断（4401・4409。呼び出し側で扱う）以外で WebSocket が閉じたときに、ターミナルの画面に出す文。
 * サーバーは機器側の終了・接続の失敗のときに close の reason に種類を入れる。サーバーの停止は 1012
 */
export function closeMessage(code: number, reason: string): string {
  if (code === 1012) return "サーバーが停止・再起動したため、接続が切れました。しばらくしてから再接続してください";
  if (code === 4404) return "機器が見つかりません（削除された可能性があります）";
  if (own(CLOSE_MESSAGES, reason)) return CLOSE_MESSAGES[reason];
  if (code === 1006) return "サーバーとの通信が切れました。ネットワークを確認して、再接続してください";
  return "接続が切断されました";
}

/** 途中までの記録の、止まった理由の文（監査ログの API の recording_stopped。分からない・以前の記録は理由を書かない） */
export function recordingStoppedText(reason: string | null | undefined): string {
  if (reason === "limit") return "上限に達したため途中までの記録です";
  if (reason === "write_failed") return "サーバーで記録を書き込めなかったため途中までの記録です（容量不足など）";
  return "途中までの記録です";
}

/** 一覧の「記録」の列に添える短い形 */
export function recordingStoppedShort(reason: string | null | undefined): string {
  if (reason === "limit") return "上限";
  if (reason === "write_failed") return "書き込み失敗";
  return "途中まで";
}
