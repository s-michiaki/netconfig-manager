import { CSSProperties } from "react";
import { PERM, useAuth } from "../auth";

export const REDACTED_NOTE = "パスワードは伏せて表示しています（オペレーター以上は全文）";

/**
 * 閲覧者（config:read_secret を持たない人）にだけ出す注記。
 * backend はコンフィグの本文・差分・検索結果・違反箇所のログインのパスワードとそのハッシュを伏せて返す（services/config_redact.py）
 */
export default function RedactedNote({ style }: { style?: CSSProperties }) {
  const { can } = useAuth();
  if (can(PERM.CONFIG_READ_SECRET)) return null;
  return (
    <p className="redacted-note" role="note" style={style}>
      {REDACTED_NOTE}
    </p>
  );
}
