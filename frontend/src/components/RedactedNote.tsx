import { CSSProperties } from "react";
import { PERM, useAuth } from "../auth";
import { REDACTED_NOTE, REDACTED_RULES_NOTE } from "../redactedNote";

/**
 * 閲覧者（config:read_secret を持たない人）にだけ出す注記。
 * backend はコンフィグの本文・差分・検索結果・違反箇所のログインのパスワードとそのハッシュを伏せて返す（services/config_redact.py）
 */
export default function RedactedNote({ style, kind = "config" }: { style?: CSSProperties; kind?: "config" | "rules" }) {
  const { can } = useAuth();
  if (can(PERM.CONFIG_READ_SECRET)) return null;
  return (
    <p className="redacted-note" role="note" style={style}>
      {kind === "rules" ? REDACTED_RULES_NOTE : REDACTED_NOTE}
    </p>
  );
}
