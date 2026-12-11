/** API トークンの一覧の日時の整形（ApiTokenModal・UsersPage から使う）。純粋な関数 */

export const fmtDateTime = (iso: string | null) =>
  iso ? new Date(iso).toLocaleString("ja-JP", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—";
