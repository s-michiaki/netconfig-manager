/** 監査ログ画面（AuditPage）の表示用の整形。純粋な関数（単体テストあり）。ページのファイルから export すると開発時の Fast Refresh が効かないため、ここに置く */
import { isEndKind, TERMINAL_END_LABELS } from "./terminalEnd";

export function fmtDate(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(/[zZ]|[+-]\d\d:\d\d$/.test(iso) ? iso : iso + "Z");
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}/${p(d.getMonth() + 1)}/${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

const DETAIL_LIST_SHOWN = 5;

/**
 * 詳細の 1 項目の表示。ターミナルの操作（terminal.close / terminal.open）の reason は種類のコードなので、
 * 名前とコードにする（ほかの操作の reason は文のまま。この版より前の terminal.close の reason も文のまま）
 */
export function fmtDetailValue(action: string, key: string, v: unknown): string {
  if (action.startsWith("terminal.") && key === "reason" && typeof v === "string" && isEndKind(v)) {
    return `${TERMINAL_END_LABELS[v]}（${v}）`;
  }
  return fmtValue(v, key);
}

export function fmtValue(v: unknown, key?: string, all = false): string {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "boolean") return v ? "はい" : "いいえ";
  if (Array.isArray(v)) {
    // コンフィグのまとめて保存（config.export）の exported だけ、先頭を出して件数を添える（全体は API（GET /api/audit/logs/{id}）で取得できる。「全文を表示」のあとは全件を出す）
    if (key === "exported" && !all && v.length > DETAIL_LIST_SHOWN) {
      return `${v.slice(0, DETAIL_LIST_SHOWN).map((x) => fmtValue(x, key)).join(", ")} …ほか ${v.length - DETAIL_LIST_SHOWN} 件`;
    }
    return v.length ? v.map((x) => fmtValue(x, key, all)).join(", ") : "—";
  }
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    if (key === "exported" && typeof o.name === "string") return `${o.name}${o.commit ? `（${String(o.commit)}）` : ""}`;
    return JSON.stringify(v);
  }
  return String(v);
}

export function duration(a: string, b: string | null): string {
  if (!b) return "—";
  const s = Math.max(0, Math.round((new Date(b + "Z").getTime() - new Date(a + "Z").getTime()) / 1000));
  if (s < 60) return `${s}秒`;
  if (s < 3600) return `${Math.floor(s / 60)}分${s % 60}秒`;
  return `${Math.floor(s / 3600)}時間${Math.floor((s % 3600) / 60)}分`;
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export type CastEvent = [number, string, string];

export function parseCast(text: string): { header: { width: number; height: number; title?: string }; events: CastEvent[] } {
  const lines = text.split("\n").filter((l) => l.trim());
  const header = JSON.parse(lines[0]);
  const events: CastEvent[] = [];
  for (const l of lines.slice(1)) {
    try {
      events.push(JSON.parse(l));
    } catch {
      /* 途中で切れた行は無視 */
    }
  }
  return { header, events };
}

export function fmtClock(sec: number): string {
  const s = Math.floor(sec);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}
