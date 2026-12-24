import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../api/client";
import { PERM, useAuth } from "../auth";
import MailServerTab from "../components/MailServerTab";
import HelpLink from "../components/HelpLink";
import { SavedTagSelector, type TagCount, type TagRef } from "../components/TagSelector";
import { useModalA11y } from "../useModal";

/**
 * 通知（Discord / Slack / Teams / メール）: コンフィグの変更・コンプライアンス違反の発生・収集の失敗・機器情報の変化
 * - 自分の通知: 所属グループの設定を使う / 個別に設定する / 通知しない
 * - ユーザーグループ（管理者）: メンバーとグループの通知先・対象
 * - メールサーバー（管理者）: メールの送信の設定（SMTP Auth・OAuth 2.0）
 */

type Mode = "inherit" | "custom" | "off";
type ReportMode = "off" | "weekly" | "monthly" | "both";
const REPORT_OPTIONS: [ReportMode, string][] = [["off", "送らない"], ["weekly", "毎週（月曜に前の週の分）"], ["monthly", "毎月（1 日に前の月の分）"], ["both", "毎週と毎月の両方"]];
interface ReportSection { key: string; title: string; basis: "period" | "now" | "mixed"; lines: string[]; top_title: string; top: string[]; top_total: number; }
interface ReportData { kind: string; title: string; label: string; devices: number; empty: boolean; head: string[]; notes: string[]; sections: ReportSection[]; }
const BASIS_LABEL = { period: "期間内", now: "いま", mixed: "期間内・いま" } as const;
interface Notification {
  mode: Mode;
  discord_webhook: string | null;
  slack_webhook: string | null;
  teams_webhook: string | null;
  has_discord: boolean;
  has_slack: boolean;
  has_teams: boolean;
  email_to: string[];
  all_devices: boolean;
  device_group_ids: string[];
  include_ungrouped: boolean;
  /** 対象のタグ（グループ・未分類との和集合。送るときに付いている機器） */
  tag_ids?: string[];
  tag_names?: string[];
  on_change: boolean;
  on_violation: boolean;
  on_failure: boolean;
  on_system: boolean;
  on_inventory: boolean;
  on_ping: boolean;
  on_drift: boolean;
  on_unsaved: boolean;
  on_vuln?: boolean;
  report: ReportMode;
  last_sent_at: string | null;
  last_error: string | null;
  /** メールの宛先ごとの確認の状態（自分の設定だけ。確認を使わない設定では空） */
  email_verify?: EmailVerify[];
  /** 保存したときに送る確認のメール（{宛先: "sending"}。送るのは応答のあと。結果は email_verify の last_sent_at・last_error） */
  verify_mail?: Record<string, string> | null;
}
interface EmailVerify { address: string; verified: boolean; last_sent_at: string | null; expires_at: string | null; last_error?: string | null; }
interface GroupSummary { id: string; name: string; notification: Notification; }
interface MyNotification extends Notification { groups: GroupSummary[]; }
interface DeviceGroup { id: string; name: string; color: string | null; }
interface Member { id: string; username: string; is_active: boolean; }
interface UserGroup { id: string; name: string; description: string | null; members: Member[]; notification: Notification; }
interface UserItem { id: string; username: string; role_label?: string; is_active: boolean; }
interface PreviewItem { kind: string; webhook: string; via: string[]; }

const KIND_LABEL: Record<string, string> = { discord: "Discord", slack: "Slack", teams: "Teams", email: "メール" };

const hasTarget = (n: Notification) => n.has_discord || n.has_slack || n.has_teams || (n.email_to?.length ?? 0) > 0;

function fmt(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z");
  return d.toLocaleString("ja-JP", { dateStyle: "short", timeStyle: "short" });
}

function targetText(n: Notification, groups: DeviceGroup[]): string {
  if (n.all_devices) return "すべての機器";
  const names = n.device_group_ids.map((id) => groups.find((g) => g.id === id)?.name).filter(Boolean) as string[];
  if (n.include_ungrouped) names.push("未分類");
  if (n.tag_names?.length) names.push(`タグ: ${n.tag_names.join("・")}`);
  return names.length ? names.join("・") : "（なし）";
}

type EventKey = "on_change" | "on_violation" | "on_failure" | "on_inventory" | "on_ping" | "on_drift" | "on_unsaved" | "on_vuln" | "on_system";
const EVENT_OPTIONS: [EventKey, string, string][] = [
  ["on_change", "コンフィグの変更", "収集で設定の変更が見つかったとき"],
  ["on_violation", "コンプライアンス違反の発生", "新しく違反になったとき（同時に多数の機器が違反になったときは1通にまとめます）"],
  ["on_failure", "収集の失敗", "再試行しても収集できなかったとき（短い時間に多数の機器が失敗したときは1通にまとめます）"],
  ["on_inventory", "機器情報の変化", "OS のバージョンアップ、シリアル番号・モデルの変化（機器の交換）など、収集のついでに読み取った機器情報が変わったとき"],
  ["on_ping", "Ping監視", "常時監視している機器・IP が続けて応答しなくなったとき、応答が戻ったとき（同時に多数が落ちたときは1通にまとめます）"],
  ["on_drift", "基準からのずれ", "基準の世代を指定した機器が、基準と違うコンフィグになったとき（ずれたままの間は、収集のたびには通知しません）"],
  ["on_unsaved", "保存し忘れ", "running-config が startup-config に保存されていない状態になったとき（保存されないままの間は、収集のたびには通知しません）"],
  ["on_vuln", "脆弱性・サポート期限", "新しく脆弱性に「該当」した機器と勧告（重大度が高以上、または悪用確認済み。同じものは 1 回だけ。候補・判定できないは通知しません）と、サポート終了日の 180・90・30 日前と当日（機種・系列ごとにまとめて 1 日 1 回まで）。脆弱性・サポート期限の管理が有効なときだけ届きます"],
  ["on_system", "システムの異常", "worker・スケジューラーの停止、長期間収集できていない機器、ディスク・証明書の期限など（対象の機器に関係なく通知）"],
];

function eventsText(n: Notification): string {
  const t = EVENT_OPTIONS.filter(([k]) => n[k] ?? (k === "on_change")).map(([, label]) => label);
  if (n.report && n.report !== "off") t.push(`定期レポート（${{ weekly: "毎週", monthly: "毎月", both: "毎週・毎月" }[n.report]}）`);
  return t.length ? t.join("・") : "（なし）";
}

function channelText(n: Notification): string {
  const c = [n.has_discord && "Discord", n.has_slack && "Slack", n.has_teams && "Teams", n.email_to?.length && `メール（${n.email_to.length} 件）`].filter(Boolean);
  return c.length ? c.join("・") : "（未登録）";
}

// ---------------------------------------------------------------- 通知先・対象の入力欄（自分・グループ共通）

interface FormState {
  discord: string; clearDiscord: boolean;
  slack: string; clearSlack: boolean;
  teams: string; clearTeams: boolean;
  email: string; // 1 行に 1 件
  all_devices: boolean; device_group_ids: string[]; include_ungrouped: boolean; tags: TagRef[];
  on_change: boolean; on_violation: boolean; on_failure: boolean; on_system: boolean;
  on_inventory: boolean; on_ping: boolean; on_drift: boolean; on_unsaved: boolean; on_vuln: boolean;
  report: ReportMode;
}

function initForm(n: Notification | null): FormState {
  return {
    discord: "", clearDiscord: false, slack: "", clearSlack: false, teams: "", clearTeams: false, email: (n?.email_to ?? []).join("\n"),
    all_devices: n?.all_devices ?? true, device_group_ids: n?.device_group_ids ?? [], include_ungrouped: n?.include_ungrouped ?? false,
    tags: (n?.tag_ids ?? []).map((id, i) => ({ id, name: n?.tag_names?.[i] ?? id })),
    on_change: n?.on_change ?? true, on_violation: n?.on_violation ?? false, on_failure: n?.on_failure ?? false, on_system: n?.on_system ?? true,
    on_inventory: n?.on_inventory ?? true, on_ping: n?.on_ping ?? true, on_drift: n?.on_drift ?? false, on_unsaved: n?.on_unsaved ?? false,
    on_vuln: n?.on_vuln ?? false,
    report: n?.report ?? "off",
  };
}

function toPayload(mode: Mode, f: FormState) {
  return {
    mode,
    // 空欄は変更なし（null）、削除にチェックがあれば空文字で削除
    discord_webhook: f.clearDiscord ? "" : f.discord.trim() || null,
    slack_webhook: f.clearSlack ? "" : f.slack.trim() || null,
    teams_webhook: f.clearTeams ? "" : f.teams.trim() || null,
    email_to: f.email.trim(), // 空なら削除
    all_devices: f.all_devices,
    device_group_ids: f.all_devices ? [] : f.device_group_ids,
    include_ungrouped: f.all_devices ? false : f.include_ungrouped,
    tag_ids: f.all_devices ? [] : f.tags.map((t) => t.id),
    on_change: f.on_change, on_violation: f.on_violation, on_failure: f.on_failure, on_system: f.on_system,
    on_inventory: f.on_inventory, on_ping: f.on_ping, on_drift: f.on_drift, on_unsaved: f.on_unsaved, on_vuln: f.on_vuln,
    report: f.report,
  };
}

function TargetForm({
  current, form, setForm, deviceGroups, idPrefix,
}: {
  current: Notification | null; form: FormState; setForm: (f: FormState) => void; deviceGroups: DeviceGroup[]; idPrefix: string;
}) {
  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setForm({ ...form, [k]: v });
  // タグの候補（機器に付いているタグ）。閲覧者も機器とタグは見られる
  const [tagCandidates, setTagCandidates] = useState<TagCount[]>([]);
  useEffect(() => {
    api.get<TagCount[]>("/devices/tags").then((r) => setTagCandidates(r.data)).catch(() => undefined);
  }, []);
  const toggleGroup = (id: string, on: boolean) =>
    set("device_group_ids", on ? [...form.device_group_ids, id] : form.device_group_ids.filter((x) => x !== id));
  return (
    <>
      {(["discord", "slack", "teams"] as const).map((kind) => {
        const masked = current?.[`${kind}_webhook`];
        const clearKey = kind === "discord" ? "clearDiscord" : kind === "slack" ? "clearSlack" : "clearTeams";
        return (
          <div className="form-group" key={kind}>
            <label className="form-label" htmlFor={`${idPrefix}-${kind}`}>
              {KIND_LABEL[kind]} の Webhook URL{masked ? `（登録済み: ${masked}）` : ""}
            </label>
            <input
              id={`${idPrefix}-${kind}`} value={form[kind]} disabled={form[clearKey]}
              onChange={(e) => set(kind, e.target.value)}
              placeholder={masked ? "変更する場合のみ入力" : kind === "discord" ? "https://discord.com/api/webhooks/…" : kind === "slack" ? "https://hooks.slack.com/services/…" : "https://xxxx.environment.api.powerplatform.com/powerautomate/automations/direct/…"}
            />
            {kind === "teams" && (
              <p className="ntf-muted" style={{ marginTop: 4 }}>
                Teams の「ワークフロー」で「Webhook 要求を受信したとき」のフローを作り、表示された URL を貼ります（旧形式の logic.azure.com の URL は使えません）。ワークフローのトリガーを実行できるユーザーは「誰でも」にします（組織内のユーザーに限ると、このアプリからは送れません。設定の名前は Teams の版で変わることがあります）
              </p>
            )}
            {masked && (
              <label className="form-check" style={{ marginTop: 4 }}>
                <input type="checkbox" checked={form[clearKey]} onChange={(e) => set(clearKey, e.target.checked)} />
                この通知先を削除する
              </label>
            )}
          </div>
        );
      })}
      <div className="form-group">
        <label className="form-label" htmlFor={`${idPrefix}-email`}>メールの宛先（1 行に 1 件、10 件まで）</label>
        <textarea id={`${idPrefix}-email`} rows={2} value={form.email} onChange={(e) => set("email", e.target.value)}
          placeholder="network-team@example.com" />
        <p className="ntf-muted" style={{ marginTop: 4 }}>
          送信には管理者による「メールサーバー」の設定が必要です。宛先ごとに 1 通ずつ送ります（ほかの宛先は見えません）
          {idPrefix === "me"
            ? "。管理者以外が新しく登録したアドレスには確認のメールを送り、確認が済むまで通知を送りません"
            : "。グループの宛先は管理者が設定するため、確認なしで送ります"}
        </p>
      </div>
      <div className="form-group">
        <span className="form-label">通知する内容</span>
        {EVENT_OPTIONS.map(([k, label, hint]) => (
          <label key={k} className="form-check">
            <input type="checkbox" checked={form[k]} onChange={(e) => set(k, e.target.checked)} />
            {label}<span className="ntf-muted" style={{ marginLeft: 6 }}>{hint}</span>
          </label>
        ))}
      </div>
      <div className="form-group">
        <label className="form-label" htmlFor={`${idPrefix}-report`}>定期レポート</label>
        <select id={`${idPrefix}-report`} value={form.report} onChange={(e) => set("report", e.target.value as ReportMode)} style={{ maxWidth: 320 }}>
          {REPORT_OPTIONS.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
        </select>
        <p className="ntf-muted" style={{ marginTop: 4 }}>
          期間内の収集・変更・コンプライアンス・Ping監視と、いまの基準のずれ・保存し忘れをまとめて、上の通知先へ送ります
          （下の「通知する機器」の範囲だけで集計します。コンフィグの中身は載せません）。送る時刻は設定値 REPORT_HOUR（既定 8 時）です
        </p>
      </div>
      <div className="form-group">
        <span className="form-label">通知する機器</span>
        <label className="form-check">
          <input type="checkbox" checked={form.all_devices} onChange={(e) => set("all_devices", e.target.checked)} />
          すべての機器（グループを問わない）
        </label>
        {!form.all_devices && (
          <div className="ntf-groups">
            {deviceGroups.map((g) => (
              <label key={g.id} className="form-check">
                <input type="checkbox" checked={form.device_group_ids.includes(g.id)} onChange={(e) => toggleGroup(g.id, e.target.checked)} />
                <span className="ntf-dot" style={{ background: g.color ?? "var(--color-muted)" }} />{g.name}
              </label>
            ))}
            <label className="form-check">
              <input type="checkbox" checked={form.include_ungrouped} onChange={(e) => set("include_ungrouped", e.target.checked)} />
              <span className="ntf-dot" />未分類の機器
            </label>
            {deviceGroups.length === 0 && <p className="ntf-muted">機器のグループがまだありません（デバイス管理で作成できます）</p>}
            <span className="form-label" style={{ marginTop: 8 }}>タグ（チェックしたグループ・未分類に加えて、タグが付いている機器も対象にします）</span>
            <SavedTagSelector candidates={tagCandidates} value={form.tags} onChange={(v) => set("tags", v)} label={idPrefix === "me" ? "自分の通知の対象のタグ" : "グループの通知の対象のタグ"} />
          </div>
        )}
      </div>
    </>
  );
}

function LastResult({ n }: { n: Notification | null }) {
  if (!n?.last_sent_at) return null;
  return (
    <p className="ntf-muted" style={{ marginTop: 4 }}>
      最後の通知: {fmt(n.last_sent_at)}{" "}
      {n.last_error ? <span style={{ color: "var(--color-danger)" }}>失敗（{n.last_error}）</span> : <span style={{ color: "var(--color-success)" }}>成功</span>}
    </p>
  );
}

function TestResult({ r }: { r: Record<string, string> | null }) {
  if (!r) return null;
  return (
    <div className="ntf-test">
      {Object.entries(r).map(([k, v]) => (
        <div key={k}>
          {k.startsWith("email:") ? `メール（${k.slice(6)}）` : KIND_LABEL[k]}: {v === "ok" ? <span style={{ color: "var(--color-success)" }}>送信しました</span> : <span style={{ color: "var(--color-danger)" }}>{v}</span>}
        </div>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- メールの宛先の確認（#30）

/** 自分のメールの宛先ごとの「確認待ち／確認済み」と、確認のメールの再送・確認コードの入力 */
function EmailVerifyPanel({ items, sending, onChanged }: {
  items: EmailVerify[]; sending: Record<string, string> | null; onChanged: () => Promise<void>;
}) {
  const [code, setCode] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  if (items.length === 0) return null;
  const pending = items.filter((i) => !i.verified);

  const resend = async (address: string) => {
    setBusy(address); setMsg(""); setError("");
    try {
      const r = await api.post<{ verified: boolean; message?: string }>("/notifications/me/verify-mail/resend", { address });
      setMsg(r.data.verified ? (r.data.message ?? "確認なしで通知を送ります") : `${address} へ確認のメールを送りました`);
      await onChanged();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy("");
    }
  };
  const verify = async () => {
    setBusy("code"); setMsg(""); setError("");
    try {
      const r = await api.post<{ address: string }>("/notifications/verify-mail", { token: code });
      setMsg(`${r.data.address} を確認しました`);
      setCode("");
      await onChanged();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="ntf-section" data-testid="email-verify">
      <span className="form-label">メールの宛先の確認</span>
      <table className="data-table">
        {/* 見出しは読み上げ用。高さ 0 で表のレイアウトに残す */}
            <thead><tr>{["アドレス", "状態", "確認のメール", "操作"].map((h) => (
              <th key={h} style={{ padding: 0, border: "none" }}><span className="sr-only">{h}</span></th>
            ))}</tr></thead>
        <tbody>
          {items.map((i) => (
            <tr key={i.address}>
              <td>{i.address}</td>
              <td style={{ whiteSpace: "nowrap" }}>{i.verified ? <span className="badge badge-success">確認済み</span> : <span className="badge badge-warning">確認待ち</span>}</td>
              <td className="ntf-muted">
                {!i.verified && (i.last_error
                  ? <span style={{ color: "var(--color-danger)" }}>確認のメールを送れませんでした（{i.last_error}）</span>
                  : i.last_sent_at ? `確認のメールを送信: ${fmt(i.last_sent_at)}（期限 ${fmt(i.expires_at)}）`
                    : sending?.[i.address] ? "確認のメールを送っています（少したってから「再読み込み」で結果を確かめられます）" : "確認のメールは未送信")}
              </td>
              <td style={{ whiteSpace: "nowrap" }}>{!i.verified && <button className="btn btn-sm" onClick={() => resend(i.address)} disabled={busy !== ""}>{busy === i.address ? "送信中..." : "確認メールを再送"}</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {pending.length > 0 && (
        <>
          <button className="btn btn-sm" style={{ marginTop: 6 }} onClick={() => { setMsg(""); setError(""); onChanged().catch((e) => setError(errorMessage(e))); }}>再読み込み</button>
          <p className="ntf-muted" style={{ marginTop: 6 }}>
            確認待ちのアドレスには、確認のメール以外（通知・テスト通知・定期レポート）を送りません。届いたメールのリンクを開くか、メールの確認コードを入力してください（期限は 24 時間。続けて再送できるのは 10 分おき・1 日 3 回まで）。確認のメールが届かないときは、管理者に「ユーザー管理 → 通知の宛先」で確認済みにしてもらえます
          </p>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="確認コード（XXXX-XXXX-…）" aria-label="確認コード"
              style={{ maxWidth: 360 }} autoComplete="off" />
            <button className="btn" onClick={verify} disabled={busy !== "" || !code.trim()}>確認コードを入力して確認</button>
          </div>
        </>
      )}
      {error && <p className="form-error">{error}</p>}
      {msg && <p className="ntf-ok">{msg}</p>}
    </div>
  );
}

// ---------------------------------------------------------------- 定期レポートのプレビュー・いま送る

function ReportPreview({ canSend }: { canSend: boolean }) {
  const [period, setPeriod] = useState<"week" | "month">("week");
  const [data, setData] = useState<ReportData | null>(null);
  const [busy, setBusy] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<Record<string, string> | null>(null);

  const preview = async () => {
    setBusy(true); setError(""); setResult(null);
    try {
      setData((await api.get<ReportData>("/notifications/report-preview", { params: { period } })).data);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const sendNow = async () => {
    if (!confirm(`${period === "week" ? "先週" : "先月"}分のレポートを、保存済みの自分の通知先へ今すぐ送ります。よろしいですか？`)) return;
    setError(""); setResult(null); setSending(true);
    try {
      setResult((await api.post("/notifications/me/report", null, { params: { period } })).data.results);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="ntf-section" data-testid="report-preview">
      <p className="ntf-lead"><b>定期レポートの確認</b> — 保存済みの個別設定の範囲で、直前の期間の集計を表示します（送りません。続けて押せるのは数秒おき）</p>
      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <select value={period} onChange={(e) => { setPeriod(e.target.value as "week" | "month"); setData(null); setResult(null); }}
          style={{ maxWidth: 200 }} aria-label="レポートの期間">
          <option value="week">先週</option>
          <option value="month">先月</option>
        </select>
        <button className="btn" onClick={preview} disabled={busy}>プレビュー</button>
        {canSend && <button className="btn" onClick={sendNow} disabled={sending}>{sending ? "送信中..." : `いま送る（${period === "week" ? "先週" : "先月"}分）`}</button>}
      </div>
      {error && <p className="form-error">{error}</p>}
      <TestResult r={result} />
      {data && (
        <div className="card" style={{ marginTop: 10 }}>
          <b>{data.title}</b>
          {data.head.map((l, i) => <p key={`${i}-${l}`} className="ntf-muted" style={{ margin: "2px 0" }}>{l}</p>)}
          {data.notes.map((l, i) => <p key={`${i}-${l}`} className="ntf-muted" style={{ margin: "2px 0" }}>※ {l}</p>)}
          {data.sections.map((sec) => (
            <div key={sec.key} style={{ marginTop: 8 }}>
              <b>{sec.title}</b><span className="ntf-muted">（{BASIS_LABEL[sec.basis]}）</span>
              {sec.lines.map((l, i) => <div key={`${i}-${l}`}>{l}</div>)}
              {sec.top.length > 0 && (
                <div className="ntf-muted">{sec.top_title}
                  <ul style={{ margin: "2px 0 0 18px" }}>{sec.top.map((t, i) => <li key={`${i}-${t}`}>{t}</li>)}</ul>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- 自分の通知

function MyTab({ deviceGroups }: { deviceGroups: DeviceGroup[] }) {
  const [data, setData] = useState<MyNotification | null>(null);
  const [mode, setMode] = useState<Mode>("inherit");
  const [form, setForm] = useState<FormState>(initForm(null));
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [test, setTest] = useState<Record<string, string> | null>(null);
  const [busy, setBusy] = useState(false);
  const [verifySent, setVerifySent] = useState<Record<string, string> | null>(null);

  // alive: 画面を開いたときの読み込みが、閉じた（または 2 重に走った）あとに届いても、入力中の値を上書きしない
  // （開発サーバーの React.StrictMode は、画面を開いたときの読み込みを 2 回走らせる）
  const load = useCallback(async (alive: () => boolean = () => true) => {
    const r = await api.get<MyNotification>("/notifications/me");
    if (!alive()) return;
    setData(r.data);
    setMode(r.data.mode);
    setForm(initForm(r.data));
  }, []);
  useEffect(() => {
    let alive = true;
    load(() => alive).catch((e) => { if (alive) setError(errorMessage(e)); });
    return () => { alive = false; };
  }, [load]);

  // 宛先の確認の操作のあとは状態の表示だけを更新する（入力中の値は変えない）
  // 失敗は呼び出し元（確認のパネル）が表示する
  const refreshStatus = async () => {
    setData((await api.get<MyNotification>("/notifications/me")).data);
  };

  const save = async () => {
    setBusy(true); setError(""); setMsg("");
    try {
      const r = await api.put<Notification>("/notifications/me", toPayload(mode, form));
      await load();
      const sending = r.data.verify_mail ?? null;
      setVerifySent(sending);
      const n = sending ? Object.keys(sending).length : 0;
      setMsg(n ? `保存しました。確認のメールを ${n} 件送ります（確認が済むまで、そのアドレスへは通知を送りません。結果は「再読み込み」で確かめられます）` : "保存しました");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const sendTest = async () => {
    setTest(null); setError("");
    try {
      setTest((await api.post("/notifications/me/test")).data.results);
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  if (!data) return <p className="ntf-muted">{error || "読み込み中..."}</p>;
  const activeGroups = data.groups.filter((g) => g.notification.mode === "custom");
  return (
    <div className="card ntf-card">
      <p className="ntf-lead">機器のコンフィグの変更・コンプライアンス違反の発生・収集の失敗・機器情報の変化・Ping監視の応答なし・基準からのずれ・保存し忘れ・脆弱性とサポート期限を、Discord / Slack / Teams・メールに要約と画面へのリンクで送ります（差分やコンフィグの中身は送りません）。送る内容は通知設定ごとに選べます。</p>
      {/* 保存の通信中は入力できないようにする（保存後の読み直しで、入れた値が上書きされないように） */}
      <fieldset disabled={busy} style={{ display: "contents" }}>
      <div className="ntf-modes" role="radiogroup">
        {([
          ["inherit", "所属グループの設定を使う", "管理者が設定したユーザーグループの通知先・対象で通知します"],
          ["custom", "個別に設定する", "自分の Webhook・メールの宛先と、通知する機器のグループを指定します"],
          ["off", "通知しない", ""],
        ] as [Mode, string, string][]).map(([v, label, desc]) => (
          <label key={v} className={`ntf-mode${mode === v ? " active" : ""}`}>
            <input type="radio" name="ntf-mode" checked={mode === v} onChange={() => setMode(v)} />
            <span><b>{label}</b>{desc && <span className="ntf-muted"> — {desc}</span>}</span>
          </label>
        ))}
      </div>

      {mode === "inherit" && (
        <div className="ntf-section">
          {data.groups.length === 0 ? (
            <p className="ntf-muted">所属しているユーザーグループがないため、通知は届きません。個別に設定するか、管理者にグループへの追加を依頼してください。</p>
          ) : (
            <table className="data-table">
              <thead><tr><th>所属グループ</th><th>状態</th><th>通知先</th><th>内容</th><th>対象</th></tr></thead>
              <tbody>
                {data.groups.map((g) => (
                  <tr key={g.id}>
                    <td>{g.name}</td>
                    <td>{g.notification.mode === "custom" ? <span className="badge badge-success">有効</span> : <span className="badge badge-neutral">無効</span>}</td>
                    <td>{channelText(g.notification)}</td>
                    <td>{eventsText(g.notification)}</td>
                    <td>{targetText(g.notification, deviceGroups)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {data.groups.length > 0 && activeGroups.length === 0 && <p className="ntf-muted" style={{ marginTop: 6 }}>有効な通知設定のあるグループがないため、通知は届きません。</p>}
        </div>
      )}

      {mode === "custom" && (
        <div className="ntf-section">
          <TargetForm current={data} form={form} setForm={setForm} deviceGroups={deviceGroups} idPrefix="me" />
          <EmailVerifyPanel items={data.email_verify ?? []} sending={verifySent} onChanged={() => { setVerifySent(null); return refreshStatus(); }} />
          <LastResult n={data} />
        </div>
      )}
      </fieldset>

      {error && <p className="form-error">{error}</p>}
      {msg && <p className="ntf-ok">{msg}</p>}
      <TestResult r={test} />
      {/* 保存済みの個別設定の範囲で集計する。個別設定のときだけ出す（所属グループ・通知しないのときは、設定の範囲が無いため） */}
      {mode === "custom" && data.mode === "custom" && <ReportPreview canSend={hasTarget(data)} />}
      {mode === "custom" && data.mode !== "custom" && <p className="ntf-muted">定期レポートの確認と「いま送る」は、個別設定を保存すると使えます。</p>}
      <div className="btn-row">
        {mode === "custom" && hasTarget(data) && (
          <button className="btn" onClick={sendTest}>テスト通知を送る</button>
        )}
        <button className="btn btn-primary" onClick={save} disabled={busy}>保存</button>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- ユーザーグループ（管理者）

function GroupModal({
  group, users, deviceGroups, onClose, onSaved,
}: { group: UserGroup | null; users: UserItem[]; deviceGroups: DeviceGroup[]; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(group?.name ?? "");
  const [description, setDescription] = useState(group?.description ?? "");
  const [members, setMembers] = useState<string[]>(group?.members.map((m) => m.id) ?? []);
  const [enabled, setEnabled] = useState(group?.notification.mode === "custom");
  const [form, setForm] = useState<FormState>(initForm(group?.notification ?? null));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const dlg = useModalA11y(onClose, busy);

  const save = async () => {
    setBusy(true); setError("");
    const body = { name, description: description || null, member_ids: members, notification: toPayload(enabled ? "custom" : "off", form) };
    try {
      if (group) await api.put(`/notifications/groups/${group.id}`, body);
      else await api.post("/notifications/groups", body);
      onSaved();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-overlay">
      <div ref={dlg} className="modal" style={{ width: 620, maxWidth: "95vw" }} onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">{group ? "ユーザーグループの編集" : "ユーザーグループの作成"}</p>
        <fieldset disabled={busy} style={{ display: "contents" }}>
        <div className="form-group">
          <label className="form-label" htmlFor="ug-name">名前</label>
          <input id="ug-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="例: ネットワーク運用チーム" autoFocus />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="ug-desc">説明（任意）</label>
          <input id="ug-desc" value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>
        <div className="form-group">
          <span className="form-label">メンバー（{members.length}人。1人が複数のグループに所属できます）</span>
          <div className="ntf-groups ntf-members">
            {users.map((u) => (
              <label key={u.id} className="form-check">
                <input type="checkbox" checked={members.includes(u.id)}
                  onChange={(e) => setMembers(e.target.checked ? [...members, u.id] : members.filter((x) => x !== u.id))} />
                {u.username}{!u.is_active && <span className="badge badge-neutral">無効</span>}
              </label>
            ))}
          </div>
        </div>
        <div className="ntf-section">
          <label className="form-check" style={{ marginBottom: 10, color: "var(--color-text)" }}>
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            このグループの通知を有効にする（「所属グループの設定を使う」メンバーに適用）
          </label>
          {enabled && <TargetForm current={group?.notification ?? null} form={form} setForm={setForm} deviceGroups={deviceGroups} idPrefix="ug" />}
        </div>
        </fieldset>
        {error && <p className="form-error">{error}</p>}
        <div className="btn-row">
          <button className="btn" onClick={onClose} disabled={busy}>キャンセル</button>
          <button className="btn btn-primary" onClick={save} disabled={busy || !name.trim()}>保存</button>
        </div>
      </div>
    </div>
  );
}

function GroupsTab({ deviceGroups }: { deviceGroups: DeviceGroup[] }) {
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [users, setUsers] = useState<UserItem[]>([]);
  const [editing, setEditing] = useState<UserGroup | null | "new">(null);
  const [error, setError] = useState("");
  const [tests, setTests] = useState<Record<string, Record<string, string>>>({});
  const [previewGroup, setPreviewGroup] = useState("");
  const [previewEvent, setPreviewEvent] = useState("change");
  const [preview, setPreview] = useState<PreviewItem[] | null>(null);

  const load = useCallback(async () => {
    const [g, u] = await Promise.all([api.get<UserGroup[]>("/notifications/groups"), api.get<UserItem[]>("/users/")]);
    setGroups(g.data);
    setUsers(u.data);
  }, []);
  useEffect(() => { load().catch((e) => setError(errorMessage(e))); }, [load]);

  const remove = async (g: UserGroup) => {
    if (!confirm(`ユーザーグループ「${g.name}」を削除しますか？（メンバーのユーザーは削除されません）`)) return;
    try {
      await api.delete(`/notifications/groups/${g.id}`);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  };
  const test = async (g: UserGroup) => {
    try {
      const r = await api.post(`/notifications/groups/${g.id}/test`);
      setTests({ ...tests, [g.id]: r.data.results });
    } catch (e) {
      setError(errorMessage(e));
    }
  };
  const runPreview = async () => {
    try {
      setPreview((await api.get<PreviewItem[]>("/notifications/preview", { params: { device_group_id: previewGroup || undefined, event: previewEvent } })).data);
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <>
      {editing && (
        <GroupModal group={editing === "new" ? null : editing} users={users} deviceGroups={deviceGroups}
          onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load(); }} />
      )}
      {error && <p className="form-error">{error}</p>}
      <div className="ntf-toolbar">
        <p className="ntf-muted">「所属グループの設定を使う」ユーザーは、所属する各グループ（通知が有効なもの）の設定で通知されます。同じ Webhook・メールの宛先へは1回だけ送ります。</p>
        <button className="btn btn-primary" onClick={() => setEditing("new")}>＋ ユーザーグループを作成</button>
      </div>
      {groups.length === 0 && <div className="card ntf-muted">ユーザーグループはまだありません。</div>}
      <div className="ntf-group-list">
        {groups.map((g) => (
          <div key={g.id} className="card ntf-group">
            <div className="ntf-group-head">
              <b>{g.name}</b>
              {g.notification.mode === "custom" ? <span className="badge badge-success">通知 有効</span> : <span className="badge badge-neutral">通知 無効</span>}
              <span style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
                {hasTarget(g.notification) && <button className="btn btn-sm" onClick={() => test(g)}>テスト通知</button>}
                <button className="btn btn-sm" onClick={() => setEditing(g)}>編集</button>
                <button className="btn btn-sm btn-danger" onClick={() => remove(g)}>削除</button>
              </span>
            </div>
            {g.description && <p className="ntf-muted">{g.description}</p>}
            <dl className="ntf-kv">
              <dt>メンバー</dt><dd>{g.members.length ? g.members.map((m) => m.username).join("、") : "（なし）"}</dd>
              <dt>通知先</dt><dd>{channelText(g.notification)}</dd>
              <dt>内容</dt><dd>{eventsText(g.notification)}</dd>
              <dt>対象</dt><dd>{targetText(g.notification, deviceGroups)}</dd>
            </dl>
            <LastResult n={g.notification} />
            <TestResult r={tests[g.id] ?? null} />
          </div>
        ))}
      </div>

      <div className="card ntf-card" style={{ marginTop: 16 }}>
        <p className="ntf-lead"><b>通知先の確認</b> — 機器のグループと内容を選ぶと、その機器で起きたときの送信先を表示します（全ユーザーの設定を反映）</p>
        <div style={{ display: "flex", gap: 8 }}>
          <select value={previewGroup} onChange={(e) => { setPreviewGroup(e.target.value); setPreview(null); }} style={{ maxWidth: 320 }} aria-label="機器のグループ">
            <option value="">未分類の機器</option>
            {deviceGroups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
          <select value={previewEvent} onChange={(e) => { setPreviewEvent(e.target.value); setPreview(null); }} style={{ maxWidth: 240 }} aria-label="通知する内容">
            <option value="change">コンフィグの変更</option>
            <option value="violation">コンプライアンス違反の発生</option>
            <option value="failure">収集の失敗</option>
            <option value="inventory">機器情報の変化</option>
            <option value="ping">Ping監視</option>
            <option value="drift">基準からのずれ</option>
            <option value="unsaved">保存し忘れ</option>
            <option value="vuln">脆弱性・サポート期限</option>
          </select>
          <button className="btn" onClick={runPreview}>確認</button>
        </div>
        {preview && (
          preview.length === 0 ? <p className="ntf-muted" style={{ marginTop: 8 }}>通知先はありません</p> : (
            <table className="data-table" style={{ marginTop: 8 }}>
              <thead><tr><th>通知先</th><th>Webhook・宛先</th><th>理由</th></tr></thead>
              <tbody>
                {preview.map((p, i) => (
                  <tr key={`${p.kind}-${i}-${p.webhook}`}><td>{KIND_LABEL[p.kind]}</td><td className="mono">{p.webhook}</td><td>{p.via.join("、")}</td></tr>
                ))}
              </tbody>
            </table>
          )
        )}
      </div>
    </>
  );
}

export default function NotificationsPage() {
  const { can } = useAuth();
  const isAdmin = can(PERM.USER_ADMIN);
  const [tab, setTab] = useState<"me" | "groups" | "mail">("me");
  const [deviceGroups, setDeviceGroups] = useState<DeviceGroup[]>([]);
  useEffect(() => {
    api.get<DeviceGroup[]>("/device-groups/").then((r) => setDeviceGroups(r.data)).catch(() => undefined);
  }, []);

  return (
    <div className="page">
      <div className="page-header">
        <span className="page-title">通知設定<HelpLink topic="notifications" /></span>
        {isAdmin && (
          <div className="seg-tabs" role="tablist">
            <button role="tab" aria-selected={tab === "me"} className={`seg-tab${tab === "me" ? " active" : ""}`} onClick={() => setTab("me")}>自分の通知</button>
            <button role="tab" aria-selected={tab === "groups"} className={`seg-tab${tab === "groups" ? " active" : ""}`} onClick={() => setTab("groups")}>ユーザーグループ</button>
            <button role="tab" aria-selected={tab === "mail"} className={`seg-tab${tab === "mail" ? " active" : ""}`} onClick={() => setTab("mail")}>メールサーバー</button>
          </div>
        )}
      </div>
      <div className="page-body">
        {tab === "me" && <MyTab deviceGroups={deviceGroups} />}
        {tab === "groups" && <GroupsTab deviceGroups={deviceGroups} />}
        {tab === "mail" && <MailServerTab />}
      </div>
    </div>
  );
}
