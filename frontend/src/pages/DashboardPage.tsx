import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, errorMessage } from "../api/client";
import { PERM, useAuth } from "../auth";
import { ReviewBadge, type Review } from "../components/ReviewModal";
import DashboardClock from "../components/DashboardClock";
import HelpLink from "../components/HelpLink";
import { MaintenanceBanner, useMaintenanceActive } from "../components/MaintenanceActive";

/**
 * ダッシュボード: ログイン後の最初の画面。
 * 「いま確認が必要なこと」（収集の失敗・未収集・違反）と、直近の変更・次のスケジュールを1画面で示す
 */

interface Failing { id: string; name: string; hostname: string; message: string; at: string; }
interface Never { id: string; name: string; hostname: string; }
interface Change {
  device_id: string; device_name: string; at: string; added: number; removed: number; commit: string; full_commit: string;
  triggered_by: string; comment: string | null; // 世代へのコメント（先頭 60 文字）
  review: Review | null; first: boolean; // 確認の状態（null は未確認）。最初の世代（first）は確認の対象外
}
interface Upcoming { id: string; name: string; kind: string; target: string; next_run: string; }
interface Dashboard {
  devices: { total: number; active: number; inactive: number; failing: number; never: number; ok: number };
  last_success: string | null;
  failing: Failing[];
  never: Never[];
  reviews: { days: number; unreviewed: number; unexpected: number } | null; // コンフィグを閲覧できない人には null
  startup: { enabled: boolean; targets: number; unsaved: number }; // 保存し忘れ（対象の機種の機器数と、保存されていない機器数）
  baselines: { total: number; drift: number; unknown: number } | null; // 基準を指定した機器の数とずれている機器の数（閲覧できない人には null）
  changes: { last_24h: number; last_7d: number; recent: Change[] };
  compliance: { rules: number; by_severity: { high: number; medium: number; low: number }; violations: number; devices: number };
  schedules: { active: number; upcoming: Upcoming[] };
  // 脆弱性（VULN_ENABLED のときだけ。無効なら null）: 未確認の該当（確定）の件数、うち悪用確認済み、サポート終了まで eol_days 日以内の機器
  vuln?: { open: number; kev: number; devices: number; eol_soon: number; eol_ended: number; eol_days: number } | null;
}

const TRIGGER: Record<string, string> = { manual: "手動", schedule: "スケジュール" };

function date(iso: string | null, utc = true): Date | null {
  if (!iso) return null;
  return new Date(utc && !iso.endsWith("Z") && !iso.includes("+") ? iso + "Z" : iso);
}
function fmt(iso: string | null, utc = true): string {
  const d = date(iso, utc);
  return d ? d.toLocaleString("ja-JP", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—";
}
export function ago(iso: string | null): string {
  const d = date(iso);
  if (!d) return "";
  const min = Math.max(0, Math.round((Date.now() - d.getTime()) / 60000));
  if (min < 60) return `${min} 分前`;
  if (min < 60 * 48) return `${Math.round(min / 60)} 時間前`;
  return `${Math.round(min / 1440)} 日前`;
}

function Tile({ label, value, sub, tone, to }: { label: string; value: React.ReactNode; sub?: React.ReactNode; tone?: "bad" | "warn" | "good"; to: string }) {
  return (
    <Link to={to} className={`card dash-tile${tone ? ` dash-${tone}` : ""}`}>
      <span className="dash-tile-label">{label}</span>
      <span className="dash-tile-value">{value}</span>
      {sub && <span className="dash-tile-sub">{sub}</span>}
    </Link>
  );
}

export default function DashboardPage() {
  const { can } = useAuth();
  const [data, setData] = useState<Dashboard | null>(null);
  const [system, setSystem] = useState<string | null>(null);
  const [error, setError] = useState("");
  const canSystem = can(PERM.SYSTEM_READ);
  const maintenance = useMaintenanceActive();
  const load = useCallback(() => {
    api.get<Dashboard>("/dashboard").then((r) => { setData(r.data); setError(""); }).catch((e) => setError(errorMessage(e)));
    if (canSystem) api.get<{ overall: string }>("/system/status").then((r) => setSystem(r.data.overall)).catch(() => undefined);
  }, [canSystem]);
  useEffect(() => {
    load();
    const t = window.setInterval(load, 60_000);
    return () => window.clearInterval(t);
  }, [load]);

  if (!data) return <div className="page"><div className="page-header dash-header"><span className="page-title">ダッシュボード<HelpLink topic="dashboard" /></span><DashboardClock /></div><div className="page-body">{error && <p className="form-error">{error}</p>}</div></div>;
  const { devices: dv, compliance: cp, changes: ch, reviews: rv, baselines: bl } = data;
  const sev = cp.by_severity;
  return (
    <div className="page">
      <div className="page-header dash-header">
        <span className="page-title">ダッシュボード<HelpLink topic="dashboard" /></span>
        <span style={{ flex: 1 }} />
        <span className="topo-muted topo-small">最後に成功した収集: {fmt(data.last_success)}{data.last_success ? `（${ago(data.last_success)}）` : ""}</span>
        <DashboardClock />
      </div>
      <div className="page-body">
        {error && <p className="form-error">{error}</p>}
        <MaintenanceBanner windows={maintenance} />
        {system && system !== "ok" && (
          <Link to="/system" className={`dash-banner dash-banner-${system}`}>
            {system === "error" ? "システムに異常があります（収集が動いていない可能性があります）" : "システムに確認が必要な項目があります"}　システム状態を開く →
          </Link>
        )}
        <div className="dash-tiles">
          <Tile label="機器" value={dv.active} to="/devices"
                sub={dv.inactive ? `有効 ${dv.active} 台・無効 ${dv.inactive} 台` : "有効な機器（台）"} />
          <Tile label="収集に失敗" value={dv.failing} to="/activity?level=error" tone={dv.failing ? "bad" : "good"}
                sub={dv.failing ? "最新の収集が失敗している機器" : "失敗している機器はありません"} />
          <Tile label="未収集" value={dv.never} to="/collect" tone={dv.never ? "warn" : undefined}
                sub={dv.never ? "一度も収集していない機器" : "すべて収集済み"} />
          <Tile label="コンフィグの変更" value={ch.last_24h} to="/activity?category=collect"
                sub={`直近 24 時間（7 日間では ${ch.last_7d} 件）`} />
          {rv && (
            <Tile label="未確認の変更" value={rv.unreviewed}
                  // 未確認が無く想定外だけがあるときは、想定外の一覧を開く
                  to={!rv.unreviewed && rv.unexpected ? "/reviews?state=unexpected&days=0" : `/reviews?days=${rv.days}`}
                  tone={rv.unexpected ? "bad" : rv.unreviewed ? "warn" : "good"}
                  sub={`直近 ${rv.days} 日${rv.unexpected ? `・想定外 ${rv.unexpected} 件` : rv.unreviewed ? "" : "（すべて確認済み）"}`} />
          )}
          {bl && bl.total > 0 && (
            <Tile label="基準からずれている機器" value={bl.drift} to="/reviews?tab=drift" tone={bl.drift ? "warn" : "good"}
                  sub={`${bl.drift ? `基準を指定した ${bl.total} 台のうち` : bl.unknown ? `基準を指定した ${bl.total} 台` : `基準を指定した ${bl.total} 台はすべて基準どおり`}${bl.unknown ? `（未計算 ${bl.unknown} 台）` : ""}`} />
          )}
          {data.startup.enabled && (data.startup.unsaved > 0 || data.startup.targets > 0) && (
            <Tile label="保存されていない変更" value={data.startup.unsaved} to="/devices" tone={data.startup.unsaved ? "warn" : "good"}
                  sub={data.startup.unsaved ? `running を startup に保存し忘れた機器（対象 ${data.startup.targets} 台）` : `対象 ${data.startup.targets} 台はすべて保存済み`} />
          )}
          {data.vuln && (
            <Tile label="脆弱性" value={data.vuln.open} to="/vulns" tone={data.vuln.kev ? "bad" : data.vuln.open || data.vuln.eol_soon ? "warn" : "good"}
                  sub={<>
                    {data.vuln.open ? `未確認の該当（${data.vuln.devices} 台）・うち悪用確認済み ${data.vuln.kev} 件` : "未確認の該当はありません"}
                    <br />
                    {`サポート終了まで ${data.vuln.eol_days} 日以内: ${data.vuln.eol_soon} 台${data.vuln.eol_ended ? `（終了済み ${data.vuln.eol_ended} 台）` : ""}`}
                  </>} />
          )}
          <Tile label="コンプライアンス違反" value={cp.violations} to="/compliance" tone={sev.high ? "bad" : cp.violations ? "warn" : cp.rules ? "good" : undefined}
                sub={cp.rules === 0 ? "ルールが登録されていません"
                  : cp.violations ? `高 ${sev.high}・中 ${sev.medium}・低 ${sev.low}（${cp.devices} 台）` : "違反はありません"} />
        </div>

        <div className="dash-cols">
          <section className="card dash-panel">
            <h3>確認が必要な機器</h3>
            {!data.failing.length && !data.never.length && <p className="topo-muted">収集に失敗している機器・未収集の機器はありません。</p>}
            {data.failing.map((f) => (
              <div key={f.id} className="dash-row">
                <span className="badge badge-danger">失敗</span>
                <div className="dash-row-main">
                  <Link to={`/activity?device=${f.id}`}><b>{f.name}</b></Link> <span className="topo-muted mono">{f.hostname}</span>
                  <div className="dash-row-sub" title={f.message}>{f.message || "（エラーの内容は記録されていません）"}</div>
                </div>
                <span className="topo-muted topo-small nowrap">{ago(f.at)}</span>
              </div>
            ))}
            {data.never.map((n) => (
              <div key={n.id} className="dash-row">
                <span className="badge badge-neutral">未収集</span>
                <div className="dash-row-main"><b>{n.name}</b> <span className="topo-muted mono">{n.hostname}</span></div>
              </div>
            ))}
            {(dv.failing > data.failing.length || dv.never > data.never.length) && (
              <p className="topo-muted topo-small">ほかにもあります。<Link to="/devices">デバイス管理</Link> で確認してください。</p>
            )}
          </section>

          <section className="card dash-panel">
            <h3>直近の変更</h3>
            {!ch.recent.length && <p className="topo-muted">まだ収集した世代がありません。</p>}
            {ch.recent.map((c) => (
              <div key={`${c.device_id}-${c.commit}`} className="dash-row">
                <div className="dash-row-main">
                  {/* その世代の変更（1 つ前との差分）を開く */}
                  <Link to={`/history?device=${c.device_id}&commit=${c.full_commit}`}><b>{c.device_name}</b></Link>
                  <span className="dash-diff"><span className="dash-add">+{c.added}</span> <span className="dash-del">-{c.removed}</span></span>
                  <span className="topo-muted topo-small">　{TRIGGER[c.triggered_by] ?? c.triggered_by}収集</span>
                  {!c.first && rv && <>{" "}<ReviewBadge review={c.review} /></>}
                  {c.comment && <div className="dash-row-sub dash-comment" title={c.comment}>メモ: {c.comment}</div>}
                </div>
                <span className="topo-muted topo-small nowrap">{fmt(c.at)}</span>
              </div>
            ))}
          </section>

          <section className="card dash-panel">
            <h3>次に実行されるスケジュール</h3>
            {!data.schedules.upcoming.length && (
              <p className="topo-muted">有効なスケジュールがありません。<Link to="/schedules">スケジュール</Link> で定期的な収集を登録できます。</p>
            )}
            {data.schedules.upcoming.map((s) => (
              <div key={s.id} className="dash-row">
                <div className="dash-row-main">
                  <b>{s.name}</b>
                  <div className="dash-row-sub">{s.kind}・{s.target}</div>
                </div>
                <span className="topo-small nowrap">{fmt(s.next_run, false)}</span>
              </div>
            ))}
          </section>
        </div>
      </div>
    </div>
  );
}
