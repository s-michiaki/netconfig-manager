import { Link } from "react-router-dom";
import type { ActiveWindow } from "../maintenanceActive";

const fmtLocal = (s: string | null) => (s ? s.replace("T", " ").replace(/-/g, "/") : "");

/** ダッシュボードの上部の印 */
export function MaintenanceBanner({ windows }: { windows: ActiveWindow[] }) {
  if (!windows.length) return null;
  return (
    <Link to="/maintenance" className="dash-banner dash-banner-warn" data-testid="maintenance-banner">
      メンテナンス中: {windows.map((w) => `「${w.name}」${w.ends_at ? `（${fmtLocal(w.ends_at)} まで）` : ""}`).join("・")}
      　対象の機器の通知（変更・収集の失敗・違反・Ping監視など）を止めています　メンテナンス時間帯を開く →
    </Link>
  );
}
