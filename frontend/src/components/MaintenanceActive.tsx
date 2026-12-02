import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { PERM, useAuth } from "../auth";

/** 実施中のメンテナンス時間帯（GET /maintenance-windows/active） */
export interface ActiveWindow { id: string; name: string; ends_at: string | null; all_devices: boolean; device_ids: string[]; timezone: string; }

/** 実施中の時間帯を取る（1 分ごとに更新。権限が無い・取れないときは空） */
export function useMaintenanceActive(): ActiveWindow[] {
  const allowed = useAuth().can(PERM.MAINTENANCE_READ);
  const [windows, setWindows] = useState<ActiveWindow[]>([]);
  useEffect(() => {
    if (!allowed) return;
    let alive = true;
    const load = () => api.get<{ windows: ActiveWindow[] }>("/maintenance-windows/active")
      .then((r) => { if (alive) setWindows(r.data.windows); }).catch(() => undefined);
    load();
    const t = window.setInterval(load, 60_000);
    return () => { alive = false; window.clearInterval(t); };
  }, [allowed]);
  return windows;
}

/** その機器の通知を止めている時間帯（無ければ undefined） */
export function windowFor(windows: ActiveWindow[], deviceId: string): ActiveWindow | undefined {
  return windows.find((w) => w.all_devices || w.device_ids.includes(deviceId));
}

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
