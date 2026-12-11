/** 監視画面（MonitoringPage）の通信量の整形。純粋な関数（単体テストあり） */

export function fmtBps(v: number | null | undefined): string {
  if (v == null) return "—";
  const units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
  let x = v;
  let i = 0;
  while (x >= 1000 && i < units.length - 1) { x /= 1000; i++; }
  return `${x >= 100 || i === 0 || Number.isInteger(x) ? x.toFixed(0) : x.toFixed(1)} ${units[i]}`;
}
