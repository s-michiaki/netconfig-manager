/** 基準の世代からのずれの判定（BaselineModal・HistoryPage から使う）。純粋な関数 */
import type { Baseline } from "./components/BaselineModal";

/** ずれの行数（未計算なら 0） */
export const driftOf = (b: Baseline | null | undefined) => (b ? (b.drift_added ?? 0) + (b.drift_removed ?? 0) : 0);

/** ずれが未計算（計算できなかった・まだ計算していない） */
export const isUnknown = (b: Baseline | null | undefined) => !!b && b.drift_added === null;
