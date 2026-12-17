import { api } from "./api/client";

/** 機器の基準の世代とずれ（backend/app/api/config_baselines.py の baseline_dict と対応） */
export interface Baseline {
  commit_hash: string; hash: string; note: string | null; set_by: string | null; set_at: string | null;
  drift_added: number | null; drift_removed: number | null; latest_hash: string | null; latest: string | null; checked_at: string | null;
}

export const BASELINE_NOTE_MAX = 200;

/** 基準にする世代に渡すと、サーバーが実際の最新の世代（HEAD）を解決する */
export const LATEST = "latest";

/** 基準を指定する（付け替えも同じ）。指定後の基準とずれを返す */
export const setBaseline = (deviceId: string, commitHash: string, note?: string) =>
  api.put<Baseline>(`/configs/${encodeURIComponent(deviceId)}/baseline`, { commit_hash: commitHash, note: note?.trim() || null })
    .then((r) => r.data);
export const clearBaseline = (deviceId: string) => api.delete(`/configs/${encodeURIComponent(deviceId)}/baseline`);
