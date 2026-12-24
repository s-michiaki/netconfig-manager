/**
 * コンフィグ収集（収集ページの「収集開始」）の実行。画面から切り離してあり、テストできる。
 *
 * 方針
 * - 依頼（POST）は同時 POST_CONCURRENCY 本まで。画面を離れても、最後の機器まで依頼する（止めるのは画面の更新だけ）
 * - 自分の依頼の結果は /tasks/{id} が正。collect-status（2 秒に 1 本）は、進み具合の表示と、
 *   どの機器の /tasks/{id} を確かめに行くかのきっかけにだけ使う（taskId があるうちは、これだけで完了・失敗にしない）
 * - 「待ち」「収集中」が続く機器も、間隔をあけて /tasks/{id} を確かめる（worker が収集をスキップして、すぐ返す場合のため）
 * - 依頼の応答が無い・502/504（実際は受け付けられていることがある）は、失敗と決めつけず、状態で判断する（task_id が無いので、
 *   この場合だけ collect-status で判断する。90 秒たっても動いている印も新しい結果も無ければ失敗）
 */
import axios from "axios";
import { api, errorMessage } from "./api/client";
import { isCollectStatus, judgeCollect, type CollectStatusData } from "./collectJudge";
import { runLimited } from "./limitConcurrency";

/** abandoned: 画面の確認を打ち切った（収集は続いている。成功でも失敗でもない） */
export type JobState = "queued" | "running" | "retry" | "success" | "unchanged" | "failed" | "abandoned";
export interface JobPatch { state?: JobState; message?: string; taskId?: string }

export const POST_CONCURRENCY = 10; // 収集の依頼を同時に出す数
export const TASK_CONCURRENCY = 10; // /tasks/{id} の確認を同時に出す数
export const POLL_INTERVAL_MS = 2000;
export const POLL_TIMEOUT_MS = 15 * 60 * 1000; // 結果を確認し続ける時間の基本
export const POLL_TIMEOUT_PER_DEVICE_MS = 5000; // 1 台あたりの追加の目安（worker は同時 4 本・1 台 20 秒ほど）
export const POLL_TIMEOUT_MAX_MS = 60 * 60 * 1000;
/** 台数に応じた、結果を確認し続ける時間 */
export const pollTimeoutMs = (count: number) => Math.min(POLL_TIMEOUT_MAX_MS, POLL_TIMEOUT_MS + count * POLL_TIMEOUT_PER_DEVICE_MS);
export const ABANDONED_STARTED_MESSAGE = "確認を打ち切りました（収集は続いている可能性があります。結果はデバイス管理・アクティビティで確認）";
export const ABANDONED_NOT_STARTED_MESSAGE = "確認を打ち切りました（まだ始まっていません。システム状態で worker の稼働を確認）";
export const AMBIGUOUS_GRACE_MS = 90_000; // 依頼の応答が無かった機器を、動いている印も新しい結果も無いまま待つ時間
export const RECHECK_MS = 15_000; // 待ち・収集中が続く機器の /tasks/{id} を確かめ直す最短の間隔
export const RECHECK_PER_DEVICE_MS = 40; // 台数が多いときは、間隔を台数 × この値まで延ばす（500 台で 20 秒）
export const CANDIDATE_MIN_MS = 4000; // 「終わったかもしれない」機器を確かめ直す最短の間隔（まだ PENDING のとき）
export const TASK_ONLY_MIN_MS = 3000; // 状態が使えないとき、機器ごとの確認の最短の間隔
const STATUS_BAD_LIMIT = 3; // 状態の取得に続けて失敗・形の違いがあったら、機器ごとの確認に切り替える
const FLUSH_MS = 50;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export interface RunHooks {
  /** false になったら画面の更新と状態の確認をやめる（依頼は続ける） */
  isAlive: () => boolean;
  /** 機器ごとの表示の更新（まとめて 1 回） */
  apply: (patches: Map<string, JobPatch>) => void;
  /** 依頼を出し終えた台数 */
  posted: (done: number, total: number) => void;
}

interface Track {
  taskId?: string; posted: boolean; postFailedAt?: number; seenActive: boolean; started: boolean; failSeen: boolean; done: boolean; lastChecked: number;
  candGap: number; gapCap: number; errs: number; // 終わったかもしれない機器の確認間隔（PENDING などが返るたびに倍にする）・その上限・続けた 5xx の回数
}
interface TaskResult { success?: boolean; skipped?: boolean; commit_hash?: string | null; added?: number; removed?: number; error?: string | null }

export async function runCollect(targets: { id: string }[], hooks: RunHooks): Promise<void> {
  const track = new Map<string, Track>(targets.map((d) => [d.id, { posted: false, seenActive: false, started: false, failSeen: false, done: false, lastChecked: 0, candGap: CANDIDATE_MIN_MS, gapCap: RECHECK_MS, errs: 0 }]));
  const buf = new Map<string, JobPatch>();
  let postedCount = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const flush = () => {
    if (timer !== undefined) { clearTimeout(timer); timer = undefined; }
    if (hooks.isAlive()) {
      if (buf.size) hooks.apply(new Map(buf));
      hooks.posted(postedCount, targets.length);
    }
    buf.clear();
  };
  const flushSoon = () => { if (timer === undefined) timer = setTimeout(flush, FLUSH_MS); };
  const put = (id: string, patch: JobPatch) => {
    const t = track.get(id);
    if (t?.done) return;
    if (t && (patch.state === "running" || patch.state === "retry")) t.started = true; // 一度でも実行中を見た
    buf.set(id, { ...buf.get(id), ...patch });
    flushSoon();
  };
  const finish = (id: string, patch: JobPatch) => {
    const t = track.get(id);
    if (!t || t.done) return;
    buf.set(id, { ...buf.get(id), ...patch });
    t.done = true;
    flushSoon();
  };
  const pending = () => targets.filter((d) => !track.get(d.id)?.done);

  // 依頼の前の「最後の結果」を控える（これと違う結果が出たら、終わったかもしれない印にする）。読めなければ機器ごとの確認だけにする
  let baseline: Record<string, string> | null = null;
  try {
    const { data } = await api.get<CollectStatusData>("/devices/collect-status");
    if (isCollectStatus(data)) baseline = Object.fromEntries(Object.entries(data.last).map(([id, l]) => [id, l.at]));
  } catch {
    baseline = null;
  }

  /** 1 台のタスクの結果を 1 回確認する（自分の依頼の結果の、正） */
  const checkTask = async (id: string) => {
    const t = track.get(id);
    if (!t?.taskId || t.done) return;
    try {
      const { data } = await api.get<{ state: string; result: TaskResult | null }>(`/tasks/${t.taskId}`);
      t.lastChecked = Date.now();
      t.errs = 0;
      const r = data.result;
      // まだ終わっていない（PENDING・STARTED・RETRY）なら、この機器の次の確認までの間隔を延ばす（4 → 8 → 16 秒…、上限は待ちの機器の間隔）
      if (!["SUCCESS", "FAILURE"].includes(data.state)) t.candGap = Math.min(t.candGap * 2, t.gapCap);
      if (data.state === "SUCCESS") {
        if (r?.success && r.commit_hash) finish(id, { state: "success", message: `(+${r.added ?? 0} / -${r.removed ?? 0})` });
        else if (r?.success) finish(id, { state: "unchanged", message: undefined });
        else finish(id, { state: "failed", message: r?.error ?? undefined }); // skipped（同じ機器の収集が実行中など）もここ
      } else if (data.state === "FAILURE") {
        finish(id, { state: "failed", message: r?.error ?? undefined });
      } else if (data.state === "RETRY") {
        put(id, { state: "retry", message: r?.error ?? undefined });
      } else if (data.state === "STARTED") {
        put(id, { state: "running", message: undefined });
      } else if (!t.seenActive) {
        put(id, { state: "queued", message: undefined }); // PENDING: まだ取りかかっていない
      }
    } catch (e) {
      t.lastChecked = Date.now();
      // 4xx は失敗。5xx は応答なしと同じ扱いで、3 回続いたら失敗。応答が無いだけなら、次の回でやり直す
      if (axios.isAxiosError(e) && e.response) {
        if (e.response.status < 500 || ++t.errs >= 3) finish(id, { state: "failed", message: errorMessage(e) });
      }
    }
  };

  let posting = true;
  const poller = (async () => {
    const deadline = Date.now() + pollTimeoutMs(targets.length);
    let bad = 0;
    // 依頼を出し終えるまでは打ち切らない（まだ依頼していない機器を「収集は続いています」にしないため）
    while (hooks.isAlive() && (posting || (pending().length > 0 && Date.now() < deadline))) {
      await sleep(POLL_INTERVAL_MS);
      if (!hooks.isAlive()) return;
      let status: CollectStatusData | null = null;
      if (baseline && bad < STATUS_BAD_LIMIT) {
        try {
          const { data } = await api.get<CollectStatusData>("/devices/collect-status");
          if (!isCollectStatus(data)) throw new Error("形が想定と違います");
          status = data;
          bad = 0;
        } catch {
          bad += 1; // 一時的な失敗は次の回でやり直す。続けて失敗したら、機器ごとの確認に切り替える
        }
      }
      const useStatus = !!status && status.available && !!baseline;
      const taskOnly = !baseline || bad >= STATUS_BAD_LIMIT || (!!status && !status.available);
      const now = Date.now();
      const live = pending().filter((d) => track.get(d.id)?.posted);
      const interval = Math.max(RECHECK_MS, live.length * RECHECK_PER_DEVICE_MS);
      live.forEach((d) => { track.get(d.id)!.gapCap = interval; });
      const checks: string[] = [];
      for (const d of live) {
        const t = track.get(d.id)!;
        const age = now - t.lastChecked;
        const graceOver = t.postFailedAt !== undefined && !t.seenActive && now - t.postFailedAt > AMBIGUOUS_GRACE_MS;
        try {
          if (useStatus && status && baseline) {
            const j = judgeCollect(status, d.id, baseline[d.id], t.seenActive);
            if (j.kind === "progress") {
              t.seenActive = true;
              t.failSeen = false;
              put(d.id, { state: j.state, message: j.message });
              if (t.taskId && age >= interval) checks.push(d.id);
            } else if (j.kind === "waiting") {
              if (t.taskId) { if (age >= interval) checks.push(d.id); } else if (graceOver) finish(d.id, graceFailure());
            } else if (t.taskId) {
              if (age >= Math.min(t.candGap, interval)) checks.push(d.id); // 終わったかもしれない: 自分のタスクの結果で決める
            } else if (j.kind === "changed") {
              // taskId が無い（応答が無かった）ときだけ、状態で判断する
              if (j.status === "success") finish(d.id, { state: "success", message: undefined });
              else if (t.failSeen) finish(d.id, { state: "failed", message: j.message }); // 再試行の合間に見えることがあるので 2 回続けて
              else t.failSeen = true;
            } else if (graceOver) {
              finish(d.id, graceFailure());
            }
            continue;
          }
        } catch {
          // 判断で例外になっても、その回だけ機器ごとの確認に回す
        }
        if (taskOnly || useStatus) {
          if (t.taskId) { if (age >= TASK_ONLY_MIN_MS) checks.push(d.id); } else if (graceOver) finish(d.id, graceFailure());
        }
      }
      await runLimited(checks, TASK_CONCURRENCY, checkTask, () => !hooks.isAlive());
      flush();
    }
    if (hooks.isAlive()) pending().forEach((d) => finish(d.id, { state: "abandoned", message: track.get(d.id)!.started ? ABANDONED_STARTED_MESSAGE : ABANDONED_NOT_STARTED_MESSAGE }));
    flush();
  })();

  // 収集の依頼。画面を離れても止めない
  await runLimited(targets, POST_CONCURRENCY, async (d) => {
    const t = track.get(d.id)!;
    const ambiguous = () => {
      t.posted = true;
      t.postFailedAt = Date.now();
      put(d.id, { state: "queued", message: "依頼の応答がありません。状態を確認しています" });
    };
    try {
      const { data } = await api.post<{ task_id?: string }>(`/devices/${d.id}/collect`);
      if (data?.task_id) {
        t.taskId = data.task_id;
        t.posted = true;
        t.lastChecked = Date.now();
        put(d.id, { taskId: data.task_id });
      } else {
        ambiguous(); // 受け付けたかは分かるが、タスクを特定できない
      }
    } catch (e) {
      const status = axios.isAxiosError(e) ? e.response?.status : undefined;
      if (axios.isAxiosError(e) && (!e.response || status === 502 || status === 504)) {
        ambiguous(); // 応答なし・中継の時間切れ: 実際は受け付けて進んでいることがある
      } else {
        finish(d.id, { state: "failed", message: errorMessage(e) });
      }
    } finally {
      postedCount += 1;
      flushSoon();
    }
  });
  posting = false;
  await poller;
  flush();
}

const graceFailure = (): JobPatch => ({
  state: "failed", message: "依頼が届いたか確認できませんでした（応答がありませんでした）。デバイス管理で状態を確認してください",
});
