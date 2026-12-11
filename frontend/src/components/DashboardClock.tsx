import { memo, useEffect, useState } from "react";
import { formatClock } from "../clockFormat";

/**
 * ダッシュボードの見出しに出す現在の日時（例: 2026/11/26（木）11:38）。
 * - 表示するタイムゾーンは画面のほかの日時と同じ、ブラウザのタイムゾーン
 * - ブラウザの時計だけで動かす（サーバーには問い合わせない）
 * - 秒は出さない。毎回 new Date() から表示を作り、次の「分」の境目に合わせて更新する（分が変わった直後に切り替わる）
 * - タブが裏にあるあいだは止め、戻ったらすぐ正しい時刻にする
 * - 親（ダッシュボード）を描き直さないよう、この部品の中だけで状態を持つ
 */

function DashboardClock() {
  const [clock, setClock] = useState(() => formatClock(new Date()));

  useEffect(() => {
    let timer: number | undefined;
    const stop = () => {
      if (timer !== undefined) window.clearTimeout(timer);
      timer = undefined;
    };
    const tick = () => {
      stop();
      const d = new Date();
      const next = formatClock(d);
      // 同じ分のままなら state を変えない（再描画しない）
      setClock((prev) => (prev.iso === next.iso ? prev : next));
      // 次の分の境目の直後。ただしスリープ復帰などの取りこぼしに備え、最長 10 秒で見直す
      const toNextMinute = 60_000 - (d.getSeconds() * 1000 + d.getMilliseconds()) + 50;
      timer = window.setTimeout(tick, Math.min(toNextMinute, 10_000));
    };
    // 表に戻った・スリープから復帰した（focus / pageshow）ときは、いますぐ直して予約し直す
    const refresh = () => {
      if (document.visibilityState === "visible") tick();
      else stop();
    };
    refresh();
    document.addEventListener("visibilitychange", refresh);
    window.addEventListener("focus", refresh);
    window.addEventListener("pageshow", refresh);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", refresh);
      window.removeEventListener("focus", refresh);
      window.removeEventListener("pageshow", refresh);
    };
  }, []);

  return (
    <time className="dash-clock topo-muted topo-small" dateTime={clock.iso} data-testid="dash-clock">
      <span className="dash-clock-date">{clock.date}</span>
      {clock.time}
    </time>
  );
}

export default memo(DashboardClock);
