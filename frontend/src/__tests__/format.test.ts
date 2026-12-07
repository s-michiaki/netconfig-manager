import { describe, expect, it, vi } from "vitest";
import { formatClock } from "../components/DashboardClock";
import { filenameOf } from "../components/CsvButton";
import { ago } from "../pages/DashboardPage";
import { duration, fmtBytes, fmtDate, fmtValue, parseCast } from "../pages/AuditPage";
import { fmtBps } from "../pages/MonitoringPage";
import { groupByVendor, type PlatformInfo } from "../platforms";
import { formatTime } from "../topology/model";

// タイムゾーンは vite.config.ts の test.env で Asia/Tokyo（UTC+9）に固定している

describe("formatClock: ダッシュボードの日時", () => {
  it("YYYY/MM/DD（曜）と HH:MM（24 時間表記・ゼロ埋め）を返す", () => {
    const c = formatClock(new Date(2026, 10, 26, 9, 5)); // 2026/11/26 は木曜
    expect(c).toEqual({ date: "2026/11/26（木）", time: "09:05", iso: "2026-11-26T09:05" });
  });

  it("曜日は日本語の固定表記（日曜は「日」、土曜は「土」）", () => {
    expect(formatClock(new Date(2026, 11, 6, 0, 0)).date).toBe("2026/12/06（日）");
    expect(formatClock(new Date(2026, 11, 12, 23, 59)).date).toBe("2026/12/12（土）");
  });
});

describe("formatTime: 世代・収集の時刻（API は UTC でタイムゾーン無し）", () => {
  it("タイムゾーン無しは UTC とみなしてローカル時刻（JST）に直す", () => {
    expect(formatTime("2026-12-01T00:30:00")).toBe("12/1 09:30");
  });

  it("Z や +hh:mm が付いていれば、二重に Z を足さない", () => {
    expect(formatTime("2026-12-01T00:30:00Z")).toBe("12/1 09:30");
    expect(formatTime("2026-12-01T09:30:00+09:00")).toBe("12/1 09:30");
  });

});

describe("監査ログの整形（AuditPage）", () => {
  it("fmtDate: 秒まで出し、null は「—」", () => {
    expect(fmtDate("2026-01-02T15:04:05")).toBe("2026/01/03 00:04:05");
    expect(fmtDate(null)).toBe("—");
  });

  it("duration: 秒・分秒・時間分で出す。終了していなければ「—」。負の差は 0 秒", () => {
    expect(duration("2026-01-01T00:00:00", null)).toBe("—");
    expect(duration("2026-01-01T00:00:00", "2026-01-01T00:00:42")).toBe("42秒");
    expect(duration("2026-01-01T00:00:00", "2026-01-01T00:03:07")).toBe("3分7秒");
    expect(duration("2026-01-01T00:00:00", "2026-01-01T02:15:59")).toBe("2時間15分");
    expect(duration("2026-01-01T00:00:10", "2026-01-01T00:00:00")).toBe("0秒");
  });

  it("fmtBytes: 1024 を境に B・KB・MB", () => {
    expect(fmtBytes(0)).toBe("0 B");
    expect(fmtBytes(1023)).toBe("1023 B");
    expect(fmtBytes(1024)).toBe("1.0 KB");
    expect(fmtBytes(1536)).toBe("1.5 KB");
    expect(fmtBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("fmtValue: 空は「—」、真偽は「はい／いいえ」、配列は「, 」でつなぐ", () => {
    expect(fmtValue(null)).toBe("—");
    expect(fmtValue(undefined)).toBe("—");
    expect(fmtValue("")).toBe("—");
    expect(fmtValue(true)).toBe("はい");
    expect(fmtValue(false)).toBe("いいえ");
    expect(fmtValue(0)).toBe("0");
    expect(fmtValue([])).toBe("—");
    expect(fmtValue(["a", "b"])).toBe("a, b");
    expect(fmtValue({ x: 1 })).toBe('{"x":1}');
  });

  it("fmtValue: exported は 5 件まで出して「…ほか N 件」。all のときは全件", () => {
    const list = ["d1", "d2", "d3", "d4", "d5", "d6", "d7"];
    expect(fmtValue(list, "exported")).toBe("d1, d2, d3, d4, d5 …ほか 2 件");
    expect(fmtValue(list, "exported", true)).toBe("d1, d2, d3, d4, d5, d6, d7");
    expect(fmtValue(list, "other")).toBe("d1, d2, d3, d4, d5, d6, d7");
    expect(fmtValue({ name: "sw-01", commit: "abc123" }, "exported")).toBe("sw-01（abc123）");
    expect(fmtValue({ name: "sw-01" }, "exported")).toBe("sw-01");
  });

  it("parseCast: 1 行目をヘッダー、残りをイベントとして読み、途中で切れた行は捨てる", () => {
    const text = [
      '{"version":2,"width":80,"height":24}',
      '[0.5,"o","hello"]',
      "",
      '[1.0,"i","ls\\r"]',
      '[1.5,"o","途中で切れ',
    ].join("\n");
    const cast = parseCast(text);
    expect(cast.header.width).toBe(80);
    expect(cast.events).toEqual([[0.5, "o", "hello"], [1.0, "i", "ls\r"]]);
  });
});

describe("ago: 何分前・何時間前・何日前", () => {
  const now = new Date("2026-12-08T12:00:00Z");

  it("60 分未満は分、48 時間未満は時間、それ以降は日", () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(now);
      expect(ago("2026-12-08T11:30:00")).toBe("30 分前");
      expect(ago("2026-12-08T09:00:00")).toBe("3 時間前");
      expect(ago("2026-12-06T13:00:00")).toBe("47 時間前");
      expect(ago("2026-12-05T12:00:00")).toBe("3 日前");
    } finally {
      vi.useRealTimers();
    }
  });

});

describe("fmtBps: 通信量の単位", () => {
  it("1000 ごとに単位を上げる。小数は 100 未満のときだけ 1 桁", () => {
    expect(fmtBps(null)).toBe("—");
    expect(fmtBps(0)).toBe("0 bps");
    expect(fmtBps(999)).toBe("999 bps");
    expect(fmtBps(1500)).toBe("1.5 Kbps");
    expect(fmtBps(1_000_000)).toBe("1 Mbps");
    expect(fmtBps(250_000_000)).toBe("250 Mbps");
    expect(fmtBps(2_500_000_000)).toBe("2.5 Gbps");
  });

});

describe("filenameOf（CSV などのダウンロード名）", () => {
  it("filename*=UTF-8'' を優先して日本語の名前を戻す", () => {
    expect(filenameOf("attachment; filename=\"a.csv\"; filename*=UTF-8''%E7%9B%A3%E6%9F%BB.csv", "x.csv")).toBe("監査.csv");
  });

  it("壊れたパーセントエンコードなら filename=\"…\" を使う", () => {
    expect(filenameOf("attachment; filename=\"fallback.csv\"; filename*=UTF-8''%E3%81", "x.csv")).toBe("fallback.csv");
  });

  it("どちらも無ければ既定の名前", () => {
    expect(filenameOf("attachment", "devices.csv")).toBe("devices.csv");
    expect(filenameOf("", "devices.csv")).toBe("devices.csv");
  });
});

describe("groupByVendor", () => {
  const p = (id: string, vendor: string): PlatformInfo => ({ id, label: id, vendor, icon: "", supports_enable: false, note: null });

  it("メーカーごとにまとめ、メーカーと中の並びは最初に出た順", () => {
    const groups = groupByVendor([p("a1", "A社"), p("b1", "B社"), p("a2", "A社")]);
    expect(groups.map(([v, list]) => [v, list.map((x) => x.id)])).toEqual([["A社", ["a1", "a2"]], ["B社", ["b1"]]]);
  });

});
