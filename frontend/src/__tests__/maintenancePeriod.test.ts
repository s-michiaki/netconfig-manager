import { describe, expect, it } from "vitest";
import { lengthText, monthDayText, periodText, type PeriodInput } from "../maintenancePeriod";

const base: PeriodInput = {
  kind: "monthly", starts_at: null, ends_at: null, weekdays: [], start_time: "02:00", duration_min: 120, until_date: null,
};

describe("periodText: メンテナンス時間帯の期間の文", () => {
  it("毎月 N 日", () => {
    expect(periodText({ ...base, month_mode: "day", month_day: 15 })).toBe("毎月 15 日 02:00 から 2 時間");
  });
  it("29〜31 日は、無い月は実施しないことを添える", () => {
    expect(periodText({ ...base, month_mode: "day", month_day: 31 })).toContain("その日が無い月は実施しません");
    expect(periodText({ ...base, month_mode: "day", month_day: 28 })).not.toContain("実施しません");
  });
  it("月末・第 N 曜日・最終", () => {
    expect(periodText({ ...base, month_mode: "last_day", start_time: "23:00", duration_min: 180 })).toBe("毎月 月末 23:00 から 3 時間");
    expect(periodText({ ...base, month_mode: "nth_weekday", month_nth: 2, month_weekday: 1 })).toBe("毎月 第 2 火曜 02:00 から 2 時間");
    expect(monthDayText({ ...base, month_mode: "nth_weekday", month_nth: -1, month_weekday: 4 })).toBe("最終 金曜");
  });
  it("期限つき", () => {
    expect(periodText({ ...base, month_mode: "day", month_day: 1, until_date: "2027-03-31" })).toBe("毎月 1 日 02:00 から 2 時間（2027/03/31 まで）");
  });
  it("毎週と 1 回だけは今までどおり", () => {
    expect(periodText({ ...base, kind: "weekly", weekdays: [4, 5], start_time: "22:00", duration_min: 90 })).toBe("毎週 金土 22:00 から 1 時間 30 分");
    expect(periodText({ ...base, kind: "once", starts_at: "2026-12-04T22:00", ends_at: "2026-12-05T02:00" })).toBe("1 回だけ: 2026/12/04 22:00 〜 2026/12/05 02:00");
  });
  it("規則が無い・壊れた毎月は、働いていないことが分かる文にする", () => {
    expect(periodText({ ...base, month_mode: null })).toBe("毎月（規則なし。登録し直してください）");
    expect(periodText(base)).toContain("規則なし");
  });
  it("長さの文", () => {
    expect([lengthText(45), lengthText(60), lengthText(1440)]).toEqual(["45 分", "1 時間", "24 時間"]);
  });
});
