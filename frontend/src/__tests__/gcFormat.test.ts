import { describe, expect, it } from "vitest";
import { gcSizeText } from "../gcFormat";

const base = { before_bytes: 2048, after_bytes: 1024 };

describe("gcSizeText", () => {
  it("測れたときは 整理前 → 整理後", () => {
    expect(gcSizeText({ ...base, status: "ok", after_measured: true })).toBe("2.0 KB → 1.0 KB");
  });
  it("古い形（after_measured のキーが無い）は測れたものとして扱う", () => {
    expect(gcSizeText({ ...base, status: "partial" })).toBe("2.0 KB → 1.0 KB");
  });
  it("after_measured が false なら整理後は未測定", () => {
    expect(gcSizeText({ ...base, status: "ok", after_measured: false })).toBe("2.0 KB → 未測定（次の定期の測定で反映）");
  });
  it("失敗した回は大きさを出さない", () => {
    expect(gcSizeText({ before_bytes: 0, after_bytes: 0, status: "failed" })).toBe("");
  });
});
