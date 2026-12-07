import { AxiosError, AxiosHeaders, type InternalAxiosRequestConfig } from "axios";
import { describe, expect, it, vi } from "vitest";
import {
  clearToken, errorMessage, getToken, isIdleLogout, isPasswordChangeRequired, redirectToLogin, setToken,
} from "../api/client";

/** axios のエラー（応答つき）を作る */
function axiosError(status: number, data: unknown = {}, headers: Record<string, string> = {}, message = "Request failed"): AxiosError {
  const config = { headers: new AxiosHeaders() } as InternalAxiosRequestConfig;
  return new AxiosError(message, "ERR_BAD_REQUEST", config, null, {
    status, statusText: "", data, headers, config,
  });
}

describe("errorMessage: エラーの文の組み立て", () => {
  it("detail が文字列ならそのまま使う", () => {
    expect(errorMessage(axiosError(400, { detail: "機器が見つかりません" }))).toBe("機器が見つかりません");
  });

  it("detail が { message } なら message を使う", () => {
    expect(errorMessage(axiosError(409, { detail: { message: "使用中です" } }))).toBe("使用中です");
  });

  it("タグの上限超過では、超える機器の名前を付けて「何も変更していません」と添える", () => {
    const err = axiosError(422, { detail: { message: "タグは 10 個までです", over_limit: [{ name: "sw-01", count: 11 }, { name: "sw-02", count: 12 }] } });
    expect(errorMessage(err)).toBe("タグは 10 個までです: sw-01（11 個になる）、sw-02（12 個になる）。何も変更していません");
  });

  it("超える機器が 6 台以上のときは 5 台までを出して「ほか N 台」と付ける", () => {
    const over = Array.from({ length: 8 }, (_, i) => ({ name: `sw-${i + 1}`, count: 11 }));
    const msg = errorMessage(axiosError(422, { detail: { message: "上限超過", over_limit: over } }));
    expect(msg).toContain("sw-5（11 個になる）");
    expect(msg).not.toContain("sw-6");
    expect(msg).toContain("ほか 3 台");
    // over_limit が空なら message だけを返す
    expect(errorMessage(axiosError(422, { detail: { message: "上限超過", over_limit: [] } }))).toBe("上限超過");
  });

  it("入力チェックの配列は「項目: 理由」を ' / ' でつなぎ、loc の先頭（body）と 'Value error, ' は出さない", () => {
    const err = axiosError(422, {
      detail: [
        { loc: ["body", "host"], msg: "Value error, IP アドレスの形式が正しくありません" },
        { loc: ["body", "ports", 0], msg: "Input should be a valid integer" },
      ],
    });
    expect(errorMessage(err)).toBe("host: IP アドレスの形式が正しくありません / ports.0: Input should be a valid integer");
  });

  it("loc・msg が無い配列の要素でも落ちない。detail が無ければ axios のメッセージ、axios のエラーでなければ既定の文言（指定があればそれ）", () => {
    expect(errorMessage(axiosError(422, { detail: [{}] }))).toBe(": ");
    expect(errorMessage(axiosError(500, {}, {}, "Network Error"))).toBe("Network Error");
    expect(errorMessage(new Error("x"))).toBe("エラーが発生しました");
    expect(errorMessage(null, "保存できませんでした")).toBe("保存できませんでした");
  });
});

describe("403 / 401 の判定", () => {
  it("isPasswordChangeRequired: 403 で x-password-change: required のときだけ true", () => {
    expect(isPasswordChangeRequired(axiosError(403, {}, { "x-password-change": "required" }))).toBe(true);
    expect(isPasswordChangeRequired(axiosError(403))).toBe(false);
    expect(isPasswordChangeRequired(axiosError(401, {}, { "x-password-change": "required" }))).toBe(false);
    expect(isPasswordChangeRequired(new Error("x"))).toBe(false);
  });

  it("isIdleLogout: 401 で x-logout-reason: idle_timeout のときだけ true", () => {
    expect(isIdleLogout(axiosError(401, {}, { "x-logout-reason": "idle_timeout" }))).toBe(true);
    expect(isIdleLogout(axiosError(401, {}, { "x-logout-reason": "other" }))).toBe(false);
    expect(isIdleLogout(axiosError(403, {}, { "x-logout-reason": "idle_timeout" }))).toBe(false);
    expect(isIdleLogout(undefined)).toBe(false);
  });
});

describe("トークンとログイン画面への移動", () => {
  it("setToken / getToken / clearToken は localStorage の access_token を読み書きする", () => {
    expect(getToken()).toBeNull();
    setToken("tok-1");
    expect(localStorage.getItem("access_token")).toBe("tok-1");
    expect(getToken()).toBe("tok-1");
    clearToken();
    expect(getToken()).toBeNull();
  });

  it("redirectToLogin: 失敗した要求のトークンが、いまのトークンと違えば何も消さない（新しいトークンを守る）", () => {
    setToken("new-token");
    redirectToLogin("old-token");
    expect(getToken()).toBe("new-token");
  });

});

describe("リクエストの共通処理", () => {
  it("トークンがあれば Authorization: Bearer を付ける", async () => {
    const { api } = await import("../api/client");
    setToken("abc");
    let sent: string | undefined;
    const r = await api.get("/ping-test", {
      adapter: async (config) => {
        sent = String(config.headers.Authorization);
        return { data: {}, status: 200, statusText: "OK", headers: {}, config };
      },
    });
    expect(r.status).toBe(200);
    expect(sent).toBe("Bearer abc");
  });

  it("401（ログイン要求以外）ではトークンを消す。/auth/token の 401 は消さない", async () => {
    const { api } = await import("../api/client");
    window.history.pushState({}, "", "/login"); // 移動そのものは起こさない
    const fail401 = (config: InternalAxiosRequestConfig) => Promise.reject(axiosError401(config));
    function axiosError401(config: InternalAxiosRequestConfig) {
      return new AxiosError("unauthorized", "ERR_BAD_REQUEST", config, null, { status: 401, statusText: "", data: {}, headers: {}, config });
    }
    setToken("t1");
    await expect(api.post("/auth/token", {}, { adapter: fail401 })).rejects.toBeInstanceOf(AxiosError);
    expect(getToken()).toBe("t1");
    await expect(api.get("/devices", { adapter: fail401 })).rejects.toBeInstanceOf(AxiosError);
    expect(getToken()).toBeNull();
    window.history.pushState({}, "", "/");
  });

  it("403 でパスワード変更が必要なら、画面に知らせるイベントを出す", async () => {
    const { api, PASSWORD_CHANGE_EVENT } = await import("../api/client");
    const handler = vi.fn();
    window.addEventListener(PASSWORD_CHANGE_EVENT, handler);
    try {
      await expect(api.get("/devices", {
        adapter: (config) => Promise.reject(new AxiosError("forbidden", "ERR_BAD_REQUEST", config, null, {
          status: 403, statusText: "", data: {}, headers: { "x-password-change": "required" }, config,
        })),
      })).rejects.toBeInstanceOf(AxiosError);
      expect(handler).toHaveBeenCalledTimes(1);
    } finally {
      window.removeEventListener(PASSWORD_CHANGE_EVENT, handler);
    }
  });
});
