import { describe, expect, it } from "vitest";
import { fmtDetailValue } from "../auditFormat";
import { closeMessage, endKindLabel, isConnectFailure, recordingStoppedShort, recordingStoppedText, TERMINAL_END_LABELS } from "../terminalEnd";

describe("endKindLabel: ターミナルの記録の終了の理由", () => {
  it("種類のコードを名前にする", () => {
    expect(endKindLabel("remote_logout", true)).toBe("機器側で終了");
    expect(endKindLabel("server_shutdown", true)).toBe("サーバーの停止・再起動");
  });

  it("種類が無い行は、終わっていれば「この版より前の記録」、終わっていなければ接続中", () => {
    expect(endKindLabel(null, true)).toBe("不明（この版より前の記録）");
    expect(endKindLabel(undefined, false)).toBe("接続中または不明");
  });

  it("知らない種類は「不明」（コードをそのまま出さない）", () => {
    expect(endKindLabel("something_new", true)).toBe("不明");
    expect(endKindLabel("constructor", true)).toBe("不明");
  });
});

describe("closeMessage: ターミナルの画面に出す、切れた理由", () => {
  it("機器側の終了と回線側の切断を分ける", () => {
    expect(closeMessage(1000, "remote_logout")).toBe("機器側でセッションが終了しました");
    expect(closeMessage(1000, "connection_lost")).toContain("機器・回線側で SSH の接続が切れました");
  });

  it("接続の失敗は種類ごとに、何をすればよいかを出す", () => {
    expect(closeMessage(1000, "auth_failed")).toContain("認証情報を確認");
    expect(closeMessage(1000, "hostkey_mismatch")).toContain("一致しない");
    expect(closeMessage(1000, "unreachable")).toContain("接続できませんでした");
  });

  it("サーバーの停止（1012）・通信の途切れ（1006）・機器なし（4404）", () => {
    expect(closeMessage(1012, "")).toContain("サーバーが停止・再起動");
    expect(closeMessage(1006, "")).toContain("サーバーとの通信が切れました");
    expect(closeMessage(4404, "")).toContain("機器が見つかりません");
  });

  it("理由が無い・知らないときは今までの文", () => {
    expect(closeMessage(1000, "")).toBe("接続が切断されました");
    expect(closeMessage(1000, "<script>")).toBe("接続が切断されました"); // reason の文字をそのまま出さない
    expect(closeMessage(1000, "toString")).toBe("接続が切断されました"); // Object の既定のプロパティに当たらない
  });

  it("接続の失敗の種類だけ、画面の状態をエラーにする", () => {
    expect(isConnectFailure("auth_failed")).toBe(true);
    expect(isConnectFailure("internal_error")).toBe(true);
    expect(isConnectFailure("remote_logout")).toBe(false);
    expect(isConnectFailure("")).toBe(false);
  });
});

describe("fmtDetailValue: 監査ログの詳細の reason", () => {
  it("ターミナルの操作の reason（種類のコード）は名前とコードを出す", () => {
    expect(fmtDetailValue("terminal.close", "reason", "admin_logout")).toBe("管理者による強制ログアウト（admin_logout）");
    expect(fmtDetailValue("terminal.open", "reason", "auth_failed")).toBe("認証の失敗（auth_failed）");
    expect(fmtDetailValue("terminal.close", "reason", "constructor")).toBe("constructor");
  });

  it("ほかの操作の reason は、種類のコードと同じ文字でも置き換えない", () => {
    expect(fmtDetailValue("auth.login_failed", "reason", "パスワード誤り")).toBe("パスワード誤り");
    expect(fmtDetailValue("user.update", "reason", "unknown")).toBe("unknown");
    expect(fmtDetailValue("terminal.close", "reason", "利用者が切断")).toBe("利用者が切断"); // この版より前の記録
    expect(fmtDetailValue("terminal.close", "seconds", 12)).toBe("12");
  });

  it("種類の一覧は backend と同じ 16 種類", () => {
    expect(Object.keys(TERMINAL_END_LABELS)).toHaveLength(16);
  });
});

describe("途中までの記録の、止まった理由", () => {
  it("理由に合わせた文にし、分からないときは理由を書かない", () => {
    expect(recordingStoppedText("limit")).toContain("上限に達した");
    expect(recordingStoppedText("write_failed")).toContain("書き込めなかった");
    for (const v of [null, undefined, "other"]) expect(recordingStoppedText(v)).toBe("途中までの記録です");
    expect(["limit", "write_failed", null].map(recordingStoppedShort)).toEqual(["上限", "書き込み失敗", "途中まで"]);
  });
});
