import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { USERS, login } from "./helpers";

// Linux のブラウザは文字コードが UTF-8 の環境でないと日本語のファイル名を "download" に置き換えるため、UTF-8 で起動する
test.use({ launchOptions: { env: { ...process.env, LANG: "C.UTF-8", LC_ALL: "C.UTF-8" } } });

test("閲覧者でも、グループを選んで最新のコンフィグを ZIP でまとめて保存できる", async ({ page }) => {
  await login(page, USERS.viewer);
  await page.goto("/history");
  await page.getByRole("button", { name: "まとめて保存（ZIP）" }).click();
  const modal = page.getByRole("dialog", { name: "コンフィグをまとめて保存" });
  await expect(modal.getByTestId("export-warning")).toContainText("取り出したファイルの扱いに注意");
  // 対象を選ぶまでは押せない
  await modal.getByLabel("機器グループを選ぶ").check();
  await expect(modal.getByRole("button", { name: "ダウンロード" })).toBeDisabled();
  await modal.getByLabel(/^本社（/).check();
  const [dl] = await Promise.all([page.waitForEvent("download"), modal.getByRole("button", { name: "ダウンロード" }).click()]);
  expect(dl.suggestedFilename()).toMatch(/^netconfig-configs-\d{8}-\d{4}\.zip$/);
  const bytes = readFileSync(await dl.path());
  expect(bytes.subarray(0, 2).toString()).toBe("PK");
  // ZIP の中のファイル名は UTF-8 のまま入っている（一覧と、本社の機器だけ）
  expect(bytes.includes(Buffer.from("_一覧.csv"))).toBe(true);
  expect(bytes.includes(Buffer.from("本社/Core-SW01.cfg"))).toBe(true);
  expect(bytes.includes(Buffer.from("データセンター/"))).toBe(false);
  await expect(modal).toBeHidden(); // 成功したら閉じる
});

test("すべての機器・機器を選ぶ形でも保存できる", async ({ page }) => {
  await login(page, USERS.viewer);
  await page.goto("/history");
  await page.getByRole("button", { name: "まとめて保存（ZIP）" }).click();
  const modal = page.getByRole("dialog", { name: "コンフィグをまとめて保存" });
  const [all] = await Promise.all([page.waitForEvent("download"), modal.getByRole("button", { name: "ダウンロード" }).click()]);
  const allBytes = readFileSync(await all.path());
  expect(allBytes.includes(Buffer.from("データセンター/"))).toBe(true);
  expect(allBytes.includes(Buffer.from("本社/Core-SW01.cfg"))).toBe(true);

  await page.getByRole("button", { name: "まとめて保存（ZIP）" }).click();
  await modal.getByLabel("機器を選ぶ").check();
  await modal.getByLabel(/^SW-2F/).check();
  const [one] = await Promise.all([page.waitForEvent("download"), modal.getByRole("button", { name: "ダウンロード" }).click()]);
  const oneBytes = readFileSync(await one.path());
  expect(oneBytes.includes(Buffer.from("本社/SW-2F.cfg"))).toBe(true);
  expect(oneBytes.includes(Buffer.from("本社/Core-SW01.cfg"))).toBe(false);
});

for (const [status, detail] of [
  [429, "前のまとめて保存が終わるまでお待ちください"],
  [413, "コンフィグの合計が大きすぎます（展開後 500 MB まで）。グループや機器を絞ってください"],
  [500, ""],
] as const) {
  test(`まとめて保存が ${status} のとき、理由を表示してモーダルを閉じない`, async ({ page }) => {
    await login(page, USERS.viewer);
    await page.goto("/history");
    await page.route("**/api/configs/export", (route) =>
      route.fulfill({ status, contentType: "application/json", body: JSON.stringify(detail ? { detail } : {}) }));
    await page.getByRole("button", { name: "まとめて保存（ZIP）" }).click();
    const modal = page.getByRole("dialog", { name: "コンフィグをまとめて保存" });
    await modal.getByRole("button", { name: "ダウンロード" }).click();
    await expect(modal.getByRole("alert")).toContainText(detail || "Request failed");
    await expect(modal.getByRole("button", { name: "ダウンロード" })).toBeEnabled();
  });
}
