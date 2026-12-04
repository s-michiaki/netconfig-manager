import { expect, test } from "@playwright/test";
import { USERS, login } from "./helpers";

// 閲覧者には、コンフィグのログインのパスワードとそのハッシュを伏せて表示する（GitHub Issue #8）。
// seed.py で Core-SW01 にだけ enable secret / username … secret の行を入れている（値は例）
const NOTE = "パスワードは伏せて表示しています（オペレーター以上は全文）";
const HASHES = ["ExampleHash123", "ExampleHash456"];

async function openLatest(page: import("@playwright/test").Page) {
  await page.goto("/history");
  await page.locator(".page-header select").selectOption({ label: "Core-SW01" });
  await page.locator(".hist-table tr.hist-row").nth(0).getByRole("button", { name: "表示" }).click();
  return page.locator("pre", { hasText: "hostname Core-SW01" });
}

test("閲覧者が世代管理を開くと注記が出て、パスワードの値は見えない", async ({ page }) => {
  await login(page, USERS.viewer);
  const pre = await openLatest(page);
  await expect(page.getByRole("note")).toHaveText(new RegExp(NOTE.replace(/[()（）]/g, ".")));
  await expect(pre).toContainText("enable secret <伏せ字>");
  await expect(pre).toContainText("username netops privilege 15 secret <伏せ字>");
  await expect(pre).toContainText("service password-encryption"); // 値ではない行はそのまま
  for (const h of HASHES) await expect(pre).not.toContainText(h);
  // 別の機器との比較（差分）でも伏せる
  await page.getByRole("tab", { name: "別の機器と比べる" }).click();
  await page.getByLabel("比べる機器", { exact: true }).selectOption({ label: "SW-2F" });
  await page.getByRole("button", { name: "比較する" }).click();
  await expect(page.locator(".diff-del", { hasText: "-enable secret <伏せ字>" })).toBeVisible();
  for (const h of HASHES) await expect(page.locator(".diff-view")).not.toContainText(h);
});

test("管理者には注記が出ず、パスワードの値も見える", async ({ page }) => {
  await login(page, USERS.admin);
  const pre = await openLatest(page);
  await expect(pre).toContainText("enable secret 5 $1$e2e0$ExampleHash123");
  await expect(pre).toContainText("ExampleHash456");
  await expect(page.getByText(NOTE)).toHaveCount(0);
});

test("閲覧者にはアクティビティにも注記が出て、オペレーターには出ない", async ({ page }) => {
  await login(page, USERS.viewer);
  await page.goto("/activity");
  await expect(page.getByText(NOTE)).toBeVisible();
  await page.getByRole("button", { name: "ログアウト" }).click();
  await expect(page).toHaveURL(/\/login/);
  await login(page, USERS.op);
  await page.goto("/activity");
  await expect(page.locator(".act-table")).toBeVisible();
  await expect(page.getByText(NOTE)).toHaveCount(0);
});
