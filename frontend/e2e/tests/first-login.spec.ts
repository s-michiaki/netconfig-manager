import { expect, test, type Page } from "@playwright/test";
import { login, USERS } from "./helpers";

async function authHeaders(page: Page) {
  const token = await page.evaluate(() => localStorage.getItem("access_token"));
  return { Authorization: `Bearer ${token}` };
}

/**
 * 最初のログインでのパスワードの変更（users.must_change_password。seed.py の first1・first2）
 * 変更が済むまでは変更の画面だけが出て、ほかの API はサーバーが断る。済んだら今までどおりの画面になる
 * 使った人はパスワードが変わり印が消えるので、リトライ（CI の retries: 1）では別の人（first2）を使う。
 * 同じ backend で何度も流す --repeat-each では、2 回目以降に使える人がいないので通らない
 */
const OLD = "password-1234";
const NEW = "first-login-pass-9876";

test("最初のログインでパスワードの変更を求め、変更するまでほかの画面を使わせない", async ({ page }) => {
  const NAME = `first${test.info().retry + 1}`;
  // 確かめるとき: E2E_FAIL_FIRST_LOGIN=1 で 1 回目をわざと失敗させ、--retries=1 の 2 回目（first2）が通ることを見る
  if (process.env.E2E_FAIL_FIRST_LOGIN && test.info().retry === 0) {
    await page.goto("/login");
    await page.locator("input").nth(0).fill(NAME);
    await page.locator('input[type="password"]').fill(OLD);
    await page.locator("button.btn-primary").click();
    await page.getByLabel("現在のパスワード").fill(OLD);
    await page.getByLabel("新しいパスワード（10文字以上）").fill(NEW);
    await page.getByLabel("新しいパスワード（確認）").fill(NEW);
    await page.getByRole("button", { name: "変更して使い始める" }).click();
    await expect(page.locator(".sidebar")).toBeVisible();
    throw new Error("E2E_FAIL_FIRST_LOGIN: 1 回目をわざと失敗させました（使った人のパスワードは変わっています）");
  }
  await page.goto("/login");
  await page.locator("input").nth(0).fill(NAME);
  await page.locator('input[type="password"]').fill(OLD);
  await page.locator("button.btn-primary").click();

  const form = page.getByTestId("first-password-change");
  await expect(form).toBeVisible();
  await expect(form).toContainText("新しいパスワードに変更してください");
  // メニューは出ない。別の画面の URL を開いても変更の画面のまま
  await expect(page.locator(".sidebar")).toHaveCount(0);
  await page.goto("/devices");
  await expect(form).toBeVisible();
  await expect(page.locator(".sidebar")).toHaveCount(0);

  // サーバーもほかの API を断る（決まった理由のヘッダー）
  const token = await page.evaluate(() => localStorage.getItem("access_token"));
  const r = await page.request.get("/api/devices/", { headers: { Authorization: `Bearer ${token}` } });
  expect(r.status()).toBe(403);
  expect(r.headers()["x-password-change"]).toBe("required");

  // 確認の入力が違う・今と同じパスワードでは押せない
  const submit = page.getByRole("button", { name: "変更して使い始める" });
  await page.getByLabel("現在のパスワード").fill(OLD);
  await page.getByLabel("新しいパスワード（10文字以上）").fill(NEW);
  await page.getByLabel("新しいパスワード（確認）").fill(NEW + "x");
  await expect(submit).toBeDisabled();
  await page.getByLabel("新しいパスワード（10文字以上）").fill(OLD);
  await page.getByLabel("新しいパスワード（確認）").fill(OLD);
  await expect(submit).toBeDisabled();
  // 現在のパスワードの誤りはサーバーの文を出す
  await page.getByLabel("現在のパスワード").fill("wrong-pass-000");
  await page.getByLabel("新しいパスワード（10文字以上）").fill(NEW);
  await page.getByLabel("新しいパスワード（確認）").fill(NEW);
  await submit.click();
  await expect(form.locator(".form-error")).toContainText("パスワードが正しくありません");

  // 変更すると、そのまま今までどおりの画面になる
  await page.getByLabel("現在のパスワード").fill(OLD);
  await submit.click();
  await expect(form).toHaveCount(0);
  await expect(page.locator(".sidebar")).toBeVisible();
  await expect(page.locator(".sidebar-user")).toContainText(NAME);

  // 新しいパスワードでログインし直しても、もう求めない
  await page.getByRole("button", { name: "ログアウト" }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.locator("input").nth(0).fill(NAME);
  await page.locator('input[type="password"]').fill(NEW);
  await page.locator("button.btn-primary").click();
  await expect(page).toHaveURL(/\/dashboard/);
  await expect(page.getByTestId("first-password-change")).toHaveCount(0);
});

test("管理者がパスワードをリセットした利用者は、次のログインで変更を求められる", async ({ page, browser }) => {
  const name = `e2e-reset-${Date.now().toString(36)}`;
  const RESET = "reset-pass-e2e-0001";
  await login(page);
  const admin = await authHeaders(page);
  expect((await page.request.post("/api/users/", {
    headers: admin, data: { username: name, password: OLD, role: "viewer" },
  })).status()).toBe(201);
  await page.goto("/users");
  const row = page.locator("tr", { has: page.getByText(name, { exact: true }) });
  await expect(row.getByTestId("user-must-change")).toHaveCount(0); // 作成では求めない
  await row.getByRole("button", { name: "編集" }).click();
  const modal = page.locator(".modal");
  await modal.locator('input[type="password"]').first().fill(RESET);
  await expect(modal).toContainText("この利用者は、次のログインでパスワードの変更を求められます");
  await modal.getByLabel(/操作する管理者）のパスワード/).fill(USERS.admin.password);
  await modal.getByRole("button", { name: "保存" }).click();
  await expect(row.getByTestId("user-must-change")).toHaveText("変更待ち");

  const ctx = await browser.newContext();
  try {
    const p = await ctx.newPage();
    await p.goto("/login");
    await p.locator("input").nth(0).fill(name);
    await p.locator('input[type="password"]').fill(RESET);
    await p.locator("button.btn-primary").click();
    const form = p.getByTestId("first-password-change");
    await expect(form).toContainText("管理者が設定したパスワード");
    await p.getByLabel("現在のパスワード").fill(RESET);
    await p.getByLabel("新しいパスワード（10文字以上）").fill(NEW);
    await p.getByLabel("新しいパスワード（確認）").fill(NEW);
    await p.getByRole("button", { name: "変更して使い始める" }).click();
    await expect(p.locator(".sidebar")).toBeVisible();
  } finally {
    await ctx.close();
  }
  await page.reload();
  await expect(row.getByTestId("user-must-change")).toHaveCount(0);
  const users: { id: string; username: string }[] = await (await page.request.get("/api/users/", { headers: admin })).json();
  for (const u of users.filter((x) => x.username === name)) await page.request.delete(`/api/users/${u.id}`, { headers: admin });
});
