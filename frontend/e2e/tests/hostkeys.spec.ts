import { expect, test } from "@playwright/test";
import { USERS, expandNav, login, openNav } from "./helpers";

// SSH ホスト鍵（known_hosts）の一覧・削除。初期データは seed.py の known_hosts()
// 削除する記録は、CI のリトライでも残っているよう、リトライごとに別のホスト（192.0.2.201 / 192.0.2.202）。
// known_hosts に行を足す API は無い（記録は SSH の接続でだけ増える）ので、テストの中では用意できない
test("管理者が SSH ホスト鍵を一覧・検索し、確認のダイアログから削除できる", async ({ page }) => {
  const HOST = `192.0.2.20${test.info().retry + 1}`;
  const browserDialogs: string[] = [];
  page.on("dialog", (d) => { browserDialogs.push(d.message()); void d.dismiss(); });
  await login(page, USERS.admin);
  await openNav(page, "/hostkeys");
  await expect(page).toHaveURL(/\/hostkeys$/);
  await expect(page.getByText("TOFU（初回に登録）")).toBeVisible();
  await expect(page.getByText("読み取れない行が 1 行あります")).toBeVisible();

  const rows = page.locator("table.data-table tbody tr");
  const core = rows.filter({ hasText: "Core-SW01" });
  await expect(core).toHaveCount(2); // ssh-rsa と ecdsa の 2 種類
  await expect(core.first()).toContainText("10.0.1.1");
  await expect(core.first()).toContainText("SHA256:");
  await expect(rows.filter({ hasText: "SW-2F" })).toHaveCount(1);
  // 鍵の本文は画面に出さない（行の中身は指紋だけ）
  await expect(page.getByText(/AAAA[0-9A-Za-z+/]{40,}/)).toHaveCount(0);

  // 検索（機器名・種類）
  await page.getByLabel("検索").fill("Core-SW01 ssh-rsa");
  await expect(rows).toHaveCount(1);
  await page.getByLabel("検索").fill("一致しない語");
  await expect(page.getByText("該当する記録がありません")).toBeVisible();

  // 種類が 2 つあるホスト: 既定は「すべての種類」。1 種類だけを選ぶと警告が出る（キャンセルして消さない）
  await page.getByLabel("検索").fill("Core-SW01");
  await core.first().getByRole("button", { name: "削除" }).click();
  const coreDialog = page.getByRole("dialog", { name: "SSH ホスト鍵の削除" });
  await expect(coreDialog.getByRole("radio", { name: /このホストのすべての種類の鍵を削除する/ })).toBeChecked();
  await expect(coreDialog.getByText(/ほかの種類が残っている間は/)).toHaveCount(0);
  await coreDialog.getByRole("radio", { name: /だけを削除する/ }).check();
  await expect(coreDialog.getByText(/ほかの種類が残っている間は、鍵が変わった機器には接続できません/)).toBeVisible();
  await expect(coreDialog.getByText(/ハッシュ化された行も、一緒に消えます/)).toBeVisible();
  await coreDialog.getByRole("button", { name: "キャンセル" }).click();
  await expect(core).toHaveCount(2);

  // 削除: キャンセルでは消えない
  await page.getByLabel("検索").fill(HOST);
  const row = rows.filter({ hasText: HOST });
  await expect(row).toHaveCount(1);
  await expect(row).toContainText("（登録機器なし）");
  await row.getByRole("button", { name: "削除" }).click();
  const dialog = page.getByRole("dialog", { name: "SSH ホスト鍵の削除" });
  await expect(dialog).toContainText(HOST);
  await expect(dialog).toContainText("次の接続");
  await dialog.getByRole("button", { name: "キャンセル" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(row).toHaveCount(1);

  await row.getByRole("button", { name: "削除" }).click();
  await dialog.getByRole("button", { name: "削除する" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText(/1 件の記録を削除しました/)).toBeVisible();
  await expect(page.getByLabel("削除した記録")).toContainText(HOST); // 消した行（名前・種類・指紋）を出す
  await expect(page.getByLabel("削除した記録")).toContainText("SHA256:");
  await expect(rows.filter({ hasText: HOST })).toHaveCount(0);
  // ほかの記録は残る
  await page.getByLabel("検索").fill("");
  await expect(rows.filter({ hasText: "Core-SW01" })).toHaveCount(2);
  expect(browserDialogs).toEqual([]); // ブラウザの confirm / alert は使わない
});

test("オペレーターには SSH ホスト鍵のメニューが出ず、画面も API も使えない", async ({ page }) => {
  await login(page, USERS.op);
  await expandNav(page);
  await expect(page.locator('.sidebar-nav a[href="/hostkeys"]')).toHaveCount(0);
  await page.goto("/hostkeys");
  await expect(page.getByText("このページを表示する権限がありません。")).toBeVisible();
  const token = await page.evaluate(() => localStorage.getItem("access_token"));
  const res = await page.request.get("/api/hostkeys/", { headers: { Authorization: `Bearer ${token}` } });
  expect(res.status()).toBe(403);
});
