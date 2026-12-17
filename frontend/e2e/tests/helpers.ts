import { expect, type Page } from "@playwright/test";

export const USERS = {
  admin: { name: "admin", password: process.env.E2E_ADMIN_PASSWORD ?? "initial-pass-123" },
  op: { name: "op1", password: "password-1234" },
  viewer: { name: "view1", password: "password-1234" },
};

/** サイドメニューから開ける全画面（navigation.spec.ts・csp.spec.ts で使う） */
export const PAGES = ["/dashboard", "/devices", "/topology", "/jump-hosts", "/credential-profiles", "/commands", "/collect", "/ping", "/history", "/reviews", "/search", "/terminal", "/schedules",
  "/compliance", "/ignore-rules", "/notifications", "/maintenance", "/activity", "/audit", "/users", "/hostkeys", "/system", "/vulns"];

/** サイドメニューの大項目ごとの小項目（App.tsx の NAV_GROUPS と合わせる） */
const NAV_GROUP_OF: Record<string, string> = {
  "/devices": "機器", "/topology": "機器", "/terminal": "機器", "/commands": "機器", "/jump-hosts": "機器", "/credential-profiles": "機器",
  "/collect": "コンフィグ", "/schedules": "コンフィグ", "/history": "コンフィグ", "/reviews": "コンフィグ",
  "/search": "コンフィグ", "/compliance": "コンフィグ", "/ignore-rules": "コンフィグ",
  "/ping": "監視", "/monitoring": "監視", "/vulns": "監視", "/activity": "監視",
  "/notifications": "管理", "/maintenance": "管理", "/users": "管理", "/hostkeys": "管理", "/audit": "管理", "/system": "管理",
};

/**
 * そのパスを含む大項目が閉じていれば開いてから、サイドメニューのリンクを押し、行き先の画面に切り替わるまで待つ。
 * React Router v7 は画面の切り替えを startTransition で行うため、行き先の画面（遅延読み込み）のファイルが届くまでは
 * URL だけが先に変わり、前の画面が表示されたまま操作できる。ここで待たないと、次の操作が前の画面のボタン
 * （例: デバイス管理・ユーザー管理の「＋ 追加」）を押してしまう。サイドメニューの選択中の印（active）は
 * 画面の切り替えと同時に反映されるので、それを待つ
 */
export async function openNav(page: Page, path: string) {
  const group = NAV_GROUP_OF[path];
  if (group) {
    const head = page.locator(".nav-group-head", { hasText: group });
    if ((await head.getAttribute("aria-expanded")) !== "true") await head.click();
  }
  const link = page.locator(`.sidebar-nav a[href="${path}"]`);
  await link.click();
  await expect(link).toHaveClass(/(^|\s)active(\s|$)/);
}

/** すべての大項目を開く（「メニューに出ない」ことを確かめる前に呼ぶ。閉じているだけで通らないように） */
export async function expandNav(page: Page) {
  const heads = page.locator(".nav-group-head");
  await expect(heads.first()).toBeVisible();
  const n = await heads.count();
  for (let i = 0; i < n; i++) {
    const h = heads.nth(i);
    if ((await h.getAttribute("aria-expanded")) !== "true") await h.click();
  }
  await expect(page.locator('.nav-group-head[aria-expanded="false"]')).toHaveCount(0);
}

/** ログインしてデバイス管理を開く */
export async function login(page: Page, user: { name: string; password: string } = USERS.admin) {
  await page.goto("/login");
  await page.locator("input").nth(0).fill(user.name);
  await page.locator('input[type="password"]').fill(user.password);
  await page.locator("button.btn-primary").click();
  // ログイン後はダッシュボードが開く。各テストはデバイス管理から始める
  await expect(page).toHaveURL(/\/dashboard/);
  await expect(page.locator(".dash-tile").first()).toBeVisible();
  await openNav(page, "/devices");
  await expect(page).toHaveURL(/\/devices/);
}

/**
 * 無操作のログアウト（idle.tsx）を、この画面では動かさない（/api/auth/me の idle_timeout_min を 0 にする）。
 * page.clock で時計を何十分も進めるテストが、予告・ログアウトで止まらないように
 */
export async function disableIdle(page: Page) {
  await page.route("**/api/auth/me", async (route) => {
    const r = await route.fetch();
    await route.fulfill({ response: r, json: { ...(await r.json()), idle_timeout_min: 0 } });
  });
}
