import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { login, openNav } from "./helpers";

// アクセシビリティの自動検査（axe）。主な画面と、モーダルを開いた状態で、critical・serious の違反が 0 件であること
//   外している規則（件数は A11Y_REPORT=1 で表示する）:
//     color-contrast … 配色の変更が広く及ぶため、別に扱う
//     link-in-text-block … 文中のリンクが色だけで見分けている（下線を付けると見た目が変わるため、別に扱う）
//   A11Y_REPORT=1 で、違反の一覧（規則・影響度・要素）を標準出力に出す（直す前の確認用）

const DISABLED_RULES = ["color-contrast", "link-in-text-block"];

async function scan(page: Page, name: string) {
  const res = await new AxeBuilder({ page }).disableRules(DISABLED_RULES).analyze();
  const bad = res.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
  if (process.env.A11Y_REPORT === "1") {
    const contrast = await new AxeBuilder({ page }).withRules(DISABLED_RULES).analyze();
    const cn = contrast.violations.map((v) => `${v.id} ${v.nodes.length}`).join(" / ");
    console.log(`[axe] ${name}: critical/serious ${bad.length} 規則・${bad.reduce((n, v) => n + v.nodes.length, 0)} 要素 / 全体 ${res.violations.length} 規則 / 外した規則 ${cn}`);
    for (const v of res.violations) {
      console.log(`[axe]   ${v.impact} ${v.id}: ${v.nodes.length} 件 例: ${v.nodes.slice(0, 2).map((n) => n.target.join(" ") + " " + n.html.slice(0, 160)).join(" | ")}`);
    }
  }
  if (process.env.A11Y_REPORT === "1") return; // 一覧を出すだけ（落とさない）
  expect(bad.map((v) => `${v.id}（${v.impact}）: ${v.nodes.map((n) => n.target.join(" ") + " " + n.html.slice(0, 200)).slice(0, 3).join(" | ")}`), `${name} の違反`).toEqual([]);
}

test("ログイン画面", async ({ page }) => {
  await page.goto("/login");
  await expect(page.locator('input[type="password"]')).toBeVisible();
  await scan(page, "ログイン");
});

test("主な画面", async ({ page }) => {
  test.setTimeout(120_000);
  await login(page);
  await openNav(page, "/devices");
  await expect(page.locator(".page-title").first()).toBeVisible();
  await scan(page, "デバイス管理");
  const screens: [string, string][] = [
    ["/dashboard", "ダッシュボード"], ["/history", "世代管理"], ["/compliance", "コンプライアンス"],
    ["/notifications", "通知設定"], ["/users", "ユーザー管理"], ["/system", "システム状態"],
  ];
  for (const [path, name] of screens) {
    await openNav(page, path);
    await expect(page).toHaveURL(new RegExp(`${path}$`));
    await expect(page.locator(".page-title").first()).toBeVisible();
    await page.waitForLoadState("networkidle");
    await scan(page, name);
  }
  await page.goto("/help");
  await expect(page.locator("h1, .page-title").first()).toBeVisible();
  await scan(page, "ヘルプ");
});

test("モーダルを開いた状態（ユーザー追加・メンテナンス時間帯の追加・ルールの追加）", async ({ page }) => {
  test.setTimeout(120_000);
  await login(page);
  await openNav(page, "/users");
  await page.getByRole("button", { name: "＋ 追加" }).click();
  const dlg = page.getByRole("dialog", { name: "ユーザー追加" });
  await expect(dlg).toBeVisible();
  await scan(page, "モーダル: ユーザー追加");
  await page.keyboard.press("Escape");
  await expect(dlg).toHaveCount(0);

  await openNav(page, "/maintenance");
  await page.getByRole("button", { name: "＋ 追加" }).click();
  await expect(page.getByRole("dialog", { name: "メンテナンス時間帯の追加" })).toBeVisible();
  await scan(page, "モーダル: メンテナンス時間帯の追加");
  await page.keyboard.press("Escape");

  await openNav(page, "/ignore-rules");
  await page.getByRole("button", { name: "ルールを追加" }).click();
  await expect(page.getByRole("dialog", { name: "ルールの追加" })).toBeVisible();
  await scan(page, "モーダル: ルールの追加");
});

/** 画面を開いて、読み込みが落ち着いてから検査する */
async function openAndScan(page: Page, path: string, name: string) {
  await openNav(page, path);
  await expect(page).toHaveURL(new RegExp(`${path}$`));
  await expect(page.locator(".page-title").first()).toBeVisible();
  await page.waitForLoadState("networkidle");
  await scan(page, name);
}

/** タブを順に開いて検査する */
async function scanTabs(page: Page, screen: string, tabs: (string | RegExp)[]) {
  for (const t of tabs) {
    const tab = page.getByRole("tab", { name: t, exact: typeof t === "string" });
    await tab.click();
    await expect(tab).toHaveAttribute("aria-selected", "true");
    await page.waitForLoadState("networkidle");
    await scan(page, `${screen}: ${String(t)}`);
  }
}

test("そのほかの画面", async ({ page }) => {
  test.setTimeout(180_000);
  await login(page);
  // モニタリング（既定で無効）と構成図（描画のライブラリが中心）は対象外
  const screens: [string, string][] = [
    ["/search", "コンフィグ検索"], ["/activity", "アクティビティ"], ["/maintenance", "メンテナンス時間帯"],
    ["/jump-hosts", "踏み台サーバ"], ["/credential-profiles", "認証情報プロファイル"], ["/commands", "コマンド実行"],
    ["/collect", "コンフィグ収集"], ["/schedules", "スケジュール"], ["/terminal", "ターミナル"],
    ["/reviews", "変更の確認"], ["/ignore-rules", "無視する行"], ["/hostkeys", "SSH ホスト鍵"],
  ];
  for (const [path, name] of screens) await openAndScan(page, path, name);
});

test("タブのある画面（監査ログ・Ping監視・コンプライアンス・脆弱性・通知設定）", async ({ page }) => {
  test.setTimeout(180_000);
  await login(page);
  await openAndScan(page, "/audit", "監査ログ");
  await scanTabs(page, "監査ログ", ["ターミナルの記録"]);
  await openAndScan(page, "/ping", "Ping監視");
  await scanTabs(page, "Ping監視", ["常時監視"]);
  await openAndScan(page, "/compliance", "コンプライアンス");
  await scanTabs(page, "コンプライアンス", ["機器別", /^ルール（/, /^例外（/]);
  await openAndScan(page, "/vulns", "脆弱性・サポート期限");
  await scanTabs(page, "脆弱性・サポート期限", ["機器別", "サポート期限", /^判定できない機器/]);
  await openAndScan(page, "/notifications", "通知設定");
  await scanTabs(page, "通知設定", ["ユーザーグループ", "メールサーバー"]);
});

test("モーダルを開いた状態（デバイス・踏み台サーバ・認証情報プロファイル・スケジュールの追加）", async ({ page }) => {
  test.setTimeout(120_000);
  await login(page);
  const modals: [string, string][] = [
    ["/devices", "デバイス追加"], ["/jump-hosts", "踏み台サーバ追加"],
    ["/credential-profiles", "認証情報プロファイル追加"], ["/schedules", "スケジュール追加"],
  ];
  for (const [path, title] of modals) {
    await openNav(page, path);
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const dlg = page.getByRole("dialog", { name: title });
    await expect(dlg).toBeVisible();
    await scan(page, `モーダル: ${title}`);
    await page.keyboard.press("Escape");
    await expect(dlg).toHaveCount(0);
  }
});

test("モーダルは Esc で閉じ、フォーカスを開いたボタンへ戻す。Tab はダイアログの中で回る", async ({ page }) => {
  await login(page);
  await openNav(page, "/users");
  const opener = page.getByRole("button", { name: "＋ 追加" });
  await opener.focus();
  await opener.click();
  const dlg = page.getByRole("dialog", { name: "ユーザー追加" });
  await expect(dlg).toBeVisible();
  await expect(dlg).toHaveAttribute("aria-modal", "true");
  // 最初の操作できる要素にフォーカスが移っている
  await expect(dlg.locator(":focus")).toHaveCount(1);
  // Tab を何回押しても、ダイアログの外へ出ない
  for (let i = 0; i < 25; i++) {
    await page.keyboard.press("Tab");
    await expect(dlg.locator(":focus")).toHaveCount(1);
  }
  for (let i = 0; i < 5; i++) {
    await page.keyboard.press("Shift+Tab");
    await expect(dlg.locator(":focus")).toHaveCount(1);
  }
  await page.keyboard.press("Escape");
  await expect(dlg).toHaveCount(0);
  await expect(opener).toBeFocused();
});
