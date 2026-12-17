import { expect, test, type Page } from "@playwright/test";
import { USERS, login } from "./helpers";

const PREFIX = "E2E-ATTR-";

async function headers(page: Page) {
  const token = await page.evaluate(() => localStorage.getItem("access_token"));
  return { Authorization: `Bearer ${token}` };
}

/** このテストで作った機器を消す（e2e の DB は全テストで共有。ほかのテストの機器の数・タグを変えないように） */
async function cleanup(page: Page) {
  const h = await headers(page);
  const list: { id: string; name: string }[] = await (await page.request.get("/api/devices/", { headers: h })).json();
  for (const d of list.filter((x) => x.name.startsWith(PREFIX))) {
    expect((await page.request.delete(`/api/devices/${d.id}`, { headers: h })).status()).toBe(204);
  }
}

async function seed(page: Page, name: string, extra: Record<string, unknown>) {
  const r = await page.request.post("/api/devices/", {
    headers: await headers(page),
    data: { name: `${PREFIX}${name}`, hostname: "192.0.2.50", platform: "cisco_ios", username: "admin", password: "pw", ...extra },
  });
  expect(r.status()).toBe(201);
}

test("追加・編集でタグ（Enter・カンマ・候補・貼り付け・Backspace）・設置場所・担当を付け、カードに表示する", async ({ page }) => {
  await login(page);
  await cleanup(page);
  try {
    await seed(page, "seed", { tags: [`${PREFIX}本番`] }); // 候補に出る既存のタグ
    await page.reload();
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const modal = page.locator(".modal");
    await modal.locator(".form-group", { hasText: "ホスト名（識別名）" }).locator("input").fill(`${PREFIX}ui`);
    await modal.locator(".form-group", { hasText: "IPアドレス / FQDN" }).locator("input").fill("192.0.2.60");
    await modal.getByLabel("ユーザー名").fill("admin");
    await modal.locator('input[type="password"]').first().fill("pw");
    await modal.getByLabel("設置場所（任意）").fill("本社 3F サーバー室");
    await modal.getByLabel("担当（任意）").fill("ネットワーク担当");
    const tags = modal.getByLabel("タグ（任意）");
    // Enter で確定
    await tags.fill(`${PREFIX}検証`);
    await tags.press("Enter");
    await expect(modal.locator(".tag-chip", { hasText: `${PREFIX}検証` })).toBeVisible();
    // 候補（既存のタグ）を選ぶ。キーボード（↓ → Enter）でも選べる
    await tags.fill(`${PREFIX}本`);
    await expect(modal.getByRole("option", { name: `${PREFIX}本番` })).toBeVisible();
    await tags.press("ArrowDown");
    await tags.press("Enter");
    await expect(modal.locator(".tag-chip", { hasText: `${PREFIX}本番` })).toBeVisible();
    // カンマで確定。大文字小文字だけが違う重複は足さない
    await tags.pressSequentially("Dup,");
    await tags.pressSequentially("dup,");
    await expect(modal.locator(".tag-chip")).toHaveCount(3);
    // 貼り付けは ; で分ける
    await tags.evaluate((el) => {
      const dt = new DataTransfer();
      dt.setData("text/plain", "pa;pb ; pc");
      el.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
    });
    await expect(modal.locator(".tag-chip")).toHaveCount(6);
    // Backspace で最後を消す
    await tags.press("Backspace");
    await expect(modal.locator(".tag-chip")).toHaveCount(5);
    await expect(modal.locator(".tag-chip", { hasText: "pc" })).toHaveCount(0);
    // ×で外す
    await modal.getByRole("button", { name: "タグ「pb」を外す" }).click();
    await expect(modal.locator(".tag-chip")).toHaveCount(4);
    // 入力したまま保存しても、入力中のタグを取りこぼさない
    await tags.fill("last");
    await modal.getByRole("button", { name: "追加", exact: true }).click();
    const card = page.locator(".device-card", { hasText: `${PREFIX}ui` });
    await expect(card.locator(".device-card-attr").first()).toContainText("本社 3F サーバー室");
    await expect(card).toContainText("担当: ネットワーク担当");
    // カードは 3 個＋「+N」
    await expect(card.locator(".tag-chip-btn")).toHaveCount(3);
    await expect(card.locator(".tag-chip-more")).toHaveText("+2");
    // 編集で開き直すと、保存した内容が入っている
    await card.getByRole("button", { name: "編集" }).click();
    await expect(page.locator(".modal").getByLabel("設置場所（任意）")).toHaveValue("本社 3F サーバー室");
    await expect(page.locator(".modal .tag-chip")).toHaveCount(5);
    await page.locator(".modal").getByRole("button", { name: "キャンセル" }).click().catch(() => undefined);
  } finally {
    await page.reload();
    await cleanup(page);
  }
});

test("タグのチップを押すと絞り込み、複数は AND。検索の欄は設置場所・担当にも当たる", async ({ page }) => {
  await login(page);
  await cleanup(page);
  try {
    await seed(page, "a", { location: "第 2 データセンター", owner: "運用チーム A", tags: [`${PREFIX}x`, `${PREFIX}y`] });
    await seed(page, "b", { location: "本社 3F サーバー室", tags: [`${PREFIX}x`] });
    await seed(page, "c", { owner: "ネットワーク担当" });
    await page.reload();
    await page.getByRole("tab", { name: "一覧" }).click();
    const cards = page.locator(".device-card", { hasText: PREFIX });
    await expect(cards).toHaveCount(3);
    // 項目が空の機器は今までどおり（設置場所・担当・タグの行が無い）
    await expect(cards.filter({ hasText: `${PREFIX}c` }).locator(".tag-chips")).toHaveCount(0);
    // チップ → 絞り込み
    await cards.filter({ hasText: `${PREFIX}b` }).getByRole("button", { name: `${PREFIX}x`, exact: true }).click();
    await expect(page.locator(".tag-filter-active")).toContainText(`${PREFIX}x`);
    await expect(cards).toHaveCount(2);
    // 2 つ目のタグを選ぶ（AND）
    await page.getByLabel("タグで絞り込み").selectOption(`${PREFIX}y`);
    await expect(cards).toHaveCount(1);
    await expect(cards.first()).toContainText(`${PREFIX}a`);
    await page.getByRole("button", { name: `タグ「${PREFIX}y」の絞り込みを外す` }).click();
    await expect(cards).toHaveCount(2);
    await page.getByRole("button", { name: `タグ「${PREFIX}x」の絞り込みを外す` }).click();
    await expect(cards).toHaveCount(3);
    // 検索の欄が設置場所・担当に当たる
    const search = page.getByLabel("名前・IP・モデル・S/N・設置場所・担当");
    await search.fill("サーバー室");
    await expect(cards).toHaveCount(1);
    await expect(cards.first()).toContainText(`${PREFIX}b`);
    await search.fill("運用チーム");
    await expect(cards).toHaveCount(1);
    await expect(cards.first()).toContainText(`${PREFIX}a`);
  } finally {
    await cleanup(page);
  }
});

test("閲覧者には編集・追加が出ず、設置場所・担当・タグは見られる", async ({ page, browser }) => {
  await login(page);
  await cleanup(page);
  const context = await browser.newContext();
  try {
    await seed(page, "v", { location: "第 2 データセンター", owner: "運用チーム A", tags: [`${PREFIX}view`] });
    const vp = await context.newPage();
    await login(vp, USERS.viewer);
    const card = vp.locator(".device-card", { hasText: `${PREFIX}v` });
    await expect(card).toContainText("第 2 データセンター");
    await expect(card).toContainText(`${PREFIX}view`);
    await expect(card.getByRole("button", { name: "編集" })).toHaveCount(0);
    await expect(vp.getByRole("button", { name: "＋ 追加" })).toHaveCount(0);
  } finally {
    await context.close();
    await cleanup(page);
  }
});

test("タグの入力: 確定できない入力が残っていると保存を止める。Esc は候補が出ているときだけ止める。案内は入力で消える", async ({ page }) => {
  await login(page);
  await cleanup(page);
  try {
    await seed(page, "esc", { tags: [`${PREFIX}候補`] });
    await page.reload();
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const modal = page.locator(".modal");
    const tags = modal.getByLabel("タグ（任意）");
    await page.evaluate(() => {
      (window as unknown as { __esc: number }).__esc = 0;
      document.addEventListener("keydown", (e) => { if (e.key === "Escape") (window as unknown as { __esc: number }).__esc += 1; });
    });
    const escCount = () => page.evaluate(() => (window as unknown as { __esc: number }).__esc);
    // 候補が出ているときの 1 回目の Esc は候補を閉じるだけ（外へ伝わらないので、モーダルは残る）
    await tags.fill(`${PREFIX}候`);
    await expect(modal.getByRole("option", { name: `${PREFIX}候補` })).toBeVisible();
    await expect(tags).toHaveAttribute("aria-controls", /.+/);
    await tags.press("Escape");
    expect(await escCount()).toBe(0);
    await expect(modal.getByRole("listbox")).toHaveCount(0);
    await expect(tags).not.toHaveAttribute("aria-controls", /.+/); // 閉じているときは存在しない id を指さない
    await expect(modal).toBeVisible();
    // 候補が出ていないときの Esc は、そのまま外へ伝わり、モーダルが閉じる
    await tags.fill("zzz");
    await expect(modal.getByRole("listbox")).toHaveCount(0);
    await tags.press("Escape");
    expect(await escCount()).toBe(1);
    await expect(modal).toHaveCount(0);
    // 開き直して続ける
    await page.getByRole("button", { name: "＋ 追加" }).click();
    await expect(modal).toBeVisible();
    // 長すぎる入力は確定できず、入力欄に残る。案内が出て、保存は止まる
    await tags.fill("x".repeat(31));
    await tags.press("Enter");
    await expect(modal.locator(".tag-hint")).toContainText("30 文字まで");
    await expect(tags).toHaveValue("x".repeat(31));
    await modal.locator(".form-group", { hasText: "ホスト名（識別名）" }).locator("input").fill(`${PREFIX}pend`);
    await modal.locator(".form-group", { hasText: "IPアドレス / FQDN" }).locator("input").fill("192.0.2.70");
    await modal.getByLabel("ユーザー名").fill("admin");
    await modal.locator('input[type="password"]').first().fill("pw");
    await modal.getByRole("button", { name: "追加", exact: true }).click();
    await expect(modal.locator(".form-error")).toContainText("タグの入力が確定できていません");
    await expect(modal).toBeVisible();
    // 入力を変えると案内は消える
    await tags.fill("ok");
    await expect(modal.locator(".tag-hint")).not.toContainText("30 文字までです");
    await expect(modal.locator(".tag-hint")).not.toHaveClass(/tag-hint-error/);
    // 全角と半角・濃点の分け方が違う同じタグは、足さない
    await tags.press("Enter");
    await tags.fill("ＯＫ");
    await tags.press("Enter");
    await expect(modal.locator(".tag-chip")).toHaveCount(1);
  } finally {
    await page.reload();
    await cleanup(page);
  }
});

test("選んだ機器にタグをまとめて付ける・外す。上限を超えるときは何も変えずに機器名を出す", async ({ page }) => {
  await login(page);
  await cleanup(page);
  try {
    await seed(page, "a", { tags: [`${PREFIX}old`] });
    await seed(page, "b", { tags: [`${PREFIX}old`] });
    await seed(page, "full", { tags: Array.from({ length: 10 }, (_, i) => `${PREFIX}f${i}`) });
    await page.reload();
    await page.getByRole("tab", { name: "一覧" }).click();
    await page.getByLabel("名前・IP・モデル・S/N・設置場所・担当").fill(PREFIX);
    await page.getByRole("button", { name: "選択してグループ・タグを変更" }).click();
    const bar = page.locator(".dev-selectbar");
    // 選んでいないあいだは「付ける」を押せない
    await bar.getByLabel("選んだ機器にタグを付ける").fill(`${PREFIX}new`);
    await bar.getByLabel("選んだ機器にタグを付ける").press("Enter");
    await expect(bar.getByRole("button", { name: "付ける" })).toBeDisabled();
    // 候補の一覧は入力欄の下に開いたままで、下のカードに重なる。Esc で閉じてから機器を選ぶ
    await bar.getByLabel("選んだ機器にタグを付ける").press("Escape");
    // a・b・full を選んで付ける → full は 11 個になるので、何も変えずに機器名を出す
    await page.locator(".device-card", { hasText: `${PREFIX}a` }).getByLabel(`${PREFIX}a を選択`).check();
    await page.locator(".device-card", { hasText: `${PREFIX}b` }).getByLabel(`${PREFIX}b を選択`).check();
    await page.locator(".device-card", { hasText: `${PREFIX}full` }).getByLabel(`${PREFIX}full を選択`).check();
    await bar.getByRole("button", { name: "付ける" }).click();
    await expect(bar.getByRole("alert")).toContainText(`${PREFIX}full`);
    await expect(bar.getByRole("alert")).toContainText("何も変更していません");
    // full を外して付ける
    await page.locator(".device-card", { hasText: `${PREFIX}full` }).getByLabel(`${PREFIX}full を選択`).uncheck();
    await bar.getByRole("button", { name: "付ける" }).click();
    await expect(page.getByText(`2台にタグ「${PREFIX}new」を付けました`)).toBeVisible();
    const cards = page.locator(".device-card", { hasText: PREFIX });
    await expect(cards.filter({ hasText: `${PREFIX}a` }).locator(".tag-chip", { hasText: `${PREFIX}new` })).toBeVisible();
    await expect(cards.filter({ hasText: `${PREFIX}full` }).locator(".tag-chip", { hasText: `${PREFIX}new` })).toHaveCount(0);
    // 外す
    await page.getByRole("button", { name: "選択してグループ・タグを変更" }).click();
    await page.locator(".device-card", { hasText: `${PREFIX}a` }).getByLabel(`${PREFIX}a を選択`).check();
    await bar.getByLabel("選んだ機器からタグを外す").fill(`${PREFIX}old`);
    await bar.getByLabel("選んだ機器からタグを外す").press("Enter");
    await bar.getByRole("button", { name: "外す", exact: true }).click();
    await expect(page.getByText(`1台からタグ「${PREFIX}old」を外しました`)).toBeVisible();
    await expect(cards.filter({ hasText: `${PREFIX}a` }).locator(".tag-chip", { hasText: `${PREFIX}old` })).toHaveCount(0);
    await expect(cards.filter({ hasText: `${PREFIX}b` }).locator(".tag-chip", { hasText: `${PREFIX}old` })).toBeVisible();
  } finally {
    await cleanup(page);
  }
});

test("タグの管理: 名前の変更と、同じとみなされるタグとの統合。閲覧者には出ない", async ({ page, browser }) => {
  await login(page);
  await cleanup(page);
  try {
    await seed(page, "a", { tags: [`${PREFIX}旧`, `${PREFIX}共通`] });
    await seed(page, "b", { tags: [`${PREFIX}旧`] });
    await page.reload();
    await page.getByRole("button", { name: "タグの管理" }).click();
    const dialog = page.getByRole("dialog", { name: "タグの管理" });
    await expect(dialog.locator(".grp-row", { hasText: `${PREFIX}旧` })).toContainText("2台");
    // 表記の変更
    await dialog.getByRole("button", { name: `タグ「${PREFIX}旧」の名前を変更` }).click();
    await dialog.getByLabel(`タグ「${PREFIX}旧」の新しい名前`).fill(`${PREFIX}新`);
    await dialog.getByRole("button", { name: "変更", exact: true }).click();
    await expect(dialog.getByRole("status")).toContainText(`「${PREFIX}旧」を「${PREFIX}新」に変更しました`);
    // 統合（大文字小文字だけの違いで、既にあるタグとぶつかる）
    await dialog.getByRole("button", { name: `タグ「${PREFIX}新」の名前を変更` }).click();
    await dialog.getByLabel(`タグ「${PREFIX}新」の新しい名前`).fill(`${PREFIX}共通`.toUpperCase());
    await dialog.getByRole("button", { name: "変更", exact: true }).click();
    await expect(dialog.getByRole("status")).toContainText("統合しました");
    await expect(dialog.locator(".grp-row", { hasText: `${PREFIX}共通` })).toContainText("2台");
    await expect(dialog.locator(".grp-row", { hasText: `${PREFIX}新` })).toHaveCount(0);
    await dialog.getByRole("button", { name: "閉じる" }).click();
  } finally {
    await cleanup(page);
  }
  // 閲覧者
  const ctx = await browser.newContext();
  const vp = await ctx.newPage();
  await login(vp, USERS.viewer);
  await expect(vp.getByRole("button", { name: "タグの管理" })).toHaveCount(0);
  await expect(vp.getByRole("button", { name: "選択してグループ・タグを変更" })).toHaveCount(0);
  await ctx.close();
});

test("コンフィグ収集・コマンド実行でタグで選ぶ（AND・OR）。選んだ台数が出る", async ({ page }) => {
  await login(page);
  await cleanup(page);
  try {
    await seed(page, "a", { tags: [`${PREFIX}x`, `${PREFIX}y`] });
    await seed(page, "b", { tags: [`${PREFIX}x`] });
    await seed(page, "c", { tags: [`${PREFIX}y`], is_active: false }); // 無効な機器は選ばない
    for (const path of ["/collect", "/commands"]) {
      await page.goto(path);
      const pick = page.getByLabel("タグで選ぶ", { exact: true });
      await pick.selectOption(`${PREFIX}x`);
      await expect(page.getByRole("status").filter({ hasText: "該当 2 台" })).toBeVisible();
      await pick.selectOption(`${PREFIX}y`);
      await expect(page.getByRole("status").filter({ hasText: "該当 1 台" })).toBeVisible(); // 既定は AND
      await page.getByLabel("タグの組み合わせ").selectOption("any");
      await expect(page.getByRole("status").filter({ hasText: "該当 2 台" })).toBeVisible(); // OR（c は無効）
      await expect(page.getByText("あとでタグを付けた機器は自動では入りません")).toBeVisible();
      await expect(page.getByRole("row", { name: new RegExp(`${PREFIX}c`) }).getByRole("checkbox")).not.toBeChecked();
      await expect(page.getByRole("row", { name: new RegExp(`${PREFIX}b`) }).getByRole("checkbox")).toBeChecked();
    }
  } finally {
    await cleanup(page);
  }
});

test("スケジュールの対象をタグで選ぶ（実行のときに付いている機器）。一覧にタグの名前が出る", async ({ page }) => {
  await login(page);
  await cleanup(page);
  const h = await headers(page);
  const name = `${PREFIX}夜間収集`;
  /** 作ったスケジュールを消す（タグの参照が外れ、機器の削除でタグも消えるように、機器より先に消す） */
  const removeSchedules = async () => {
    const list: { id: string; name: string }[] = await (await page.request.get("/api/schedules/", { headers: h })).json();
    for (const s of list.filter((x) => x.name.startsWith(PREFIX))) {
      await page.request.delete(`/api/schedules/${s.id}`, { headers: h });
    }
  };
  try {
    await seed(page, "sch", { tags: [`${PREFIX}夜間`] });
    await page.goto("/schedules");
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const modal = page.locator(".modal");
    await modal.locator(".form-group", { hasText: "名前" }).locator("input").fill(name);
    await modal.locator(".form-group", { hasText: "対象" }).locator("select").first().selectOption("tags");
    await expect(modal.getByText(/その時点でタグが付いている機器が対象になります/)).toBeVisible();
    await modal.getByRole("button", { name: "追加" }).click();
    await expect(modal.locator(".form-error")).toContainText("対象のタグを選んでください");
    await modal.getByLabel("対象のタグを追加").selectOption({ label: `${PREFIX}夜間（1 台）` });
    await modal.getByRole("button", { name: "追加" }).click();
    await expect(modal).toHaveCount(0);
    const row = page.locator("table.data-table tbody tr", { hasText: name });
    await expect(row).toContainText(`タグ「${PREFIX}夜間」`);
  } finally {
    await removeSchedules();
    await cleanup(page);
  }
});

test("タグの管理: 設定だけが参照しているタグ（機器 0 台）も「機器 0 台・設定 n 件」と出て、名前を変えられる", async ({ page }) => {
  await login(page);
  await cleanup(page);
  const h = await headers(page);
  let windowId = "";
  try {
    await seed(page, "ref", { tags: [`${PREFIX}参照だけ`] });
    const tags: { id: string; name: string }[] = await (await page.request.get("/api/devices/tags", { headers: h })).json();
    const tag = tags.find((t) => t.name === `${PREFIX}参照だけ`)!;
    const w = await page.request.post("/api/maintenance-windows/", {
      headers: h, data: { name: `${PREFIX}週次`, scope: "tags", tag_ids: [tag.id], kind: "weekly", weekdays: [0], start_time: "03:00", duration_min: 10 },
    });
    expect(w.status()).toBe(201);
    windowId = (await w.json()).id;
    // 機器から外しても、時間帯が参照しているので残る
    const list: { id: string; name: string }[] = await (await page.request.get("/api/devices/", { headers: h })).json();
    const dev = list.find((d) => d.name === `${PREFIX}ref`)!;
    expect((await page.request.put(`/api/devices/${dev.id}`, { headers: h, data: { tags: [] } })).ok()).toBeTruthy();
    await page.reload();
    await page.getByRole("button", { name: "タグの管理" }).click();
    const dialog = page.getByRole("dialog", { name: "タグの管理" });
    await expect(dialog.locator(".grp-row", { hasText: `${PREFIX}参照だけ` })).toContainText("機器 0 台・設定 1 件");
    await dialog.getByRole("button", { name: `タグ「${PREFIX}参照だけ」の名前を変更` }).click();
    await dialog.getByLabel(`タグ「${PREFIX}参照だけ」の新しい名前`).fill(`${PREFIX}参照のみ`);
    await dialog.getByRole("button", { name: "変更", exact: true }).click();
    await expect(dialog.getByRole("status")).toContainText(`「${PREFIX}参照のみ」に変更しました`);
    await dialog.getByRole("button", { name: "閉じる" }).click();
    // デバイス管理の「タグで絞り込み」には、機器 0 台のタグは出ない
    await expect(page.getByLabel("タグで絞り込み").locator("option", { hasText: `${PREFIX}参照のみ` })).toHaveCount(0);
  } finally {
    if (windowId) await page.request.delete(`/api/maintenance-windows/${windowId}`, { headers: h });
    await cleanup(page);
  }
});
