import { expect, test, type Locator, type Page } from "@playwright/test";
import { USERS, login, openNav } from "./helpers";

async function authHeaders(page: Page) {
  const token = await page.evaluate(() => localStorage.getItem("access_token"));
  return { Authorization: `Bearer ${token}` };
}

/** 途中で失敗しても、ほかの spec の通知・表示に影響しないよう、API から時間帯をすべて消す（同じ DB を使うため） */
async function removeAll(page: Page) {
  const headers = await authHeaders(page);
  const res = await page.request.get("/api/maintenance-windows/", { headers });
  if (!res.ok()) return;
  for (const w of (await res.json()) as { id: string }[]) {
    await page.request.delete(`/api/maintenance-windows/${w.id}`, { headers });
  }
}

/** サーバーの TIMEZONE（画面テストは Asia/Tokyo）の壁時計で、いまから minutes 分後の "YYYY-MM-DDTHH:MM" */
function local(minutes: number): string {
  const d = new Date(Date.now() + minutes * 60_000);
  const p = Object.fromEntries(
    new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Tokyo", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" })
      .formatToParts(d).map((x) => [x.type, x.value]),
  );
  return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`;
}

test("時間帯を追加・編集・無効化・削除でき、実施中の印がダッシュボードとデバイス管理に出る", async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await login(page, USERS.admin);
  try {
    await openNav(page, "/maintenance");
    await expect(page).toHaveURL(/\/maintenance/);
    await expect(page.getByText("メンテナンス時間帯はまだありません")).toBeVisible();
    await expect(page.getByText(/システムの異常・脆弱性・定期レポートの通知は止めません/).first()).toBeVisible();

    // 入力の誤り: 名前なし・対象の機器なし・終了が開始より前・曜日なし
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const modal = page.getByRole("dialog", { name: "メンテナンス時間帯の追加" });
    await expect(modal.getByText("サーバーの設定の時刻（Asia/Tokyo）")).toBeVisible();
    await modal.getByRole("button", { name: "保存" }).click();
    await expect(modal.getByRole("alert")).toContainText("名前を入力してください");
    await modal.getByLabel("名前").fill("Core-SW01 の入れ替え");
    await modal.getByRole("button", { name: "保存" }).click();
    await expect(modal.getByRole("alert")).toContainText("対象の機器を選んでください");
    await modal.getByLabel("機器を絞り込む").fill("Core-SW01");
    await modal.getByLabel("対象の機器").getByText("Core-SW01").click();
    await expect(modal.getByText("1 台を選択中")).toBeVisible();
    await modal.getByLabel("開始日時").fill(local(60));
    await modal.getByLabel("終了日時").fill(local(30));
    await modal.getByRole("button", { name: "保存" }).click();
    await expect(modal.getByRole("alert")).toContainText("終了日時は開始日時より後にしてください");

    // 1 回だけ（いまを含む）で追加 → 実施中
    await modal.getByLabel("メモ（任意）").fill("計画作業");
    await modal.getByLabel("開始日時").fill(local(-30));
    await modal.getByLabel("終了日時").fill(local(90));
    await modal.getByRole("button", { name: "保存" }).click();
    await expect(modal).toHaveCount(0);
    const row = page.locator("table.data-table tbody tr");
    await expect(row).toHaveCount(1);
    await expect(row).toContainText("Core-SW01 の入れ替え");
    await expect(row).toContainText("機器: Core-SW01");
    await expect(row).toContainText("1 回だけ");
    await expect(row.getByRole("button", { name: "実施中" })).toBeVisible();

    // ダッシュボードの上部とデバイス管理の該当の機器にだけ「メンテナンス中」
    await openNav(page, "/dashboard");
    await expect(page.getByTestId("maintenance-banner")).toContainText("Core-SW01 の入れ替え");
    await openNav(page, "/devices");
    const card = (name: string) => page.locator(".device-card", { has: page.getByText(name, { exact: true }) });
    await expect(card("Core-SW01").getByTestId("maintenance-badge")).toHaveText("メンテナンス中");
    await expect(card("SW-2F")).toBeVisible();
    await expect(card("SW-2F").getByTestId("maintenance-badge")).toHaveCount(0);

    // 編集（名前を変える。機器グループへ変える）
    await openNav(page, "/maintenance");
    await row.getByRole("button", { name: "編集" }).click();
    const edit = page.getByRole("dialog", { name: "メンテナンス時間帯の編集" });
    await edit.getByLabel("名前").fill("本社の作業");
    await edit.getByLabel("対象", { exact: true }).selectOption("groups");
    await edit.getByLabel("対象の機器グループ").getByText("本社").click();
    await edit.getByRole("button", { name: "保存" }).click();
    await expect(edit).toHaveCount(0);
    await expect(row).toContainText("本社の作業");
    await expect(row).toContainText("機器グループ: 本社");
    await openNav(page, "/devices");
    await expect(card("SW-2F").getByTestId("maintenance-badge")).toHaveText("メンテナンス中");

    // 無効にする → 印が消える
    await openNav(page, "/maintenance");
    await row.getByRole("button", { name: "実施中" }).click();
    await expect(row.getByRole("button", { name: "無効", exact: true })).toBeVisible();
    await openNav(page, "/dashboard");
    await expect(page.getByTestId("maintenance-banner")).toHaveCount(0);

    // 毎週の繰り返し（曜日なしはエラー）
    await openNav(page, "/maintenance");
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const weekly = page.getByRole("dialog", { name: "メンテナンス時間帯の追加" });
    await weekly.getByLabel("名前").fill("毎週の定期作業");
    await weekly.getByLabel("対象", { exact: true }).selectOption("all");
    await weekly.getByLabel("期間").selectOption("weekly");
    await weekly.getByRole("button", { name: "保存" }).click();
    await expect(weekly.getByRole("alert")).toContainText("曜日を 1 つ以上選んでください");
    for (const d of ["月", "火", "水", "木", "金", "土", "日"]) await weekly.getByLabel(`${d}曜日`).check();
    await weekly.getByLabel("開始時刻").fill("22:00");
    await weekly.getByLabel(/^長さ/).fill("90");
    await weekly.getByRole("button", { name: "保存" }).click();
    await expect(weekly).toHaveCount(0);
    const wrow = page.locator("table.data-table tbody tr", { hasText: "毎週の定期作業" });
    await expect(wrow).toContainText("すべての機器");
    await expect(wrow).toContainText("毎週 月火水木金土日 22:00 から 1 時間 30 分");
    await expect(wrow.getByRole("button", { name: /^(予定|実施中)$/ })).toBeVisible();

    // 削除（確認のダイアログ）
    for (const name of ["毎週の定期作業", "本社の作業"]) {
      page.once("dialog", (d) => d.accept());
      await page.locator("table.data-table tbody tr", { hasText: name }).getByRole("button", { name: "削除" }).click();
      await expect(page.locator("table.data-table tbody tr", { hasText: name })).toHaveCount(0);
    }
    await expect(page.getByText("メンテナンス時間帯はまだありません")).toBeVisible();
  } finally {
    await removeAll(page);
    await ctx.close();
  }
});

test("閲覧者は一覧を見るだけで追加のボタンが出ない。オペレーターは追加できる", async ({ browser }) => {
  const adminCtx = await browser.newContext();
  const admin = await adminCtx.newPage();
  await login(admin, USERS.admin);
  try {
    const headers = await authHeaders(admin);
    const res = await admin.request.post("/api/maintenance-windows/", {
      headers, data: { name: "年次点検", scope: "all", kind: "once", starts_at: local(600), ends_at: local(700) },
    });
    expect(res.status()).toBe(201);

    const vCtx = await browser.newContext();
    const viewer = await vCtx.newPage();
    await login(viewer, USERS.viewer);
    await openNav(viewer, "/maintenance");
    await expect(viewer.getByText("年次点検")).toBeVisible();
    await expect(viewer.getByRole("button", { name: "＋ 追加" })).toHaveCount(0);
    await expect(viewer.getByRole("button", { name: "編集" })).toHaveCount(0);
    await expect(viewer.getByRole("button", { name: "削除" })).toHaveCount(0);
    await expect(viewer.locator("table.data-table").getByText("予定")).toBeVisible();
    await vCtx.close();

    const oCtx = await browser.newContext();
    const op = await oCtx.newPage();
    await login(op, USERS.op);
    await openNav(op, "/maintenance");
    await expect(op.getByRole("button", { name: "＋ 追加" })).toBeVisible();
    await expect(op.getByRole("button", { name: "編集" })).toBeVisible();
    await oCtx.close();
  } finally {
    await removeAll(admin);
    await adminCtx.close();
  }
});

test("対象の機器がすべて削除された時間帯も、有効・無効を切り替えられ、編集では選び直せる", async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await login(page, USERS.admin);
  try {
    const headers = await authHeaders(page);
    const dev = await (await page.request.post("/api/devices/", {
      headers, data: { name: "Tmp-SW99", hostname: "192.0.2.99", platform: "cisco_ios", username: "u", password: "p" },
    })).json();
    const res = await page.request.post("/api/maintenance-windows/", {
      headers, data: { name: "撤去する機器の作業", scope: "devices", device_ids: [dev.id], kind: "once", starts_at: local(-30), ends_at: local(90) },
    });
    expect(res.status()).toBe(201);
    expect((await page.request.delete(`/api/devices/${dev.id}`, { headers })).ok()).toBeTruthy();

    await openNav(page, "/maintenance");
    const row = page.locator("table.data-table tbody tr", { hasText: "撤去する機器の作業" });
    await expect(row.getByText("対象なし（何も止めません）")).toBeVisible();
    await row.getByRole("button", { name: "実施中" }).click();
    await expect(row.getByRole("button", { name: "無効", exact: true })).toBeVisible();

    await row.getByRole("button", { name: "編集" }).click();
    const edit = page.getByRole("dialog", { name: "メンテナンス時間帯の編集" });
    await expect(edit.getByRole("alert")).toContainText("対象が削除されています。選び直してください");
    await edit.getByRole("button", { name: "保存" }).click();
    await expect(edit.getByRole("alert").last()).toContainText("対象の機器を選んでください");
    await edit.getByLabel("対象の機器").getByText("Core-SW01").click();
    await edit.getByRole("button", { name: "保存" }).click();
    await expect(edit).toHaveCount(0);
    await expect(row).toContainText("機器: Core-SW01");
    await expect(row.getByText("対象なし")).toHaveCount(0);
  } finally {
    await removeAll(page);
    await ctx.close();
  }
});

test("対象をタグで選ぶと、判定のときにタグが付いている機器が対象になる（あとで付けた機器も入る）", async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await login(page, USERS.admin);
  const headers = await authHeaders(page);
  const tag = "E2E-MW-本番";
  const made: string[] = [];
  try {
    for (const [name, ip, tags] of [["E2E-MW-SW01", "192.0.2.71", [tag]], ["E2E-MW-SW02", "192.0.2.72", []]] as const) {
      const r = await page.request.post("/api/devices/", {
        headers, data: { name, hostname: ip, platform: "cisco_ios", username: "u", password: "p", tags },
      });
      expect(r.status()).toBe(201);
      made.push((await r.json()).id);
    }

    await openNav(page, "/maintenance");
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const modal = page.getByRole("dialog", { name: "メンテナンス時間帯の追加" });
    await modal.getByLabel("名前").fill("タグの作業");
    await modal.getByLabel("対象", { exact: true }).selectOption("tags");
    await expect(modal.getByText(/その時点でタグが付いている機器が対象になります/)).toBeVisible();
    await modal.getByLabel("開始日時").fill(local(-30));
    await modal.getByLabel("終了日時").fill(local(90));
    await modal.getByRole("button", { name: "保存" }).click();
    await expect(modal.getByRole("alert")).toContainText("対象のタグを選んでください");
    await modal.getByLabel("対象のタグを追加").selectOption({ label: `${tag}（1 台）` });
    await expect(modal.getByLabel("対象のタグ", { exact: true })).toContainText(tag);
    await modal.getByRole("button", { name: "保存" }).click();
    await expect(modal).toHaveCount(0);
    const row = page.locator("table.data-table tbody tr", { hasText: "タグの作業" });
    await expect(row).toContainText(`タグ: ${tag}`);
    await expect(row).toContainText("1 台");

    // あとで 2 台目にタグを付ける → 時間帯を直さなくても対象に入る
    expect((await page.request.put(`/api/devices/${made[1]}`, { headers, data: { tags: [tag] } })).ok()).toBeTruthy();
    await page.reload();
    await expect(row).toContainText("2 台");
    await openNav(page, "/devices");
    const card = (name: string) => page.locator(".device-card", { has: page.getByText(name, { exact: true }) });
    await expect(card("E2E-MW-SW02").getByTestId("maintenance-badge")).toHaveText("メンテナンス中");
  } finally {
    await removeAll(page);
    for (const id of made) await page.request.delete(`/api/devices/${id}`, { headers });
    await ctx.close();
  }
});

test("毎月の繰り返し（日付・月末・第 N 曜日）を登録でき、一覧に期間が出る", async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await login(page, USERS.admin);
  try {
    await openNav(page, "/maintenance");
    const add = async (name: string, fill: (m: Locator) => Promise<void>) => {
      await page.getByRole("button", { name: "＋ 追加" }).click();
      const m = page.getByRole("dialog", { name: "メンテナンス時間帯の追加" });
      await m.getByLabel("名前").fill(name);
      await m.getByLabel("対象", { exact: true }).selectOption("all");
      await m.getByLabel("期間").selectOption("monthly");
      await fill(m);
      await m.getByLabel("開始時刻").fill("02:00");
      await m.getByLabel(/^長さ/).fill("120");
      await m.getByRole("button", { name: "保存" }).click();
      await expect(m).toHaveCount(0);
    };

    // 日付（範囲外はエラー。29 日以降は「無い月は実施しない」の説明が出る）
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const bad = page.getByRole("dialog", { name: "メンテナンス時間帯の追加" });
    await bad.getByLabel("名前").fill("月次の定例");
    await bad.getByLabel("対象", { exact: true }).selectOption("all");
    await bad.getByLabel("期間").selectOption("monthly");
    await expect(bad.getByText(/その日が無い月（29・30・31 日）は、その月は実施しません/)).toBeVisible();
    await bad.getByLabel(/^日（1〜31）/).fill("32");
    await bad.getByRole("button", { name: "保存" }).click();
    await expect(bad.getByRole("alert")).toContainText("毎月の日付は 1〜31 で入力してください");
    await bad.getByRole("button", { name: "キャンセル" }).click();

    await add("月次の定例", async (m) => { await m.getByLabel(/^日（1〜31）/).fill("15"); });
    await add("月末の作業", async (m) => { await m.getByLabel("毎月の指定").selectOption("last_day"); });
    await add("第 2 火曜の作業", async (m) => {
      await m.getByLabel("毎月の指定").selectOption("nth_weekday");
      await m.getByLabel("第 N", { exact: true }).selectOption("2");
      await m.getByLabel("曜日", { exact: true }).selectOption("1");
    });
    const rows = page.locator("table.data-table tbody tr");
    await expect(rows.filter({ hasText: "月次の定例" })).toContainText("毎月 15 日 02:00 から 2 時間");
    await expect(rows.filter({ hasText: "月末の作業" })).toContainText("毎月 月末 02:00 から 2 時間");
    await expect(rows.filter({ hasText: "第 2 火曜の作業" })).toContainText("毎月 第 2 火曜 02:00 から 2 時間");
    await expect(rows.filter({ hasText: "月次の定例" }).getByRole("button", { name: /^(予定|実施中)$/ })).toBeVisible();
  } finally {
    await removeAll(page);
    await ctx.close();
  }
});
