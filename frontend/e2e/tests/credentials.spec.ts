import { expect, test, type Page } from "@playwright/test";
import { USERS, login, openNav, expandNav } from "./helpers";

const PROFILE = "E2E-共通アカウント";
const DEVICE = "SW-3F";

async function authHeaders(page: Page) {
  const token = await page.evaluate(() => localStorage.getItem("access_token"));
  return { Authorization: `Bearer ${token}` };
}

/** 作ったデータを消す（e2e の DB は全テストで共有。SW-3F は初期データと同じ認証情報に戻す） */
async function cleanup(page: Page) {
  const headers = await authHeaders(page);
  const devices: { id: string; name: string; credential_profile_id: string | null }[] =
    await (await page.request.get("/api/devices/", { headers })).json();
  const dev = devices.find((d) => d.name === DEVICE);
  if (dev?.credential_profile_id) {
    const r = await page.request.put(`/api/devices/${dev.id}`, {
      headers, data: { credential_profile_id: null, username: "admin", password: "pw" },
    });
    expect(r.status()).toBe(200);
  }
  const profiles: { id: string; name: string }[] = await (await page.request.get("/api/credential-profiles/", { headers })).json();
  for (const p of profiles.filter((x) => x.name === PROFILE)) {
    expect((await page.request.delete(`/api/credential-profiles/${p.id}`, { headers })).status()).toBe(204);
  }
}

test("認証情報プロファイルを作って機器に割り当て、カードに表示する", async ({ page }) => {
  await login(page);
  await cleanup(page); // 前回の失敗で残っていても同じ結果になるように
  try {
    // プロファイルの作成
    await openNav(page, "/credential-profiles");
    await expect(page.locator(".page-title")).toHaveText("認証情報プロファイル");
    await page.getByRole("button", { name: "＋ 追加" }).click();
    const modal = page.locator(".modal");
    await modal.getByLabel("名前").fill(PROFILE);
    await modal.getByLabel("ユーザー名").fill("netops");
    await modal.getByLabel(/^パスワード/).fill("e2e-secret-pw");
    await modal.getByRole("button", { name: "追加" }).click();
    const row = page.locator("tr", { hasText: PROFILE });
    await expect(row).toContainText("netops");
    await expect(row).toContainText("0台");
    // 一覧にパスワードは出ない
    await expect(page.locator(".page-body")).not.toContainText("e2e-secret-pw");

    // 機器の編集で「プロファイルを使う」に切り替える
    await openNav(page, "/devices");
    const card = page.locator(".device-card", { hasText: DEVICE });
    await card.getByRole("button", { name: "編集" }).click();
    const dm = page.locator(".modal");
    await expect(dm.getByLabel("ユーザー名")).toHaveValue("admin");
    await dm.getByRole("tab", { name: "プロファイルを使う" }).click();
    await expect(dm.getByLabel("ユーザー名")).toHaveCount(0); // 機器ごとの入力欄は隠す
    await expect(dm.getByRole("button", { name: "保存" })).toBeDisabled(); // 選ぶまでは保存できない
    await dm.getByLabel("認証情報プロファイル").selectOption({ label: `${PROFILE}（netops）` });
    await expect(dm).toContainText("ユーザー名 netops");
    await expect(dm).toContainText("この機器に入っていた認証情報は消えます");
    await dm.getByRole("button", { name: "保存" }).click();
    await expect(card.locator(".device-card-profile")).toHaveText(`🪪 認証: ${PROFILE}`);

    // 編集し直すとプロファイルが選ばれている。個別入力に戻すときはパスワードが必要
    await card.getByRole("button", { name: "編集" }).click();
    await expect(dm.getByLabel("認証情報プロファイル")).toHaveValue(/.+/);
    await dm.getByRole("tab", { name: "この機器だけの認証情報を入力する" }).click();
    await expect(dm).toContainText("プロファイルを外すと");
    await expect(dm.getByRole("button", { name: "保存" })).toBeDisabled();
    await dm.getByRole("button", { name: "キャンセル" }).click();

    // 使用中のプロファイルは削除できない
    await openNav(page, "/credential-profiles");
    await expect(row).toContainText("1台");
    page.once("dialog", (d) => d.accept());
    await row.getByRole("button", { name: "削除" }).click();
    await expect(page.locator(".form-error")).toContainText("1台のデバイスがこの認証情報プロファイルを使用しているため削除できません");
  } finally {
    await cleanup(page);
  }
  await openNav(page, "/devices");
  await expect(page.locator(".device-card", { hasText: DEVICE })).toBeVisible();
  await expect(page.locator(".device-card-profile")).toHaveCount(0);
});

test("認証情報プロファイルのメニューは管理者だけに表示する", async ({ browser }) => {
  for (const user of [USERS.op, USERS.viewer]) {
    // ユーザーごとに新しいコンテキストを使う（古い画面のポーリングが 401 でログイン画面へ移動し、次のログインと重なるのを防ぐ）
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await login(page, user);
      await expandNav(page);
      await expect(page.locator('a[href="/devices"]').first()).toBeVisible();
      await expect(page.locator('.sidebar-nav a[href="/credential-profiles"]')).toHaveCount(0);
    } finally {
      await context.close();
    }
  }
});

test("ほかの管理者のプロファイルは編集・割り当てできず、引き継ぐと扱えるようになる", async ({ page, browser }) => {
  const NAME = "E2E-所有者テスト";
  const OTHER = { name: "e2e-admin2", password: "password-1234" };
  await login(page);
  const admin = await authHeaders(page);
  const removeProfile = async (headers: Record<string, string>) => {
    const list: { id: string; name: string; can_manage: boolean }[] =
      await (await page.request.get("/api/credential-profiles/", { headers })).json();
    for (const p of list.filter((x) => x.name === NAME)) {
      if (!p.can_manage) await page.request.post(`/api/credential-profiles/${p.id}/takeover`, { headers });
      expect((await page.request.delete(`/api/credential-profiles/${p.id}`, { headers })).status()).toBe(204);
    }
  };
  const removeUser = async () => {
    const users: { id: string; username: string }[] = await (await page.request.get("/api/users/", { headers: admin })).json();
    for (const u of users.filter((x) => x.username === OTHER.name)) await page.request.delete(`/api/users/${u.id}`, { headers: admin });
  };
  await removeProfile(admin); // 前回の失敗で残っていても同じ結果になるように
  await removeUser();
  try {
    // admin がプロファイルを作る（共有なし = 所有者だけが編集・使用できる）
    expect((await page.request.post("/api/credential-profiles/", {
      headers: admin, data: { name: NAME, username: "netops", password: "e2e-secret-pw" },
    })).status()).toBe(201);
    expect((await page.request.post("/api/users/", {
      // 管理者のユーザーの作成は、操作する管理者のパスワードの入れ直しが必要（#29）
      headers: admin, data: { username: OTHER.name, password: OTHER.password, role: "admin", confirm_password: USERS.admin.password },
    })).status()).toBe(201);
    await openNav(page, "/credential-profiles");
    const row = page.locator("tr", { hasText: NAME });
    await expect(row).toContainText("所有者のみ");
    await expect(row.getByRole("button", { name: "編集" })).toBeVisible();

    // 別の管理者: 見えるが、編集も割り当てもできない
    // 別の管理者は別のコンテキストで開く（同じ page で clear → login すると古い画面のポーリングと重なる）
    const otherContext = await browser.newContext();
    try {
      const page2 = await otherContext.newPage();
      await login(page2, OTHER);
      const row2 = page2.locator("tr", { hasText: NAME });
      await openNav(page2, "/credential-profiles");
      await expect(row2).toContainText("admin");
      await expect(row2).toContainText("操作できません");
      await expect(row2.getByRole("button", { name: "編集" })).toHaveCount(0);
      await openNav(page2, "/devices");
      await page2.locator(".device-card", { hasText: "SW-3F" }).getByRole("button", { name: "編集" }).click();
      const dm = page2.locator(".modal");
      await dm.getByRole("tab", { name: "プロファイルを使う" }).click();
      const option = dm.getByLabel("認証情報プロファイル").locator("option", { hasText: NAME });
      await expect(option).toBeDisabled();
      await expect(option).toContainText("使用できません");
      await dm.getByRole("button", { name: "キャンセル" }).click();

      // 引き継ぐと所有者になり、編集できる
      await openNav(page2, "/credential-profiles");
      page2.once("dialog", (d) => { expect(d.message()).toContain("監査ログに残り"); void d.accept(); });
      await row2.getByRole("button", { name: "引き継ぐ" }).click();
      await expect(row2.getByRole("button", { name: "編集" })).toBeVisible();
      await expect(row2).toContainText(OTHER.name);
    } finally {
      await otherContext.close();
    }
  } finally {
    await removeProfile(await authHeaders(page));
    await removeUser();
  }
});

test("使っている機器の一覧から、別のプロファイルへまとめて付け替える（事前確認 → 実行）", async ({ page }) => {
  const FROM = "E2E-付け替え元";
  const TO = "E2E-付け替え先";
  const DEVICES = ["E2E-RS-1", "E2E-RS-2"];
  await login(page);
  const headers = await authHeaders(page);
  /** 作ったデータを消す（e2e の DB は全テストで共有。機器を先に消してからプロファイルを消す） */
  const remove = async () => {
    const devices: { id: string; name: string }[] = await (await page.request.get("/api/devices/", { headers })).json();
    for (const d of devices.filter((x) => DEVICES.includes(x.name))) {
      expect((await page.request.delete(`/api/devices/${d.id}`, { headers })).status()).toBe(204);
    }
    const profiles: { id: string; name: string }[] = await (await page.request.get("/api/credential-profiles/", { headers })).json();
    for (const p of profiles.filter((x) => x.name === FROM || x.name === TO)) {
      expect((await page.request.delete(`/api/credential-profiles/${p.id}`, { headers })).status()).toBe(204);
    }
  };
  await remove(); // 前回の失敗で残っていても同じ結果になるように
  try {
    const ids: Record<string, string> = {};
    for (const name of [FROM, TO]) {
      const r = await page.request.post("/api/credential-profiles/", {
        headers, data: { name, username: name === FROM ? "old-account" : "new-account", password: "e2e-secret-pw" },
      });
      expect(r.status()).toBe(201);
      ids[name] = (await r.json()).id;
    }
    for (const [i, name] of DEVICES.entries()) {
      const r = await page.request.post("/api/devices/", {
        headers, data: { name, hostname: `192.0.2.${31 + i}`, platform: "cisco_ios", credential_profile_id: ids[FROM] },
      });
      expect(r.status()).toBe(201);
    }

    await openNav(page, "/credential-profiles");
    const fromRow = page.locator("tr", { hasText: FROM });
    await fromRow.getByRole("button", { name: "2台" }).click();
    const modal = page.locator(".modal");
    await expect(modal.locator(".modal-title")).toHaveText(`使っている機器: ${FROM}`);
    for (const name of DEVICES) await expect(modal).toContainText(name);
    await expect(modal).toContainText("192.0.2.31");
    await expect(modal).not.toContainText("e2e-secret-pw");
    // 選ぶまでは付け替えに進めない
    await expect(modal.getByRole("button", { name: "別のプロファイルへ付け替える" })).toBeDisabled();
    await modal.getByLabel("表示中の機器をすべて選択").check();
    await modal.getByRole("button", { name: "別のプロファイルへ付け替える" }).click();
    await expect(modal.getByRole("button", { name: "付け替える", exact: true })).toBeDisabled(); // 事前確認の前は実行できない
    await modal.getByLabel("付け替え先の認証情報プロファイル").selectOption({ label: `${TO}（new-account）` });
    await modal.getByRole("button", { name: "事前確認" }).click();
    await expect(modal.getByTestId("reassign-preview")).toContainText(`2 台の機器を「${FROM}」から「${TO}」へ付け替えます`);
    // 確認のあとで付け替え先を変えると、確認を取り直すまで実行できない
    const target = modal.getByLabel("付け替え先の認証情報プロファイル");
    await target.selectOption({ label: "選んでください" });
    await expect(modal.getByRole("button", { name: "付け替える", exact: true })).toBeDisabled();
    await target.selectOption({ label: `${TO}（new-account）` });
    await expect(modal.getByRole("button", { name: "付け替える", exact: true })).toBeDisabled();
    await modal.getByRole("button", { name: "事前確認" }).click();
    await expect(modal.getByTestId("reassign-preview")).toContainText(`2 台の機器を「${FROM}」から「${TO}」へ付け替えます`);
    // 事前確認では何も変わらない
    const before: { credential_profile_id: string | null; name: string }[] =
      await (await page.request.get("/api/devices/", { headers })).json();
    expect(before.filter((d) => DEVICES.includes(d.name)).every((d) => d.credential_profile_id === ids[FROM])).toBe(true);

    await modal.getByRole("button", { name: "付け替える", exact: true }).click();
    await expect(modal).toContainText(`2 台を「${TO}」へ付け替えました`);
    await expect(modal).toContainText("このプロファイルを使っている機器はありません");
    await modal.getByRole("button", { name: "閉じる" }).click();
    await expect(page.locator("tr", { hasText: TO })).toContainText("2台");
    await expect(fromRow).toContainText("0台");
  } finally {
    await remove();
  }
});
