import { render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { PERM, RequirePerm, AuthProvider, useAuth } from "../auth";
import { DOCS_BASE_URL, docAnchor, findTopic, HELP_GROUPS, HELP_TOPICS } from "../help/topics";

// リポジトリのルート（frontend/ の 1 つ上）。ドキュメントや backend のファイルと突き合わせる
const repo = (...p: string[]) => resolve(__dirname, "../../..", ...p);

describe("権限の定数（auth.tsx の PERM）", () => {
  const backend = readFileSync(repo("backend/app/core/permissions.py"), "utf-8");
  const backendPerms = [...backend.matchAll(/^ {4}[A-Z_]+ = "([a-z_]+:[a-z_]+)"/gm)].map((m) => m[1]);

  it("backend の Perm と同じ値の集まりになっている（過不足なし）", () => {
    expect(backendPerms.length).toBeGreaterThan(20);
    expect([...Object.values(PERM)].sort()).toEqual([...backendPerms].sort());
  });
});

describe("ヘルプの項目の整合", () => {
  it("id は重複せず、URL に使える文字だけ", () => {
    const ids = HELP_TOPICS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z0-9-]+$/);
  });

  it("大項目は HELP_GROUPS のどれかで、すべての大項目に 1 つ以上の項目がある", () => {
    for (const t of HELP_TOPICS) expect(HELP_GROUPS as readonly string[]).toContain(t.group);
    for (const g of HELP_GROUPS) expect(HELP_TOPICS.some((t) => t.group === g)).toBe(true);
  });

  it("本文が空でない（要約・手順・つまずき）", () => {
    for (const t of HELP_TOPICS) {
      expect(t.title.trim(), t.id).not.toBe("");
      expect(t.summary.trim(), t.id).not.toBe("");
      expect(t.steps.length, t.id).toBeGreaterThan(0);
      for (const s of t.steps) expect(s.body.length, `${t.id}/${s.title}`).toBeGreaterThan(0);
    }
  });

  it("画面の項目は path の先頭の語が id で、perm の値は PERM のどれか。path 無しの項目に perm は付けない", () => {
    const perms = Object.values(PERM) as string[];
    for (const t of HELP_TOPICS) {
      if (t.path) {
        expect(t.path.split("/")[1], t.id).toBe(t.id);
        expect(t.perm, t.id).toBeDefined();
        expect(perms).toContain(t.perm);
      } else {
        expect(t.perm, t.id).toBeUndefined();
      }
    }
  });

  it("左ペインのメニュー（App.tsx）の画面ごとに項目があり、権限・機能の設定が同じ", () => {
    const app = readFileSync(resolve(__dirname, "../App.tsx"), "utf-8");
    const navs = [...app.matchAll(/path: "(\/[a-z-]+)", label: "[^"]+", icon: "[^"]+", perm: PERM\.([A-Z_]+)(?:, feature: "(\w+)")?/g)];
    expect(navs.length).toBeGreaterThan(20);
    for (const [, path, permName, feature] of navs) {
      const topic = HELP_TOPICS.find((t) => t.path === path);
      expect(topic, `${path} のヘルプの項目`).toBeDefined();
      expect(topic?.perm, path).toBe(PERM[permName as keyof typeof PERM]);
      expect(topic?.feature, path).toBe(feature);
    }
  });

  it("docs の参照先のファイルがあり、見出しが実在する", () => {
    for (const t of HELP_TOPICS) {
      for (const d of t.docs ?? []) {
        const text = readFileSync(repo(d.doc), "utf-8");
        const headings = text.split("\n").filter((l) => /^#{1,6} /.test(l)).map((l) => l.replace(/^#+ /, "").trim());
        expect(headings, `${t.id}: ${d.doc} の「${d.heading}」`).toContain(d.heading);
      }
    }
  });

  it("findTopic: id で探し、無ければ undefined", () => {
    expect(findTopic("devices")?.path).toBe("/devices");
    expect(findTopic("no-such-topic")).toBeUndefined();
    expect(findTopic(undefined)).toBeUndefined();
  });

  it("docAnchor: GitHub の規則（小文字・空白をハイフン）。記号を含む見出しは null", () => {
    expect(docAnchor("ユーザーと権限")).toBe("ユーザーと権限");
    expect(docAnchor("Backup And Restore")).toBe("backup-and-restore");
    expect(docAnchor("ユーザーと権限（RBAC）")).toBeNull();
    expect(docAnchor("a/b")).toBeNull();
    expect(DOCS_BASE_URL.endsWith("/")).toBe(true);
  });
});

describe("権限の判定（auth.tsx）", () => {
  async function mount(permissions: string[]) {
    const { api } = await import("../api/client");
    vi.spyOn(api, "get").mockResolvedValue({
      data: { id: "u1", username: "user-a", role: "viewer", role_label: "閲覧者", permissions },
    });
    function Probe() {
      const { can } = useAuth();
      return <p>{[PERM.DEVICE_READ, PERM.DEVICE_WRITE].map((p) => `${p}=${can(p)}`).join(" ")}</p>;
    }
    render(
      <MemoryRouter>
        <AuthProvider>
          <Probe />
          <RequirePerm perm={PERM.USER_ADMIN}><p>管理画面</p></RequirePerm>
        </AuthProvider>
      </MemoryRouter>,
    );
    await screen.findByText(/device:read=/);
  }

  it("can: 持っている権限だけ true。RequirePerm は持たなければ本文を出さず案内を出す", async () => {
    await mount(["device:read"]);
    expect(screen.getByText(/device:read=true/).textContent).toContain("device:write=false");
    expect(screen.queryByText("管理画面")).toBeNull();
    expect(screen.getByText("このページを表示する権限がありません。")).toBeTruthy();
  });

  it("RequirePerm: 権限があれば本文を出す", async () => {
    await mount(["device:read", "user:admin"]);
    expect(screen.getByText("管理画面")).toBeTruthy();
  });

});
