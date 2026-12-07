import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { api, PASSWORD_CHANGE_EVENT } from "./api/client";

/** backend/app/core/permissions.py の Perm と対応 */
export const PERM = {
  DEVICE_READ: "device:read",
  DEVICE_WRITE: "device:write",
  CONFIG_READ: "config:read",
  CONFIG_READ_SECRET: "config:read_secret",
  CONFIG_COMMENT: "config:comment",
  CONFIG_REVIEW: "config:review",
  CONFIG_IGNORE: "config:ignore",
  COLLECT: "collect:run",
  TERMINAL: "terminal:use",
  COMMAND_RUN: "command:run",
  SCHEDULE_READ: "schedule:read",
  SCHEDULE_WRITE: "schedule:write",
  USER_ADMIN: "user:admin",
  TOPOLOGY_READ: "topology:read",
  TOPOLOGY_WRITE: "topology:write",
  COMPLIANCE_READ: "compliance:read",
  COMPLIANCE_WRITE: "compliance:write",
  AUDIT_READ: "audit:read",
  PING_USE: "ping:use",
  PING_WRITE: "ping:write",
  NOTIFY_SELF: "notify:self",
  ACTIVITY_READ: "activity:read",
  MONITOR_READ: "monitor:read",
  SYSTEM_READ: "system:read",
  VULN_READ: "vuln:read",
  VULN_WRITE: "vuln:write",
  MAINTENANCE_READ: "maintenance:read",
  MAINTENANCE_WRITE: "maintenance:write",
  HOSTKEY_ADMIN: "hostkey:admin",
} as const;
export type Perm = (typeof PERM)[keyof typeof PERM];

export interface Me {
  id: string;
  username: string;
  role: string;
  role_label: string;
  permissions: string[];
  mfa_enabled?: boolean;
  /** 無操作でログアウトするまでの分（.env の IDLE_TIMEOUT_MIN。0 は無効） */
  idle_timeout_min?: number;
  /** 最初のログインのため、パスワードの変更が必要（true の間は変更の画面だけを出す） */
  must_change_password?: boolean;
}

interface AuthState {
  me: Me | null;
  can: (perm: Perm) => boolean;
  reload: () => Promise<void>;
}

const AuthContext = createContext<AuthState>({ me: null, can: () => false, reload: async () => undefined });

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [failed, setFailed] = useState(false);

  const reload = useCallback(async () => {
    try {
      const r = await api.get<Me>("/auth/me");
      setMe(r.data);
    } catch {
      setFailed(true); // 401 の場合は client.ts がログイン画面へ移動させる
    }
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  // サーバーが「パスワードの変更が必要」で断ったら（ほかのタブで管理者が印を付けた、など）、利用者の情報を読み直して変更の画面へ
  useEffect(() => {
    const onRequired = () => { reload(); };
    window.addEventListener(PASSWORD_CHANGE_EVENT, onRequired);
    return () => window.removeEventListener(PASSWORD_CHANGE_EVENT, onRequired);
  }, [reload]);

  if (!me) {
    return (
      <div className="login-wrap" style={{ color: "var(--color-muted)" }}>
        {failed ? "ユーザー情報を取得できませんでした。再読み込みしてください。" : "読み込み中..."}
      </div>
    );
  }

  // 画面表示の切り替え用。実際の権限チェックは必ずサーバー側で行われる
  const can = (perm: Perm) => me.permissions.includes(perm);
  return <AuthContext.Provider value={{ me, can, reload }}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);

/** 権限が無いページを開いたときの表示 */
export function RequirePerm({ perm, children }: { perm: Perm; children: JSX.Element }) {
  const { can } = useAuth();
  if (!can(perm)) {
    return (
      <div className="page">
        <div className="page-body">
          <p style={{ color: "var(--color-muted)", padding: 24 }}>このページを表示する権限がありません。</p>
        </div>
      </div>
    );
  }
  return children;
}
