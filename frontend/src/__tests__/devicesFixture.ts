// デバイス管理の画面のテスト用の機器のデータ（個人・実在の機器を特定しない汎用の名前。IP は文書用の 192.0.2.0/24）
export interface FixtureDevice {
  id: string; name: string; hostname: string; platform: string; port: number; username: string | null; description: string | null;
  is_active: boolean; has_enable_secret: boolean; has_password: boolean; has_private_key: boolean; key_info: string | null;
  jump_host_id: string | null; group_id: string | null; group_name: string | null; location: string | null; owner: string | null;
  tags: string[]; jump_host_name: string | null; credential_profile_id: string | null; credential_profile_name: string | null;
  read_timeout: number | null; model: string | null; serial_number: string | null; os_version: string | null;
  reported_hostname: string | null; inventory_at: string | null; startup_state: null; startup_added: null; startup_removed: null;
  startup_checked_at: null;
}

export const GROUPS = [
  { id: "g1", name: "拠点A", description: null, color: "#4f8ef7", device_count: 150 },
  { id: "g2", name: "拠点B", description: null, color: "#34d399", device_count: 250 },
  { id: "g3", name: "拠点C", description: null, color: "#fbbf24", device_count: 600 },
];

/** n 台の機器。先頭 150 台が拠点A、次の 250 台が拠点B、残りが拠点C。モデルは ModelA / ModelB が交互 */
export function makeDevices(n = 1000): FixtureDevice[] {
  return Array.from({ length: n }, (_, i) => {
    const g = i < 150 ? GROUPS[0] : i < 400 ? GROUPS[1] : GROUPS[2];
    const no = String(i + 1).padStart(4, "0");
    return {
      id: `d${no}`, name: `sw-${no}`, hostname: `192.0.2.${(i % 254) + 1}`, platform: "cisco_ios", port: 22,
      username: "admin", description: null, is_active: true, has_enable_secret: false, has_password: true, has_private_key: false,
      key_info: null, jump_host_id: null, group_id: g.id, group_name: g.name, location: null, owner: null,
      tags: i % 2 === 0 ? ["本番"] : [], jump_host_name: null, credential_profile_id: null, credential_profile_name: null,
      read_timeout: null, model: i % 2 === 0 ? "ModelA" : "ModelB", serial_number: null, os_version: null,
      reported_hostname: null, inventory_at: null, startup_state: null, startup_added: null, startup_removed: null,
      startup_checked_at: null,
    };
  });
}
